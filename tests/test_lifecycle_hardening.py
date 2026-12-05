"""Lifecycle ownership and cancellation regressions using real sockets and TLS."""

import asyncio

import pytest

from quantumx import Limits, Server, State, connect
from quantumx.errors import ConfigurationError, StateError
from quantumx.framing import HEADER, Kind, parse_header

from .conftest import run
from .test_engine import echo_handler


@pytest.mark.parametrize("eager", [False, True])
def test_admission_cancellation_releases_preowned_socket(pq_endpoints, monkeypatch, eager):
    async def scenario():
        _, sp = pq_endpoints
        server = await Server(sp, echo_handler).start()
        loop = asyncio.get_running_loop()
        original_factory = loop.get_task_factory()
        if eager:
            loop.set_task_factory(asyncio.eager_task_factory)
        original_create = asyncio.create_task
        admitted = asyncio.Event()

        def cancel_connection(coro, *args, **kwargs):
            task = original_create(coro, *args, **kwargs)
            if coro.__qualname__ == "Server._serve":
                task.cancel()
                admitted.set()
            return task

        monkeypatch.setattr(asyncio, "create_task", cancel_connection)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            try:
                await asyncio.wait_for(admitted.wait(), 1)
                assert await asyncio.wait_for(reader.read(1), 1) == b""
                await asyncio.sleep(0)
                assert server.active_connections == server.health["handshaking"] == 0
                assert not server._identities
                assert all(bucket.active == 0 for bucket in server._admission._sources.values())
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            loop.set_task_factory(original_factory)
            await server.close()

    run(scenario())


def test_admission_task_creation_failure_rolls_back(pq_endpoints, monkeypatch):
    async def scenario():
        _, sp = pq_endpoints
        server = Server(sp, echo_handler)
        original_create = asyncio.create_task
        failure = asyncio.Event()

        def fail_connection(coro, *args, **kwargs):
            if coro.__qualname__ == "Server._serve":
                raise RuntimeError("injected scheduling failure")
            return original_create(coro, *args, **kwargs)

        def admit(reader, writer):
            with pytest.raises(RuntimeError, match="injected scheduling failure"):
                server._admit(reader, writer)
            failure.set()

        monkeypatch.setattr(asyncio, "create_task", fail_connection)
        listener = await asyncio.start_server(admit, "127.0.0.1", 0)
        try:
            port = listener.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                await asyncio.wait_for(failure.wait(), 1)
                assert await asyncio.wait_for(reader.read(1), 1) == b""
                assert server.active_connections == server.health["handshaking"] == 0
                assert server.health["accepted"] == 0
                assert all(bucket.active == 0 for bucket in server._admission._sources.values())
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            listener.close()
            await listener.wait_closed()
            await server.close()

    run(scenario())


def test_close_waiter_cancellation_and_queued_operations(pq_endpoints, monkeypatch):
    async def scenario():
        cp, sp = pq_endpoints
        server = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", server.port, cp)
        closing = asyncio.Event()
        actual_close = session._close
        actual_write = session._transport.write
        kinds = []

        async def observed_close(**kwargs):
            closing.set()
            await actual_close(**kwargs)

        async def observed_write(data):
            header = parse_header(data[: HEADER.size], session._transport.limits.max_payload)
            kinds.append(header.kind)
            await actual_write(data)

        monkeypatch.setattr(session, "_close", observed_close)
        monkeypatch.setattr(session._transport, "write", observed_write)
        await session._send_lock.acquire()
        try:
            queued = asyncio.create_task(session.send(b"queued"))
            await asyncio.sleep(0)
            assert session._pending == 1
            first = asyncio.create_task(session.close())
            await closing.wait()
            second = asyncio.create_task(session.close())
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert session.state is State.CLOSING and session.peer is None
            with pytest.raises(StateError):
                await session.send(b"late")
            with pytest.raises(StateError):
                await session.receive()
            with pytest.raises(StateError):
                session.channel_binding()
            session._send_lock.release()
            with pytest.raises(StateError):
                await queued
            await second
            await session.close()
            assert kinds == [Kind.CLOSE]
            assert session.state is State.CLOSED and session.peer is None
        finally:
            if session._send_lock.locked():
                session._send_lock.release()
            session.abort()
            await server.close()

    run(scenario())


def test_fatal_abort_wins_over_pending_graceful_close(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        server = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", server.port, cp)
        await session._send_lock.acquire()
        try:
            waiter = asyncio.create_task(session.close())
            await asyncio.sleep(0)
            assert session.state is State.CLOSING
            session.abort()
            session._send_lock.release()
            await waiter
            assert session.state is State.FAILED and session.peer is None
            with pytest.raises(StateError):
                await session.send(b"late")
        finally:
            if session._send_lock.locked():
                session._send_lock.release()
            session.abort()
            await server.close()

    run(scenario())


def test_shutdown_retains_cancellation_resistant_handler_accounting(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        entered, cancelled, release, exited = (
            asyncio.Event(),
            asyncio.Event(),
            asyncio.Event(),
            asyncio.Event(),
        )
        sessions = []

        async def handler(session):
            sessions.append(session)
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                await release.wait()
            finally:
                exited.set()

        server = await Server(sp, handler, shutdown_timeout=0.05).start()
        client = await connect("127.0.0.1", server.port, cp)
        try:
            await entered.wait()
            result = await asyncio.wait_for(server.close(), 1)
            assert cancelled.is_set()
            assert not result.complete and result.pending_handlers == 1
            assert result.forced_connections == 1
            assert server.active_connections == 1
            assert sessions[0].state is State.FAILED and sessions[0].peer is None
            with pytest.raises(StateError):
                await sessions[0].send(b"cannot regain network access")
            release.set()
            await asyncio.wait_for(exited.wait(), 1)
            await asyncio.sleep(0)
            assert server.active_connections == server.health["handshaking"] == 0
            assert not server._identities
        finally:
            release.set()
            client.abort()
            await server.close()

    run(scenario())


def test_cancelled_shutdown_waiter_cannot_cancel_coordinator(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        entered, cancelled, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def handler(_session):
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                await release.wait()

        server = await Server(sp, handler, shutdown_timeout=1).start()
        client = await connect("127.0.0.1", server.port, cp)
        try:
            await entered.wait()
            first = asyncio.create_task(server.close())
            await cancelled.wait()
            second = asyncio.create_task(server.close())
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            release.set()
            result = await asyncio.wait_for(second, 2)
            assert result.complete and server.active_connections == 0
            assert await server.close() == result
        finally:
            release.set()
            client.abort()
            await server.close()

    run(scenario())


def test_shutdown_deadline_covers_pending_listener_creation(pq_endpoints, monkeypatch):
    async def scenario():
        _, sp = pq_endpoints
        started, release = asyncio.Event(), asyncio.Event()
        actual_start = asyncio.start_server
        listeners = []

        async def delayed_start(*args, **kwargs):
            started.set()
            await release.wait()
            listener = await actual_start(*args, **kwargs)
            listeners.append(listener)
            return listener

        monkeypatch.setattr(asyncio, "start_server", delayed_start)
        server = Server(sp, echo_handler, shutdown_timeout=0.05)
        starter = asyncio.create_task(server.start())
        try:
            await started.wait()
            result = await asyncio.wait_for(server.close(), 1)
            assert result.startup_pending and not result.complete
            release.set()
            with pytest.raises(ConfigurationError, match="closed during startup"):
                await starter
            assert listeners and not listeners[0].sockets
            assert server.active_connections == 0
        finally:
            release.set()
            await asyncio.gather(starter, return_exceptions=True)
            await server.close()

    run(scenario())


@pytest.mark.parametrize("value", [0, -1, True, float("nan"), float("inf")])
def test_shutdown_timeout_must_be_finite_positive(pq_endpoints, value):
    _, sp = pq_endpoints
    with pytest.raises(ConfigurationError, match="shutdown deadline"):
        Server(sp, echo_handler, Limits(), shutdown_timeout=value)


def test_handler_initiated_shutdown_revokes_session_before_return(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        finished = asyncio.Event()
        outcomes = []

        async def handler(session):
            outcomes.append(await server.close())
            assert session.peer is None
            with pytest.raises(StateError):
                await session.send(b"after shutdown")
            finished.set()

        server = await Server(sp, handler).start()
        client = await connect("127.0.0.1", server.port, cp)
        try:
            await asyncio.wait_for(finished.wait(), 1)
            assert await client.receive() is None
            assert outcomes[0].listener_closed
            await asyncio.sleep(0)
            assert server.active_connections == 0
        finally:
            client.abort()
            await server.close()

    run(scenario())
