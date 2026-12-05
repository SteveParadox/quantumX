import asyncio

import pytest

from quantumx import Limits, Server, State, connect
from quantumx.errors import StateError, TransportError

from .conftest import run
from .test_engine import echo_handler


def test_r001_task_creation_failure_releases_owned_real_socket(endpoints, monkeypatch):
    async def scenario():
        _, sp = endpoints
        server = Server(sp, echo_handler)
        actual = asyncio.create_task
        rejected = asyncio.Event()

        def fail_serve(coro, *args, **kwargs):
            if coro.cr_code.co_name == "_serve":
                assert len(server._connections) == 1
                rejected.set()
                raise RuntimeError("synthetic scheduling failure")
            return actual(coro, *args, **kwargs)

        monkeypatch.setattr(asyncio, "create_task", fail_serve)
        await server.start()
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        try:
            await rejected.wait()
            assert await asyncio.wait_for(reader.read(1), 0.5) == b""
            assert server.health["owned_transports"] == 0 and not server._tasks
        finally:
            writer.close()
            await writer.wait_closed()
            await server.close()

    run(scenario())


def test_r001_cancellation_during_tls_initialization_releases_socket(endpoints, monkeypatch):
    from quantumx.transport import TLSStream

    async def scenario():
        _, sp = endpoints
        entered = asyncio.Event()
        original = TLSStream.establish

        async def hold(self):
            entered.set()
            await asyncio.Event().wait()
            await original(self)

        monkeypatch.setattr(TLSStream, "establish", hold)
        server = await Server(sp, echo_handler).start()
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        try:
            await entered.wait()
            await server.close()
            assert await asyncio.wait_for(reader.read(1), 0.5) == b""
            assert not server._connections and not server._tasks
        finally:
            writer.close()
            await writer.wait_closed()
            await server.close()

    run(scenario())


def test_r002_cancelled_waiter_does_not_cancel_shared_close(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", server.port, cp)
        entered, release = asyncio.Event(), asyncio.Event()
        original = session._transport.write

        async def blocked(data):
            entered.set()
            await release.wait()
            await original(data)

        session._transport.write = blocked
        first = asyncio.create_task(session.close())
        await entered.wait()
        second = asyncio.create_task(session.close())
        try:
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert not session._close_task.cancelled()
            with pytest.raises(StateError):
                await session.send(b"after close initiation")
            release.set()
            await second
            assert session.state is State.CLOSED
            await session.close()
        finally:
            release.set()
            session.abort()
            await server.close()

    run(scenario())


def test_r002_close_waits_for_admitted_write_but_rejects_new_writes(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", server.port, cp)
        entered, release = asyncio.Event(), asyncio.Event()
        write = session._transport.write

        async def paused(data):
            if data.endswith(b"admitted"):
                entered.set()
                await release.wait()
            await write(data)

        session._transport.write = paused
        sending = asyncio.create_task(session.send(b"admitted"))
        await entered.wait()
        closing = asyncio.create_task(session.close())
        await asyncio.sleep(0)
        try:
            with pytest.raises(StateError):
                # Must reject before waiting on the occupied writer lock.
                await asyncio.wait_for(session.send(b"new"), 0.1)
        finally:
            release.set()
            await sending
            # Echo data is still outstanding: strict termination must reject it,
            # rather than claiming all application responses were received.
            await asyncio.gather(closing, return_exceptions=True)
            session.abort()
            await server.close()

    run(scenario())


def test_r002_simultaneous_local_peer_closure_and_repeated_failed_close(endpoints):
    async def scenario():
        cp, sp = endpoints
        queue, release = asyncio.Queue(), asyncio.Event()

        async def parked(session):
            await queue.put(session)
            await release.wait()

        server = await Server(sp, parked).start()
        client = await connect("127.0.0.1", server.port, cp)
        peer = await queue.get()
        try:
            await asyncio.gather(client.close(), peer.close())
            assert client.state is peer.state is State.CLOSED
            assert client._transport.peer_close_notified and peer._transport.peer_close_notified
            await asyncio.gather(client.close(), peer.close())
            client.abort()
            assert client.state is State.CLOSED
        finally:
            release.set()
            await server.close()

    run(scenario())


def test_r002_abort_precedes_graceful_completion(endpoints):
    async def scenario():
        cp, sp = endpoints
        release, ready = asyncio.Event(), asyncio.Event()

        async def parked(_session):
            ready.set()
            await release.wait()

        server = await Server(sp, parked).start()
        client = await connect("127.0.0.1", server.port, cp)
        await ready.wait()
        close = asyncio.create_task(client.close())
        await asyncio.sleep(0)
        try:
            client.abort()
            await asyncio.gather(close, return_exceptions=True)
            assert client.state is State.FAILED and client.peer is None
            await asyncio.gather(client.close(), return_exceptions=True)
            assert client.state is State.FAILED
        finally:
            release.set()
            await server.close()

    run(scenario())


def test_r003_cancelled_shutdown_waiter_and_concurrent_callers(endpoints):
    async def scenario():
        cp, sp = endpoints
        entered, release = asyncio.Event(), asyncio.Event()

        async def stubborn(_session):
            entered.set()
            while not release.is_set():
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    continue

        server = await Server(sp, stubborn, shutdown_timeout=0.05).start()
        client = await connect("127.0.0.1", server.port, cp)
        await entered.wait()
        first = asyncio.create_task(server.close())
        await asyncio.sleep(0)
        other = asyncio.create_task(server.close())
        try:
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            await asyncio.wait_for(other, 0.3)
            assert server.health["owned_transports"] == 0
            assert server.health["unresponsive_tasks"] == 1
            with pytest.raises(TransportError):
                await client.receive()
        finally:
            release.set()
            await asyncio.gather(*tuple(server._tasks), return_exceptions=True)
            client.abort()
            await server.close()
        assert not server._tasks and not server._unresponsive

    run(scenario())


def test_r004_abort_and_expiry_wake_pending_reads_without_invalid_tls_access(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler).start()
        for expire in (False, True):
            client = await connect(
                "127.0.0.1", server.port, cp, Limits(max_lifetime=0.05 if expire else 2)
            )
            entered = asyncio.Event()
            original = client._transport._reader.read

            async def observed(n, signal=entered, read=original):
                signal.set()
                return await read(n)

            client._transport._reader.read = observed
            read = asyncio.create_task(client.receive())
            await entered.wait()
            if not expire:
                client.abort()
            with pytest.raises((StateError, TimeoutError)):
                await asyncio.wait_for(read, 0.3)
            assert client.state is State.FAILED and client.peer is None
        await server.close()

    run(scenario())


def test_r004_close_during_fragmented_receive_does_not_release_partial_plaintext(endpoints):
    from quantumx.framing import Kind, encode_frame

    async def scenario():
        cp, sp = endpoints
        queue, release = asyncio.Queue(), asyncio.Event()

        async def parked(session):
            await queue.put(session)
            await release.wait()

        server = await Server(sp, parked).start()
        client = await connect("127.0.0.1", server.port, cp, Limits(close_timeout=0.05))
        peer = await queue.get()
        await peer._transport.write(encode_frame(Kind.DATA, 0, b"incomplete", 65536)[:-1])
        receiving = asyncio.create_task(client.receive())
        await asyncio.sleep(0)
        try:
            closing = asyncio.create_task(client.close())
            outcomes = await asyncio.gather(receiving, closing, return_exceptions=True)
            assert all(isinstance(x, (StateError, TimeoutError, TransportError)) for x in outcomes)
            assert client.state is State.FAILED and client.peer is None
        finally:
            release.set()
            client.abort()
            await server.close()

    run(scenario())


def test_r001_cancel_suppression_cannot_double_release_admission_accounting(endpoints, monkeypatch):
    from quantumx.transport import TLSStream

    async def scenario():
        _, sp = endpoints
        entered = asyncio.Event()

        async def suppressed_initialization(_stream):
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                return  # Fault injection: initialization returns after its owner was released.

        monkeypatch.setattr(TLSStream, "establish", suppressed_initialization)
        server = await Server(sp, echo_handler).start()
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        try:
            await entered.wait()
            await server.close()
            assert server.health["handshaking"] == 0
            assert not server._connections and not server._tasks
            assert await reader.read(1) == b""
        finally:
            writer.close()
            await writer.wait_closed()
            await server.close()

    run(scenario())


def test_r002_cancelled_remote_close_waiter_preserves_shared_cleanup(endpoints):
    from quantumx.framing import Kind, encode_frame

    async def scenario():
        cp, sp = endpoints
        queue, release_handler = asyncio.Queue(), asyncio.Event()

        async def parked(session):
            await queue.put(session)
            await release_handler.wait()

        server = await Server(sp, parked).start()
        client = await connect("127.0.0.1", server.port, cp)
        peer = await queue.get()
        entered, release_close = asyncio.Event(), asyncio.Event()
        actual = client._transport.close

        async def delayed(**kwargs):
            entered.set()
            await release_close.wait()
            await actual(**kwargs)

        client._transport.close = delayed
        await peer._transport.write(encode_frame(Kind.CLOSE, 0, b"", 65536))
        waiting = asyncio.create_task(client.receive())
        try:
            await entered.wait()
            waiting.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiting
            assert client.state is State.CLOSING and client.peer is None
            assert not client._close_task.cancelled()
            release_close.set()
            await asyncio.gather(client.close(), peer._transport.close())
            assert client.state is State.CLOSED
        finally:
            release_close.set()
            release_handler.set()
            client.abort()
            peer.abort()
            await server.close()

    run(scenario())
