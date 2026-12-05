"""Real-resource regressions, first run against reviewed main before corrections."""

import asyncio
import os
import subprocess
import sys

import pytest

from quantumx import Limits, Server, State, connect
from quantumx.errors import StateError

from .conftest import run
from .test_engine import echo_handler


def test_r001_cancel_before_first_coroutine_step_releases_socket(endpoints):
    async def scenario():
        _, sp = endpoints
        server = Server(sp, echo_handler)
        original = server._admit
        accepted, done = asyncio.Event(), asyncio.Event()
        writers = []

        def cancel_before_start(reader, writer):
            writers.append(writer)
            original(reader, writer)
            task = next(iter(server._tasks))
            task.add_done_callback(lambda _: done.set())
            task.cancel()
            accepted.set()

        server._admit = cancel_before_start
        await server.start()
        reader, client = await asyncio.open_connection("127.0.0.1", server.port)
        try:
            await accepted.wait()
            await done.wait()
            assert await asyncio.wait_for(reader.read(1), 0.2) == b""
            assert server.active_connections == 0
        finally:
            for writer in writers:
                writer.transport.abort()
            client.close()
            await client.wait_closed()
            await server.close()

    run(scenario())


def test_r002_concurrent_close_has_one_result(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler).start()
        client = await connect("127.0.0.1", server.port, cp)
        try:
            entered, release = asyncio.Event(), asyncio.Event()
            write = client._transport.write

            async def pause_first(data):
                entered.set()
                await release.wait()
                await write(data)

            client._transport.write = pause_first
            first = asyncio.create_task(client.close())
            await entered.wait()
            others = [asyncio.create_task(client.close()) for _ in range(7)]
            await asyncio.sleep(0)  # Schedule every close before the first write completes.
            release.set()
            outcomes = await asyncio.gather(first, *others, return_exceptions=True)
            assert outcomes == [None] * 8
            assert client.state is State.CLOSED
        finally:
            client.abort()
            await server.close()

    run(scenario())


def test_r003_cancellation_suppression_cannot_retain_authenticated_socket(endpoints):
    async def scenario():
        cp, sp = endpoints
        entered, release, suppressed = asyncio.Event(), asyncio.Event(), asyncio.Event()
        held = []

        async def handler(session):
            held.append(session)
            entered.set()
            while not release.is_set():
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    suppressed.set()

        limits = Limits(close_timeout=0.05)
        server = await Server(sp, handler, limits).start()
        client = await connect("127.0.0.1", server.port, cp)
        shutdown = None
        try:
            await entered.wait()
            shutdown = asyncio.create_task(server.close())
            await suppressed.wait()
            await asyncio.wait_for(asyncio.shield(shutdown), 0.2)
            assert held[0].state is State.FAILED and held[0].peer is None
        finally:
            release.set()
            if shutdown:
                await asyncio.wait_for(shutdown, 1)
            client.abort()
            await server.close()

    run(scenario())


def test_r004_abort_resuming_partial_write_has_normalized_error(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler).start()
        client = await connect("127.0.0.1", server.port, cp)
        stream = client._transport
        entered, resume = asyncio.Event(), asyncio.Event()
        actual = stream._drain

        async def paused():
            entered.set()
            await resume.wait()
            await actual()

        stream._drain = paused
        task = asyncio.create_task(stream.write(bytes(32768)))
        try:
            await entered.wait()
            stream.abort()
            resume.set()
            with pytest.raises(StateError):
                await task
        finally:
            resume.set()
            client.abort()
            await server.close()

    run(scenario())


def test_r005_missing_reciprocal_notify_is_not_graceful(endpoints):
    async def scenario():
        cp, sp = endpoints
        ready, release = asyncio.Event(), asyncio.Event()

        async def parked(_session):
            ready.set()
            await release.wait()

        server = await Server(sp, parked).start()
        client = await connect("127.0.0.1", server.port, cp, Limits(close_timeout=0.05))
        try:
            await ready.wait()
            with pytest.raises(TimeoutError):
                await client.close()
            assert client.state is State.FAILED
        finally:
            release.set()
            client.abort()
            await server.close()

    run(scenario())


def test_r006_rejection_logs_are_bounded_and_handler_failure_cannot_bypass(endpoints, caplog):
    import logging

    async def scenario():
        _, sp = endpoints
        server = Server(sp, echo_handler)
        server._closing = True

        class Transport:
            calls = 0

            def abort(self):
                self.calls += 1

        class Writer:
            transport = Transport()

        writer = Writer()
        with caplog.at_level(logging.INFO, logger="quantumx"):
            for _ in range(10000):
                server._admit(None, writer)
        assert writer.transport.calls == 10000
        assert len(caplog.records) <= 2

    run(scenario())


def test_r007_fifo_open_rejected_without_blocking(tmp_path):
    fifo = tmp_path / "private.fifo"
    os.mkfifo(fifo, 0o600)
    code = """from pathlib import Path
from OpenSSL import SSL
from quantumx import PEMKeyStore
from quantumx.errors import ConfigurationError
import sys
try:
 PEMKeyStore(Path('unused'),Path(sys.argv[1]),b'long-test-passphrase').configure(SSL.Context(SSL.TLS_METHOD))
except ConfigurationError:
 sys.exit(0)
sys.exit(2)
"""
    result = subprocess.run([sys.executable, "-c", code, str(fifo)], timeout=1, capture_output=True)
    assert result.returncode == 0
