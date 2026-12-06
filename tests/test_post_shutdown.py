import asyncio

import pytest

from quantumx import Limits, Server, State, connect
from quantumx.errors import StateError, TransportError
from quantumx.telemetry import Event, SecurityTelemetry

from .conftest import run
from .test_engine import echo_handler


def test_r005_successful_reciprocal_shutdown_reason(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler).start()
        client = await connect("127.0.0.1", server.port, cp)
        try:
            await client.send(b"completed before shutdown")
            assert await client.receive() == b"completed before shutdown"
            await client.close()
            assert client._transport.termination_reason == "reciprocal_close_notify"
            assert client._transport.peer_close_notified
            assert client.state is State.CLOSED
        finally:
            await server.close()

    run(scenario())


def test_r005_abrupt_peer_disconnect_cannot_report_application_completion(endpoints):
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
            peer.abort()
            with pytest.raises(TransportError):
                await client.receive()
            assert client.state is State.FAILED
            assert not client._transport.peer_close_notified
            assert client._transport.termination_reason == "abrupt_eof"
        finally:
            release.set()
            client.abort()
            await server.close()

    run(scenario())


def test_r005_tampered_close_notify_is_rejected_by_real_record_layer(endpoints):
    async def scenario():
        cp, sp = endpoints
        delivered = []

        async def consume(session):
            async def handler(_peer, _payload):
                delivered.append(True)

            await session.run(handler)

        server = await Server(sp, consume).start()
        client = await connect("127.0.0.1", server.port, cp, Limits(close_timeout=0.1))
        writer = client._transport._writer
        actual = writer.write
        writer.write = lambda data: actual(data[:-1] + bytes([data[-1] ^ 1]))
        try:
            with pytest.raises((TransportError, StateError, TimeoutError)):
                await client._transport.close()
            assert not delivered and client.state is State.FAILED
        finally:
            client.abort()
            await server.close()

    run(scenario())


def test_r006_logging_failure_does_not_prevent_real_admission_rejection(endpoints):
    async def scenario():
        _, sp = endpoints
        now = [0]

        class Broken:
            def info(self, *args, **kwargs):
                raise RuntimeError("private logging backend detail")

        metrics = SecurityTelemetry(clock=lambda: now[0], logger=Broken())
        server = await Server(
            sp, echo_handler, Limits(max_connections=1), telemetry=metrics
        ).start()
        first_reader, first = await asyncio.open_connection("127.0.0.1", server.port)
        try:
            now[0] = 2
            for _ in range(30):
                reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
                assert await asyncio.wait_for(reader.read(1), 0.5) == b""
                writer.close()
                await writer.wait_closed()
            assert await asyncio.to_thread(metrics._idle.wait, 1)
            assert metrics.counters["rejected"] == 30
            assert metrics.counters["logging_failed"] >= 1
            assert server.health["owned_transports"] == 1
        finally:
            first.close()
            await first.wait_closed()
            await server.close()
        assert server.health["owned_transports"] == 0
        assert metrics.counters[Event.FORCED_SHUTDOWN] >= 1

    run(scenario())


def test_r001_r003_admission_shutdown_churn_has_no_task_or_fd_leak(endpoints):
    import os

    async def scenario():
        cp, sp = endpoints
        initial_tasks = asyncio.all_tasks()
        initial_fds = len(os.listdir("/proc/self/fd"))
        from quantumx.admission import AdmissionPolicy

        server = await Server(
            sp, echo_handler, admission=AdmissionPolicy(global_burst=1000, source_burst=1000)
        ).start()

        async def conversation():
            client = await connect("127.0.0.1", server.port, cp)
            await client.send(b"churn")
            assert await client.receive() == b"churn"
            await client.close()

        for _ in range(25):
            await asyncio.gather(*(conversation() for _ in range(4)))
        await asyncio.gather(server.close(), server.close())
        await asyncio.sleep(0)  # Drain already-scheduled resource release callbacks.
        assert not server._connections and not server._tasks
        assert asyncio.all_tasks() == initial_tasks
        assert len(os.listdir("/proc/self/fd")) == initial_fds

    run(scenario())
