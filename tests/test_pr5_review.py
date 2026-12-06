"""PR5 follow-up regressions: real ciphertext ownership and blocked log sinks."""

import asyncio
import threading

import pytest

from quantumx import Limits, Server, State, connect
from quantumx.errors import StateError
from quantumx.telemetry import Event, SecurityTelemetry

from .conftest import run
from .test_engine import echo_handler


@pytest.mark.parametrize("eager", [False, True])
def test_r4_001_completed_read_hands_ciphertext_to_shutdown(pq_endpoints, monkeypatch, eager):
    async def scenario():
        cp, sp = pq_endpoints
        peers, release_handler = asyncio.Queue(), asyncio.Event()

        async def parked(session):
            await peers.put(session)
            await release_handler.wait()

        server = await Server(sp, parked).start()
        client = await connect("127.0.0.1", server.port, cp, Limits(close_timeout=0.3))
        peer = await peers.get()
        consumed, release_read = asyncio.Event(), asyncio.Event()
        stream = client._transport
        original_read = stream._reader.read
        original_write = peer._transport._writer.write
        encrypted = []
        expected = [0]

        def coalesce_alert(data):
            encrypted.append(data)
            if peer._transport.state is State.CLOSING:
                wire = b"".join(encrypted)
                expected[0] = len(wire)
                assert expected[0] < 16384
                original_write(wire)  # Genuine app CLOSE and close_notify ciphertext.
                encrypted.clear()

        async def completed_read(count):
            data = await original_read(count)
            while len(data) < expected[0]:
                more = await original_read(count - len(data))
                assert more
                data += more
            assert data and len(data) == expected[0]
            consumed.set()
            try:
                await release_read.wait()
            except asyncio.CancelledError:
                # Model the read completing just as cancellation/termination wins.
                # The real StreamReader has already consumed these encrypted bytes.
                return data
            return data

        monkeypatch.setattr(peer._transport._writer, "write", coalesce_alert)
        monkeypatch.setattr(stream._reader, "read", completed_read)
        loop = asyncio.get_running_loop()
        factory = loop.get_task_factory()
        if eager:
            loop.set_task_factory(asyncio.eager_task_factory)
        receiving = asyncio.create_task(client.receive())
        peer_close = asyncio.create_task(peer.close())
        local_close = None
        try:
            await asyncio.wait_for(consumed.wait(), 1)
            local_close = asyncio.create_task(client.close())
            await asyncio.wait_for(asyncio.shield(local_close), 1)
            await asyncio.wait_for(peer_close, 1)
            with pytest.raises(StateError):
                await receiving
            assert client.state is peer.state is State.CLOSED
            assert stream.termination_reason == "reciprocal_close_notify"
        finally:
            loop.set_task_factory(factory)
            release_read.set()
            release_handler.set()
            client.abort()
            peer.abort()
            await asyncio.gather(
                receiving,
                peer_close,
                *([local_close] if local_close else []),
                return_exceptions=True,
            )
            await server.close()

    run(scenario())


def test_r4_002_blocking_logger_cannot_stall_tls_or_deadlines(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        entered, release = threading.Event(), threading.Event()
        owner = threading.get_ident()
        sink_threads = []
        clock = [0]

        class BlockedLogger:
            def info(self, *args, **kwargs):
                sink_threads.append(threading.get_ident())
                entered.set()
                release.wait(1)

        telemetry = SecurityTelemetry(clock=lambda: clock[0], logger=BlockedLogger())
        server = await Server(sp, echo_handler, telemetry=telemetry).start()
        client = await connect("127.0.0.1", server.port, cp)

        def watchdog():
            entered.wait(1)
            release.wait(0.4)
            release.set()  # Bound the negative control on the original blocking implementation.

        threading.Thread(target=watchdog, daemon=True).start()
        try:
            clock[0] = 2
            start = asyncio.get_running_loop().time()
            telemetry.record(Event.REJECTED)
            assert asyncio.get_running_loop().time() - start < 0.2
            assert await asyncio.to_thread(entered.wait, 1)
            assert sink_threads == [sink_threads[0]] and sink_threads[0] != owner
            assert not release.is_set()
            async with asyncio.timeout(0.2):
                await client.send(b"logging is not on the security path")
                assert await client.receive() == b"logging is not on the security path"
                await server.close()
            assert not server._connections and not server._tasks
        finally:
            release.set()
            client.abort()
            await server.close()

    run(scenario())


def test_r4_002_queue_overload_and_pending_summaries_stay_bounded():
    import quantumx.telemetry as module

    entered, release = threading.Event(), threading.Event()
    clock = [0]

    class BlockedLogger:
        def info(self, *args, **kwargs):
            entered.set()
            release.wait(2)

    first = SecurityTelemetry(clock=lambda: clock[0], logger=BlockedLogger())
    summaries = [SecurityTelemetry(clock=lambda: clock[0]) for _ in range(80)]
    clock[0] = 2
    first.record(Event.REJECTED)
    try:
        assert entered.wait(1)
        for telemetry in summaries:
            telemetry.record(Event.REJECTED)
        for _ in range(10000):
            first.record(Event.REJECTED)
        clock[0] = 4
        first.flush()  # Coalesce behind its one already pending job.
        assert first.counters["rejected"] == 10001
        assert first.counters["logging_dropped"] == 1
        assert module._DISPATCHER.queue.qsize() <= 64
        assert sum(t.counters["logging_dropped"] for t in summaries) >= 16
        assert sum(t.name == "qx-telemetry" for t in threading.enumerate()) == 1
    finally:
        release.set()
        assert first._idle.wait(1)
        assert all(t._idle.wait(1) for t in summaries)


def test_r4_002_fatal_logger_error_does_not_kill_dispatcher():
    class Broken:
        def info(self, *args, **kwargs):
            raise SystemExit("sensitive injected logger internals")

    clock = [0]
    bad = SecurityTelemetry(clock=lambda: clock[0], logger=Broken())
    clock[0] = 2
    bad.record(Event.REJECTED)
    assert bad._idle.wait(1)
    assert bad.counters["logging_failed"] == 1
    successful = threading.Event()

    class Healthy:
        def info(self, *args, **kwargs):
            successful.set()

    good = SecurityTelemetry(clock=lambda: clock[0], logger=Healthy())
    clock[0] = 4
    good.record(Event.ADMITTED)
    assert successful.wait(1) and good._idle.wait(1)


def test_r4_002_clock_failure_cannot_leak_admission_or_block_cleanup(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        broken = [False]

        def clock():
            if broken[0]:
                raise RuntimeError("sensitive injected telemetry clock detail")
            return 0

        metrics = SecurityTelemetry(clock=clock)
        server = await Server(sp, echo_handler, telemetry=metrics).start()
        client = None
        broken[0] = True
        try:
            client = await connect("127.0.0.1", server.port, cp, Limits(handshake_timeout=0.3))
            await client.send(b"clock failure cannot change security enforcement")
            assert await client.receive() == b"clock failure cannot change security enforcement"
            await client.close()
            await server.close()
            assert not server._connections and not server._tasks
            assert metrics.counters["logging_dropped"] > 0
        finally:
            broken[0] = False
            if client is not None:
                client.abort()
            await server.close()

    run(scenario())


def test_r4_001_shutdown_want_read_phase_has_wire_budget(pq_endpoints, monkeypatch):
    from dataclasses import replace

    from OpenSSL import SSL

    from quantumx.errors import ResourceLimitError

    async def scenario():
        cp, sp = pq_endpoints
        server = await Server(sp, echo_handler).start()
        client = await connect("127.0.0.1", server.port, cp)
        stream, connection = client._transport, client._transport._tls
        # Tighten only the shutdown budget after the genuine handshake completed.
        stream.limits = replace(stream.limits, max_handshake_bytes=1)
        actual = connection.shutdown
        first = [True]

        def want_read():
            complete = actual()  # Actual provider-generated TLS close_notify.
            if first[0]:
                first[0] = False
                raise SSL.WantReadError()
            return complete

        monkeypatch.setattr(connection, "shutdown", want_read)
        monkeypatch.setattr(connection, "want_read", lambda: True)
        try:
            with pytest.raises(ResourceLimitError, match="Shutdown wire budget"):
                await client.close()
            assert client.state is State.FAILED
        finally:
            client.abort()
            await server.close()

    run(scenario())


def test_r4_001_data_body_cannot_be_reinterpreted_as_close(pq_endpoints, monkeypatch):
    from quantumx.framing import HEADER, Kind, encode_frame

    async def scenario():
        cp, sp = pq_endpoints
        peers, release_handler = asyncio.Queue(), asyncio.Event()

        async def parked(session):
            await peers.put(session)
            await release_handler.wait()

        server = await Server(sp, parked).start()
        client = await connect("127.0.0.1", server.port, cp)
        peer = await peers.get()
        ready, release = asyncio.Event(), asyncio.Event()
        actual = client._transport.read_exactly
        calls = [0]

        async def pause_body(count):
            calls[0] += 1
            if calls[0] == 2:
                ready.set()
                await release.wait()
            return await actual(count)

        monkeypatch.setattr(client._transport, "read_exactly", pause_body)
        fake_close = encode_frame(Kind.CLOSE, 0, b"", 65536)
        data_frame = encode_frame(Kind.DATA, 0, fake_close, 65536)
        receiving = asyncio.create_task(client.receive())
        await peer._transport.write(data_frame[: HEADER.size])
        await asyncio.wait_for(ready.wait(), 1)
        # Authorized hostile peer supplies a DATA body equal to a valid CLOSE frame,
        # then real authenticated TLS close_notify. No application CLOSE was sent.
        await peer._transport.write(data_frame[HEADER.size :])
        remote_close = asyncio.create_task(peer._transport.close(expected_trailer=fake_close))
        local_close = asyncio.create_task(client.close())
        try:
            result = await asyncio.gather(local_close, remote_close, return_exceptions=True)
            assert client.state is State.FAILED, result
            assert isinstance(result[0], Exception)
        finally:
            release.set()
            release_handler.set()
            client.abort()
            peer.abort()
            await asyncio.gather(receiving, local_close, remote_close, return_exceptions=True)
            await server.close()

    run(scenario())


def test_r4_001_partial_header_cannot_be_forgotten_during_close(pq_endpoints, monkeypatch):
    from quantumx.framing import Kind, encode_frame

    async def scenario():
        cp, sp = pq_endpoints
        peers, release_handler = asyncio.Queue(), asyncio.Event()

        async def parked(session):
            await peers.put(session)
            await release_handler.wait()

        server = await Server(sp, parked).start()
        client = await connect("127.0.0.1", server.port, cp)
        peer = await peers.get()
        partial, closing = asyncio.Event(), asyncio.Event()
        stream, connection = client._transport, client._transport._tls
        actual_recv, actual_close = connection.recv, stream.close

        def observe_plaintext(count):
            data = actual_recv(count)
            if len(data) == 5:
                partial.set()
            return data

        async def observe_close(**kwargs):
            closing.set()
            await actual_close(**kwargs)

        monkeypatch.setattr(connection, "recv", observe_plaintext)
        monkeypatch.setattr(stream, "close", observe_close)
        receiving = asyncio.create_task(client.receive())
        await peer._transport.write(b"QX3\x00\x03")  # Five bytes of an incomplete frame header.
        await asyncio.wait_for(partial.wait(), 1)
        fake_close = encode_frame(Kind.CLOSE, 0, b"", 65536)

        async def malicious_tail():
            await closing.wait()
            await peer._transport.write(fake_close)
            await peer._transport.close(expected_trailer=fake_close)

        local_close = asyncio.create_task(client.close())
        remote_close = asyncio.create_task(malicious_tail())
        try:
            result = await asyncio.gather(local_close, remote_close, return_exceptions=True)
            assert client.state is State.FAILED, result
            assert isinstance(result[0], Exception)
        finally:
            release_handler.set()
            client.abort()
            peer.abort()
            await asyncio.gather(receiving, local_close, remote_close, return_exceptions=True)
            await server.close()

    run(scenario())
