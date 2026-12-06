import asyncio
import socket
import time

import pytest

from quantumx import Limits, Server, State, connect
from quantumx.admission import Admission, AdmissionPolicy
from quantumx.errors import (
    ApplicationError,
    ConfigurationError,
    ConnectivityError,
    FailureCode,
    ResourceLimitError,
    classify_failure,
)
from quantumx.network import RetryPolicy

from .conftest import drain_bio, run
from .test_engine import echo_handler


def test_qx019_idle_deadline_releases_idle_real_connection(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        limits = Limits(idle_timeout=0.1)
        server = await Server(sp, echo_handler, limits).start()
        try:
            session = await connect("127.0.0.1", server.port, cp, limits)
            await asyncio.sleep(0.15)
            assert session.state is State.FAILED and session.peer is None
        finally:
            await server.close()
        assert server.active_connections == 0

    run(scenario())


def test_qx019_policy_readiness_has_separate_authentication_deadline(pq_endpoints):
    async def scenario():
        from OpenSSL import SSL

        cp, sp = pq_endpoints
        called = []

        async def handler(_session):
            called.append(True)

        limits = Limits(handshake_timeout=2, authentication_timeout=0.1)
        server = await Server(sp, handler, limits).start()
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        tls = cp.new_connection()
        try:
            while True:
                try:
                    tls.do_handshake()
                    writer.write(drain_bio(tls))
                    await writer.drain()
                    break
                except SSL.WantReadError:
                    writer.write(drain_bio(tls))
                    await writer.drain()
                    tls.bio_write(await asyncio.wait_for(reader.read(16384), 1))
            start = time.monotonic()
            assert await asyncio.wait_for(reader.read(1), 1) == b""
            assert time.monotonic() - start < 0.8
            assert not called
        finally:
            writer.close()
            await writer.wait_closed()
            await server.close()

    run(scenario())


def test_qx013_partial_writes_still_use_real_tls_and_reconstruct_frames(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        server = await Server(sp, echo_handler).start()
        try:
            session = await connect("127.0.0.1", server.port, cp)
            actual = session._transport._tls.send
            # Fault injection shortens each write; the real provider still encrypts all bytes.
            session._transport._tls.send = lambda data: actual(data[:3])
            await session.send(b"fragmented-write" * 10)
            assert await session.receive() == b"fragmented-write" * 10
            await session.close()
        finally:
            await server.close()

    run(scenario())


def test_qx019_qx022_write_backpressure_deadline_is_real(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        entered, release = asyncio.Event(), asyncio.Event()

        async def parked(_session):
            entered.set()
            await release.wait()

        server = await Server(sp, parked).start()
        limits = Limits(write_timeout=0.1)
        session = await connect("127.0.0.1", server.port, cp, limits)
        try:
            await entered.wait()
            session._transport._writer.get_extra_info("socket").setsockopt(
                socket.SOL_SOCKET, socket.SO_SNDBUF, 4096
            )

            async def flood():
                while True:
                    await session.send(b"x" * 60000)

            start = time.monotonic()
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(flood(), 3)
            assert time.monotonic() - start < 2
            assert session.state is State.FAILED
        finally:
            session.abort()
            release.set()
            await server.close()

    run(scenario())


def test_qx022_pending_operation_queue_is_bounded(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        server = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", server.port, cp, Limits(max_pending_operations=2))
        try:
            await session._send_lock.acquire()
            first = asyncio.create_task(session.send(b"one"))
            second = asyncio.create_task(session.send(b"two"))
            await asyncio.sleep(0)
            assert session._pending == 2
            with pytest.raises(ResourceLimitError):
                await session.send(b"exceeds-capacity")
            session._send_lock.release()
            await asyncio.gather(first, second)
            assert await session.receive() == b"one"
            assert await session.receive() == b"two"
            assert session._pending == 0
            await session.close()
        finally:
            session.abort()
            await server.close()

    run(scenario())


def test_qx022_handshake_admission_and_registry_cleanup(pq_endpoints):
    async def scenario():
        _, sp = pq_endpoints
        limits = Limits(max_connections=4, max_handshakes=1, handshake_timeout=0.2)
        server = await Server(sp, echo_handler, limits).start()
        clients = []
        try:
            for _ in range(4):
                clients.append(await asyncio.open_connection("127.0.0.1", server.port))
            assert server.health["handshaking"] <= 1
            assert server.health["active"] <= 1
            assert server.health["rejected"] >= 3
        finally:
            for _, writer in clients:
                writer.close()
                await writer.wait_closed()
            await server.close()
        assert server.health["active"] == server.health["handshaking"] == 0

    run(scenario())


def test_qx022_source_state_cannot_evict_active_or_unreplenished_limits():
    now = [0]
    limiter = Admission(
        AdmissionPolicy(source_records=1, global_burst=10, source_burst=1, source_rate=1),
        clock=lambda: now[0],
    )
    assert limiter.enter("source-a")
    assert not limiter.enter("source-b")
    limiter.leave("source-a")
    assert not limiter.enter("source-b")
    now[0] = 2
    assert limiter.enter("source-b")
    assert limiter.source_records == 1


def test_qx020_handler_error_cannot_leak_payload_into_exception_or_telemetry(pq_endpoints, caplog):
    async def scenario():
        cp, sp = pq_endpoints
        queue = asyncio.Queue()
        release = asyncio.Event()

        async def handoff(session):
            await queue.put(session)
            await release.wait()

        server = await Server(sp, handoff).start()
        client = await connect("127.0.0.1", server.port, cp)
        receiver = await queue.get()
        secret = "synthetic-sensitive-failure-marker"
        try:
            await client.send(b"trigger")

            async def broken(_peer, _payload):
                raise ValueError(secret)

            with pytest.raises(ApplicationError) as captured:
                await receiver.dispatch_once(broken)
            assert secret not in str(captured.value)
            assert captured.value.__suppress_context__
            assert secret not in caplog.text
            assert receiver.state is State.FAILED
        finally:
            release.set()
            client.abort()
            await server.close()

    run(scenario())


def test_qx009_unsupported_local_keyupdate_is_explicit(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        server = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", server.port, cp)
        try:
            with pytest.raises(ConfigurationError):
                session.request_key_update()
            # The method did not pretend to advance a key epoch or change policy.
            await session.send(b"same-reviewed-session")
            assert await session.receive() == b"same-reviewed-session"
            await session.close()
        finally:
            await server.close()

    run(scenario())


def test_qx020_error_classification_does_not_carry_exception_text():
    failure = classify_failure(ConnectivityError("sensitive diagnostic"))
    assert failure.code is FailureCode.CONNECTIVITY and failure.retry_new_connection
    assert "sensitive" not in repr(failure)
    assert not classify_failure(TimeoutError()).retry_new_connection


@pytest.mark.parametrize("attempts", [0, 4, True])
def test_qx020_invalid_retry_configuration_is_rejected(attempts):
    with pytest.raises(ConfigurationError):
        RetryPolicy(attempts=attempts)


def test_qx024_bounded_retry_recovers_only_before_tls(pq_endpoints, monkeypatch):
    from quantumx import connect_with_retry

    async def scenario():
        cp, sp = pq_endpoints
        socket_reservation = socket.socket()
        socket_reservation.bind(("127.0.0.1", 0))
        port = socket_reservation.getsockname()[1]
        socket_reservation.close()
        dial = asyncio.open_connection
        attempts = []

        async def counted(*args, **kwargs):
            attempts.append(1)
            return await dial(*args, **kwargs)

        monkeypatch.setattr(asyncio, "open_connection", counted)
        task = asyncio.create_task(
            connect_with_retry("127.0.0.1", port, cp, retry=RetryPolicy(attempts=3, delay=0.05))
        )
        await asyncio.sleep(0.02)
        listener = await Server(sp, echo_handler).start(port=port)
        try:
            session = await task
            assert len(attempts) == 2
            await session.send(b"recovered fresh secure handshake")
            assert await session.receive() == b"recovered fresh secure handshake"
            await session.close()
        finally:
            await listener.close()

    run(scenario())


def test_qx020_secondary_socket_cleanup_failure_still_invalidates(pq_endpoints, monkeypatch):
    async def scenario():
        cp, sp = pq_endpoints
        listener = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", listener.port, cp)
        writer = session._transport._writer
        actual_abort = writer.transport.abort
        monitor = session._transport._monitor_task
        try:

            def broken():
                raise RuntimeError("untrusted details must not enter telemetry")

            class BrokenCancellation:
                cancel = staticmethod(broken)

            session._transport._monitor_task = BrokenCancellation()
            monkeypatch.setattr(writer.transport, "abort", broken)
            monkeypatch.setattr(writer, "close", broken)
            session.abort()
            assert session.state is State.FAILED and session.peer is None
            session.abort()
        finally:
            if monitor is not None:
                monitor.cancel()
            actual_abort()
            await listener.close()

    run(scenario())


def test_revocation_between_readiness_and_handler_is_fatal(pq_endpoints, monkeypatch):
    from quantumx.errors import AuthenticationError

    async def scenario():
        cp, sp = pq_endpoints

        def invalidated_after_subscription(_callback):
            cp.revocations.revoke(next(iter(cp._peer.pins)))
            return lambda: None

        monkeypatch.setattr(cp, "subscribe_credentials", invalidated_after_subscription)
        listener = await Server(sp, echo_handler).start()
        try:
            with pytest.raises(AuthenticationError):
                await connect("127.0.0.1", listener.port, cp)
        finally:
            await listener.close()

    run(scenario())


def test_authentication_failure_is_never_retried(pq_pki, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    from quantumx import CryptoPolicy, Role, connect_with_retry
    from quantumx.errors import AuthenticationError

    async def scenario():
        own = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
        actual = pq_pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
        substituted = pq_pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
        cp = pq_pki.provider(Role.CLIENT, own, actual, policy=CryptoPolicy())
        sp = pq_pki.provider(Role.SERVER, substituted, own, policy=CryptoPolicy())
        listener = await Server(sp, echo_handler).start()
        dial = asyncio.open_connection
        calls = []

        async def counted(*args, **kwargs):
            calls.append(1)
            return await dial(*args, **kwargs)

        monkeypatch.setattr(asyncio, "open_connection", counted)
        try:
            with pytest.raises(AuthenticationError):
                await connect_with_retry(
                    "127.0.0.1", listener.port, cp, retry=RetryPolicy(attempts=3)
                )
            assert len(calls) == 1
        finally:
            await listener.close()

    run(scenario())


def test_close_deadline_includes_pending_writer_lock(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        listener = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", listener.port, cp, Limits(close_timeout=0.05))
        try:
            await session._send_lock.acquire()
            start = time.monotonic()
            with pytest.raises(TimeoutError):
                await session.close()
            assert time.monotonic() - start < 0.5
            assert session.state is State.FAILED
        finally:
            session._send_lock.release()
            await listener.close()

    run(scenario())
