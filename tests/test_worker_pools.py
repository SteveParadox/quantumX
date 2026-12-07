"""Real off-loop work: capacity, cancellation, isolation and thread reuse."""

import asyncio
import gc
import threading
import weakref

import pytest

from quantumx.errors import ResourceLimitError
from quantumx.workers import Workload, _Job, _Pool, run_blocking, worker_stats

from .conftest import run


def test_storage_pressure_cannot_consume_authority_or_handshake_slots(endpoints):
    async def scenario():
        release = threading.Event()
        started = threading.Barrier(17)

        def block():
            started.wait(timeout=5)
            release.wait(timeout=5)

        tasks = [asyncio.create_task(run_blocking(block, budget=5)) for _ in range(16)]
        try:
            await asyncio.to_thread(started.wait, 5)
            with pytest.raises(ResourceLimitError):
                await run_blocking(lambda: None, budget=1)
            for lane in (Workload.AUTHORITY, Workload.HANDSHAKE):
                assert await run_blocking(lambda: 42, budget=1, workload=lane) == 42
            from quantumx import Limits, Server, connect

            from .test_engine import echo_handler

            client, server_provider = endpoints
            listener = await Server(server_provider, echo_handler, Limits()).start()
            try:
                session = await connect("127.0.0.1", listener.port, client, Limits())
                await session.send(b"storage saturated")
                assert await session.receive() == b"storage saturated"
                await session.close()
            finally:
                await listener.close()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            with pytest.raises(ResourceLimitError):
                await run_blocking(lambda: None, budget=1)
        finally:
            release.set()
            await asyncio.gather(*tasks, return_exceptions=True)
            # Synchronize actual worker completion without guessing a sleep duration.
            async with asyncio.timeout(5):
                while worker_stats()["storage"]["inflight"]:  # noqa: ASYNC110
                    await asyncio.sleep(0)

    run(scenario())


def test_reusable_worker_does_not_retain_completed_operation():
    class Marker:
        pass

    async def scenario():
        pool = _Pool("test-reuse", 1)
        marker = Marker()
        reference = weakref.ref(marker)
        for _ in range(20):
            result = asyncio.get_running_loop().create_future()
            pool.submit(
                _Job(lambda captured=marker: id(captured), asyncio.get_running_loop(), result)
            )
            assert await result == id(marker)
        assert pool.snapshot() == {
            "capacity": 1,
            "worker_limit": 1,
            "threads": 1,
            "inflight": 0,
            "queued": 0,
        }
        del marker
        gc.collect()
        assert reference() is None

    run(scenario())


def test_thread_creation_failure_restores_admission(monkeypatch):
    async def scenario():
        pool = _Pool("start-failure", 1)
        result = asyncio.get_running_loop().create_future()
        original = threading.Thread.start

        def fail(_self):
            raise RuntimeError("injected thread creation failure")

        monkeypatch.setattr(threading.Thread, "start", fail)
        with pytest.raises(RuntimeError):
            pool.submit(_Job(lambda: 1, asyncio.get_running_loop(), result))
        assert pool.snapshot() == {
            "capacity": 1,
            "worker_limit": 1,
            "threads": 0,
            "inflight": 0,
            "queued": 0,
        }
        monkeypatch.setattr(threading.Thread, "start", original)
        pool.submit(_Job(lambda: 1, asyncio.get_running_loop(), result))
        assert await result == 1

    run(scenario())


@pytest.mark.parametrize("custom_security", [False, True, "reject"])
def test_actual_tls_verifies_peer_once_per_endpoint(endpoints, monkeypatch, custom_security):
    from quantumx import Limits, Server, connect

    from .test_engine import echo_handler

    async def scenario():
        client, server_provider = endpoints
        counts = [0, 0]
        security_calls = []
        if custom_security:
            original_security = client.security

            def security(connection):
                security_calls.append(connection)
                if custom_security == "reject":
                    from quantumx.errors import AuthenticationError

                    raise AuthenticationError("Configured provider policy rejected peer")
                return original_security(connection)

            monkeypatch.setattr(client, "security", security)
        for index, provider in enumerate((client, server_provider)):
            original = provider.verify

            def verify(connection, original=original, index=index):
                counts[index] += 1
                return original(connection)

            monkeypatch.setattr(provider, "verify", verify)
        listener = await Server(server_provider, echo_handler, Limits()).start()
        try:
            if custom_security == "reject":
                from quantumx.errors import AuthenticationError

                with pytest.raises(AuthenticationError):
                    await connect("127.0.0.1", listener.port, client, Limits())
                assert len(security_calls) == 1
                return
            session = await connect("127.0.0.1", listener.port, client, Limits())
            await session.send(b"real TLS")
            assert await session.receive() == b"real TLS"
            assert counts == [2 if custom_security else 1, 1]
            assert len(security_calls) == int(custom_security)
            client.security(session._transport._tls)
            assert counts == [3 if custom_security else 2, 1]
            # Standalone metadata access still authenticates, including custom policy hooks.
            await session.close()
        finally:
            await listener.close()

    run(scenario())


def test_single_chunk_plaintext_reuses_authenticated_provider_bytes(endpoints, monkeypatch):
    from quantumx import Limits, Server, connect

    from .test_engine import echo_handler

    async def scenario():
        client, server_provider = endpoints
        listener = await Server(server_provider, echo_handler, Limits()).start()
        try:
            session = await connect("127.0.0.1", listener.port, client, Limits())
            connection = session._transport._tls
            original = connection.recv
            chunks = []

            def recv(count):
                chunk = original(count)
                chunks.append(chunk)
                return chunk

            monkeypatch.setattr(connection, "recv", recv)
            await session.send(b"authenticated immutable payload")
            received = await session.receive()
            assert received == b"authenticated immutable payload"
            assert any(received is chunk for chunk in chunks)
            await session.close()
        finally:
            await listener.close()

    run(scenario())


def test_queued_cancelled_job_remains_admitted_until_actual_completion():
    async def scenario():
        pool = _Pool("queue-test", 2, 1)
        entered, release = threading.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        first, second = loop.create_future(), loop.create_future()
        completed = threading.Event()

        def hold():
            entered.set()
            release.wait(timeout=5)

        pool.submit(_Job(hold, loop, first))
        try:
            assert await asyncio.to_thread(entered.wait, 2)
            pool.submit(_Job(completed.set, loop, second))
            second.cancel()
            with pytest.raises(ResourceLimitError):
                pool.submit(_Job(lambda: None, loop, loop.create_future()))
            assert pool.snapshot()["threads"] == 1
        finally:
            release.set()
            await first
            assert await asyncio.to_thread(completed.wait, 2)
            await asyncio.to_thread(pool._queue.join)
        assert pool.snapshot()["inflight"] == 0

    run(scenario())
