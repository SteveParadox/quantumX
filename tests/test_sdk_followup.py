"""R6 SDK findings: actual authenticated endpoints with deterministic lifecycle gates."""

import asyncio
from dataclasses import replace

import pytest

from quantumx.core import Client, ClientConfig, ServerConfig, State, StateError, serve

from .conftest import run
from .test_engine import echo_handler
from .test_sdk import configurations


def test_r6_001_failure_between_exit_check_and_close_is_not_success(pq_pki, pq_endpoints):
    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            with pytest.raises(StateError, match="did not close successfully"):
                async with client.session() as session:
                    original = session.close

                    async def lose_connection_before_close():
                        session.abort()  # Deterministic invalidation after the initial SDK check.
                        await original()

                    session.close = lose_connection_before_close
            assert session.state is State.FAILED and session.peer is None

    run(scenario())


def test_r6_002_explicit_refresh_rotates_new_sessions_and_preserves_owned_sessions(
    pq_pki, pq_endpoints
):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    from quantumx.core import PinnedPeer, spki_pin

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        replacement = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
        new_pin = spki_pin(replacement.cert)
        old_pin = next(iter(st.peer.pins))
        st = replace(st, peer=PinnedPeer("client.test", frozenset({old_pin, new_pin})))
        seen = []

        async def record(session):
            seen.append(session.peer.spki_sha256)
            await echo_handler(session)

        async with serve(ServerConfig(st), record) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            async with client.session() as existing:
                await existing.send(b"old identity")
                assert await existing.receive() == b"old identity"
                await client.refresh(tls=replace(ct, credentials=replacement.keys))
                async with client.session() as fresh:
                    await fresh.send(b"new identity")
                    assert await fresh.receive() == b"new identity"
                await existing.send(b"still independently owned")
                assert await existing.receive() == b"still independently owned"
            assert seen == [old_pin, new_pin]
            assert client.config.tls.credentials is replacement.keys
            await client.refresh()  # Reload current configuration without reconstructing Client.

    run(scenario())


def test_r6_002_failed_refresh_blocks_new_connections_until_explicit_recovery(pq_pki, pq_endpoints):
    from quantumx.core import ConfigurationError

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            async with client.session() as existing:
                failed = replace(ct, trust_roots=pq_pki.path / "missing-roots.pem")
                with pytest.raises(ConfigurationError):
                    await client.refresh(tls=failed)
                before = listener.health["accepted"]
                with pytest.raises(StateError, match="refresh must succeed"):
                    await client.connect()
                assert listener.health["accepted"] == before
                await existing.send(b"owned session is separate")
                assert await existing.receive() == b"owned session is separate"
                await client.refresh()
                async with client.session() as recovered:
                    await recovered.send(b"explicit recovery")
                    assert await recovered.receive() == b"explicit recovery"

    run(scenario())


def test_r6_003_reopen_nondefault_authority_capacity_and_reject_mismatch(pq_pki):
    from quantumx.core import AuthenticationError, RevocationFiles
    from quantumx.infrastructure import FileCheckpoint, PersistentRevocations

    async def scenario():
        database = pq_pki.path / "security-state" / "custom.db"
        checkpoint = pq_pki.path / "security-checkpoints" / "custom.checkpoint"
        authority = PersistentRevocations.create(database, FileCheckpoint(checkpoint), capacity=2)
        authority.revoke("a" * 64)
        descriptor = RevocationFiles(database, checkpoint, capacity=2)
        reopened = await descriptor.open()
        with pytest.raises(AuthenticationError):
            reopened.check("a" * 64)
        with pytest.raises(AuthenticationError):
            await RevocationFiles(database, checkpoint).open()

    run(scenario())


def test_r6_004_serve_exposes_final_shutdown_snapshot(pq_pki, pq_endpoints):
    async def scenario():
        _, st = configurations(pq_pki, pq_endpoints)
        async with serve(ServerConfig(st), echo_handler) as listener:
            assert listener.shutdown_result is None
        result = listener.shutdown_result
        assert result is not None and result.complete and result.pending_handlers == 0
        assert result is await listener.close()

    run(scenario())


def test_r6_004_incomplete_handler_cleanup_remains_observable(pq_pki, pq_endpoints):
    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        entered, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def stubborn(_session):
            entered.set()
            try:
                while not release.is_set():
                    try:
                        await release.wait()
                    except asyncio.CancelledError:
                        continue  # Bounded test handler deliberately delays cooperation.
            finally:
                finished.set()

        connection = None
        try:
            async with serve(ServerConfig(st, shutdown_timeout=0.03), stubborn) as listener:
                connection = await Client(ClientConfig("127.0.0.1", listener.port, ct)).connect()
                await asyncio.wait_for(entered.wait(), 1)
            result = listener.shutdown_result
            assert result is not None and not result.complete and result.pending_handlers == 1
            assert listener.active_connections == 0
        finally:
            release.set()
            if connection is not None:
                connection.abort()
            await asyncio.wait_for(finished.wait(), 1)

    run(scenario())


def test_r6_002_cancelled_refresh_cannot_restore_cached_provider(pq_pki, pq_endpoints):
    import threading

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        loop = asyncio.get_running_loop()
        entered, finished = asyncio.Event(), asyncio.Event()
        release = threading.Event()

        class GatedKeys:
            def configure(self, context):
                loop.call_soon_threadsafe(entered.set)
                try:
                    if not release.wait(2):
                        raise RuntimeError("test gate deadline")
                    ct.credentials.configure(context)
                finally:
                    loop.call_soon_threadsafe(finished.set)

        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            async with client.session() as session:
                await session.send(b"initial")
                assert await session.receive() == b"initial"
            refreshing = asyncio.create_task(
                client.refresh(tls=replace(ct, credentials=GatedKeys()))
            )
            try:
                await asyncio.wait_for(entered.wait(), 1)
                refreshing.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await refreshing
                with pytest.raises(StateError, match="refresh must succeed"):
                    await client.connect()
            finally:
                release.set()
                await asyncio.wait_for(finished.wait(), 2)
            await client.refresh()
            async with client.session() as recovered:
                await recovered.send(b"recovered")
                assert await recovered.receive() == b"recovered"

    run(scenario())


def test_r6_002_connect_waits_for_in_progress_refresh(pq_pki, pq_endpoints):
    import threading

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        loop = asyncio.get_running_loop()
        entered, attempted = asyncio.Event(), asyncio.Event()
        release = threading.Event()
        loads = []

        class GatedKeys:
            def configure(self, context):
                loop.call_soon_threadsafe(entered.set)
                if not release.wait(2):
                    raise RuntimeError("test gate deadline")
                ct.credentials.configure(context)
                loads.append(True)

        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            refreshing = asyncio.create_task(
                client.refresh(tls=replace(ct, credentials=GatedKeys()))
            )

            async def request():
                attempted.set()
                async with client.session() as session:
                    assert loads == [True]
                    await session.send(b"after refresh publication")
                    assert await session.receive() == b"after refresh publication"

            requesting = None
            try:
                await asyncio.wait_for(entered.wait(), 1)
                requesting = asyncio.create_task(request())
                await asyncio.wait_for(attempted.wait(), 1)
                assert not requesting.done() and listener.health["accepted"] == 0
                release.set()
                await asyncio.wait_for(asyncio.gather(refreshing, requesting), 2)
            finally:
                release.set()
                for task in (refreshing, requesting):
                    if task is not None and not task.done():
                        task.cancel()
                await asyncio.gather(
                    *(task for task in (refreshing, requesting) if task is not None),
                    return_exceptions=True,
                )

    run(scenario())


@pytest.mark.parametrize("capacity", [True, 0, 65537, "2"])
def test_r6_003_invalid_authority_capacity_fails_before_open(tmp_path, capacity):
    from quantumx.core import ConfigurationError, RevocationFiles

    with pytest.raises(ConfigurationError):
        RevocationFiles(tmp_path / "db", tmp_path / "checkpoint", capacity=capacity)
