"""Regression tests for live revocation isolation and bounded authority retries."""

import asyncio
import sys
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from quantumx.core import (
    Client,
    ClientConfig,
    Limits,
    PinnedPeer,
    QuantumXError,
    RevocationFiles,
    ServerConfig,
    State,
    serve,
    spki_pin,
)
from quantumx.errors import (
    AuthorityContentionError,
    RevokedIdentityError,
    WorkerAdmissionError,
)
from quantumx.infrastructure import FileCheckpoint, PersistentRevocations

from .conftest import run
from .test_engine import echo_handler
from .test_sdk import configurations

# Hold the real cross-process writer lock inside the checkpoint commit, not a mock
# transport. Release it only after an established monitor reports contention.
GATED_REVOKE = """
import sys
from pathlib import Path
from quantumx.infrastructure import FileCheckpoint, PersistentRevocations

class Gate(FileCheckpoint):
    def compare_and_set(self, expected, value):
        print("locked", flush=True)
        if sys.stdin.readline().strip() != "commit":
            raise RuntimeError("test gate not released")
        super().compare_and_set(expected, value)

PersistentRevocations(Path(sys.argv[1]), Gate(Path(sys.argv[2]))).revoke(sys.argv[3])
"""


async def wait_for(predicate, timeout=2):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.002)


async def exchange(session, message):
    await session.send(message)
    assert await session.receive() == message


def test_duplicate_revocation_does_not_advance_checkpoint(tmp_path):
    path = tmp_path / "peers.db"
    anchor = FileCheckpoint(tmp_path / "peers.checkpoint")
    authority = PersistentRevocations.create(path, anchor)
    pin = "a" * 64
    initial = anchor.read()
    authority.revoke(pin)
    committed = anchor.read()
    assert committed != initial
    authority.revoke(pin)
    assert anchor.read() == committed
    with pytest.raises(RevokedIdentityError):
        PersistentRevocations(path, anchor).check(pin)
    authority.check("b" * 64)


def test_cross_process_revocation_retries_preserve_unrelated_session(
    pq_pki, pq_endpoints, monkeypatch
):
    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints, files=True)
        replacement = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
        old_pin = next(iter(st.peer.pins))
        new_pin = spki_pin(replacement.cert)
        st = replace(st, peer=PinnedPeer("client.test", frozenset({old_pin, new_pin})))
        sessions = {}
        loop = asyncio.get_running_loop()
        rotated_contended = asyncio.Event()
        real_check = PersistentRevocations.check_live

        def observe(authority, pin):
            try:
                return real_check(authority, pin)
            except AuthorityContentionError:
                if pin == new_pin:
                    loop.call_soon_threadsafe(rotated_contended.set)
                raise

        monkeypatch.setattr(PersistentRevocations, "check_live", observe)

        async def handler(session):
            sessions[session.peer.spki_sha256] = session
            await echo_handler(session)

        database = pq_pki.path / "security-state" / "peer.db"
        checkpoint = pq_pki.path / "security-checkpoints" / "peer.checkpoint"
        # Separate endpoint authority state, as in the external SDK lab. A server
        # revocation must not artificially contend with the client-side database.
        client_database = database.with_name("client-peer.db")
        client_checkpoint = checkpoint.with_name("client-peer.checkpoint")
        PersistentRevocations.create(client_database, FileCheckpoint(client_checkpoint))
        ct = replace(ct, revocations=RevocationFiles(client_database, client_checkpoint))
        limits = Limits(credential_lease=3)
        async with serve(ServerConfig(st, limits=limits), handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct, limits=limits))
            old = await client.connect()
            try:
                await exchange(old, b"old before rotation")
                await client.refresh(tls=replace(ct, credentials=replacement.keys))
                async with client.session() as rotated:
                    await exchange(rotated, b"new before revocation")
                    await exchange(old, b"old after rotation")
                    before = listener.health["counters"]
                    process = await asyncio.create_subprocess_exec(
                        sys.executable, "-c", GATED_REVOKE,
                        str(database), str(checkpoint), old_pin,
                        stdin=asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    try:
                        assert process.stdout is not None and process.stdin is not None
                        assert await asyncio.wait_for(process.stdout.readline(), 3) == b"locked\n"
                        await asyncio.wait_for(rotated_contended.wait(), 2)
                        await wait_for(
                            lambda: listener.health["counters"]["authority_retry"]
                            > before["authority_retry"]
                        )
                        process.stdin.write(b"commit\n")
                        await process.stdin.drain()
                        _, errors = await asyncio.wait_for(process.communicate(), 3)
                        assert process.returncode == 0, errors.decode()
                    finally:
                        if process.returncode is None:
                            process.kill()
                            await process.communicate()

                    await wait_for(lambda: sessions[old_pin].state is State.FAILED)
                    assert sessions[new_pin].state is State.ESTABLISHED
                    assert rotated.state is State.ESTABLISHED
                    await exchange(rotated, b"new after revocation")
                    counters = listener.health["counters"]
                    assert counters["identity_revoked"] > before["identity_revoked"]
                    assert counters["authority_unavailable"] == before["authority_unavailable"]
                    with pytest.raises(QuantumXError):
                        await old.send(b"revoked")
                        await old.receive()
                    rejected = Client(
                        ClientConfig("127.0.0.1", listener.port, ct, limits=limits)
                    )
                    with pytest.raises(QuantumXError):
                        async with rejected.session():
                            pytest.fail("revoked identity authenticated")
                    async with client.session() as fresh:
                        await exchange(fresh, b"fresh authorized identity")
            finally:
                old.abort()
        assert listener.shutdown_result is not None and listener.shutdown_result.complete

    run(scenario())


def test_persistent_contention_fails_closed_without_false_revocation(
    pq_pki, pq_endpoints, monkeypatch
):
    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints, files=True)
        pin = next(iter(st.peer.pins))
        seen = []

        async def handler(session):
            seen.append(session)
            await echo_handler(session)

        async with serve(ServerConfig(st), handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            session = await client.connect()
            try:
                await exchange(session, b"before contention")
                before = listener.health["counters"]
                real_check = PersistentRevocations.check_live

                def unavailable(authority, identity):
                    if identity == pin:
                        raise AuthorityContentionError("injected read lock contention")
                    return real_check(authority, identity)

                monkeypatch.setattr(PersistentRevocations, "check_live", unavailable)
                await wait_for(lambda: seen[0].state is State.FAILED)
                counters = listener.health["counters"]
                assert counters["authority_retry"] > before["authority_retry"]
                assert counters["authority_unavailable"] > before["authority_unavailable"]
                assert counters["identity_revoked"] == before["identity_revoked"]
                assert seen[0].peer is None
            finally:
                session.abort()

    run(scenario())


def test_noncontention_authority_failure_is_not_retried(pq_pki, pq_endpoints, monkeypatch):
    async def scenario():
        from quantumx.core import AuthenticationError

        ct, st = configurations(pq_pki, pq_endpoints, files=True)
        pin = next(iter(st.peer.pins))
        seen = []

        async def handler(session):
            seen.append(session)
            await echo_handler(session)

        async with serve(ServerConfig(st), handler) as listener:
            session = await Client(ClientConfig("127.0.0.1", listener.port, ct)).connect()
            try:
                await exchange(session, b"before storage failure")
                before = listener.health["counters"]
                real_check = PersistentRevocations.check_live

                def inconsistent(authority, identity):
                    if identity == pin:
                        raise AuthenticationError("injected checkpoint inconsistency")
                    return real_check(authority, identity)

                monkeypatch.setattr(PersistentRevocations, "check_live", inconsistent)
                await wait_for(lambda: seen[0].state is State.FAILED)
                counters = listener.health["counters"]
                assert counters["authority_retry"] == before["authority_retry"]
                assert counters["identity_revoked"] == before["identity_revoked"]
                assert counters["authority_unavailable"] > before["authority_unavailable"]
            finally:
                session.abort()

    run(scenario())


def test_live_check_preserves_check_hook_and_restores_budget(tmp_path, monkeypatch):
    authority = PersistentRevocations.create(
        tmp_path / "peers.db", FileCheckpoint(tmp_path / "peers.checkpoint")
    )
    original = authority._check
    observed = []

    def inspect(pin, *, lock_timeout):
        observed.append(lock_timeout)
        if len(observed) == 1:
            raise AuthorityContentionError("injected contention")
        return original(pin, lock_timeout=lock_timeout)

    monkeypatch.setattr(authority, "_check", inspect)
    check = authority.check
    calls = []

    def wrapper(pin):
        calls.append(pin)
        return check(pin)

    monkeypatch.setattr(authority, "check", wrapper)
    with pytest.raises(AuthorityContentionError):
        authority.check_live("a" * 64)
    authority.check("b" * 64)
    assert calls == ["a" * 64, "b" * 64]
    assert observed == [0.01, 0.2]


def test_live_authority_recovers_from_pre_submission_worker_pressure(
    pq_pki, pq_endpoints, monkeypatch
):
    from quantumx import transport
    from quantumx.workers import Workload

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints, files=True)
        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            async with client.session() as session:
                await exchange(session, b"before pressure")
                before = listener.health["counters"]
                original = transport.run_blocking
                rejected = []
                recovered = asyncio.Event()

                async def pressured(operation, *, budget, workload):
                    if workload is Workload.AUTHORITY and len(rejected) < 3:
                        rejected.append(budget)
                        raise WorkerAdmissionError("injected pre-submission pressure")
                    result = await original(operation, budget=budget, workload=workload)
                    if workload is Workload.AUTHORITY and len(rejected) == 3:
                        recovered.set()
                    return result

                monkeypatch.setattr(transport, "run_blocking", pressured)
                await wait_for(lambda: len(rejected) == 3)
                await asyncio.wait_for(recovered.wait(), 2)
                await wait_for(
                    lambda: listener.health["counters"]["authority_retry"]
                    > before["authority_retry"]
                )
                await exchange(session, b"after pressure")
                assert session.state is State.ESTABLISHED
                assert listener.health["counters"]["authority_unavailable"] == (
                    before["authority_unavailable"]
                )

    run(scenario())


def test_lock_acquired_after_deadline_is_not_used(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from quantumx import checkpoint

    authority = PersistentRevocations.create(
        tmp_path / "peers.db", FileCheckpoint(tmp_path / "peers.checkpoint")
    )
    # No sleeps or scheduler assumptions: advance the clock immediately after
    # real lock acquisition, before any database transaction is allowed to start.
    times = iter((0.0, 0.0, 0.201))
    monkeypatch.setattr(checkpoint, "time", SimpleNamespace(monotonic=lambda: next(times)))
    with pytest.raises(AuthorityContentionError):
        with authority._state.transaction():
            pytest.fail("late lock acquisition was accepted")
