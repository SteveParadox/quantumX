"""Persistent authority, independent processes, bounded work and real TLS regressions."""

import asyncio
import hashlib
import subprocess
import sys
import threading

import pytest
from cryptography.hazmat.primitives import serialization

from quantumx import (
    MLDSA65,
    DeploymentGate,
    EncryptedKeyVault,
    KeyPurpose,
    MessagePolicy,
    PersistentRevocations,
    Role,
    Server,
    State,
    TLSProvider,
    connect,
)
from quantumx.errors import (
    AuthenticationError,
    ConfigurationError,
    ProtocolError,
    ResourceLimitError,
)
from quantumx.release import create_manifest, sign_manifest, verify_manifest
from quantumx.workers import run_blocking

from .conftest import PASSWORD, Material, run
from .test_authority_regressions import checkpoint_for, item, open_replay
from .test_engine import echo_handler


@pytest.mark.parametrize("backend", ["missing", "memory"])
def test_tls_requires_explicit_persistent_revocation_authority(pq_pki, backend):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    from quantumx import PinnedPeer, Revocations, spki_pin

    own = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
    with pytest.raises(ConfigurationError, match="persistent"):
        TLSProvider(
            role=Role.CLIENT,
            revocations=Revocations() if backend == "memory" else None,
            keys=own.keys,
            trust_roots=pq_pki.ca,
            peer=PinnedPeer("server.test", frozenset([spki_pin(own.cert)])),
        )


@pytest.mark.parametrize("damage", ["loss", "rollback", "checkpoint-loss", "wrong-checkpoint"])
def test_persistent_peer_authority_fails_closed_after_state_damage(tmp_path, damage):
    path = tmp_path / "revocations.db"
    anchor = checkpoint_for(path)
    registry = PersistentRevocations.create(path, anchor)
    snapshot = path.read_bytes()
    registry.revoke("a" * 64)
    if damage == "loss":
        path.unlink()
    elif damage == "rollback":
        path.write_bytes(snapshot)
    elif damage == "checkpoint-loss":
        anchor.path.unlink()
    else:
        anchor.path.write_bytes(b"0" * 64)
    with pytest.raises((AuthenticationError, ResourceLimitError)):
        PersistentRevocations(path, anchor)


def test_persistent_revocations_capacity_is_shared_and_never_evicts(tmp_path):
    path = tmp_path / "revocations.db"
    anchor = checkpoint_for(path)
    first = PersistentRevocations.create(path, anchor, capacity=1)
    second = PersistentRevocations(path, anchor, capacity=1)
    first.revoke("a" * 64)
    with pytest.raises(AuthenticationError):
        second.check("a" * 64)
    with pytest.raises(ResourceLimitError):
        second.revoke("b" * 64)
    first.revoke("a" * 64)  # Idempotent tombstone.
    with pytest.raises(AuthenticationError):
        PersistentRevocations(path, anchor, capacity=2)


def test_checkpoint_commit_interruption_never_discards_replay_history(tmp_path, monkeypatch):
    policy, path = MessagePolicy("tenant", "orders"), tmp_path / "replay.db"
    store = open_replay(path, policy, create=True, clock=lambda: 100)
    real = store._state.checkpoint.compare_and_set

    def interrupted(expected, value):
        real(expected, value)
        raise OSError("injected crash after checkpoint advancement")

    monkeypatch.setattr(store._state.checkpoint, "compare_and_set", interrupted)
    with pytest.raises(ResourceLimitError):
        store.claim("client.test", item(policy))
    with pytest.raises((AuthenticationError, ResourceLimitError)):
        open_replay(path, policy, clock=lambda: 100)


def test_explicit_bootstrap_cannot_reset_existing_checkpoint(tmp_path):
    policy, path = MessagePolicy("tenant", "orders"), tmp_path / "replay.db"
    open_replay(path, policy, create=True, clock=lambda: 100)
    path.unlink()
    with pytest.raises(AuthenticationError):
        open_replay(path, policy, create=True, clock=lambda: 100)
    with pytest.raises((AuthenticationError, ResourceLimitError)):
        open_replay(path, policy, clock=lambda: 100)


def test_cancelled_security_workers_keep_their_capacity_until_exit():
    async def scenario():
        entered = threading.Event()
        release = threading.Event()
        completed = threading.Event()
        finished = [0]
        lock = threading.Lock()
        count = [0]

        def blocked():
            with lock:
                count[0] += 1
                if count[0] == 16:
                    entered.set()
            release.wait(3)
            with lock:
                finished[0] += 1
                if finished[0] == 16:
                    completed.set()

        tasks = [asyncio.create_task(run_blocking(blocked, budget=2)) for _ in range(16)]
        try:
            assert await asyncio.to_thread(entered.wait, 1)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            with pytest.raises(ResourceLimitError):
                await run_blocking(lambda: 1, budget=1)
        finally:
            release.set()
            assert await asyncio.to_thread(completed.wait, 1)
            assert await run_blocking(lambda: 42, budget=1) == 42
            await asyncio.gather(*tasks, return_exceptions=True)

    run(scenario())


def test_cancelled_replay_reservation_can_commit_but_cannot_be_replayed(tmp_path, monkeypatch):
    async def scenario():
        policy, path = MessagePolicy("tenant", "orders"), tmp_path / "replay.db"
        store = open_replay(path, policy, create=True, clock=lambda: 100)
        entered, release, completed = threading.Event(), threading.Event(), threading.Event()
        actual = store.claim
        message = item(policy)

        def held(*args):
            entered.set()
            assert release.wait(2)
            try:
                return actual(*args)
            finally:
                completed.set()

        monkeypatch.setattr(store, "claim", held)
        task = asyncio.create_task(store.claim_async("client.test", message))
        try:
            assert await asyncio.to_thread(entered.wait, 1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            release.set()
            assert await asyncio.to_thread(completed.wait, 1)
            with pytest.raises(ProtocolError):
                actual("client.test", message)
        finally:
            release.set()
            await asyncio.gather(task, return_exceptions=True)

    run(scenario())


def test_slow_credential_storage_cannot_stall_unrelated_tls_session(
    pq_pki, pq_endpoints, monkeypatch
):
    async def scenario():
        cp, sp = pq_endpoints
        other = pq_pki.provider(
            Role.CLIENT,
            Material(cp.local_certificate, cp._keys),
            Material(sp.local_certificate, sp._keys),
            policy=cp.policy,
        )
        listener = await Server(sp, echo_handler).start()
        first = await connect("127.0.0.1", listener.port, cp)
        second = await connect("127.0.0.1", listener.port, other)
        entered, release, completed = threading.Event(), threading.Event(), threading.Event()
        failed = asyncio.Event()
        original, abort = cp.check_active, first._transport.abort

        def blocked():
            entered.set()
            try:
                assert release.wait(3)
                original()
            finally:
                completed.set()

        def invalidated():
            abort()
            failed.set()

        monkeypatch.setattr(cp, "check_active", blocked)
        monkeypatch.setattr(first._transport, "abort", invalidated)
        try:
            assert await asyncio.to_thread(entered.wait, 1)
            async with asyncio.timeout(0.3):
                await second.send(b"unrelated authenticated traffic")
                assert await second.receive() == b"unrelated authenticated traffic"
            await asyncio.wait_for(failed.wait(), 1.5)
            assert first.state is State.FAILED and first.peer is None
            assert second.state is State.ESTABLISHED
        finally:
            release.set()
            await asyncio.to_thread(completed.wait, 1)
            first.abort()
            second.abort()
            await listener.close()

    run(scenario())


PEER_REVOKE = """
import sys
from pathlib import Path
from quantumx import FileCheckpoint, PersistentRevocations
PersistentRevocations(Path(sys.argv[1]), FileCheckpoint(Path(sys.argv[2]))).revoke(sys.argv[3])
"""
VAULT_REVOKE = """
import sys
from pathlib import Path
from quantumx import EncryptedKeyVault
EncryptedKeyVault(Path(sys.argv[1]), lambda _: None).revoke(sys.argv[2])
"""


@pytest.mark.parametrize("authority", ["peer", "local-key"])
def test_external_process_revokes_idle_authenticated_connection(
    pq_pki, tmp_path, authority, monkeypatch
):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    from .conftest import Material

    async def scenario():
        client = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
        server = pq_pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
        vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD)
        handle = vault.import_encrypted(
            client.keys.private_key.read_bytes(),
            "ML-DSA-65",
            KeyPurpose.TRANSPORT,
            client.cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
        )
        vault.activate(handle.key_id)
        managed = Material(client.cert, handle.tls_credentials(client.keys.certificate_chain))
        from quantumx import CryptoPolicy

        cp = pq_pki.provider(Role.CLIENT, managed, server, policy=CryptoPolicy())
        sp = pq_pki.provider(Role.SERVER, server, client, policy=CryptoPolicy())
        listener = await Server(sp, echo_handler).start()
        session = await connect("127.0.0.1", listener.port, cp)
        invalid = asyncio.Event()
        actual = session._transport.abort

        def observed():
            actual()
            invalid.set()

        monkeypatch.setattr(session._transport, "abort", observed)
        if authority == "peer":
            args = [
                PEER_REVOKE,
                str(pq_pki.path / "security-state" / "peer.db"),
                str(pq_pki.path / "security-checkpoints" / "peer.checkpoint"),
                session.peer.spki_sha256,
            ]
        else:
            args = [VAULT_REVOKE, str(tmp_path / "vault"), handle.key_id]
        try:
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            output, error = await asyncio.wait_for(process.communicate(), 5)
            assert process.returncode == 0, error.decode()
            await asyncio.wait_for(invalid.wait(), 1.5)
            assert session.state is State.FAILED and session.peer is None
        finally:
            session.abort()
            await listener.close()

    run(scenario())


def signed_releases(tmp_path):
    vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD)
    handle = vault.generate("ML-DSA-65", KeyPurpose.RELEASE)
    vault.activate(handle.key_id)
    key = serialization.load_der_public_key(bytes.fromhex(handle.metadata.public_spki))
    releases = []
    for index in (1, 2):
        directory = tmp_path / str(index)
        directory.mkdir()
        artifact = directory / "quantumx.whl"
        artifact.write_bytes(bytes([index]) * 128)
        manifest = create_manifest([artifact], str(index) * 40)
        releases.append((directory, manifest, sign_manifest(handle, manifest)))
    return handle, key, releases


def deployment_gate(tmp_path, handle, key, clock, *, create=False):
    path = tmp_path / "deployments.db"
    return (DeploymentGate.create if create else DeploymentGate)(
        path,
        checkpoint_for(path),
        public_key=key.public_bytes_raw(),
        trusted_pin=MLDSA65.public_pin(key),
        key_id=handle.key_id,
        channel="stable/linux",
        clock=lambda: clock[0],
    )


def test_valid_historical_release_is_not_current_deployment_authorization(tmp_path):
    handle, key, releases = signed_releases(tmp_path)
    clock = [100]
    gate = deployment_gate(tmp_path, handle, key, clock, create=True)
    allow = {hashlib.sha256(m).hexdigest(): i for i, (_, m, _) in enumerate(releases, 1)}
    gate.install_policy(generation=1, floor=1, expires_at=200, allowed=allow)
    gate.verify_authorized(*releases[0])
    gate.verify_authorized(*releases[1])
    # Cryptographic authenticity still succeeds; deployment authorization must fail.
    verify_manifest(*releases[0], key.public_bytes_raw(), MLDSA65.public_pin(key), handle.key_id)
    with pytest.raises(AuthenticationError):
        deployment_gate(tmp_path, handle, key, clock).verify_authorized(*releases[0])
    with pytest.raises(AuthenticationError):
        gate.install_policy(generation=2, floor=1, expires_at=200, allowed=allow)
    with pytest.raises(AuthenticationError):
        gate.install_policy(
            generation=1,
            floor=2,
            expires_at=200,
            allowed={hashlib.sha256(releases[1][1]).hexdigest(): 2},
        )


@pytest.mark.parametrize("failure", ["expired", "unlisted", "clock-rollback", "database-rollback"])
def test_deployment_gate_rejects_stale_or_inconsistent_authority(tmp_path, failure):
    handle, key, releases = signed_releases(tmp_path)
    clock = [100]
    gate = deployment_gate(tmp_path, handle, key, clock, create=True)
    snapshot = (tmp_path / "deployments.db").read_bytes()
    gate.install_policy(
        generation=1,
        floor=2,
        expires_at=101,
        allowed={hashlib.sha256(releases[1][1]).hexdigest(): 2},
    )
    candidate = releases[1]
    if failure == "expired":
        clock[0] = 101
    elif failure == "unlisted":
        candidate = releases[0]
    elif failure == "clock-rollback":
        clock[0] = 99
    else:
        (tmp_path / "deployments.db").write_bytes(snapshot)
    with pytest.raises(AuthenticationError):
        gate.verify_authorized(*candidate)


REPLAY_CLAIM = """
import sys
from pathlib import Path
from quantumx import FileCheckpoint, MessagePolicy, ReplayStore
from quantumx.messages import ApplicationMessage
from quantumx.errors import ProtocolError
policy = MessagePolicy('tenant', 'orders')
store = ReplayStore(Path(sys.argv[1]), policy,
                    checkpoint=FileCheckpoint(Path(sys.argv[2])), clock=lambda:100)
message = ApplicationMessage(bytes(32),bytes.fromhex(sys.argv[3]),100,110,'tenant','orders',b'body')
try:
    store.claim('client.test',message)
    print('accepted')
except ProtocolError:
    print('duplicate')
"""


def test_replay_claim_is_atomic_between_independent_processes(tmp_path):
    policy, path = MessagePolicy("tenant", "orders"), tmp_path / "replay.db"
    open_replay(path, policy, create=True, clock=lambda: 100)
    identifier = item(policy).message_id.hex()
    anchor = checkpoint_for(path)
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", REPLAY_CLAIM, str(path), str(anchor.path), identifier],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(2)
    ]
    try:
        results = []
        for process in processes:
            out, error = process.communicate(timeout=5)
            assert process.returncode == 0, error.decode()
            results.append(out.decode().strip())
        assert sorted(results) == ["accepted", "duplicate"]
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)


@pytest.mark.parametrize(
    "data",
    [
        "[]",
        '{"a":1}',
        '{"' + "a" * 64 + '":true}',
        '{"' + "a" * 64 + '":NaN}',
        '{"' + "a" * 64 + '":1,"' + "a" * 64 + '":2}',
        '{"' + "a" * 64 + '":0}',
        "{" * 17000,
    ],
)
def test_stored_deployment_allowlist_parser_rejects_ambiguous_values(data):
    from quantumx.checkpoint import ProtectedState

    with pytest.raises(AuthenticationError):
        ProtectedState.canonical_policy(data)


def test_active_replay_policy_cannot_be_mutated_after_authoritative_open(tmp_path):
    policy, path = MessagePolicy("tenant", "orders"), tmp_path / "replay.db"
    store = open_replay(path, policy, create=True, clock=lambda: 100)
    with pytest.raises(AttributeError):
        store.policy = MessagePolicy("other-tenant", "orders")
    with pytest.raises(AttributeError):
        store.capacity = 100000
    store.claim("client.test", item(policy))


def test_local_credential_expiry_is_enforced_by_fast_guard(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        listener = await Server(sp, echo_handler).start()
        client = await connect("127.0.0.1", listener.port, cp)
        try:
            # Simulate an expiry boundary after validation but before the timer callback.
            client._transport._credential_expiration = 1
            with pytest.raises(AuthenticationError):
                client.channel_binding()
            assert client.state is State.FAILED
        finally:
            client.abort()
            await listener.close()

    run(scenario())


@pytest.mark.parametrize("expiration", [1, float("nan"), float("inf"), True])
def test_invalid_authoritative_expiration_never_establishes_session(
    pq_endpoints, monkeypatch, expiration
):
    async def scenario():
        cp, sp = pq_endpoints
        monkeypatch.setattr(
            TLSProvider, "credential_expiration", property(lambda _self: expiration)
        )
        listener = await Server(sp, echo_handler).start()
        try:
            with pytest.raises(AuthenticationError):
                await connect("127.0.0.1", listener.port, cp)
        finally:
            await listener.close()

    run(scenario())
