"""Behavior regressions runnable on the old API as well as the checkpointed API.

The small factory adapts explicit bootstrap, never replaces cryptographic operations.
"""

import asyncio
import secrets
import threading
from dataclasses import replace

import pytest

import quantumx
from quantumx import MessagePolicy, ReplayStore, Revocations, Server, connect
from quantumx.errors import QuantumXError
from quantumx.messages import ApplicationMessage

from .conftest import run
from .test_engine import echo_handler


def checkpoint_for(path):
    directory = path.parent / "independent-checkpoints"
    directory.mkdir(mode=0o700, exist_ok=True)
    return quantumx.FileCheckpoint(directory / (path.name + ".checkpoint"))


def open_replay(path, policy, *, create=False, **options):
    if hasattr(ReplayStore, "create"):
        method = ReplayStore.create if create else ReplayStore
        return method(path, policy, checkpoint=checkpoint_for(path), **options)
    return ReplayStore(path, policy, **options)


def item(policy, identifier=None):
    return ApplicationMessage(
        bytes(32),
        identifier or secrets.token_bytes(16),
        100,
        110,
        policy.tenant,
        policy.audience,
        b"verified input",
    )


def test_replay_rejects_rollback_with_independent_checkpoint(tmp_path):
    path, policy = tmp_path / "state.db", MessagePolicy("tenant", "audience")
    store = open_replay(path, policy, create=True, clock=lambda: 100)
    snapshot = path.read_bytes()
    message = item(policy)
    store.claim("client.test", message)
    path.write_bytes(snapshot)  # Restore only the DB; the authoritative checkpoint stays current.
    with pytest.raises(QuantumXError):
        open_replay(path, policy, clock=lambda: 100).claim("client.test", message)


def test_replay_database_loss_is_not_implicit_bootstrap(tmp_path):
    path, policy = tmp_path / "state.db", MessagePolicy("tenant", "audience")
    store = open_replay(path, policy, create=True, clock=lambda: 100)
    message = item(policy)
    store.claim("client.test", message)
    path.unlink()
    with pytest.raises(QuantumXError):
        open_replay(path, policy, clock=lambda: 100).claim("client.test", message)


def test_replay_workers_cannot_weaken_persisted_retention_policy(tmp_path):
    path, policy = tmp_path / "state.db", MessagePolicy("tenant", "audience", clock_skew=0)
    store = open_replay(path, policy, create=True, clock=lambda: 100)
    store.claim("client.test", item(policy))
    with pytest.raises(QuantumXError):
        open_replay(path, replace(policy, clock_skew=30), clock=lambda: 111)


def test_peer_revocation_survives_process_restart(tmp_path):
    path = tmp_path / "revocations.db"
    persistent = getattr(quantumx, "PersistentRevocations", None)
    registry = persistent.create(path, checkpoint_for(path)) if persistent else Revocations()
    registry.revoke("a" * 64)
    restored = persistent(path, checkpoint_for(path)) if persistent else Revocations()
    with pytest.raises(QuantumXError):
        restored.check("a" * 64)


def test_live_guard_never_calls_blocking_credential_validator(pq_endpoints, monkeypatch):
    async def scenario():
        cp, sp = pq_endpoints
        listener = await Server(sp, echo_handler).start()
        client = await connect("127.0.0.1", listener.port, cp)
        owner = threading.get_ident()
        observed = threading.Event()
        actual = cp.check_active

        def validation():
            assert threading.get_ident() != owner, "Blocking credential validation on event loop"
            observed.set()
            return actual()

        monkeypatch.setattr(cp, "check_active", validation)
        try:
            assert len(client.channel_binding()) == 32
            await asyncio.wait_for(asyncio.to_thread(observed.wait, 1), 2)
            assert observed.is_set()  # Idle authority monitoring actually ran off-loop.
        finally:
            client.abort()
            await listener.close()

    run(scenario())
