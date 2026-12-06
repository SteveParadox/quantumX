import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from quantumx import (
    ApplicationChannel,
    FileCheckpoint,
    MessagePolicy,
    ReplayStore,
    Server,
    State,
    connect,
)
from quantumx.errors import ProtocolError, ResourceLimitError, TransportError
from quantumx.messages import ApplicationMessage, decode_message, encode_message

from .conftest import run


def replay(path, policy, *, create=False, **options):
    anchors = path.parent / "replay-checkpoints"
    anchors.mkdir(mode=0o700, exist_ok=True)
    checkpoint = FileCheckpoint(anchors / (path.name + ".checkpoint"))
    return (ReplayStore.create if create else ReplayStore)(
        path, policy, checkpoint=checkpoint, **options
    )


def message(policy, now=100, identifier=None, *, binding=bytes(32), body=b"body", ttl=10):
    return ApplicationMessage(
        binding,
        identifier if identifier is not None else secrets.token_bytes(16),
        now,
        now + ttl,
        policy.tenant,
        policy.audience,
        body,
    )


def test_qx007_atomic_duplicate_rejection_across_threads_and_restart(tmp_path):
    policy = MessagePolicy("tenant", "orders", clock_skew=0)
    path = tmp_path / "replay.db"
    store = replay(path, policy, create=True, clock=lambda: 100)
    item = message(policy)

    def claim(_):
        try:
            store.claim("client.test", item)
            return True
        except ProtocolError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(claim, range(16)))
    assert sum(results) == 1
    restarted = replay(path, policy, clock=lambda: 100)
    with pytest.raises(ProtocolError):
        restarted.claim("client.test", item)


def test_qx007_capacity_does_not_evict_live_state_and_clock_rollback_fails(tmp_path):
    clock = [100]
    policy = MessagePolicy("tenant", "orders", clock_skew=0)
    store = replay(tmp_path / "replay.db", policy, create=True, capacity=1, clock=lambda: clock[0])
    first = message(policy)
    store.claim("client.test", first)
    with pytest.raises(ResourceLimitError):
        store.claim("client.test", message(policy))
    with pytest.raises(ProtocolError):
        store.claim("client.test", first)
    clock[0] = 111
    store.claim("client.test", message(policy, now=111))
    clock[0] = 105
    with pytest.raises(ProtocolError):
        store.claim("client.test", first)


def test_qx007_scope_expiry_and_malformed_ids_rejected_before_claim(tmp_path):
    policy = MessagePolicy("tenant", "orders")
    store = replay(tmp_path / "replay.db", policy, create=True, clock=lambda: 100)
    valid = message(policy)
    for invalid in (
        replace(valid, tenant="other"),
        replace(valid, audience="other"),
        replace(valid, sent_at=1000, expires_at=1010),
        replace(valid, sent_at=1, expires_at=2),
        replace(valid, message_id=b"x" * 10000),
    ):
        with pytest.raises(ProtocolError):
            store.claim("client.test", invalid)
    store.claim("client.test", valid)  # Rejected inputs did not advance replay state.


@pytest.mark.parametrize(
    "defect", ["duplicate-new-session", "cross-channel", "cross-tenant", "expired"]
)
def test_qx007_qx018_real_network_replay_scope_enforcement(tmp_path, pq_endpoints, defect):
    async def scenario():
        cp, sp = pq_endpoints
        policy = MessagePolicy("tenant", "orders")
        store = replay(tmp_path / "replay.db", policy, create=True)
        seen = []

        async def handler(session):
            channel = ApplicationChannel(session, store, policy)

            async def handle(_peer, item):
                seen.append(item.body)
                await session.send(b"ack")

            while await channel.dispatch_once(handle):
                pass

        listener = await Server(sp, handler).start()
        try:
            first = await connect("127.0.0.1", listener.port, cp)
            channel = ApplicationChannel(first, store, policy)
            identifier = await channel.send(b"first")
            assert await first.receive() == b"ack"
            import time

            old = message(policy, int(time.time()), identifier, binding=first.channel_binding())
            await first.close()
            second = await connect("127.0.0.1", listener.port, cp)
            other = ApplicationChannel(second, store, policy)
            if defect == "duplicate-new-session":
                await other.send(b"retry must not execute", message_id=identifier)
            elif defect == "cross-channel":
                await second.send(encode_message(old, policy))
            elif defect == "cross-tenant":
                wrong = MessagePolicy("different-tenant", "orders")
                await second.send(
                    encode_message(
                        message(wrong, int(time.time()), binding=second.channel_binding()), wrong
                    )
                )
            else:
                stale = message(policy, 1, binding=second.channel_binding())
                await second.send(encode_message(stale, policy))
            with pytest.raises(TransportError):
                await second.receive()
            assert seen == [b"first"]
            assert second.state is State.FAILED
        finally:
            await listener.close()

    run(scenario())


@given(st.binary(max_size=61000))
@settings(max_examples=1000, deadline=None)
def test_qx017_application_parser_fuzz(data):
    policy = MessagePolicy("tenant", "orders")
    try:
        decoded = decode_message(data, policy)
    except ProtocolError:
        return
    assert encode_message(decoded, policy) == data


@given(st.binary(max_size=1024), st.integers(min_value=1, max_value=300))
def test_qx017_application_canonical_roundtrip_and_trailing_rejection(body, ttl):
    policy = MessagePolicy("tenant", "orders")
    original = message(policy, body=body, ttl=ttl)
    encoded = encode_message(original, policy)
    assert decode_message(encoded, policy) == original
    with pytest.raises(ProtocolError):
        decode_message(encoded + b"extra", policy)


class DurableReplayMachine(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        from pathlib import Path
        from tempfile import TemporaryDirectory

        self.directory = TemporaryDirectory()
        self.path = Path(self.directory.name) / "state.db"
        self.policy = MessagePolicy("tenant", "orders", clock_skew=0)
        self.now = 100
        self.store = replay(self.path, self.policy, create=True, capacity=4, clock=lambda: self.now)
        self.accepted = {}

    @rule()
    def new(self):
        item = message(self.policy, self.now)
        live = {k: v for k, v in self.accepted.items() if v.expires_at >= self.now}
        if len(live) >= 4:
            with pytest.raises(ResourceLimitError):
                self.store.claim("client.test", item)
        else:
            self.store.claim("client.test", item)
            self.accepted[item.message_id] = item

    @rule()
    def duplicate(self):
        for item in self.accepted.values():
            if item.expires_at >= self.now:
                with pytest.raises(ProtocolError):
                    self.store.claim("client.test", item)
                break

    @rule()
    def restart(self):
        self.store = replay(self.path, self.policy, capacity=4, clock=lambda: self.now)

    @rule()
    def expire(self):
        self.now += 11

    @invariant()
    def bounded_file(self):
        assert self.path.stat().st_size <= 33554432

    def teardown(self):
        self.directory.cleanup()


TestDurableReplay = DurableReplayMachine.TestCase
TestDurableReplay.settings = settings(max_examples=30, stateful_step_count=25, deadline=None)
