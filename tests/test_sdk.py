"""SDK contract and lifecycle checks using genuine hybrid/PQ-authenticated TCP."""

import asyncio
import importlib.metadata
from dataclasses import FrozenInstanceError

import pytest

import quantumx
from quantumx import core
from quantumx.core import (
    Client,
    ClientConfig,
    ConfigurationError,
    Limits,
    PinnedPeer,
    RevocationFiles,
    ServerConfig,
    State,
    StateError,
    TLSConfig,
    serve,
)
from quantumx.errors import AuthenticationError
from quantumx.infrastructure import AdmissionPolicy

from .conftest import run
from .test_engine import echo_handler


def configurations(pki, endpoints, *, files=False):
    cp, sp = endpoints
    authority = (
        RevocationFiles(
            pki.path / "security-state" / "peer.db",
            pki.path / "security-checkpoints" / "peer.checkpoint",
        )
        if files
        else pki.revocations
    )
    return tuple(
        TLSConfig(
            credentials=p._keys,
            trust_roots=pki.ca,
            peer=p._peer,
            revocations=authority,
            policy=p.policy,
        )
        for p in (cp, sp)
    )


def test_core_v1_roundtrip_fresh_sessions_and_loop_ownership(pq_pki, pq_endpoints):
    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints, files=True)
        assert core.CORE_API_VERSION == quantumx.CORE_API_VERSION == 1
        assert quantumx.__version__ == importlib.metadata.version("quantumx")
        assert "test-only-secret-passphrase" not in repr(ct)
        with pytest.raises(FrozenInstanceError):
            ct.policy = None
        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            bindings = []
            sessions = []
            for _ in range(2):
                async with client.session() as session:
                    sessions.append(session)
                    assert session.peer.name == "server.test"
                    assert session.security.group == "X25519MLKEM768"
                    assert session.security.authentication == "pq-mldsa65"
                    bindings.append(session.channel_binding())
                    await session.send(b"public core SDK")
                    assert await session.receive() == b"public core SDK"
                assert session.state is State.CLOSED and session.peer is None
            assert bindings[0] != bindings[1] and sessions[0] is not sessions[1]
        assert listener.active_connections == 0 and listener.health["pending_handlers"] == 0
        return client

    client = run(scenario())
    with pytest.raises(StateError, match="event loops"):
        run(client.connect())


def test_sdk_body_cancellation_invalidates_owned_session(pq_pki, pq_endpoints):
    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            entered = asyncio.Event()
            sessions = []

            async def body():
                async with client.session() as session:
                    sessions.append(session)
                    entered.set()
                    await asyncio.Event().wait()

            task = asyncio.create_task(body())
            await asyncio.wait_for(entered.wait(), 1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert sessions[0].state is State.FAILED and sessions[0].peer is None
            with pytest.raises(StateError):
                await sessions[0].send(b"stale session")
            async with client.session() as fresh:
                await fresh.send(b"fresh after cancellation")
                assert await fresh.receive() == b"fresh after cancellation"

    run(scenario())


def test_sdk_failed_session_cannot_look_like_successful_context_exit(pq_pki, pq_endpoints):
    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            with pytest.raises(StateError, match="failed before context"):
                async with client.session() as session:
                    session.abort()
            assert session.state is State.FAILED

    run(scenario())


def test_sdk_concurrent_connections_share_only_provider_configuration(pq_pki, pq_endpoints):
    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        count = [0]

        class ObservedKeys:
            def configure(self, context):
                count[0] += 1
                ct.credentials.configure(context)  # Actual encrypted key/provider loading.

        from dataclasses import replace

        config = replace(ct, credentials=ObservedKeys())
        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, config))

            async def exchange():
                async with client.session() as session:
                    await session.send(b"concurrent")
                    assert await session.receive() == b"concurrent"
                    return session.channel_binding()

            bindings = await asyncio.gather(*(exchange() for _ in range(4)))
            assert len(set(bindings)) == 4 and count[0] == 1

    run(scenario())


def test_sdk_identity_failure_is_not_retried_or_weakened(pq_pki, pq_endpoints):
    from dataclasses import replace

    from quantumx.core import RetryPolicy

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        bad = replace(ct, peer=PinnedPeer("server.test", frozenset(["0" * 64])))
        async with serve(ServerConfig(st), echo_handler) as listener:
            client = Client(
                ClientConfig("127.0.0.1", listener.port, bad, retry=RetryPolicy(attempts=3))
            )
            with pytest.raises(AuthenticationError):
                await client.connect()
            assert listener.health["accepted"] == 1

    run(scenario())


def test_sdk_authority_files_do_not_bootstrap_missing_history(tmp_path):
    async def scenario():
        (tmp_path / "anchors").mkdir(mode=0o700)
        files = RevocationFiles(tmp_path / "missing.db", tmp_path / "anchors" / "missing")
        with pytest.raises(AuthenticationError):
            await files.open()
        assert not (tmp_path / "missing.db").exists()
        assert not (tmp_path / "anchors" / "missing").exists()

    run(scenario())


def test_sdk_connection_deadline_covers_stalled_real_peer(pq_pki, pq_endpoints):
    async def scenario():
        ct, _ = configurations(pq_pki, pq_endpoints)
        release = asyncio.Event()
        writers = []

        async def stalled(reader, writer):
            writers.append(writer)
            try:
                await release.wait()
            finally:
                writer.transport.abort()

        listener = await asyncio.start_server(stalled, "127.0.0.1", 0)
        client = Client(
            ClientConfig(
                "127.0.0.1",
                listener.sockets[0].getsockname()[1],
                ct,
                limits=Limits(handshake_timeout=0.2),
            )
        )
        try:
            with pytest.raises(TimeoutError):
                await client.connect()
        finally:
            release.set()
            for writer in writers:
                writer.transport.abort()
            listener.close()
            await listener.wait_closed()

    run(scenario())


@pytest.mark.parametrize(
    "host,port",
    [
        ("", 1),
        ("bad host", 1),
        ("a\0b", 1),
        ("localhost", 0),
        ("localhost", True),
        ("localhost", 65536),
    ],
)
def test_sdk_rejects_invalid_endpoints_without_io(pq_pki, pq_endpoints, host, port):
    ct, _ = configurations(pq_pki, pq_endpoints)
    with pytest.raises(ConfigurationError):
        ClientConfig(host, port, ct)


def test_sdk_rejects_unvalidated_security_configuration(pq_pki, pq_endpoints):
    from dataclasses import replace

    from quantumx import Revocations

    ct, _ = configurations(pq_pki, pq_endpoints)
    for change in ({"credentials": None}, {"revocations": Revocations()}, {"policy": "weak"}):
        with pytest.raises(ConfigurationError):
            replace(ct, **change)
    with pytest.raises(ConfigurationError):
        ServerConfig(ct, admission={})
    assert ServerConfig(ct).admission == AdmissionPolicy()


def test_core_v1_compatibility_contract():
    import json
    from dataclasses import fields
    from pathlib import Path

    contract = json.loads((Path(__file__).parent / "fixtures" / "core-api-v1.json").read_text())
    assert core.CORE_API_VERSION == contract["version"]
    assert sorted(core.__all__) == contract["exports"]
    for name, expected in contract["fields"].items():
        assert [field.name for field in fields(getattr(core, name))] == expected
    # The existing root API remains a compatibility surface.
    for name in ("TLSProvider", "connect", "Session", "Server", "PEMKeyStore", "ReplayStore"):
        assert getattr(quantumx, name) is not None


def test_sdk_documented_echo_runs_over_authenticated_tcp(pq_pki, pq_endpoints):
    from pathlib import Path

    guide = (Path(__file__).resolve().parents[1] / "docs" / "SDK.md").read_text()
    example = guide.split("```python\n", 1)[1].split("```", 1)[0]
    namespace = {}
    exec(compile(example, "docs/SDK.md", "exec"), namespace)

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        async with serve(ServerConfig(st), namespace["echo"]) as listener:
            async with Client(ClientConfig("127.0.0.1", listener.port, ct)).session() as session:
                await session.send(b"documented SDK handler")
                assert await session.receive() == b"documented SDK handler"

    run(scenario())


@pytest.mark.parametrize("budget", [True, 0, -1, float("inf"), float("nan"), 3601])
def test_sdk_provider_deadline_validation_precedes_io(pq_pki, pq_endpoints, budget):
    from quantumx.core import Role

    ct, _ = configurations(pq_pki, pq_endpoints)
    with pytest.raises(ConfigurationError):
        run(ct.create_provider(Role.CLIENT, budget=budget))


@pytest.mark.parametrize("operation", ["send", "receive"])
def test_sdk_network_reset_has_sanitized_transport_error(pq_pki, pq_endpoints, operation):
    from quantumx.core import TransportError

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        async with serve(ServerConfig(st), echo_handler) as listener:
            session = await Client(ClientConfig("127.0.0.1", listener.port, ct)).connect()

            async def interrupted_drain():
                raise ConnectionResetError("sensitive socket diagnostic")

            # Fault only the socket boundary after actual hybrid mutual authentication.
            session._transport._writer.drain = interrupted_drain
            try:
                with pytest.raises(TransportError, match="TLS network operation failed") as error:
                    if operation == "send":
                        await session.send(b"never delivered")
                    else:
                        await session.receive()
                assert "sensitive" not in str(error.value)
                assert session.state is State.FAILED and session.peer is None
            finally:
                session.abort()

    run(scenario())
