import asyncio
from dataclasses import replace

import pytest

from quantumx import Limits, PinnedPeer, Role, Server, State, TLSProvider, connect
from quantumx.errors import ProtocolError, ResourceLimitError, StateError, TransportError
from quantumx.framing import HEADER, MAGIC, VERSION, Kind, encode_frame
from quantumx.policy import CryptoPolicy
from quantumx.transport import TLSStream

from .conftest import run

LIMITS = Limits(
    handshake_timeout=1, frame_timeout=1, write_timeout=1, handler_timeout=1, max_lifetime=5
)


async def echo_handler(session):
    async def echo(_peer, payload):
        await session.send(payload)

    await session.run(echo)


def test_qx011_qx012_full_duplex_lifecycle_dispatch_and_concurrent_connections(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler, LIMITS).start()
        try:

            async def conversation(i):
                session = await connect("127.0.0.1", server.port, cp, LIMITS)
                assert session.state is State.ESTABLISHED
                payloads = [f"connection-{i}-message-{n}".encode() for n in range(6)]
                await asyncio.gather(*(session.send(p) for p in payloads))
                for payload in payloads:
                    assert await session.receive() == payload
                await session.close()
                assert session.state is State.CLOSED
                assert session.peer is None
                with pytest.raises(StateError):
                    await session.send(b"after close")

            await asyncio.gather(*(conversation(i) for i in range(8)))
        finally:
            await server.close()
        assert server.active_connections == 0

    run(scenario())


def test_fragmented_and_coalesced_application_frames(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler, LIMITS).start()
        try:
            session = await connect("127.0.0.1", server.port, cp, LIMITS)
            frames = b"".join(
                encode_frame(Kind.DATA, i, payload, 65536)
                for i, payload in enumerate((b"one", b"two", b"three"))
            )
            # Exercise real encrypted transport fragmentation and coalescing.
            for fragment in (frames[:1], frames[1:19], frames[19:25], frames[25:]):
                await session._transport.write(fragment)
            assert [await session.receive() for _ in range(3)] == [b"one", b"two", b"three"]
            session.abort()
        finally:
            await server.close()

    run(scenario())


@pytest.mark.parametrize("defect", ["duplicate", "future", "oversized", "flags", "type", "version"])
def test_qx012_malformed_replay_and_oversized_records_terminate(endpoints, defect):
    async def scenario():
        cp, sp = endpoints
        delivered = []

        async def collect(session):
            async def handler(_peer, payload):
                delivered.append(payload)
                await session.send(b"ack")

            await session.run(handler)

        server = await Server(sp, collect, LIMITS).start()
        try:
            session = await connect("127.0.0.1", server.port, cp, LIMITS)
            await session.send(b"first")
            assert await session.receive() == b"ack"
            fields = [MAGIC, VERSION, Kind.DATA, 0, 1, 1]
            if defect == "duplicate":
                fields[4] = 0
            elif defect == "future":
                fields[4] = 2
            elif defect == "oversized":
                fields[5] = 65537
            elif defect == "flags":
                fields[3] = 1
            elif defect == "type":
                fields[2] = 99
            elif defect == "version":
                fields[1] = 2
            await session._transport.write(HEADER.pack(*fields) + b"x")
            with pytest.raises((TransportError, StateError)):
                await session.receive()
            assert delivered == [b"first"]
            assert session.state is State.FAILED
            assert session.peer is None
        finally:
            await server.close()

    run(scenario())


def test_server_handshake_timeout_and_admission_limit_cleanup(endpoints):
    async def scenario():
        _, sp = endpoints
        called = []

        async def handler(_session):
            called.append(True)

        limits = replace(LIMITS, handshake_timeout=0.1, max_connections=1)
        server = await Server(sp, handler, limits).start()
        r1, w1 = await asyncio.open_connection("127.0.0.1", server.port)
        try:
            r2, w2 = await asyncio.open_connection("127.0.0.1", server.port)
            assert await asyncio.wait_for(r2.read(1), 1) == b""
            w2.close()
            await w2.wait_closed()
            assert server.active_connections <= 1
            assert await asyncio.wait_for(r1.read(1), 1) == b""
            assert not called
        finally:
            w1.close()
            await w1.wait_closed()
            await server.close()
        assert server.active_connections == 0

    run(scenario())


def test_client_handshake_interruption_and_deadline(endpoints):
    async def scenario():
        cp, _ = endpoints

        async def stall(reader, writer):
            try:
                await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(stall, "127.0.0.1", 0)
        try:
            with pytest.raises(TimeoutError):
                await connect(
                    "127.0.0.1",
                    server.sockets[0].getsockname()[1],
                    cp,
                    replace(LIMITS, handshake_timeout=0.1),
                )
        finally:
            server.close()
            await server.wait_closed()

    run(scenario())


def test_invalid_state_and_no_application_access_before_authentication(endpoints):
    async def scenario():
        cp, _ = endpoints
        peer_writer = None

        async def stalled(_reader, writer):
            nonlocal peer_writer
            peer_writer = writer

        server = await asyncio.start_server(stalled, "127.0.0.1", 0)
        stream = None
        try:
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", server.sockets[0].getsockname()[1], limit=32768
            )
            stream = TLSStream(reader, writer, cp, LIMITS)
            with pytest.raises(StateError):
                await stream.write(b"premature")
            assert stream.state is State.FAILED
            with pytest.raises(StateError):
                await stream.establish()
        finally:
            if stream:
                stream.abort()
            if peer_writer:
                peer_writer.close()
                await peer_writer.wait_closed()
            server.close()
            await server.wait_closed()

    run(scenario())


def test_partial_frame_deadline_and_handler_cancellation_cleanup(endpoints):
    async def scenario():
        cp, sp = endpoints
        delivered = []

        async def collect(session):
            async def handler(_peer, payload):
                delivered.append(payload)

            await session.run(handler)

        server = await Server(sp, collect, replace(LIMITS, frame_timeout=0.1)).start()
        try:
            session = await connect("127.0.0.1", server.port, cp, LIMITS)
            await session._transport.write(encode_frame(Kind.DATA, 0, b"abc", 65536)[:-1])
            with pytest.raises(TransportError):
                await session.receive()
            assert delivered == []
        finally:
            await server.close()

    run(scenario())


def test_receive_cancellation_fails_session_and_clears_identity(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler, LIMITS).start()
        try:
            session = await connect("127.0.0.1", server.port, cp, LIMITS)
            task = asyncio.create_task(session.receive())
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert session.state is State.FAILED and session.peer is None
            with pytest.raises(StateError):
                await session.send(b"cannot reuse")
        finally:
            await server.close()

    run(scenario())


def test_message_budget_is_enforced(endpoints):
    async def scenario():
        cp, sp = endpoints
        limits = replace(LIMITS, max_messages=1)
        server = await Server(sp, echo_handler, limits).start()
        try:
            session = await connect("127.0.0.1", server.port, cp, limits)
            await session.send(b"one")
            assert await session.receive() == b"one"
            with pytest.raises(ResourceLimitError):
                await session.send(b"two")
            assert session.state is State.FAILED
        finally:
            await server.close()

    run(scenario())


@pytest.mark.parametrize(
    "field,value",
    [
        ("max_payload", 65537),
        ("max_connections", 0),
        ("handshake_timeout", float("nan")),
        ("frame_timeout", 0),
        ("max_session_bytes", 1 << 31),
        ("max_messages", True),
    ],
)
def test_invalid_resource_configuration_rejected(field, value):
    from quantumx.errors import ConfigurationError

    with pytest.raises(ConfigurationError):
        Limits(**{field: value})


def test_qx004_server_pin_rejection_prevents_client_session_and_handler(pki):
    async def scenario():
        client, expected_client, server = (
            pki.issue("client.test"),
            pki.issue("client.test"),
            pki.issue("server.test"),
        )
        cp = pki.provider(Role.CLIENT, client, server)
        sp = pki.provider(Role.SERVER, server, expected_client)
        called = []

        async def handler(_session):
            called.append(True)

        listener = await Server(sp, handler, LIMITS).start()
        try:
            with pytest.raises(TransportError):
                await connect("127.0.0.1", listener.port, cp, LIMITS)
            assert not called
        finally:
            await listener.close()

    run(scenario())


def test_client_unknown_identity_never_reaches_application_handler(pki):
    async def scenario():
        client, server = pki.issue("client.test"), pki.issue("server.test")
        cp = TLSProvider(
            revocations=pki.revocations,
            policy=CryptoPolicy.classical_compatibility(),
            role=Role.CLIENT,
            keys=client.keys,
            trust_roots=pki.ca,
            peer=PinnedPeer("server.test", frozenset(["0" * 64])),
        )
        called = []

        async def handler(_session):
            called.append(True)

        listener = await Server(pki.provider(Role.SERVER, server, client), handler, LIMITS).start()
        try:
            from quantumx.errors import AuthenticationError

            with pytest.raises(AuthenticationError):
                await connect("127.0.0.1", listener.port, cp, LIMITS)
            assert not called
        finally:
            await listener.close()

    run(scenario())


def test_server_concurrent_start_rejected_and_close_during_start_cleans_listener(endpoints):
    async def scenario():
        from quantumx.errors import ConfigurationError

        _, sp = endpoints
        server = Server(sp, echo_handler, LIMITS)
        start = asyncio.create_task(server.start())
        await asyncio.sleep(0)
        with pytest.raises(ConfigurationError):
            await server.start()
        await server.close()
        with pytest.raises(ConfigurationError):
            await start
        assert server.active_connections == 0

    run(scenario())


def test_close_from_server_handler_does_not_cancel_itself(endpoints):
    async def scenario():
        cp, sp = endpoints
        finished = asyncio.Event()

        async def handler(_session):
            await server.close()
            finished.set()

        server = await Server(sp, handler, LIMITS).start()
        try:
            session = await connect("127.0.0.1", server.port, cp, LIMITS)
            await asyncio.wait_for(finished.wait(), 1)
            # Administrative shutdown invalidates all sessions, including the initiator.
            with pytest.raises(TransportError):
                await session.receive()
        finally:
            await server.close()

    run(scenario())


def test_concurrent_dispatch_replay_commit_is_atomic(endpoints):
    async def scenario():
        cp, sp = endpoints
        processed = []
        session_queue = asyncio.Queue()
        release = asyncio.Event()

        async def handler(session):
            await session_queue.put(session)
            await release.wait()

        server = await Server(sp, handler, LIMITS).start()
        try:
            client = await connect("127.0.0.1", server.port, cp, LIMITS)
            receiver = await session_queue.get()
            frame = encode_frame(Kind.DATA, 0, b"once", 65536)
            await client._transport.write(frame + frame)

            async def record(_peer, payload):
                processed.append(payload)
                await asyncio.sleep(0)

            outcomes = await asyncio.gather(
                receiver.dispatch_once(record),
                receiver.dispatch_once(record),
                return_exceptions=True,
            )
            assert outcomes[0] is True and isinstance(outcomes[1], ProtocolError)
            assert processed == [b"once"]
            assert receiver.state is State.FAILED and receiver.peer is None
            release.set()
            client.abort()
        finally:
            await server.close()

    run(scenario())


def test_handler_timeout_and_exception_are_fatal(endpoints):
    async def scenario():
        cp, sp = endpoints
        entered = asyncio.Event()

        async def stall(session):
            async def handler(_peer, _payload):
                entered.set()
                await asyncio.Event().wait()

            await session.run(handler)

        server = await Server(sp, stall, replace(LIMITS, handler_timeout=0.1)).start()
        try:
            session = await connect("127.0.0.1", server.port, cp, LIMITS)
            await session.send(b"handler must finish")
            await entered.wait()
            with pytest.raises(TransportError):
                await session.receive()
            assert session.state is State.FAILED
        finally:
            await server.close()

    run(scenario())


def test_handshake_byte_limit_and_interruption_never_dispatch(endpoints):
    async def scenario():
        cp, sp = endpoints
        called = []

        async def handler(_session):
            called.append(True)

        server = await Server(sp, handler, replace(LIMITS, max_handshake_bytes=32)).start()
        try:
            with pytest.raises((TransportError, ConnectionResetError)):
                await connect("127.0.0.1", server.port, cp, LIMITS)
            assert not called
        finally:
            await server.close()
        assert server.active_connections == 0

    run(scenario())


def test_shutdown_cancels_idle_connections_without_waiting_for_deadlines(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler, Limits()).start()
        session = await connect("127.0.0.1", server.port, cp)
        try:
            await asyncio.wait_for(server.close(), 0.5)
            assert server.active_connections == 0
            with pytest.raises(TransportError):
                await session.receive()
        finally:
            session.abort()
            await server.close()

    run(scenario())


def test_idle_connection_lifetime_expires_without_application_io(endpoints):
    async def scenario():
        cp, sp = endpoints
        server = await Server(sp, echo_handler, Limits()).start()
        session = await connect("127.0.0.1", server.port, cp, replace(LIMITS, max_lifetime=0.1))
        try:
            # Observe the real expiration callback, not a mocked clock.
            await asyncio.sleep(0.15)
            assert session.state is State.FAILED and session.peer is None
            with pytest.raises(StateError):
                await session.send(b"expired")
        finally:
            session.abort()
            await server.close()

    run(scenario())
