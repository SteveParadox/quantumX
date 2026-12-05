import asyncio

import pytest
from OpenSSL import SSL

from quantumx import Server, State, connect
from quantumx.framing import Kind, encode_frame
from quantumx.provider import Role
from quantumx.transport import READY

from .conftest import drain_bio, run


async def raw_handshake(reader, writer, provider):
    tls = provider.new_connection()
    while True:
        try:
            tls.do_handshake()
            writer.write(drain_bio(tls))
            await writer.drain()
            return tls
        except SSL.WantReadError:
            writer.write(drain_bio(tls))
            await writer.drain()
            tls.bio_write(await asyncio.wait_for(reader.read(16384), 1))


@pytest.mark.parametrize(
    "early", [b"not ready at all!!", encode_frame(Kind.DATA, 0, b"early", 65536)]
)
def test_r008_invalid_or_application_bytes_before_readiness_never_dispatch(endpoints, early):
    async def scenario():
        cp, sp = endpoints
        delivered = []

        async def handler(_session):
            delivered.append(True)

        server = await Server(sp, handler).start()
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        try:
            tls = await raw_handshake(reader, writer, cp)
            tls.send(early)
            writer.write(drain_bio(tls))
            await writer.drain()
            # Peer may send TLS post-handshake control data before closing.
            while await asyncio.wait_for(reader.read(16384), 1):
                pass
            assert not delivered
        finally:
            writer.close()
            await writer.wait_closed()
            await server.close()

    run(scenario())


def test_r008_ready_peer_is_not_remote_policy_attestation(endpoints):
    async def scenario():
        cp, sp = endpoints
        ready = asyncio.Event()

        # Test-only independently behaving peer: genuine TLS mutual chain verification
        # occurs in OpenSSL, but this peer deliberately skips application SPKI policy.
        async def peer(reader, writer):
            try:
                tls = await raw_handshake(reader, writer, sp)
                while True:
                    try:
                        data = tls.recv(len(READY[Role.CLIENT]))
                        break
                    except SSL.WantReadError:
                        tls.bio_write(await reader.read(16384))
                assert data == READY[Role.CLIENT]
                tls.send(READY[Role.SERVER])
                writer.write(drain_bio(tls))
                await writer.drain()
                ready.set()
                await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(peer, "127.0.0.1", 0)
        client = None
        try:
            client = await connect("127.0.0.1", server.sockets[0].getsockname()[1], cp)
            await ready.wait()
            assert client.state is State.ESTABLISHED
            # Local server identity is authenticated; nothing proves that the peer
            # invoked its own application pin verifier. No attestation is inferred.
            assert client.peer.name == "server.test"
        finally:
            if client:
                client.abort()
            server.close()
            await server.wait_closed()

    run(scenario())
