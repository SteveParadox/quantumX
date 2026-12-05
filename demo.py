"""Explicitly configured, mutually authenticated encrypted echo example."""

import argparse
import asyncio
import getpass
from pathlib import Path

from OpenSSL import SSL

from quantumx import PEMKeyStore, PinnedPeer, Role, Server, TLSProvider, connect
from quantumx.errors import QuantumXError


async def main(args):
    provider = TLSProvider(
        role=Role(args.role),
        keys=PEMKeyStore(args.cert, args.key, getpass.getpass("Key passphrase: ").encode()),
        trust_roots=args.ca,
        peer=PinnedPeer(args.peer_name, frozenset([args.peer_spki])),
    )
    if args.role == "client":
        session = await connect(args.host, args.port, provider)
        try:
            await session.send(args.message.encode())
            reply = await session.receive()
            if reply != args.message.encode():
                raise QuantumXError("Unexpected echo")
            print("Authenticated encrypted echo succeeded.")
            await session.close()
        finally:
            if session.state.value != "closed":
                session.abort()
    else:

        async def handle(session):
            async def echo(_peer, payload):
                await session.send(payload)

            await session.run(echo)

        server = await Server(provider, handle).start(args.host, args.port)
        print(f"Listening on configured interface, port {server.port}.")
        try:
            await asyncio.Event().wait()
        finally:
            await server.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["client", "server"])
    parser.add_argument("--cert", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--peer-name", required=True)
    parser.add_argument("--peer-spki", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--message", default="quantumX authenticated test")
    try:
        asyncio.run(main(parser.parse_args()))
    except KeyboardInterrupt:
        pass
    except (QuantumXError, SSL.Error, OSError, TimeoutError):
        parser.exit(1, "Secure connection failed; check local credentials and security policy.\n")
