"""Explicitly configured, mutually authenticated encrypted echo example."""

import argparse
import asyncio
import getpass
import os
import warnings
from pathlib import Path

from OpenSSL import SSL

from quantumx import (
    CryptoPolicy,
    FileCheckpoint,
    PEMKeyStore,
    PersistentRevocations,
    PinnedPeer,
    Role,
    Server,
    TLSProvider,
    connect,
)
from quantumx.errors import ConfigurationError, QuantumXError
from quantumx.workers import run_blocking


def password_input(descriptor):
    if descriptor is not None:
        if type(descriptor) is not int or descriptor < 3:
            raise ConfigurationError("A dedicated inherited secret descriptor is required")
        with os.fdopen(descriptor, "rb") as stream:
            value = stream.read(1025)
        if not 12 <= len(value) <= 1024:
            raise ConfigurationError("Invalid secret descriptor contents")
        return value
    # Refuse getpass's echo-prone fallback; automated use supplies a dedicated FD.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass("Key passphrase: ").encode()
        except getpass.GetPassWarning:
            raise ConfigurationError("Protected terminal or secret descriptor required") from None


async def main(args):
    revocations = await run_blocking(
        lambda: PersistentRevocations(args.revocation_state, FileCheckpoint(args.checkpoint)),
        budget=5,
    )
    provider = await TLSProvider.create_async(
        revocations=revocations,
        role=Role(args.role),
        keys=PEMKeyStore(args.cert, args.key, password_input(args.password_fd)),
        trust_roots=args.ca,
        peer=PinnedPeer(args.peer_name, frozenset([args.peer_spki])),
        policy=(
            CryptoPolicy()
            if args.authentication == "pq-mldsa65"
            else CryptoPolicy.classical_compatibility()
        ),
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
        print(f"Listening on configured interface, port {server.port}.", flush=True)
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
    parser.add_argument("--revocation-state", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--peer-name", required=True)
    parser.add_argument("--peer-spki", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--message", default="quantumX authenticated test")
    parser.add_argument(
        "--authentication", choices=["pq-mldsa65", "classical-compatibility"], default="pq-mldsa65"
    )
    parser.add_argument("--password-fd", type=int)
    try:
        asyncio.run(main(parser.parse_args()))
    except KeyboardInterrupt:
        pass
    except (QuantumXError, SSL.Error, OSError, TimeoutError):
        parser.exit(1, "Secure connection failed; check local credentials and security policy.\n")
