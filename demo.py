"""Explicitly configured, mutually authenticated encrypted echo example."""

import argparse
import asyncio
import getpass
import os
import warnings
from pathlib import Path

from OpenSSL import SSL

from quantumx.core import (
    Client,
    ClientConfig,
    CryptoPolicy,
    PEMKeyStore,
    PinnedPeer,
    RevocationFiles,
    ServerConfig,
    TLSConfig,
    serve,
)
from quantumx.errors import ConfigurationError, QuantumXError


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
    tls = TLSConfig(
        credentials=PEMKeyStore(args.cert, args.key, password_input(args.password_fd)),
        trust_roots=args.ca,
        peer=PinnedPeer(args.peer_name, frozenset([args.peer_spki])),
        revocations=RevocationFiles(args.revocation_state, args.checkpoint),
        policy=(
            CryptoPolicy()
            if args.authentication == "pq-mldsa65"
            else CryptoPolicy.classical_compatibility()
        ),
    )
    if args.role == "client":
        client = Client(ClientConfig(args.host, args.port, tls))
        async with client.session() as session:
            await session.send(args.message.encode())
            reply = await session.receive()
            if reply != args.message.encode():
                raise QuantumXError("Unexpected echo")
        print("Authenticated encrypted echo succeeded.")
    else:

        async def handle(session):
            async def echo(_peer, payload):
                await session.send(payload)

            await session.run(echo)

        async with serve(ServerConfig(tls, host=args.host, port=args.port), handle) as server:
            print(f"Listening on configured interface, port {server.port}.", flush=True)
            await asyncio.Event().wait()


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
