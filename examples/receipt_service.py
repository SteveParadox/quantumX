"""Two-process strict-PQ receipt service and bounded, JSON-reporting benchmark."""

import argparse
import asyncio
import hashlib
import json
import math
import os
import platform
import re
import signal
import stat
import sys
import time
import uuid
from dataclasses import asdict
from pathlib import Path

import quantumx
from demo import password_input
from quantumx.core import (
    Client,
    ClientConfig,
    ConfigurationError,
    Limits,
    PEMKeyStore,
    PinnedPeer,
    ProtocolError,
    QuantumXError,
    RevocationFiles,
    ServerConfig,
    TLSConfig,
    serve,
)


def peak_rss():
    import resource  # Linux-only CLI; platform guard runs before operations.

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def emit(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def decode(data, maximum):
    if not isinstance(data, bytes) or not 0 < len(data) <= maximum:
        raise ProtocolError("Invalid reference message size")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise ProtocolError("Invalid reference JSON") from None


def configuration(path):
    # Local config is security-sensitive. Parent directories remain administratively trusted.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_size > 4096
        ):
            raise ConfigurationError(
                "Reference configuration requires a private owned regular file"
            )
        value = decode(stream.read(4097), 4096)
    if (
        type(value) is not dict
        or set(value) != {"peer_name", "pins", "own_pin"}
        or type(value["pins"]) is not list
        or not 1 <= len(value["pins"]) <= 16
        or any(type(p) is not str or not re.fullmatch("[0-9a-f]{64}", p) for p in value["pins"])
        or type(value["own_pin"]) is not str
        or not re.fullmatch("[0-9a-f]{64}", value["own_pin"])
        or type(value["peer_name"]) is not str
    ):
        raise ConfigurationError("Invalid reference identity configuration")
    return value


def tls_configuration(path, password):
    config = configuration(path)
    own = path.parent
    return TLSConfig(
        credentials=PEMKeyStore(own / "chain.pem", own / "identity.key", password),
        trust_roots=own / "roots.pem",
        peer=PinnedPeer(config["peer_name"], frozenset(config["pins"])),
        revocations=RevocationFiles(
            own / "state" / "peers.db", own / "checkpoints" / "peers.checkpoint"
        ),
    ), config["own_pin"]


def job(text):
    return json.dumps(
        {"v": 1, "id": uuid.uuid4().hex, "text": text}, separators=(",", ":")
    ).encode()


def parse_job(data):
    value = decode(data, 4096)
    if (
        type(value) is not dict
        or set(value) != {"v", "id", "text"}
        or type(value["v"]) is not int
        or value["v"] != 1
        or type(value["id"]) is not str
        or not re.fullmatch("[0-9a-f]{32}", value["id"])
        or type(value["text"]) is not str
    ):
        raise ProtocolError("Invalid receipt request")
    try:
        if len(value["text"].encode()) > 2048:
            raise ProtocolError("Receipt content exceeds its limit")
    except UnicodeError:
        raise ProtocolError("Invalid receipt text encoding") from None
    return value


async def service(session):
    async def receipt(peer, data):
        request = parse_job(data)
        content = request["text"].encode()
        response = {
            "v": 1,
            "id": request["id"],
            "sha256": hashlib.sha256(content).hexdigest(),
            "bytes": len(content),
            "accepted_identity": peer.spki_sha256,
        }
        await session.send(json.dumps(response, sort_keys=True).encode())

    await session.run(receipt)


async def exchange(session, text, own_pin):
    request = job(text)
    await session.send(request)
    response = decode(await session.receive(), 4096)
    expected = {
        "v": 1,
        "id": parse_job(request)["id"],
        "sha256": hashlib.sha256(text.encode()).hexdigest(),
        "bytes": len(text.encode()),
        "accepted_identity": own_pin,
    }
    if (
        type(response) is not dict
        or set(response) != set(expected)
        or any(type(response[k]) is not type(expected[k]) for k in expected)
        or response != expected
    ):
        raise ProtocolError("Unexpected authenticated receipt")
    return response


def percentile(values, proportion):
    return sorted(values)[max(0, math.ceil(len(values) * proportion) - 1)]


async def benchmark(client, own_pin, args):
    samples, handshakes, properties = [], [], []
    slots = asyncio.Semaphore(args.concurrency)
    start = time.perf_counter()

    async def connection():
        async with slots:
            before = time.perf_counter()
            async with client.session() as session:
                handshakes.append((time.perf_counter() - before) * 1000)
                properties.append(asdict(session.security))
                for _ in range(args.messages):
                    before = time.perf_counter()
                    await exchange(session, "x" * args.payload_bytes, own_pin)
                    samples.append((time.perf_counter() - before) * 1000)

    async with asyncio.timeout(120):
        await asyncio.gather(*(connection() for _ in range(args.connections)))
    elapsed = time.perf_counter() - start
    if any(p != properties[0] for p in properties):
        raise ProtocolError("Benchmark negotiated inconsistent security properties")
    return {
        "schema": "quantumx-benchmark/1",
        "package": quantumx.__version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "security": properties[0],
        "connections": args.connections,
        "concurrency": args.concurrency,
        "messages": len(samples),
        "request_payload_bytes": args.payload_bytes,
        "elapsed_seconds": elapsed,
        "round_trips_per_second": len(samples) / elapsed,
        "client_peak_rss_kib": peak_rss(),
        "connection_samples_ms": handshakes,
        "round_trip_samples_ms": samples,
        "connection_ms": {str(p): percentile(handshakes, p) for p in (0.5, 0.95, 0.99)},
        "round_trip_ms": {str(p): percentile(samples, p) for p in (0.5, 0.95, 0.99)},
        "scope": (
            "includes cold provider setup on first connect; no warmup; nearest-rank percentiles"
        ),
    }


async def execute(args):
    if args.command == "init":
        from .lab import provision

        # Synchronous, explicitly offline initialization; no running service is involved.
        provision(args.directory, password_input(args.password_fd))
        emit({"event": "provisioned", "scope": "disposable local lab only"})
        return
    if args.command == "revoke":
        configuration(args.config)
        own = args.config.parent
        authority = await RevocationFiles(
            own / "state" / "peers.db", own / "checkpoints" / "peers.checkpoint"
        ).open()
        await asyncio.to_thread(authority.revoke, args.pin)
        emit({"event": "revoked"})
        return
    password = password_input(args.password_fd)
    tls, own_pin = tls_configuration(args.config, password)
    # Parse all local configuration during startup, before active sessions exist.
    replacement = (
        tls_configuration(args.replacement, password) if args.command == "rotate" else None
    )
    limits = Limits(handshake_timeout=5, frame_timeout=10, idle_timeout=15)
    if args.command == "server":
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(signum, stop.set)
        try:
            async with serve(
                ServerConfig(tls, host=args.host, port=args.port, limits=limits), service
            ) as listener:
                emit({"event": "listening", "port": listener.port})
                await stop.wait()
            result = listener.shutdown_result
            emit(
                {
                    "event": "stopped",
                    "shutdown": asdict(result) if result else None,
                    "health": listener.health,
                    "server_peak_rss_kib": peak_rss(),
                }
            )
            if result is None or not result.complete:
                raise QuantumXError("Incomplete reference service shutdown")
        finally:
            for signum in (signal.SIGINT, signal.SIGTERM):
                loop.remove_signal_handler(signum)
        return
    client = Client(ClientConfig(args.host, args.port, tls, limits=limits))
    if args.command == "benchmark":
        emit(await benchmark(client, own_pin, args))
        return
    receipts = []
    async with client.session() as session:
        receipts.append(await exchange(session, "reference request", own_pin))
        if args.command == "hold":
            emit({"event": "holding", "authenticated_receipt": receipts[0]})
            # Expected negative exercise: peer closes/revokes or frame deadline expires.
            await session.receive()
        if args.command == "rotate":
            if replacement is None:
                raise ConfigurationError("Replacement TLS configuration is required")
            new_tls, new_pin = replacement
            await client.refresh(tls=new_tls)
            async with client.session() as fresh:
                receipts.append(await exchange(fresh, "rotated identity", new_pin))
            receipts.append(
                await exchange(session, "existing session remains separately owned", own_pin)
            )

    # Successful output follows all reciprocal closes, never a failed session exit.
    for receipt in receipts:
        emit(receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=("init", "server", "request", "rotate", "hold", "revoke", "benchmark")
    )
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--replacement", type=Path)
    parser.add_argument("--pin")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--password-fd", type=int)
    parser.add_argument("--connections", type=int, default=8)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--messages", type=int, default=50)
    parser.add_argument("--payload-bytes", type=int, default=128)
    args = parser.parse_args()
    if sys.platform != "linux" or not Path("/proc/self/fd").is_dir():
        parser.error("The reference integration requires Linux with procfs")
    if args.command == "init" and args.directory is None:
        parser.error("init requires a new --directory")
    if args.command != "init" and args.config is None:
        parser.error("an independently provisioned --config is required")
    if args.command == "rotate" and args.replacement is None:
        parser.error("rotate requires --replacement")
    if args.command == "revoke" and (not args.pin or not re.fullmatch("[0-9a-f]{64}", args.pin)):
        parser.error("revoke requires a verified --pin")
    if not (
        1 <= args.connections <= 128
        and 1 <= args.concurrency <= 8
        and 1 <= args.messages <= 100
        and 1 <= args.payload_bytes <= 2048
    ):
        parser.error("benchmark resource bounds exceeded")
    try:
        asyncio.run(execute(args))
    except (QuantumXError, OSError, ValueError, TimeoutError):
        parser.exit(1, "Reference operation failed; inspect trusted configuration and lifecycle.\n")


if __name__ == "__main__":
    main()
