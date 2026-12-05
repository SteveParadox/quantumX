"""Isolated real-network resilience measurement; test PKI only, no deployment secrets."""

import asyncio
import json
import resource
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa

from quantumx import CryptoPolicy, Limits, Role, Server, connect
from tests.conftest import PKI
from tests.test_engine import echo_handler


async def measure(seconds=60):
    with tempfile.TemporaryDirectory() as directory:
        pki = PKI(Path(directory), root_key=mldsa.MLDSA65PrivateKey.generate())
        c = pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
        s = pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
        cp = pki.provider(Role.CLIENT, c, s, policy=CryptoPolicy())
        sp = pki.provider(Role.SERVER, s, c, policy=CryptoPolicy())
        limits = Limits(max_connections=8, max_handshakes=2, handshake_timeout=0.2)
        listener = await Server(sp, echo_handler, limits).start()
        raw = await asyncio.gather(
            *(asyncio.open_connection("127.0.0.1", listener.port) for _ in range(100))
        )
        peak_active = peak_handshaking = 0
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            health = listener.health
            peak_active = max(peak_active, health["active"])
            peak_handshaking = max(peak_handshaking, health["handshaking"])
            if health["accepted"] + health["rejected"] >= 100:
                break
            await asyncio.sleep(0.01)
        flood_health = listener.health
        flood_health["peak_sampled_active"] = peak_active
        flood_health["peak_sampled_handshaking"] = peak_handshaking
        assert flood_health["active"] <= 8 and flood_health["handshaking"] <= 2
        for _, writer in raw:
            writer.close()
        await asyncio.gather(*(writer.wait_closed() for _, writer in raw), return_exceptions=True)
        await asyncio.sleep(0.3)
        assert listener.active_connections == 0
        await listener.close()
        listener = await Server(sp, echo_handler).start()
        start = time.monotonic()
        counts = [0] * 4

        async def worker(index):
            session = await connect("127.0.0.1", listener.port, cp)
            try:
                while time.monotonic() - start < seconds:
                    data = index.to_bytes(1) + counts[index].to_bytes(8) + bytes(1015)
                    await session.send(data)
                    assert await session.receive() == data
                    counts[index] += 1
                    await asyncio.sleep(0.001)
                await session.close()
            finally:
                if session.state.value != "closed":
                    session.abort()

        try:
            await asyncio.gather(*(worker(i) for i in range(4)))
        finally:
            await listener.close()
        assert listener.active_connections == 0
        return {
            "duration_seconds": round(time.monotonic() - start, 3),
            "concurrent_connections": 4,
            "round_trips": sum(counts),
            "payload_bytes": 1024,
            "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "slow_connection_flood": {
                "attempted": 100,
                "observed": flood_health,
                "cleanup_active": 0,
            },
            "errors": 0,
            "scope": "isolated Linux loopback; no production capacity claim",
        }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(measure()), indent=2))
