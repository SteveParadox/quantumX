"""Checkout-only instrumented loopback benchmark; not a production capacity rating."""

import asyncio
import json
import os
import resource
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa

from quantumx import Limits, Server, connect
from quantumx.admission import AdmissionPolicy
from quantumx.policy import CryptoPolicy
from quantumx.provider import Role
from tests.conftest import PKI
from tests.test_engine import echo_handler

starts = [0]
actual_start = threading.Thread.start


# Instrument real threads; no cryptographic operation or I/O is replaced.
def start(self, *a, **kw):
    if self.name.startswith("qx-") and self.name != "qx-telemetry":
        starts[0] += 1
    return actual_start(self, *a, **kw)


async def main():
    with tempfile.TemporaryDirectory() as directory:
        pki = PKI(Path(directory), root_key=mldsa.MLDSA65PrivateKey.generate())
        client = pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
        server = pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
        cp = pki.provider(Role.CLIENT, client, server, policy=CryptoPolicy())
        sp = pki.provider(Role.SERVER, server, client, policy=CryptoPolicy())
        counts = {"peer_verifications": 0, "active_checks": 0}
        for p in (cp, sp):
            verify, active = p.verify, p.check_active

            def v(c, original=verify):
                counts["peer_verifications"] += 1
                return original(c)

            def a(original=active):
                counts["active_checks"] += 1
                return original()

            p.verify = v
            p.check_active = a
        limits = Limits(max_connections=8, max_handshakes=8)
        policy = AdmissionPolicy(
            global_burst=1024, global_rate=1024, source_burst=1024, source_rate=1024
        )
        listener = await Server(sp, echo_handler, limits, policy).start()
        gate = asyncio.Semaphore(4)
        latencies = []
        bindings = set()
        baseline_fds = len(os.listdir("/proc/self/fd"))
        tracemalloc.start()
        start_time = time.perf_counter()

        async def conversation():
            async with gate:
                s = await connect("127.0.0.1", listener.port, cp, limits)
                try:
                    bindings.add(s.channel_binding())
                    for _ in range(32):
                        before = time.perf_counter()
                        await s.send(b"x" * 128)
                        if await s.receive() != b"x" * 128:
                            raise RuntimeError("Authenticated echo mismatch")
                        latencies.append((time.perf_counter() - before) * 1000)
                    await s.close()
                finally:
                    if s.state.value != "closed":
                        s.abort()

        try:
            await asyncio.gather(*(conversation() for _ in range(32)))
        finally:
            await listener.close()
        elapsed = time.perf_counter() - start_time
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        if len(bindings) != 32 or listener.active_connections != 0:
            raise RuntimeError("Session separation or cleanup failed")
        report = {
            "connections": 32,
            "round_trips": len(latencies),
            "concurrency": 4,
            "payload_bytes": 128,
            "seconds": elapsed,
            "rps": len(latencies) / elapsed,
            "thread_starts": starts[0],
            "validation_counts": counts,
            "tracemalloc_peak_bytes": peak,
            "tracemalloc_remaining_bytes": current,
            "rss_peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "final_fds": len(os.listdir("/proc/self/fd")),
            "baseline_fds_including_listener": baseline_fds,
            "scope": (
                "isolated Linux loopback, instrumented real PQ TLS; "
                "explicit benchmark-only admission budget; tracemalloc enabled"
            ),
        }
        print(json.dumps(report))


if __name__ == "__main__":
    threading.Thread.start = start
    try:
        asyncio.run(main())
    finally:
        threading.Thread.start = actual_start
