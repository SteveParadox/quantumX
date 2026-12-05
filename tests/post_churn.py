"""Isolated bounded real-network churn measurement, using ephemeral test credentials."""

import asyncio
import json
import os
import resource
import tempfile
import time
from pathlib import Path

from quantumx import Limits, Server, connect
from quantumx.admission import AdmissionPolicy
from quantumx.provider import Role

from .conftest import PKI
from .test_engine import echo_handler


async def measure(seconds=30):
    with tempfile.TemporaryDirectory() as directory:
        pki = PKI(Path(directory))
        client, server = pki.issue("client.test"), pki.issue("server.test")
        cp, sp = (
            pki.provider(Role.CLIENT, client, server),
            pki.provider(Role.SERVER, server, client),
        )
        baseline_tasks, baseline_fds = asyncio.all_tasks(), len(os.listdir("/proc/self/fd"))
        listener = await Server(
            sp,
            echo_handler,
            Limits(max_connections=8),
            admission=AdmissionPolicy(global_burst=65536, source_burst=65536),
        ).start()
        start = time.monotonic()
        count = peak_owned = peak_tasks = 0

        async def conversation():
            nonlocal peak_owned, peak_tasks
            session = await connect("127.0.0.1", listener.port, cp)
            try:
                peak_owned = max(peak_owned, listener.active_connections)
                peak_tasks = max(peak_tasks, len(asyncio.all_tasks()))
                await session.send(b"authenticated churn probe")
                assert await session.receive() == b"authenticated churn probe"
                await session.close()
            finally:
                if session.state.value != "closed":
                    session.abort()

        try:
            while time.monotonic() - start < seconds:
                await asyncio.gather(*(conversation() for _ in range(4)))
                count += 4
        finally:
            await listener.close()
        await asyncio.sleep(0)
        final_fds = len(os.listdir("/proc/self/fd"))
        assert asyncio.all_tasks() == baseline_tasks and final_fds == baseline_fds
        assert not listener._connections and not listener._tasks
        return {
            "seconds": round(time.monotonic() - start, 3),
            "completed_connections": count,
            "peak_owned_connections": peak_owned,
            "configured_connection_cap": 8,
            "peak_sampled_asyncio_tasks": peak_tasks,
            "baseline_fds": baseline_fds,
            "final_fds": final_fds,
            "remaining_owned": listener.active_connections,
            "remaining_connection_tasks": len(listener._tasks),
            "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "scope": (
                "isolated Linux loopback, four concurrent fresh hybrid TLS sessions; "
                "no production capacity claim"
            ),
        }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(measure()), indent=2))
