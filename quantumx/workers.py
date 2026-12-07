"""Isolated bounded daemon pools. Cancellation never releases executing work's slot."""

import asyncio
import math
import queue
import threading
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, TypeVar

from .errors import AuthenticationError, ConfigurationError, QuantumXError, WorkerAdmissionError

T = TypeVar("T")


class Workload(StrEnum):
    HANDSHAKE = "handshake"
    AUTHORITY = "authority"
    STORAGE = "storage"


@dataclass
class _Job:
    operation: Callable[[], Any]
    loop: asyncio.AbstractEventLoop
    result: asyncio.Future[Any]


def _deliver(result, value, error):
    if not result.done():
        if error is None:
            result.set_result(value)
        else:
            result.set_exception(error)


class _Pool:
    """Lazy reusable threads; admitted queued+executing jobs never exceed capacity."""

    def __init__(self, name: str, capacity: int, max_workers: int | None = None):
        self.name, self.capacity = name, capacity
        self.max_workers = capacity if max_workers is None else max_workers
        if not 1 <= self.max_workers <= capacity:
            raise ConfigurationError("Invalid security worker capacity")
        self._queue: queue.Queue[_Job] = queue.Queue(maxsize=capacity)
        self._lock = threading.Lock()
        self._running = self._threads = 0

    def submit(self, job: _Job):
        with self._lock:
            if self._running >= self.capacity:
                raise WorkerAdmissionError("Security workload capacity exhausted")
            self._running += 1
            try:
                if self._threads < min(self._running, self.max_workers):
                    thread = threading.Thread(target=self._run, name=f"qx-{self.name}", daemon=True)
                    self._threads += 1
                    try:
                        thread.start()
                    except BaseException:
                        if not thread.is_alive():
                            self._threads -= 1
                        raise
                self._queue.put_nowait(job)
            except BaseException:
                self._running -= 1
                raise

    def snapshot(self):
        with self._lock:
            return {
                "capacity": self.capacity,
                "worker_limit": self.max_workers,
                "threads": self._threads,
                "inflight": self._running,
                "queued": self._queue.qsize(),
            }

    def _run(self):
        while True:
            job = self._queue.get()
            value = error = None
            try:
                value = job.operation()
            except QuantumXError as caught:
                error = caught
            except BaseException:
                error = AuthenticationError("Authoritative security operation failed")
            finally:
                with self._lock:
                    self._running -= 1
                self._queue.task_done()
            try:
                job.loop.call_soon_threadsafe(_deliver, job.result, value, error)
            except RuntimeError:
                pass  # Closed owner loop; work already released its capacity.
            finally:
                # Idle workers must not retain operations, TLS objects, secrets or exceptions.
                del job, value, error


_POOLS = {
    Workload.HANDSHAKE: _Pool("handshake", 16, 8),
    Workload.AUTHORITY: _Pool("authority", 16, 8),
    Workload.STORAGE: _Pool("storage", 16),
}


def worker_stats():
    """Fixed-cardinality operational snapshot, never identities or workload arguments."""
    return {kind.value: pool.snapshot() for kind, pool in _POOLS.items()}


async def run_blocking(
    operation: Callable[[], T], *, budget: float, workload: Workload = Workload.STORAGE
) -> T:
    if type(budget) not in (int, float) or not math.isfinite(budget) or not 0 < budget <= 3600:
        raise ConfigurationError("Invalid security worker deadline")
    if not isinstance(workload, Workload):
        raise ConfigurationError("Invalid security workload")
    loop = asyncio.get_running_loop()
    result: asyncio.Future[T] = loop.create_future()
    result.add_done_callback(lambda done: done.exception() if not done.cancelled() else None)
    _POOLS[workload].submit(_Job(operation, loop, result))
    try:
        async with asyncio.timeout(budget):
            return await asyncio.shield(result)
    except BaseException:
        result.cancel()  # Abandoned results may be discarded; the pool still owns the job.
        raise
