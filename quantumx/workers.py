"""Bounded daemon workers. Cancellation never releases capacity before work exits."""

import asyncio
import math
import threading
from collections.abc import Callable
from typing import TypeVar

from .errors import AuthenticationError, ConfigurationError, QuantumXError, ResourceLimitError

T = TypeVar("T")

_CAPACITY = threading.BoundedSemaphore(16)


async def run_blocking(operation: Callable[[], T], *, budget: float) -> T:
    if type(budget) not in (int, float) or not math.isfinite(budget) or not 0 < budget <= 3600:
        raise ConfigurationError("Invalid security worker deadline")
    if not _CAPACITY.acquire(blocking=False):
        raise ResourceLimitError("Security worker capacity exhausted")
    loop = asyncio.get_running_loop()
    result: asyncio.Future[T] = loop.create_future()
    result.add_done_callback(lambda done: done.exception() if not done.cancelled() else None)

    def deliver(value, error):
        if not result.done():
            if error is None:
                result.set_result(value)
            else:
                result.set_exception(error)

    def work():
        value: T | None = None
        error: BaseException | None = None
        try:
            value = operation()
        except QuantumXError as caught:
            error = caught
        except BaseException:
            error = AuthenticationError("Authoritative security operation failed")
        finally:
            _CAPACITY.release()
        try:
            loop.call_soon_threadsafe(deliver, value, error)
        except RuntimeError:
            pass  # The owning loop is closed; capacity was already released.

    try:
        threading.Thread(target=work, name="qx-security", daemon=True).start()
    except BaseException:
        _CAPACITY.release()
        raise
    async with asyncio.timeout(budget):
        return await asyncio.shield(result)
