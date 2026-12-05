"""Fixed-cardinality, rate-limited aggregate telemetry; never trust logging callbacks."""

import logging
import math
import threading
import time
from enum import StrEnum

from .errors import ConfigurationError


class Event(StrEnum):
    AUTHORITY_FAILED = "authority_failed"
    ADMITTED = "admitted"
    REJECTED = "rejected"
    HANDSHAKE_FAILED = "handshake_failed"
    CONNECTION_FAILED = "connection_failed"
    CAPACITY = "capacity"
    TASK_FAILED = "task_failed"
    ESTABLISHED = "established"
    TERMINATED = "terminated"
    FORCED_SHUTDOWN = "forced_shutdown"
    UNRESPONSIVE = "unresponsive"
    REVOCATION_NOTIFICATION_FAILED = "revocation_notification_failed"
    LOGGING_FAILED = "logging_failed"


class SecurityTelemetry:
    def __init__(self, interval=1.0, *, clock=time.monotonic, logger=None):
        if (
            type(interval) not in (int, float)
            or not math.isfinite(interval)
            or not 0.01 <= interval <= 3600
        ):
            raise ConfigurationError("Invalid telemetry interval")
        self._interval, self._clock = interval, clock
        self._logger = logger if logger is not None else logging.getLogger("quantumx")
        self._lock = threading.Lock()
        self._counts = {event.value: 0 for event in Event}
        self._next_report = clock() + interval

    @property
    def counters(self):
        with self._lock:
            return dict(self._counts)

    def record(self, event: Event):
        if not isinstance(event, Event):
            raise ConfigurationError("Telemetry event must be a fixed trusted category")
        with self._lock:
            self._counts[event.value] = min((1 << 63) - 1, self._counts[event.value] + 1)
        self.flush()

    def flush(self):
        with self._lock:
            now = self._clock()
            if now < self._next_report:
                return
            self._next_report = now + self._interval
            snapshot = dict(self._counts)
        try:
            self._logger.info("qx.security_summary", extra={"qx_counts": snapshot})
        except Exception:
            with self._lock:
                key = Event.LOGGING_FAILED.value
                self._counts[key] = min((1 << 63) - 1, self._counts[key] + 1)


DEFAULT_TELEMETRY = SecurityTelemetry()
