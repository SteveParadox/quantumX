"""Fixed-cardinality counters and bounded best-effort logging off the event loop."""

import logging
import math
import queue
import threading
import time
import weakref
from enum import StrEnum

from .errors import ConfigurationError


class Event(StrEnum):
    AUTHORITY_FAILED = "authority_failed"
    AUTHORITY_RETRY = "authority_retry"
    AUTHORITY_UNAVAILABLE = "authority_unavailable"
    AUTHORITY_LEASE_EXPIRED = "authority_lease_expired"
    IDENTITY_REVOKED = "identity_revoked"
    CREDENTIAL_INVALIDATED = "credential_invalidated"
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
    LOGGING_DROPPED = "logging_dropped"


class _LogDispatcher:
    """One daemon sink worker,64 queued summaries. Never use security-worker slots."""

    def __init__(self):
        self.queue: queue.Queue[
            tuple[weakref.ReferenceType[SecurityTelemetry], logging.Logger, dict[str, int]]
        ] = queue.Queue(maxsize=64)
        self._start_lock = threading.Lock()
        self._thread = None

    def submit(self, metrics, snapshot):
        try:
            with self._start_lock:
                if self._thread is None:
                    thread = threading.Thread(target=self._run, name="qx-telemetry", daemon=True)
                    thread.start()
                    self._thread = thread
            self.queue.put_nowait((weakref.ref(metrics), metrics._logger, snapshot))
            return True
        except Exception:
            return False

    def _run(self):
        while True:
            reference, logger, snapshot = self.queue.get()
            failed = False
            try:
                logger.info("qx.security_summary", extra={"qx_counts": snapshot})
            except BaseException:
                # Arbitrary sink failures must not kill the worker or reach TLS cleanup.
                failed = True
            finally:
                metrics = reference()
                if metrics is not None:
                    metrics._finished(failed=failed)
                self.queue.task_done()
                del metrics, reference, logger, snapshot


_DISPATCHER = _LogDispatcher()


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
        try:
            initial = clock()
            if type(initial) not in (int, float) or not math.isfinite(initial):
                raise ValueError
        except Exception:
            raise ConfigurationError("Invalid telemetry clock") from None
        self._next_report = initial + interval
        self._pending = False
        self._idle = threading.Event()
        self._idle.set()

    def _increment(self, event):
        self._counts[event.value] = min((1 << 63) - 1, self._counts[event.value] + 1)

    @property
    def counters(self):
        with self._lock:
            return dict(self._counts)

    def record(self, event: Event):
        if not isinstance(event, Event):
            raise ConfigurationError("Telemetry event must be a fixed trusted category")
        with self._lock:
            self._increment(event)
        self.flush()

    def flush(self):
        # A custom clock must be nonblocking; failures must not reach admission/cleanup.
        try:
            now = self._clock()
            if type(now) not in (int, float) or not math.isfinite(now):
                raise ValueError
        except Exception:
            with self._lock:
                self._increment(Event.LOGGING_DROPPED)
            return
        with self._lock:
            if now < self._next_report:
                return
            self._next_report = now + self._interval
            if self._pending:
                self._increment(Event.LOGGING_DROPPED)
                return
            snapshot = dict(self._counts)
            self._pending = True
            self._idle.clear()
        if not _DISPATCHER.submit(self, snapshot):
            self._finished(dropped=True)

    def _finished(self, *, failed=False, dropped=False):
        with self._lock:
            if failed:
                self._increment(Event.LOGGING_FAILED)
            if dropped:
                self._increment(Event.LOGGING_DROPPED)
            self._pending = False
            self._idle.set()


DEFAULT_TELEMETRY = SecurityTelemetry()
