"""Bounded explicit revocation. Entries are never evicted to make capacity available."""

import re
import threading
from collections.abc import Callable

from .errors import AuthenticationError, ConfigurationError, ResourceLimitError
from .telemetry import DEFAULT_TELEMETRY, Event


class Revocations:
    def __init__(self, capacity: int = 1024):
        if type(capacity) is not int or not 1 <= capacity <= 65536:
            raise ConfigurationError("Invalid revocation capacity")
        self._capacity = capacity
        self._revoked: set[str] = set()
        self._callbacks: dict[int, tuple[str, Callable]] = {}
        self._counter = 0
        self._lock = threading.RLock()

    def check(self, pin: str):
        with self._lock:
            if pin in self._revoked:
                raise AuthenticationError("Identity was revoked")

    def revoke(self, pin: str):
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin):
            raise ConfigurationError("Invalid revocation identity")
        with self._lock:
            if pin not in self._revoked and len(self._revoked) >= self._capacity:
                raise ResourceLimitError("Revocation registry is full; no entry was evicted")
            self._revoked.add(pin)
            callbacks = [cb for identity, cb in self._callbacks.values() if identity == pin]
        for callback in callbacks:
            try:
                callback()
            except Exception:
                # Enforcement lives in the committed registry and each I/O guard,
                # never in the success of optional notification callbacks.
                DEFAULT_TELEMETRY.record(Event.REVOCATION_NOTIFICATION_FAILED)

    def subscribe(self, pin: str, callback: Callable) -> Callable:
        with self._lock:
            self.check(pin)
            if len(self._callbacks) >= self._capacity:
                raise ResourceLimitError("Revocation subscription capacity exhausted")
            self._counter += 1
            token = self._counter
            self._callbacks[token] = (pin, callback)

        def unsubscribe():
            with self._lock:
                self._callbacks.pop(token, None)

        return unsubscribe
