"""Bounded explicit revocation. Entries are never evicted to make capacity available."""

import re
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Protocol, runtime_checkable

from .checkpoint import Checkpoint
from .errors import (
    AuthenticationError,
    ConfigurationError,
    ResourceLimitError,
    RevokedIdentityError,
)
from .telemetry import DEFAULT_TELEMETRY, Event


@runtime_checkable
class RevocationAuthority(Protocol):
    durable: bool

    def check(self, pin: str): ...
    def check_local(self, pin: str): ...
    def subscribe(self, pin: str, callback: Callable) -> Callable: ...


class Revocations:
    """Process-local notifications; never an authoritative TLS revocation backend."""

    durable = False

    def check_local(self, pin):
        self.check(pin)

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
                raise RevokedIdentityError("Identity was revoked")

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


class PersistentRevocations:
    """Authoritative bounded revocations shared across workers, with no tombstone eviction.

    Synchronous administration methods belong off the event loop. TLSStream polls
    check() through bounded workers even for idle sessions; callbacks are acceleration.
    """

    durable = True

    def __init__(
        self,
        path: Path | str,
        checkpoint: Checkpoint,
        *,
        capacity: int = 1024,
        create: bool = False,
    ) -> None:
        from .checkpoint import ProtectedState

        self._notifications = Revocations(capacity)
        self._read_context = threading.local()
        self._state = ProtectedState(
            Path(path),
            checkpoint,
            {"schema": "quantumx-revocations/1", "capacity": capacity},
            create=create,
        )
        self._capacity = capacity
        if create:
            with self._state.transaction(write=True) as db:
                db.execute("CREATE TABLE revoked(pin TEXT PRIMARY KEY) WITHOUT ROWID")
        with self._state.transaction() as db:
            if db.execute("SELECT count(*) FROM revoked").fetchone()[0] > capacity:
                raise AuthenticationError("Invalid revocation capacity")

    @classmethod
    def create(cls, path, checkpoint, *, capacity=1024):
        return cls(path, checkpoint, capacity=capacity, create=True)

    def check(self, pin):
        self._check(pin, lock_timeout=getattr(self._read_context, "timeout", 0.2))

    def check_live(self, pin):
        # Preserve the normal check entry point, including instance instrumentation.
        # The shorter budget is scoped to this worker thread and restored on failure.
        previous = getattr(self._read_context, "timeout", 0.2)
        self._read_context.timeout = 0.01
        try:
            self.check(pin)
        finally:
            self._read_context.timeout = previous

    def _check(self, pin, *, lock_timeout):
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin):
            raise ConfigurationError("Invalid revocation identity")
        with self._state.transaction(lock_timeout=lock_timeout) as db:
            if db.execute("SELECT 1 FROM revoked WHERE pin=?", (pin,)).fetchone():
                raise RevokedIdentityError("Identity was revoked")

    def check_local(self, pin):
        self._notifications.check(pin)

    def revoke(self, pin):
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin):
            raise ConfigurationError("Invalid revocation identity")
        with self._state.transaction(write=True, advance_if_unchanged=False) as db:
            exists = db.execute("SELECT 1 FROM revoked WHERE pin=?", (pin,)).fetchone()
            if (
                not exists
                and db.execute("SELECT count(*) FROM revoked").fetchone()[0] >= self._capacity
            ):
                raise ResourceLimitError("Revocation registry is full; no entry was evicted")
            db.execute("INSERT OR IGNORE INTO revoked VALUES(?)", (pin,))
        self._notifications.revoke(pin)

    def subscribe(self, pin, callback):
        # Acceleration, not authority: callers must validate before publishing identity.
        return self._notifications.subscribe(pin, callback)
