"""Bounded durable replay reservations for one local service/tenant deployment.

SQLite is justified solely by the requirement for atomic replay state across
connections, processes and restarts. It stores identifiers, never message bodies.
"""

import math
import time
from dataclasses import asdict
from pathlib import Path

from .checkpoint import ProtectedState
from .errors import AuthenticationError, ConfigurationError, ProtocolError, ResourceLimitError
from .messages import ApplicationMessage, MessagePolicy, encode_message, validate_freshness
from .workers import run_blocking


class ReplayStore:
    def __init__(
        self,
        path: Path,
        policy: MessagePolicy,
        *,
        checkpoint,
        capacity=10000,
        workers=8,
        clock=time.time,
        create=False,
    ):
        if (
            type(capacity) is not int
            or not 1 <= capacity <= 100000
            or type(workers) is not int
            or not 1 <= workers <= 16
        ):
            raise ConfigurationError("Invalid replay storage capacity")
        self.path, self._policy, self._capacity, self._clock = Path(path), policy, capacity, clock
        import threading

        self._workers = threading.BoundedSemaphore(workers)
        self._state = ProtectedState(
            path,
            checkpoint,
            {"schema": "quantumx-replay/2", "policy": asdict(policy), "capacity": capacity},
            create=create,
        )
        if create:
            with self._state.transaction(write=True) as db:
                db.execute(
                    "CREATE TABLE clock(id INTEGER PRIMARY KEY CHECK(id=1), "
                    "highwater INTEGER NOT NULL)"
                )
                db.execute("INSERT INTO clock VALUES(1,0)")
                db.execute("""CREATE TABLE seen(
                    tenant TEXT NOT NULL, audience TEXT NOT NULL, principal TEXT NOT NULL,
                    message_id BLOB NOT NULL, expires INTEGER NOT NULL,
                    PRIMARY KEY(tenant,audience,principal,message_id)) WITHOUT ROWID""")
                db.execute("CREATE INDEX expiration ON seen(expires)")
        with self._state.transaction() as db:
            if db.execute("SELECT highwater FROM clock WHERE id=1").fetchone() is None:
                raise AuthenticationError("Replay history is incomplete")

    @property
    def policy(self):
        return self._policy

    @property
    def capacity(self):
        return self._capacity

    @classmethod
    def create(cls, path, policy, *, checkpoint, **kwargs):
        return cls(path, policy, checkpoint=checkpoint, create=True, **kwargs)

    def claim(self, principal: str, message: ApplicationMessage):
        if (
            not isinstance(principal, str)
            or not principal.isascii()
            or not 1 <= len(principal) <= 253
        ):
            raise ProtocolError("Invalid authenticated replay principal")
        encode_message(message, self.policy)
        with self._state.transaction(write=True) as db:
            clock_value = self._clock()
            if type(clock_value) not in (int, float) or not math.isfinite(clock_value):
                raise ProtocolError("Invalid trusted clock")
            now = int(clock_value)
            highwater = db.execute("SELECT highwater FROM clock").fetchone()[0]
            if now < highwater:
                raise ProtocolError("Clock rollback prevents safe replay processing")
            validate_freshness(message, self.policy, now)
            db.execute("UPDATE clock SET highwater=?", (now,))
            db.execute("DELETE FROM seen WHERE expires < ?", (now,))
            scope = (self.policy.tenant, self.policy.audience, principal, message.message_id)
            if db.execute(
                """SELECT 1 FROM seen WHERE tenant=? AND audience=?
                          AND principal=? AND message_id=?""",
                scope,
            ).fetchone():
                raise ProtocolError("Duplicate application message")
            if db.execute("SELECT count(*) FROM seen").fetchone()[0] >= self.capacity:
                raise ResourceLimitError("Replay capacity exhausted; live entries were retained")
            db.execute(
                "INSERT INTO seen VALUES(?,?,?,?,?)",
                scope + (message.expires_at + self.policy.clock_skew,),
            )

    async def claim_async(self, principal: str, message: ApplicationMessage):
        def work():
            if not self._workers.acquire(blocking=False):
                raise ResourceLimitError("Replay worker capacity exhausted")
            try:
                return self.claim(principal, message)
            finally:
                self._workers.release()

        await run_blocking(work, budget=1.0)
