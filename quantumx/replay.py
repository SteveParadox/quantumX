"""Bounded durable replay reservations for one local service/tenant deployment.

SQLite is justified solely by the requirement for atomic replay state across
connections, processes and restarts. It stores identifiers, never message bodies.
"""

import asyncio
import math
import os
import sqlite3
import stat
import threading
import time
from contextlib import closing
from pathlib import Path

from .errors import ConfigurationError, ProtocolError, ResourceLimitError
from .messages import ApplicationMessage, MessagePolicy, encode_message, validate_freshness


class ReplayStore:
    def __init__(
        self,
        path: Path,
        policy: MessagePolicy,
        *,
        capacity: int = 10000,
        workers: int = 8,
        clock=time.time,
    ):
        if os.name != "posix":
            raise ConfigurationError("Local replay storage requires POSIX custody")
        if (
            type(capacity) is not int
            or not 1 <= capacity <= 100000
            or type(workers) is not int
            or not 1 <= workers <= 16
        ):
            raise ConfigurationError("Invalid replay storage capacity")
        self.path, self.policy, self.capacity, self._clock = Path(path), policy, capacity, clock
        self._workers = threading.BoundedSemaphore(workers)
        parent = self.path.parent.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o077
        ):
            raise ConfigurationError("Replay state requires a private owned local directory")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with closing(self._connection()) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("PRAGMA max_page_count=8192")
            db.execute(
                "CREATE TABLE IF NOT EXISTS clock("
                "id INTEGER PRIMARY KEY CHECK(id=1), highwater INTEGER NOT NULL)"
            )
            db.execute("INSERT OR IGNORE INTO clock VALUES(1,0)")
            db.execute("""CREATE TABLE IF NOT EXISTS seen(
                tenant TEXT NOT NULL, audience TEXT NOT NULL, principal TEXT NOT NULL,
                message_id BLOB NOT NULL, expires INTEGER NOT NULL,
                PRIMARY KEY(tenant,audience,principal,message_id)) WITHOUT ROWID""")
            db.execute("CREATE INDEX IF NOT EXISTS expiration ON seen(expires)")

    def _connection(self):
        info = self.path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o077
            or info.st_uid != os.geteuid()
            or info.st_size > 33554432
        ):
            raise ConfigurationError("Replay storage file violates policy")
        db = sqlite3.connect(self.path, timeout=0.05, isolation_level=None)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA max_page_count=8192")
        except sqlite3.DatabaseError:
            db.close()
            raise ResourceLimitError("Replay storage configuration failed closed") from None
        return db

    def claim(self, principal: str, message: ApplicationMessage):
        if (
            not isinstance(principal, str)
            or not principal.isascii()
            or not 1 <= len(principal) <= 253
        ):
            raise ProtocolError("Invalid authenticated replay principal")
        encode_message(message, self.policy)
        db = self._connection()
        try:
            db.execute("BEGIN IMMEDIATE")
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
            db.execute("COMMIT")
        except (sqlite3.DatabaseError, OSError):
            raise ResourceLimitError("Replay persistence failed closed") from None
        finally:
            try:
                if db.in_transaction:
                    db.execute("ROLLBACK")
            finally:
                db.close()

    async def claim_async(self, principal: str, message: ApplicationMessage):
        if not self._workers.acquire(blocking=False):
            raise ResourceLimitError("Replay worker capacity exhausted")

        def work():
            try:
                return self.claim(principal, message)
            finally:
                self._workers.release()

        try:
            future = asyncio.get_running_loop().run_in_executor(None, work)
        except BaseException:
            self._workers.release()
            raise
        # Cancellation prevents dispatch but does not cancel a durable reservation.
        # Retrieve completion exceptions even if the awaiting session was cancelled.
        future.add_done_callback(lambda done: done.exception() if not done.cancelled() else None)
        await asyncio.shield(future)
