"""Local security state with a separately protected compare-and-set checkpoint.

The checkpoint is an independent trust assumption, not a hardware monotonic counter.
Restoring both files to an earlier matching snapshot cannot be detected by this backend.
"""

import json
import os
import re
import secrets
import sqlite3
import stat
import sys
import time
from contextlib import closing, contextmanager
from pathlib import Path
from types import ModuleType
from typing import Protocol
from urllib.parse import quote

from .errors import (
    AuthenticationError,
    AuthorityContentionError,
    ConfigurationError,
    ResourceLimitError,
)
from .files import atomic_private_write, credential_file, strict_object

fcntl: ModuleType | None
try:
    import fcntl
except ImportError:
    fcntl = None


def private_directory(path):
    if sys.platform != "linux" or fcntl is None:
        raise ConfigurationError("Local security state requires Linux locking and ownership")
    info = Path(path).lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ConfigurationError("Security state requires a private owned directory")


class Checkpoint(Protocol):
    def read(self) -> str: ...
    def initialize(self, value: str): ...
    def compare_and_set(self, expected: str, value: str): ...


class FileCheckpoint:
    """Place outside the database's backup/restore domain, in a trusted directory."""

    def __init__(self, path: Path):
        if fcntl is None:
            raise ConfigurationError("File checkpoints require POSIX locking")
        self.path = Path(path)
        private_directory(self.path.parent)

    @staticmethod
    def _validate(value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise AuthenticationError("Invalid security checkpoint")

    def read(self):
        try:
            with credential_file(self.path, limit=64, private=True) as (data, _):
                result = data.decode("ascii")
            self._validate(result)
            return result
        except (UnicodeError, OSError, ConfigurationError):
            raise AuthenticationError("Security checkpoint is missing or invalid") from None

    @contextmanager
    def _locked(self):
        if fcntl is None:
            raise ConfigurationError("Filesystem locking is unavailable")
        fd = os.open(
            str(self.path) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600
        )
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise AuthenticationError("Invalid checkpoint lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ResourceLimitError("Security checkpoint is busy") from None
            yield
        finally:
            os.close(fd)

    def initialize(self, value):
        self._validate(value)
        with self._locked():
            if self.path.exists() or self.path.is_symlink():
                raise AuthenticationError("Existing checkpoint cannot be initialized again")
            atomic_private_write(self.path, value.encode("ascii"))

    def compare_and_set(self, expected, value):
        self._validate(value)
        with self._locked():
            if self.read() != expected:
                raise AuthenticationError("Security checkpoint moved or was restored")
            atomic_private_write(self.path, value.encode("ascii"))


class ProtectedState:
    """Serialized SQLite transactions checked against an independent durable token.

    Advance the checkpoint before committing SQLite. Interrupted dual writes become
    unavailable, never silently recover by discarding history. Operator recovery must
    restore the exact latest consistent pair from an authoritative source.
    """

    def __init__(self, path: Path, checkpoint: Checkpoint, policy: dict, *, create=False):
        self.path, self.checkpoint = Path(path), checkpoint
        self.policy = json.dumps(policy, sort_keys=True, separators=(",", ":"))
        private_directory(self.path.parent)
        if (
            isinstance(checkpoint, FileCheckpoint)
            and checkpoint.path.absolute() == self.path.absolute()
        ):
            raise ConfigurationError("Checkpoint and database must be distinct")
        if create:
            # Initialization is an explicit administrative operation, never open-time recovery.
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        self._identity = self._file_identity()
        if create:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "CREATE TABLE guard(id INTEGER PRIMARY KEY CHECK(id=1), "
                    "token TEXT, policy TEXT)"
                )
                token = secrets.token_hex(32)
                db.execute("INSERT INTO guard VALUES(1,?,?)", (token, self.policy))
                self.checkpoint.initialize(token)
                db.commit()
        with self.transaction():
            pass

    def _file_identity(self):
        try:
            info = self.path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or info.st_size > 33554432
            ):
                raise AuthenticationError("Security database violates custody policy")
            return info.st_dev, info.st_ino
        except OSError:
            raise AuthenticationError("Authoritative security database is missing") from None

    def _connect(self):
        if self._file_identity() != self._identity:
            raise AuthenticationError("Authoritative security database was replaced")
        db = sqlite3.connect(
            "file:" + quote(str(self.path.absolute()), safe="/") + "?mode=rw",
            uri=True,
            timeout=0.05,
            isolation_level=None,
        )
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA max_page_count=8192")
            if (
                db.execute("PRAGMA journal_mode").fetchone()[0] != "delete"
                or db.execute("PRAGMA page_size").fetchone()[0] != 4096
            ):
                raise AuthenticationError("Unsupported security database storage mode")
            return db
        except BaseException:
            db.close()
            raise

    @contextmanager
    def _locked(self, write, *, lock_timeout=0.2):
        if fcntl is None:
            raise ConfigurationError("Filesystem locking is unavailable")
        fd = os.open(
            str(self.path) + ".access",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise AuthenticationError("Invalid security database lock")
            deadline = time.monotonic() + lock_timeout
            while True:
                if time.monotonic() >= deadline:
                    raise AuthorityContentionError("Security database lock deadline exhausted")
                try:
                    fcntl.flock(fd, (fcntl.LOCK_EX if write else fcntl.LOCK_SH) | fcntl.LOCK_NB)
                    if time.monotonic() >= deadline:
                        raise AuthorityContentionError("Security database lock deadline exhausted")
                    break
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise AuthorityContentionError(
                            "Security database lock deadline exhausted"
                        ) from None
                    time.sleep(min(0.002, remaining))
            yield
        finally:
            os.close(fd)

    @contextmanager
    def transaction(self, *, write=False, lock_timeout=0.2, advance_if_unchanged=True):
        with self._locked(write, lock_timeout=lock_timeout):
            with self._transaction(write, advance_if_unchanged=advance_if_unchanged) as db:
                yield db

    @contextmanager
    def _transaction(self, write, *, advance_if_unchanged=True):
        db = None
        try:
            db = self._connect()
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            row = db.execute("SELECT token,policy FROM guard WHERE id=1").fetchone()
            if row is None or row[1] != self.policy or row[0] != self.checkpoint.read():
                raise AuthenticationError("Security state, policy or checkpoint is inconsistent")
            changes_before = db.total_changes
            yield db
            # Only explicitly opted-in data-only transactions may skip a no-op write.
            # Schema-changing/bootstrap and all other callers retain the original contract.
            if write and (advance_if_unchanged or db.total_changes != changes_before):
                token = secrets.token_hex(32)
                db.execute("UPDATE guard SET token=? WHERE id=1", (token,))
                self.checkpoint.compare_and_set(row[0], token)
            db.commit()
        except (sqlite3.DatabaseError, OSError):
            raise ResourceLimitError("Authoritative security persistence failed closed") from None
        finally:
            if db is not None:
                db.close()  # Rolls back an uncommitted database transaction.

    @staticmethod
    def canonical_policy(data):
        if not isinstance(data, str) or len(data) > 16384:
            raise AuthenticationError("Stored authorization policy exceeds its bound")
        try:
            result = json.loads(data, object_pairs_hook=strict_object)
            if (
                not isinstance(result, dict)
                or json.dumps(result, sort_keys=True, separators=(",", ":")) != data
            ):
                raise AuthenticationError("Noncanonical stored policy")
            if len(result) > 64 or any(
                not re.fullmatch(r"[0-9a-f]{64}", key)
                or type(value) is not int
                or not 1 <= value < 1 << 62
                for key, value in result.items()
            ):
                raise AuthenticationError("Invalid stored deployment allowlist")
            return result
        except (ValueError, TypeError, RecursionError, ConfigurationError):
            raise AuthenticationError("Invalid stored policy") from None
