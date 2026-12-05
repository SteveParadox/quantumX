"""Supported Linux credential files: bounded, nonblocking, no final symlink following."""

import os
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .errors import ConfigurationError


@contextmanager
def credential_file(path: Path, *, limit: int, private=False):
    if sys.platform != "linux" or not Path("/proc/self/fd").is_dir():
        raise ConfigurationError("This credential backend requires Linux ownership and procfs")
    try:
        before = Path(path).lstat()
        if not stat.S_ISREG(before.st_mode):
            raise ConfigurationError("Credential path must be a regular file")
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_size > limit
                or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino)
                or info.st_uid not in (0, os.geteuid())
                or private
                and (info.st_uid != os.geteuid() or info.st_mode & 0o077)
                or not private
                and info.st_mode & 0o022
            ):
                raise ConfigurationError("Credential file violates ownership, mode or size policy")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ConfigurationError("Credential read exceeded its bound")
            yield data, f"/proc/self/fd/{stream.fileno()}"
            after = os.fstat(stream.fileno())
            if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
            ):
                raise ConfigurationError("Credential changed during loading")
    except (OSError, ValueError, TypeError):
        raise ConfigurationError("Cannot safely load credential file") from None


def atomic_private_write(path: Path, data: bytes):
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError("Duplicate metadata key")
        result[key] = value
    return result
