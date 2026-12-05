"""Normalize trusted setuptools build metadata for byte-reproducible source artifacts.

No extraction to disk or executable deserialization. Contents are preserved exactly.
"""

import gzip
import io
import os
import tarfile
from pathlib import Path, PurePosixPath

MAX_ARCHIVE = 10 << 20


def normalize(path: Path, epoch: int):
    if type(epoch) is not int or not 0 <= epoch <= 0xFFFFFFFF:
        raise ValueError("Invalid SOURCE_DATE_EPOCH")
    if path.stat().st_size > MAX_ARCHIVE:
        raise ValueError("Oversized build artifact")
    entries = []
    names = set()
    size = 0
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            size += member.size
            if (
                len(entries) >= 256
                or size > MAX_ARCHIVE
                or member.size < 0
                or name.is_absolute()
                or ".." in name.parts
                or str(name) != member.name
                or member.name in names
                or not (member.isfile() or member.isdir())
            ):
                raise ValueError("Invalid build archive")
            names.add(member.name)
            data = archive.extractfile(member).read() if member.isfile() else None
            # Build-only input, with sizes bounded before reading.
            if data is not None and len(data) != member.size:
                raise ValueError("Truncated build member")
            member.mtime = epoch
            member.uid = member.gid = 0
            member.uname = member.gname = ""
            member.pax_headers = {}
            member.mode = 0o755 if member.isdir() else 0o644
            entries.append((member, data))
    result = io.BytesIO()
    with gzip.GzipFile(fileobj=result, mode="wb", filename="", mtime=epoch) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as output:
            for member, data in sorted(entries, key=lambda entry: entry[0].name):
                output.addfile(member, io.BytesIO(data) if data is not None else None)
    path.write_bytes(result.getvalue())


if __name__ == "__main__":
    timestamp = int(os.environ["SOURCE_DATE_EPOCH"])
    for artifact in Path("dist").glob("*.tar.gz"):
        normalize(artifact, timestamp)
