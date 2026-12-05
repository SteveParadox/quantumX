"""Deterministic artifact manifests and detached FIPS 204 release signatures.

Release verification always receives independently configured public material and
key identity. No public key embedded in an artifact establishes its own trust.
"""

import hashlib
import json
import os
import re
import stat
from pathlib import Path

from .errors import AuthenticationError, ConfigurationError
from .keystore import strict_object
from .signatures import MLDSA65, SignatureContext


def release_context(key_id: str) -> SignatureContext:
    if not re.fullmatch(r"[0-9a-f]{32}", key_id):
        raise ConfigurationError("Invalid configured release identity")
    return SignatureContext(key_id, "quantumx-artifacts", "release-signing")


def artifact_digest(path: Path) -> tuple[int, str]:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    digest = hashlib.sha256()
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 <= info.st_size <= 1 << 30:
            raise AuthenticationError("Invalid release artifact")
        count = 0
        while chunk := stream.read(1 << 20):
            count += len(chunk)
            if count > 1 << 30:
                raise AuthenticationError("Release artifact exceeded its bound")
            digest.update(chunk)
        if count != info.st_size:
            raise AuthenticationError("Artifact changed while hashing")
    return count, digest.hexdigest()


def create_manifest(paths: list[Path], source_commit: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit) or not 1 <= len(paths) <= 64:
        raise ConfigurationError("Invalid release inputs")
    artifacts = []
    names = set()
    for path in sorted(map(Path, paths), key=lambda p: p.name):
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", path.name) or path.name in names:
            raise ConfigurationError("Invalid or duplicate artifact name")
        names.add(path.name)
        size, digest = artifact_digest(path)
        artifacts.append({"name": path.name, "size": size, "sha256": digest})
    return json.dumps(
        {"schema": "quantumx-artifacts/1", "source_commit": source_commit, "artifacts": artifacts},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def sign_manifest(handle, manifest: bytes) -> bytes:
    # Custody enforces RELEASE purpose, activation, expiry and non-exportability.
    return handle.sign(manifest, release_context(handle.key_id))


def verify_manifest(
    directory: Path,
    manifest: bytes,
    signature: bytes,
    public_key: bytes,
    trusted_pin: str,
    key_id: str,
) -> None:
    MLDSA65().verify(
        public_key, trusted_pin, signature, manifest, release_context(key_id), algorithm="ML-DSA-65"
    )
    try:
        data = json.loads(manifest, object_pairs_hook=strict_object)
        if (
            set(data) != {"schema", "source_commit", "artifacts"}
            or data["schema"] != "quantumx-artifacts/1"
        ):
            raise AuthenticationError("Invalid signed artifact manifest")
        if not isinstance(data["artifacts"], list) or not 1 <= len(data["artifacts"]) <= 64:
            raise AuthenticationError("Invalid signed artifact collection")
        names = []
        for artifact in data["artifacts"]:
            if (
                set(artifact) != {"name", "size", "sha256"}
                or not isinstance(artifact["name"], str)
                or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", artifact["name"])
                or artifact["name"] in names
            ):
                raise AuthenticationError("Invalid signed artifact name")
            names.append(artifact["name"])
        actual = create_manifest([Path(directory) / name for name in names], data["source_commit"])
        if actual != manifest:
            raise AuthenticationError("Artifact integrity or canonical manifest validation failed")
    except (ValueError, TypeError, KeyError, OSError, RecursionError, ConfigurationError):
        raise AuthenticationError("Signed artifact verification failed") from None
