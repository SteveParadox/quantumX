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


class DeploymentGate:
    """Trusted administrative allowlist plus persistent anti-rollback floor.

    install_policy is a LOCAL privileged configuration operation, never a wire API.
    A release signature does not grant permission to install or update this policy.
    This is a deployment gate, not a TUF implementation or a software installer.
    """

    def __init__(
        self,
        path,
        checkpoint,
        *,
        public_key,
        trusted_pin,
        key_id,
        channel,
        clock=None,
        create=False,
    ):
        import time

        from .checkpoint import ProtectedState

        release_context(key_id)
        if not isinstance(channel, str) or not re.fullmatch(r"[a-zA-Z0-9._/-]{1,64}", channel):
            raise ConfigurationError("Invalid deployment channel")
        # Validate independently configured public material, never read it from artifacts.
        from cryptography.hazmat.primitives.asymmetric import mldsa

        try:
            key = mldsa.MLDSA65PublicKey.from_public_bytes(public_key)
            if MLDSA65.public_pin(key) != trusted_pin:
                raise ConfigurationError("Release trust does not match configured pin")
        except (ValueError, TypeError):
            raise ConfigurationError("Invalid deployment release trust") from None
        self._public, self._pin, self._key_id = public_key, trusted_pin, key_id
        self._clock = clock if clock is not None else time.time
        self._state = ProtectedState(
            path,
            checkpoint,
            {
                "schema": "quantumx-deployment/1",
                "channel": channel,
                "signer": trusted_pin,
                "identity": key_id,
            },
            create=create,
        )
        if create:
            with self._state.transaction(write=True) as db:
                db.execute(
                    "CREATE TABLE deployment(id INTEGER PRIMARY KEY CHECK(id=1), "
                    "generation INTEGER, floor INTEGER, expires INTEGER, "
                    "highwater INTEGER, allowed TEXT)"
                )
                db.execute("INSERT INTO deployment VALUES(1,0,0,0,0,'{}')")
        with self._state.transaction() as db:
            if db.execute("SELECT generation FROM deployment WHERE id=1").fetchone() is None:
                raise AuthenticationError("Deployment authorization is missing")

    @classmethod
    def create(cls, path, checkpoint, **configuration):
        return cls(path, checkpoint, create=True, **configuration)

    def _now(self, highwater):
        import math

        value = self._clock()
        if (
            type(value) not in (int, float)
            or not math.isfinite(value)
            or not highwater <= value < 1 << 62
        ):
            raise AuthenticationError("Deployment clock is invalid or rolled back")
        return int(value)

    def install_policy(self, *, generation: int, floor: int, expires_at: int, allowed: dict):
        # Only a separately authorized local administrator invokes this method.
        if (
            type(generation) is not int
            or not 1 <= generation < 1 << 62
            or type(floor) is not int
            or not 1 <= floor < 1 << 62
            or type(expires_at) is not int
            or not 1 <= expires_at < 1 << 62
            or not isinstance(allowed, dict)
            or not 1 <= len(allowed) <= 64
            or any(
                not isinstance(d, str)
                or not re.fullmatch(r"[0-9a-f]{64}", d)
                or type(n) is not int
                or not floor <= n < 1 << 62
                for d, n in allowed.items()
            )
            or len(set(allowed.values())) != len(allowed)
        ):
            raise ConfigurationError("Invalid deployment authorization policy")
        with self._state.transaction(write=True) as db:
            previous, minimum, _, highwater, _ = db.execute(
                "SELECT generation,floor,expires,highwater,allowed FROM deployment WHERE id=1"
            ).fetchone()
            now = self._now(highwater)
            if generation <= previous or floor < minimum or not now < expires_at <= now + 86400:
                raise AuthenticationError(
                    "Deployment policy is expired or would roll back authority"
                )
            db.execute(
                "UPDATE deployment SET generation=?,floor=?,expires=?,highwater=?,allowed=? "
                "WHERE id=1",
                (
                    generation,
                    floor,
                    expires_at,
                    now,
                    json.dumps(allowed, sort_keys=True, separators=(",", ":")),
                ),
            )

    def verify_authorized(self, directory, manifest, signature):
        verify_manifest(directory, manifest, signature, self._public, self._pin, self._key_id)
        digest = hashlib.sha256(manifest).hexdigest()
        with self._state.transaction(write=True) as db:
            generation, floor, expires, highwater, encoded = db.execute(
                "SELECT generation,floor,expires,highwater,allowed FROM deployment WHERE id=1"
            ).fetchone()
            now = self._now(highwater)
            allowed = self._state.canonical_policy(encoded)
            sequence = allowed.get(digest)
            if not generation or now >= expires or type(sequence) is not int or sequence < floor:
                raise AuthenticationError(
                    "Signed release is not currently authorized for deployment"
                )
            db.execute("UPDATE deployment SET floor=?,highwater=? WHERE id=1", (sequence, now))
        # Permission only: installation and artifact swap prevention remain the deployer's job.
