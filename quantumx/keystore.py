"""Bounded encrypted local key custody. File ownership is the administrative boundary."""

try:
    import fcntl
except ImportError:
    fcntl = None
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.x509.oid import NameOID

from .errors import AuthenticationError, ConfigurationError, ResourceLimitError
from .identity import ENCRYPTED_PRIVATE_KEY_HEADER, PEMKeyStore, validate_dns_name
from .revocation import Revocations
from .signatures import MLDSA65, SignatureContext


class KeyPurpose(StrEnum):
    TRANSPORT = "transport-identity"
    APPLICATION = "application-signing"
    RELEASE = "release-signing"


class KeyState(StrEnum):
    INACTIVE = "inactive"
    ACTIVE = "active"
    RETIRED = "retired"
    REVOKED = "revoked"
    DESTROYED = "destroyed"


@dataclass(frozen=True)
class KeyMetadata:
    key_id: str
    algorithm: str
    purpose: str
    state: str
    created_at: int
    expires_at: int
    public_spki: str


class ManagedKey(Protocol):
    """Provider-independent operation handle; no method exposes private key bytes."""

    key_id: str

    @property
    def metadata(self) -> KeyMetadata: ...
    def sign(self, data: bytes, context: SignatureContext) -> bytes: ...
    def create_csr(self, dns_name: str) -> bytes: ...
    def tls_credentials(self, certificate_chain: Path): ...


class KeyCustody(Protocol):
    """Lifecycle contract for local or externally managed key-provider adapters."""

    def generate(self, algorithm: str, purpose: KeyPurpose, *, lifetime=86400) -> ManagedKey: ...
    def metadata(self, key_id: str) -> KeyMetadata: ...
    def check_active(self, key_id: str) -> KeyMetadata: ...
    def activate(self, key_id: str) -> None: ...
    def rotate(self, old_id: str, new_id: str) -> None: ...
    def revoke(self, key_id: str) -> None: ...
    def destroy(self, key_id: str) -> None: ...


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


def private_read(path: Path, limit: int) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_size > limit
        ):
            raise ConfigurationError("Private storage file violates ownership, mode or size policy")
        result = stream.read(limit + 1)
        if len(result) > limit:
            raise ResourceLimitError("Private storage file exceeds its bound")
        return result


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError("Duplicate metadata key")
        result[key] = value
    return result


class EncryptedKeyVault:
    """Local Linux custody adapter, bounded to 256 key records including tombstones.

    secret_resolver(key_id) belongs to an external secret manager. Never serialize it.
    External HSM/KMS/OS adapters implement the same signing/TLS handle contracts.
    No external backend is claimed to be implemented by this file adapter.
    """

    def __init__(
        self, directory: Path, secret_resolver, *, allow_encrypted_backup=False, clock=time.time
    ):
        if os.name != "posix" or fcntl is None:
            raise ConfigurationError("The local vault requires POSIX ownership and locking")
        self._directory = Path(directory)
        self._directory.mkdir(mode=0o700, exist_ok=True)
        info = self._directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ConfigurationError("Vault must be a private owned directory")
        self._resolve, self._clock = secret_resolver, clock
        self._backup = allow_encrypted_backup is True
        self._thread_lock = threading.RLock()
        self._local = threading.local()
        self._invalidations = Revocations(capacity=256)
        self._manifest = self._directory / "metadata.json"
        self._lock_path = self._directory / "vault.lock"
        with self._locked():
            if not self._manifest.exists():
                self._save({})
            self._records()

    @contextmanager
    def _locked(self):
        if not self._thread_lock.acquire(timeout=0.2):
            raise ResourceLimitError("Vault thread lock deadline exhausted")
        try:
            if getattr(self._local, "depth", 0):
                self._local.depth += 1
                try:
                    yield
                finally:
                    self._local.depth -= 1
                return
            fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                ):
                    raise ConfigurationError("Invalid vault lock")
                deadline = time.monotonic() + 0.1
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise ResourceLimitError("Vault file lock deadline exhausted") from None
                        time.sleep(0.005)
                self._local.depth = 1
                try:
                    yield
                finally:
                    self._local.depth = 0
            finally:
                os.close(fd)
        finally:
            self._thread_lock.release()

    def _records(self) -> dict[str, KeyMetadata]:
        try:
            document = json.loads(
                private_read(self._manifest, 1 << 20), object_pairs_hook=strict_object
            )
            if (
                not isinstance(document, dict)
                or set(document) != {"version", "keys"}
                or type(document["version"]) is not int
                or document["version"] != 1
            ):
                raise ConfigurationError("Unsupported vault metadata")
            if not isinstance(document["keys"], dict) or len(document["keys"]) > 256:
                raise ConfigurationError("Invalid vault record collection")
            records = {}
            for key_id, values in document["keys"].items():
                record = KeyMetadata(**values)
                self._validate_id(key_id)
                if (
                    record.key_id != key_id
                    or record.algorithm not in ("ML-DSA-65", "Ed25519")
                    or record.state not in KeyState
                    or record.purpose not in KeyPurpose
                    or type(record.created_at) is not int
                    or type(record.expires_at) is not int
                    or not 0 <= record.created_at < record.expires_at
                    or len(record.public_spki) > 8192
                ):
                    raise ConfigurationError("Invalid key metadata")
                public = serialization.load_der_public_key(bytes.fromhex(record.public_spki))
                expected = (
                    mldsa.MLDSA65PublicKey
                    if record.algorithm == "ML-DSA-65"
                    else ed25519.Ed25519PublicKey
                )
                if (
                    not isinstance(public, expected)
                    or public.public_bytes(
                        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                    ).hex()
                    != record.public_spki
                    or (record.algorithm == "Ed25519" and record.purpose != KeyPurpose.TRANSPORT)
                ):
                    raise ConfigurationError("Inconsistent key metadata")
                records[key_id] = record
            return records
        except (ValueError, TypeError, OSError, RecursionError):
            raise ConfigurationError("Invalid vault metadata") from None

    def _save(self, records):
        document = {"version": 1, "keys": {k: asdict(v) for k, v in sorted(records.items())}}
        data = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
        if len(data) > 1 << 20:
            raise ResourceLimitError("Vault metadata capacity exhausted")
        atomic_private_write(self._manifest, data)

    @staticmethod
    def _validate_id(key_id):
        if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{32}", key_id):
            raise ConfigurationError("Invalid key handle")

    def _password(self, key_id):
        try:
            value = self._resolve(key_id)
        except Exception:
            raise ConfigurationError("Secret manager failed to resolve a passphrase") from None
        if not isinstance(value, bytes) or not 12 <= len(value) <= 1024:
            raise ConfigurationError("Secret manager did not provide a valid passphrase")
        return value

    def _path(self, key_id):
        self._validate_id(key_id)
        return self._directory / (key_id + ".pem")

    def _load(self, record):
        try:
            raw = private_read(self._path(record.key_id), 65536)
            if not raw.startswith(ENCRYPTED_PRIVATE_KEY_HEADER):
                raise ConfigurationError("Only encrypted PKCS#8 is permitted")
            key = serialization.load_pem_private_key(raw, self._password(record.key_id))
            expected = (
                mldsa.MLDSA65PrivateKey
                if record.algorithm == "ML-DSA-65"
                else ed25519.Ed25519PrivateKey
            )
            if not isinstance(key, expected):
                raise ConfigurationError("Private-key algorithm mismatch")
            public = key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            if public.hex() != record.public_spki:
                raise ConfigurationError("Public and private key material do not match")
            return key
        except (ValueError, TypeError, OSError):
            raise ConfigurationError("Cannot activate private key material") from None

    def metadata(self, key_id) -> KeyMetadata:
        self._validate_id(key_id)
        with self._locked():
            try:
                return self._records()[key_id]
            except KeyError:
                raise ConfigurationError("Unknown key handle") from None

    def check_active(self, key_id):
        record = self.metadata(key_id)
        now = self._clock()
        if record.state != KeyState.ACTIVE or not record.created_at <= now < record.expires_at:
            raise AuthenticationError("Key handle is inactive, expired or invalidated")
        return record

    @staticmethod
    def _fingerprint(record):
        import hashlib

        return hashlib.sha256(bytes.fromhex(record.public_spki)).hexdigest()

    def subscribe(self, key_id, callback):
        with self._locked():
            record = self.check_active(key_id)
            return self._invalidations.subscribe(self._fingerprint(record), callback)

    def create_csr(self, key_id, dns_name):
        validate_dns_name(dns_name)
        with self._locked():
            record = self.check_active(key_id)
            if record.purpose != KeyPurpose.TRANSPORT:
                raise AuthenticationError("Only transport identity keys may issue TLS CSRs")
            request = (
                x509.CertificateSigningRequestBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)]))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), False)
                .sign(self._load(record), None)
            )
            return request.public_bytes(serialization.Encoding.PEM)

    def generate(
        self,
        algorithm: str,
        purpose: KeyPurpose,
        *,
        lifetime: int = 86400,
        key_id: str | None = None,
    ):
        if algorithm not in ("ML-DSA-65", "Ed25519") or not isinstance(purpose, KeyPurpose):
            raise ConfigurationError("Unsupported key algorithm or purpose")
        if algorithm == "Ed25519" and purpose is not KeyPurpose.TRANSPORT:
            raise ConfigurationError("Classical compatibility keys are transport-only")
        if type(lifetime) is not int or not 1 <= lifetime <= 31536000:
            raise ConfigurationError("Invalid key lifetime")
        key_id = key_id if key_id is not None else secrets.token_hex(16)
        self._validate_id(key_id)
        key = (
            mldsa.MLDSA65PrivateKey.generate()
            if algorithm == "ML-DSA-65"
            else ed25519.Ed25519PrivateKey.generate()
        )
        raw = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(self._password(key_id)),
        )
        public = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return self.import_encrypted(
            raw, algorithm, purpose, public, lifetime=lifetime, key_id=key_id
        )

    def import_encrypted(
        self,
        encrypted: bytes,
        algorithm: str,
        purpose: KeyPurpose,
        trusted_public: bytes,
        *,
        lifetime: int = 86400,
        key_id=None,
    ):
        key_id = key_id if key_id is not None else secrets.token_hex(16)
        self._validate_id(key_id)
        if (
            algorithm not in ("ML-DSA-65", "Ed25519")
            or not isinstance(purpose, KeyPurpose)
            or type(lifetime) is not int
            or not 1 <= lifetime <= 31536000
            or not isinstance(encrypted, bytes)
            or len(encrypted) > 65536
            or not encrypted.startswith(ENCRYPTED_PRIVATE_KEY_HEADER)
            or not isinstance(trusted_public, bytes)
            or not 1 <= len(trusted_public) <= 4096
        ):
            raise ConfigurationError("Invalid encrypted key import")
        if algorithm == "Ed25519" and purpose is not KeyPurpose.TRANSPORT:
            raise ConfigurationError("Classical compatibility keys are transport-only")
        now = int(self._clock())
        record = KeyMetadata(
            key_id,
            algorithm,
            purpose.value,
            KeyState.INACTIVE.value,
            now,
            now + lifetime,
            trusted_public.hex(),
        )
        with self._locked():
            records = self._records()
            if len(records) >= 256:
                raise ResourceLimitError("Vault capacity exhausted; tombstones were retained")
            if key_id in records or any(
                r.public_spki == record.public_spki for r in records.values()
            ):
                raise ConfigurationError("Existing or invalidated key cannot be re-imported")
            # Validate before making an import visible in the manifest.
            try:
                key = serialization.load_pem_private_key(encrypted, self._password(key_id))
                expected = (
                    mldsa.MLDSA65PrivateKey
                    if algorithm == "ML-DSA-65"
                    else ed25519.Ed25519PrivateKey
                )
                if (
                    not isinstance(key, expected)
                    or key.public_key().public_bytes(
                        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                    )
                    != trusted_public
                ):
                    raise ConfigurationError("Imported key does not match trusted public material")
            except (TypeError, ValueError):
                raise ConfigurationError("Invalid encrypted key import") from None
            records[key_id] = record
            if self._path(key_id).exists() or self._path(key_id).is_symlink():
                raise ConfigurationError("Key identifier already exists on disk")
            # Reserve INACTIVE metadata first: crash leftovers stay registered and bounded.
            self._save(records)
            atomic_private_write(self._path(key_id), encrypted)
        return KeyHandle(self, key_id)

    def activate(self, key_id):
        with self._locked():
            records = self._records()
            record = self.metadata(key_id)
            if (
                record.state != KeyState.INACTIVE
                or not record.created_at <= self._clock() < record.expires_at
            ):
                raise AuthenticationError("Key cannot be activated")
            self._load(record)
            records[key_id] = replace(record, state=KeyState.ACTIVE.value)
            self._save(records)

    def rotate(self, old_id, new_id):
        with self._locked():
            records = self._records()
            old, new = self.metadata(old_id), self.metadata(new_id)
            if (
                old.state != KeyState.ACTIVE
                or new.state != KeyState.INACTIVE
                or old.purpose != new.purpose
                or new.algorithm != old.algorithm
                or not new.created_at <= self._clock() < new.expires_at
            ):
                raise AuthenticationError("Invalid key rotation")
            self._load(new)
            records[old_id] = replace(old, state=KeyState.RETIRED.value)
            records[new_id] = replace(new, state=KeyState.ACTIVE.value)
            self._save(records)
            self._invalidations.revoke(self._fingerprint(old))

    def revoke(self, key_id):
        with self._locked():
            records = self._records()
            old = self.metadata(key_id)
            if old.state != KeyState.DESTROYED:
                records[key_id] = replace(old, state=KeyState.REVOKED.value)
                self._save(records)
                self._invalidations.revoke(self._fingerprint(old))

    def destroy(self, key_id):
        self.revoke(key_id)  # Commit invalidation before removing encrypted material.
        with self._locked():
            records = self._records()
            self._path(key_id).unlink(missing_ok=True)
            records[key_id] = replace(records[key_id], state=KeyState.DESTROYED.value)
            self._save(records)

    def export_private(self, *_args, **_kwargs):
        raise AuthenticationError("Private-key export is prohibited")

    def backup_encrypted(self, key_id, destination: Path):
        if not self._backup:
            raise AuthenticationError("Encrypted backup requires explicit custody policy")
        with self._locked():
            record = self.check_active(key_id)
            self._load(record)  # Never back up corrupted or substituted material.
            atomic_private_write(Path(destination), private_read(self._path(key_id), 65536))

    def sign(self, key_id, data: bytes, context: SignatureContext):
        with self._locked():
            record = self.check_active(key_id)
            if (
                record.algorithm != MLDSA65.algorithm
                or record.purpose == KeyPurpose.TRANSPORT
                or context.purpose != record.purpose
                or not isinstance(data, bytes)
                or len(data) > MLDSA65.max_message
            ):
                raise AuthenticationError("Key usage is not authorized")
            return self._load(record).sign(data, context.encode())


@dataclass(frozen=True)
class KeyHandle:
    _vault: EncryptedKeyVault = field(repr=False)
    key_id: str

    @property
    def algorithm(self):
        return self._vault.metadata(self.key_id).algorithm

    @property
    def metadata(self):
        return self._vault.metadata(self.key_id)

    def sign(self, data: bytes, context: SignatureContext):
        return self._vault.sign(self.key_id, data, context)

    def create_csr(self, dns_name: str):
        return self._vault.create_csr(self.key_id, dns_name)

    def tls_credentials(self, certificate_chain: Path):
        if self.metadata.purpose != KeyPurpose.TRANSPORT:
            raise AuthenticationError("Signing keys cannot be used as TLS identity keys")
        return VaultTLSCredentials(self, Path(certificate_chain))


@dataclass(frozen=True)
class VaultTLSCredentials:
    handle: KeyHandle
    certificate_chain: Path

    def _active_record(self) -> KeyMetadata:
        record = self.handle._vault.check_active(self.handle.key_id)
        if record.purpose != KeyPurpose.TRANSPORT:
            raise AuthenticationError("Signing keys cannot be used as TLS identity keys")
        return record

    def check_active(self):
        self._active_record()

    @property
    def expires_at(self):
        return self._active_record().expires_at

    def subscribe(self, callback):
        vault = self.handle._vault
        with vault._locked():
            self._active_record()
            return vault.subscribe(self.handle.key_id, callback)

    def configure(self, context):
        vault = self.handle._vault
        # Serialize supported lifecycle mutations with credential loading. The
        # private-key bytes actually loaded must match authoritative metadata.
        with vault._locked():
            record = self._active_record()
            password = vault._password(record.key_id)
            if self._active_record() != record:
                raise AuthenticationError("TLS credential state changed during configuration")
            PEMKeyStore(
                self.certificate_chain,
                vault._path(record.key_id),
                password,
            )._configure(context, expected_spki=bytes.fromhex(record.public_spki))
            if self._active_record() != record:
                raise AuthenticationError("TLS credential state changed during configuration")
