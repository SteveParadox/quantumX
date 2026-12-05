"""Out-of-band SPKI authorization in addition to mandatory TLS PKI validation."""

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from OpenSSL import SSL

from .errors import AuthenticationError, ConfigurationError
from .policy import DEFAULT_POLICY, CryptoPolicy

ENCRYPTED_PRIVATE_KEY_HEADER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"


def validate_dns_name(name: str):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (
        not isinstance(name, str)
        or len(name) > 253
        or not re.fullmatch(label + r"(?:\." + label + r")*", name)
    ):
        raise ConfigurationError("Expected a canonical ASCII DNS identity")


def spki_pin(cert: x509.Certificate) -> str:
    """SHA-256 of DER SubjectPublicKeyInfo, provisioned independently of the connection."""
    return hashlib.sha256(
        cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()


@dataclass(frozen=True)
class PeerIdentity:
    name: str
    spki_sha256: str
    authentication: str = "X.509 + SPKI pin (classical signatures)"
    expires_at: float = 0


class AuthenticationProvider(Protocol):
    def verify(
        self,
        certificate: x509.Certificate,
        *,
        server_peer: bool,
        policy: CryptoPolicy = DEFAULT_POLICY,
    ) -> PeerIdentity:
        """Authorize a certificate whose chain and TLS proof of possession were validated."""
        ...


@dataclass(frozen=True)
class PinnedPeer:
    """Exactly one DNS SAN and a bounded set of pre-provisioned SPKI pins. No TOFU."""

    name: str
    pins: frozenset[str]
    revoked_pins: frozenset[str] = frozenset()

    def __post_init__(self):
        object.__setattr__(self, "pins", frozenset(self.pins))
        object.__setattr__(self, "revoked_pins", frozenset(self.revoked_pins))
        validate_dns_name(self.name)
        if not 1 <= len(self.pins) <= 16 or len(self.revoked_pins) > 1024:
            raise ConfigurationError("Invalid pin-set size")
        if any(not re.fullmatch(r"[0-9a-f]{64}", p) for p in self.pins | self.revoked_pins):
            raise ConfigurationError("Invalid SHA-256 SPKI pin")

    def verify(
        self,
        certificate: x509.Certificate,
        *,
        server_peer: bool,
        policy: CryptoPolicy = DEFAULT_POLICY,
    ) -> PeerIdentity:
        try:
            now = datetime.now(UTC)
            pin = spki_pin(certificate)
            if pin not in self.pins or pin in self.revoked_pins:
                raise AuthenticationError("Peer key is not authorized")
            if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
                raise AuthenticationError("Peer certificate is outside its validity period")
            sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            if self.name not in sans.get_values_for_type(x509.DNSName):
                raise AuthenticationError("Peer DNS identity does not match policy")
            if certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise AuthenticationError("A CA certificate cannot be an endpoint")
            ku = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            required = (
                ExtendedKeyUsageOID.SERVER_AUTH if server_peer else ExtendedKeyUsageOID.CLIENT_AUTH
            )
            if not ku.digital_signature or required not in eku:
                raise AuthenticationError("Peer key usage does not permit this role")
            policy.validate_key(certificate.public_key())
        except (x509.ExtensionNotFound, ValueError, TypeError) as exc:
            raise AuthenticationError("Invalid peer certificate") from exc
        return PeerIdentity(
            self.name, pin, policy.authentication.value, certificate.not_valid_after_utc.timestamp()
        )


class KeyStore(Protocol):
    def configure(self, context: SSL.Context) -> None: ...


@dataclass(frozen=True)
class PEMKeyStore:
    """Encrypted PKCS#8 key and certificate chain, read once during provider construction.

    The passphrase comes from the caller's secret manager. No private-key export API.
    File ACL/ownership and secret-manager lifecycle remain operator responsibilities.
    """

    certificate_chain: Path
    private_key: Path
    password: bytes = field(repr=False)

    def configure(self, context: SSL.Context) -> None:
        self._configure(context)

    def _configure(self, context: SSL.Context, *, expected_spki: bytes | None = None) -> None:
        import os
        import stat
        import tempfile

        if not isinstance(self.password, bytes) or len(self.password) < 12:
            raise ConfigurationError("An external key passphrase of at least 12 bytes is required")
        try:
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.private_key, flags)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
                    raise ConfigurationError("Invalid private-key file")
                if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.geteuid()):
                    raise ConfigurationError(
                        "Private-key file must be owned by this user with mode 0600"
                    )
                raw = stream.read(65537)
                if len(raw) > 65536:
                    raise ConfigurationError("Private-key file exceeds its bound")
                if not raw.startswith(ENCRYPTED_PRIVATE_KEY_HEADER):
                    raise ConfigurationError("Encrypted PKCS#8 is required")
                key = serialization.load_pem_private_key(raw, self.password)
                if not isinstance(
                    key,
                    (
                        ed25519.Ed25519PrivateKey,
                        ec.EllipticCurvePrivateKey,
                        rsa.RSAPrivateKey,
                        mldsa.MLDSA65PrivateKey,
                    ),
                ):
                    raise ConfigurationError("Unsupported private-key algorithm")
                if expected_spki is not None:
                    public = key.public_key().public_bytes(
                        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                    )
                    if public != expected_spki:
                        raise ConfigurationError("Private key does not match vault metadata")
                context.use_certificate_chain_file(str(self.certificate_chain))
                if isinstance(key, mldsa.MLDSA65PrivateKey):
                    # Public, supported but deprecated bridge: PKey.from_cryptography_key
                    # cannot load ML-DSA in pyOpenSSL 26.5.1. No private CFFI access.
                    import warnings

                    if os.name != "posix" or not Path("/proc/self/fd").is_dir():
                        raise ConfigurationError("ML-DSA TLS loading requires Linux procfs")
                    with warnings.catch_warnings():
                        warnings.filterwarnings(
                            "ignore",
                            category=DeprecationWarning,
                            message="Context.set_passwd_cb is deprecated.*",
                        )
                        # The provider must consume the same validated encrypted bytes,
                        # not a second read of a mutable credential file.
                        with tempfile.TemporaryFile(mode="w+b") as snapshot:
                            snapshot.write(raw)
                            snapshot.flush()
                            context.set_passwd_cb(lambda *_: self.password)
                            try:
                                context.use_privatekey_file(f"/proc/self/fd/{snapshot.fileno()}")
                            finally:
                                context.set_passwd_cb(lambda *_: b"")
                else:
                    context.use_privatekey(key)
                context.check_privatekey()
        except (OSError, ValueError, TypeError, SSL.Error):
            raise ConfigurationError("Cannot load TLS credentials") from None
