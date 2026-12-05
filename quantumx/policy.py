"""Immutable, locally selected cryptographic policies; never selected by peer metadata."""

from dataclasses import dataclass
from enum import StrEnum

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa

from .errors import AuthenticationError, ConfigurationError


class AuthenticationMode(StrEnum):
    CLASSICAL = "classical-compatibility"
    POST_QUANTUM = "pq-mldsa65"
    HYBRID = "hybrid-required"


@dataclass(frozen=True)
class CryptoPolicy:
    authentication: AuthenticationMode = AuthenticationMode.POST_QUANTUM
    version: int = 1
    revision: str = "2026-12-05"
    require_initiated_key_update: bool = False

    def __post_init__(self):
        if (
            self.version != 1
            or type(self.version) is not int
            or self.revision != "2026-12-05"
            or not isinstance(self.authentication, AuthenticationMode)
        ):
            raise ConfigurationError("Unsupported cryptographic policy")
        if self.authentication is AuthenticationMode.HYBRID:
            raise ConfigurationError("No reviewed composite authentication provider is available")
        if type(self.require_initiated_key_update) is not bool or self.require_initiated_key_update:
            raise ConfigurationError("The selected binding cannot initiate TLS KeyUpdate")

    @classmethod
    def classical_compatibility(cls):
        return cls(authentication=AuthenticationMode.CLASSICAL)

    def validate_key(self, key):
        if self.authentication is AuthenticationMode.POST_QUANTUM:
            if not isinstance(key, mldsa.MLDSA65PublicKey):
                raise AuthenticationError("Policy requires ML-DSA-65 peer authentication")
        elif not (
            isinstance(key, ed25519.Ed25519PublicKey)
            or isinstance(key, ec.EllipticCurvePublicKey)
            and key.key_size >= 256
            or isinstance(key, rsa.RSAPublicKey)
            and key.key_size >= 3072
        ):
            raise AuthenticationError("Peer key is outside the classical compatibility profile")


@dataclass(frozen=True)
class NegotiatedSecurity:
    policy_version: int
    policy_revision: str
    authentication: str
    protocol: str
    group: str
    cipher: str
    backend: str


DEFAULT_POLICY = CryptoPolicy()
