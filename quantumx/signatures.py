"""FIPS 204 pure ML-DSA-65 signatures with bounded, explicit application contexts.

This is not a second TLS handshake or a composite signature construction.
"""

import hashlib
import re
from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from .errors import AuthenticationError, ConfigurationError


@dataclass(frozen=True)
class SignatureContext:
    identity: str
    audience: str
    purpose: str

    def encode(self) -> bytes:
        fields = (self.identity, self.audience, self.purpose)
        if any(
            not isinstance(v, str) or not re.fullmatch(r"[a-zA-Z0-9._:/-]{1,64}", v) for v in fields
        ):
            raise ConfigurationError("Invalid signature context")
        return b"quantumX/signature/v1\x00" + b"".join(
            bytes([len(v)]) + v.encode("ascii") for v in fields
        )


class SigningHandle(Protocol):
    @property
    def algorithm(self) -> str: ...
    def sign(self, data: bytes, context: SignatureContext) -> bytes: ...


class SignatureProvider(Protocol):
    algorithm: str

    def verify(
        self,
        public_key: bytes,
        trusted_pin: str,
        signature: bytes,
        message: bytes,
        context: SignatureContext,
        *,
        algorithm: str,
    ) -> None: ...


class MLDSA65:
    algorithm = "ML-DSA-65"
    signature_size = 3309
    public_key_size = 1952
    max_message = 1 << 20

    @staticmethod
    def public_pin(key) -> str:
        return hashlib.sha256(
            key.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        ).hexdigest()

    def verify(
        self,
        public_key: bytes,
        trusted_pin: str,
        signature: bytes,
        message: bytes,
        context: SignatureContext,
        *,
        algorithm: str,
    ):
        if algorithm != self.algorithm:
            raise AuthenticationError("Signature algorithm does not match configured provider")
        if (
            not isinstance(public_key, bytes)
            or len(public_key) != self.public_key_size
            or not isinstance(signature, bytes)
            or len(signature) != self.signature_size
            or not isinstance(message, bytes)
            or len(message) > self.max_message
        ):
            raise AuthenticationError("Invalid signature input")
        try:
            key = mldsa.MLDSA65PublicKey.from_public_bytes(public_key)
            if self.public_pin(key) != trusted_pin:
                raise AuthenticationError("Signing identity is not independently trusted")
            key.verify(signature, message, context.encode())
        except (InvalidSignature, ValueError, TypeError):
            raise AuthenticationError("Signature verification failed") from None


def signature_provider(algorithm: str) -> SignatureProvider:
    if algorithm != MLDSA65.algorithm:
        raise ConfigurationError("Requested signature provider is unavailable")
    return MLDSA65()
