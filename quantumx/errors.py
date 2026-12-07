"""Stable error categories; never include peer-controlled data or key material."""

import asyncio
from dataclasses import dataclass
from enum import StrEnum


class QuantumXError(Exception):
    """Base class for connection and configuration failures."""


class ConfigurationError(QuantumXError):
    pass


class AuthenticationError(QuantumXError):
    pass


class ProtocolError(QuantumXError):
    pass


class StateError(QuantumXError):
    pass


class TransportError(QuantumXError):
    pass


class ResourceLimitError(QuantumXError):
    pass


class AuthorityContentionError(ResourceLimitError):
    """Retryable contention before a read-only authority operation commits anything."""


class WorkerAdmissionError(ResourceLimitError):
    """Worker capacity exhausted before an operation was admitted."""


class RevokedIdentityError(AuthenticationError):
    """A positive authoritative revocation decision, not an unavailable authority."""


class BackpressureError(ResourceLimitError):
    """A new local operation was rejected before queueing or changing session state."""


class ConnectivityError(TransportError):
    """Failure before TLS exists; an explicit bounded retry may create a new connection."""


class ApplicationError(QuantumXError):
    pass


class FailureCode(StrEnum):
    AUTHENTICATION = "authentication"
    PROTOCOL = "protocol"
    CAPACITY = "capacity"
    CONNECTIVITY = "connectivity"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    INTERNAL = "internal"


@dataclass(frozen=True)
class Failure:
    code: FailureCode
    fatal: bool
    retry_new_connection: bool = False


def classify_failure(error: BaseException) -> Failure:
    if isinstance(error, BackpressureError):
        return Failure(FailureCode.CAPACITY, False)
    if isinstance(error, ConnectivityError):
        return Failure(FailureCode.CONNECTIVITY, True, True)
    for kind, code in (
        (AuthenticationError, FailureCode.AUTHENTICATION),
        (ProtocolError, FailureCode.PROTOCOL),
        (ResourceLimitError, FailureCode.CAPACITY),
        (TimeoutError, FailureCode.TIMEOUT),
        (asyncio.CancelledError, FailureCode.CANCELLED),
    ):
        if isinstance(error, kind):
            return Failure(code, True)
    return Failure(FailureCode.INTERNAL, True)


def sanitized_application_failure(error: Exception) -> QuantumXError:
    for kind in (AuthenticationError, ProtocolError, ResourceLimitError, ConfigurationError):
        if isinstance(error, kind):
            return kind("Authenticated application processing failed")
    return ApplicationError("Authenticated application handler failed")
