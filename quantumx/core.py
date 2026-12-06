"""Core API v1: explicit supported imports for applications embedding quantumX.

Compatibility policy: docs/SDK.md. Security assurance remains experimental.
Advanced custody, replay, release and telemetry tools live in quantumx.infrastructure.
"""

from .engine import Handler, Session
from .errors import (
    ApplicationError,
    AuthenticationError,
    BackpressureError,
    ConfigurationError,
    ConnectivityError,
    ProtocolError,
    QuantumXError,
    ResourceLimitError,
    StateError,
    TransportError,
)
from .identity import KeyStore, PeerIdentity, PEMKeyStore, PinnedPeer, spki_pin
from .network import ConnectionHandler, RetryPolicy, Server, ShutdownResult
from .policy import AuthenticationMode, CryptoPolicy, NegotiatedSecurity
from .provider import Role
from .sdk import (
    CORE_API_VERSION,
    Client,
    ClientConfig,
    RevocationFiles,
    ServerConfig,
    TLSConfig,
    serve,
)
from .transport import Limits, State

__all__ = [
    "Handler",
    "ConnectionHandler",
    "RetryPolicy",
    "CORE_API_VERSION",
    "Client",
    "ClientConfig",
    "ServerConfig",
    "TLSConfig",
    "RevocationFiles",
    "serve",
    "Session",
    "Server",
    "ShutdownResult",
    "Limits",
    "State",
    "Role",
    "KeyStore",
    "PEMKeyStore",
    "PeerIdentity",
    "PinnedPeer",
    "spki_pin",
    "AuthenticationMode",
    "CryptoPolicy",
    "NegotiatedSecurity",
    "QuantumXError",
    "ConfigurationError",
    "AuthenticationError",
    "ProtocolError",
    "TransportError",
    "ResourceLimitError",
    "BackpressureError",
    "StateError",
    "ConnectivityError",
    "ApplicationError",
]
