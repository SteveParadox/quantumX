"""Developer-first post-quantum security SDK. Security assurance remains experimental."""

__version__ = "0.6.1"

from .checkpoint import Checkpoint, FileCheckpoint
from .engine import Session
from .identity import PeerIdentity, PEMKeyStore, PinnedPeer, spki_pin
from .keystore import EncryptedKeyVault, KeyCustody, KeyHandle, KeyPurpose, KeyState, ManagedKey
from .messages import ApplicationChannel, MessagePolicy
from .network import RetryPolicy, Server, ShutdownResult, connect, connect_with_retry
from .policy import AuthenticationMode, CryptoPolicy, NegotiatedSecurity
from .provider import Role, TLSProvider
from .release import DeploymentGate
from .replay import ReplayStore
from .revocation import PersistentRevocations, RevocationAuthority, Revocations
from .sdk import (
    CORE_API_VERSION,
    Client,
    ClientConfig,
    RevocationFiles,
    ServerConfig,
    TLSConfig,
    serve,
)
from .signatures import MLDSA65, SignatureContext, signature_provider
from .transport import Limits, State

__all__ = [
    "__version__",
    "CORE_API_VERSION",
    "Client",
    "ClientConfig",
    "ServerConfig",
    "TLSConfig",
    "RevocationFiles",
    "serve",
    "Checkpoint",
    "FileCheckpoint",
    "DeploymentGate",
    "PersistentRevocations",
    "RevocationAuthority",
    "AuthenticationMode",
    "CryptoPolicy",
    "NegotiatedSecurity",
    "EncryptedKeyVault",
    "KeyCustody",
    "ManagedKey",
    "KeyHandle",
    "KeyPurpose",
    "KeyState",
    "ApplicationChannel",
    "MessagePolicy",
    "ReplayStore",
    "Revocations",
    "MLDSA65",
    "SignatureContext",
    "signature_provider",
    "RetryPolicy",
    "connect_with_retry",
    "Limits",
    "PEMKeyStore",
    "PeerIdentity",
    "PinnedPeer",
    "Role",
    "Server",
    "ShutdownResult",
    "Session",
    "State",
    "TLSProvider",
    "connect",
    "spki_pin",
]
