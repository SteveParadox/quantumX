"""Developer-facing connection lifecycle over the existing authenticated TLS core."""

import asyncio
import math
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path

from .admission import AdmissionPolicy
from .engine import Session
from .errors import ConfigurationError, StateError
from .identity import KeyStore, PinnedPeer
from .network import ConnectionHandler, RetryPolicy, Server, connect_with_retry
from .policy import CryptoPolicy
from .provider import Role, TLSProvider
from .revocation import PersistentRevocations, RevocationAuthority
from .transport import Limits, State
from .workers import Workload, run_blocking

CORE_API_VERSION = 1


def _path(value: Path | str) -> Path:
    if not isinstance(value, (str, Path)) or not str(value) or "\x00" in str(value):
        raise ConfigurationError("A credential or authority filesystem path is required")
    return Path(value)


def _endpoint(host: str, port: int, *, listener: bool) -> None:
    if (
        not isinstance(host, str)
        or not 1 <= len(host) <= 253
        or any(character.isspace() or ord(character) < 32 for character in host)
        or type(port) is not int
        or not (0 if listener else 1) <= port <= 65535
    ):
        raise ConfigurationError("Invalid SDK endpoint")


@dataclass(frozen=True)
class RevocationFiles:
    """Open an EXISTING durable authority off-loop; never initialize missing history."""

    database: Path | str
    checkpoint: Path | str
    capacity: int = field(default=1024, kw_only=True)

    def __post_init__(self) -> None:
        object.__setattr__(self, "database", _path(self.database))
        object.__setattr__(self, "checkpoint", _path(self.checkpoint))
        if type(self.capacity) is not int or not 1 <= self.capacity <= 65536:
            raise ConfigurationError("Invalid revocation capacity")

    async def open(self, *, budget: float = 5) -> PersistentRevocations:
        from .checkpoint import FileCheckpoint

        return await run_blocking(
            lambda: PersistentRevocations(
                self.database, FileCheckpoint(Path(self.checkpoint)), capacity=self.capacity
            ),
            budget=budget,
            workload=Workload.AUTHORITY,
        )


@dataclass(frozen=True)
class TLSConfig:
    """Independently provisioned trust; strict PQ authentication is the default.

    credentials contains a PEMKeyStore or managed KeyStore handle, never an incoming
    peer's metadata. repr excludes credential/authority objects and their secrets.
    """

    credentials: KeyStore = field(repr=False)
    trust_roots: Path | str
    peer: PinnedPeer
    revocations: RevocationAuthority | RevocationFiles = field(repr=False)
    policy: CryptoPolicy = field(default_factory=CryptoPolicy)
    crl_bundle: Path | str | None = None

    def __post_init__(self) -> None:
        if not callable(getattr(self.credentials, "configure", None)):
            raise ConfigurationError("An explicit credential provider is required")
        if not isinstance(self.peer, PinnedPeer) or not isinstance(self.policy, CryptoPolicy):
            raise ConfigurationError(
                "Validated peer identity and cryptographic policy are required"
            )
        if not isinstance(self.revocations, RevocationFiles) and (
            not isinstance(self.revocations, RevocationAuthority)
            or self.revocations.durable is not True
        ):
            raise ConfigurationError("A durable peer revocation authority is required")
        object.__setattr__(self, "trust_roots", _path(self.trust_roots))
        if self.crl_bundle is not None:
            object.__setattr__(self, "crl_bundle", _path(self.crl_bundle))

    async def create_provider(self, role: Role, *, budget: float = 5) -> TLSProvider:
        """Build the maintained provider off-loop; the caller owns an overall deadline."""
        if type(budget) not in (int, float) or not math.isfinite(budget) or not 0 < budget <= 3600:
            raise ConfigurationError("Invalid SDK provider deadline")
        if not isinstance(role, Role):
            raise ConfigurationError("An explicit TLS role is required")
        async with asyncio.timeout(budget):
            authority = self.revocations
            if isinstance(authority, RevocationFiles):
                authority = await authority.open(budget=budget)
            return await TLSProvider.create_async(
                budget=budget,
                role=role,
                keys=self.credentials,
                trust_roots=self.trust_roots,
                peer=self.peer,
                revocations=authority,
                policy=self.policy,
                crl_bundle=self.crl_bundle,
            )


@dataclass(frozen=True)
class ClientConfig:
    host: str
    port: int
    tls: TLSConfig = field(repr=False)
    limits: Limits = field(default_factory=Limits)
    retry: RetryPolicy = field(default_factory=RetryPolicy)

    def __post_init__(self) -> None:
        _endpoint(self.host, self.port, listener=False)
        if (
            not isinstance(self.tls, TLSConfig)
            or not isinstance(self.limits, Limits)
            or not isinstance(self.retry, RetryPolicy)
        ):
            raise ConfigurationError("Validated SDK client configuration is required")


@dataclass(frozen=True)
class ServerConfig:
    tls: TLSConfig = field(repr=False)
    host: str = "127.0.0.1"
    port: int = 0
    limits: Limits = field(default_factory=Limits)
    admission: AdmissionPolicy = field(default_factory=AdmissionPolicy)
    shutdown_timeout: float | None = None

    def __post_init__(self) -> None:
        _endpoint(self.host, self.port, listener=True)
        if (
            not isinstance(self.tls, TLSConfig)
            or not isinstance(self.limits, Limits)
            or not isinstance(self.admission, AdmissionPolicy)
        ):
            raise ConfigurationError("Validated SDK server configuration is required")
        value = self.shutdown_timeout
        if value is not None and (
            type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 3600
        ):
            raise ConfigurationError("Invalid SDK shutdown deadline")


class Client:
    """Event-loop-owned factory. Cache identity configuration, never a TLS session.

    session() owns cleanup. connect() transfers explicit close/abort responsibility
    to its caller. Each connection uses fresh provider-owned TLS key establishment.
    """

    def __init__(self, config: ClientConfig) -> None:
        if not isinstance(config, ClientConfig):
            raise ConfigurationError("A validated ClientConfig is required")
        self._config = config
        self._provider: TLSProvider | None = None
        self._provider_lock = asyncio.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._refresh_required = False

    @property
    def config(self) -> ClientConfig:
        return self._config

    def _bind_loop(self) -> None:
        loop = asyncio.get_running_loop()
        if self._loop is not None and self._loop is not loop:
            raise StateError("SDK clients cannot be shared across event loops")
        self._loop = loop

    async def refresh(self, *, tls: TLSConfig | None = None) -> None:
        """Publish freshly loaded credentials for future connections, never weaker fallback.

        Existing/in-flight sessions retain their captured provider. Revoke old keys
        through the authority when they must be invalidated. Failure blocks future
        connects until an explicit refresh succeeds; it never reuses the old cache.
        """
        self._bind_loop()
        if tls is not None and not isinstance(tls, TLSConfig):
            raise ConfigurationError("A validated TLSConfig is required")
        async with asyncio.timeout(self._config.limits.handshake_timeout):
            async with self._provider_lock:
                candidate = tls if tls is not None else self._config.tls
                self._refresh_required = True
                self._provider = None
                provider = await candidate.create_provider(
                    Role.CLIENT, budget=self._config.limits.authentication_timeout
                )
                self._config = replace(self._config, tls=candidate)
                self._provider = provider
                self._refresh_required = False

    async def connect(self) -> Session:
        self._bind_loop()
        config = self._config
        # Includes provider construction, lock wait, DNS, TCP, retries and TLS.
        async with asyncio.timeout(config.limits.handshake_timeout):
            async with self._provider_lock:
                if self._refresh_required:
                    raise StateError("Credential refresh must succeed before new connections")
                if self._provider is None:
                    self._provider = await config.tls.create_provider(
                        Role.CLIENT, budget=config.limits.authentication_timeout
                    )
                provider = self._provider
            return await connect_with_retry(
                config.host, config.port, provider, config.limits, config.retry
            )

    @asynccontextmanager
    async def session(self) -> AsyncIterator[Session]:
        connection = await self.connect()
        try:
            yield connection
        except BaseException:
            connection.abort()
            raise
        else:
            try:
                if connection.state is State.FAILED:
                    raise StateError("The SDK session failed before context completion")
                await connection.close()
                if connection.state is not State.CLOSED:
                    raise StateError("The SDK session did not close successfully")
            finally:
                if connection.state is not State.CLOSED:
                    connection.abort()


@asynccontextmanager
async def serve(config: ServerConfig, handler: ConnectionHandler) -> AsyncIterator[Server]:
    """Own listener startup and bounded administrative shutdown within a scope.

    Handlers should finish application work/graceful Session.close before returning.
    Context exit is administrative forced cleanup, not business-operation completion.
    """
    if not isinstance(config, ServerConfig) or not callable(handler):
        raise ConfigurationError("A validated ServerConfig and async handler are required")
    server = None
    try:
        async with asyncio.timeout(config.limits.handshake_timeout):
            provider = await config.tls.create_provider(
                Role.SERVER, budget=config.limits.authentication_timeout
            )
            server = Server(
                provider,
                handler,
                config.limits,
                config.admission,
                shutdown_timeout=config.shutdown_timeout,
            )
            await server.start(config.host, config.port)
        yield server
    finally:
        if server is not None:
            await server.close()
