"""TCP endpoint ownership, deadlines, cancellation and bounded server admission."""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from .admission import DEFAULT_ADMISSION, Admission, AdmissionPolicy
from .engine import Session
from .errors import ConfigurationError, ConnectivityError, ResourceLimitError, classify_failure
from .provider import CryptographicProvider, Role
from .transport import Limits, State, TLSStream

logger = logging.getLogger("quantumx")
ConnectionHandler = Callable[[Session], Awaitable[None]]
DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class RetryPolicy:
    attempts: int = 1
    delay: float = 0.05
    deadline: float = 10

    def __post_init__(self):
        import math

        if type(self.attempts) is not int or not 1 <= self.attempts <= 3:
            raise ConfigurationError("Invalid retry count")
        if any(
            type(x) not in (int, float) or not math.isfinite(x) or not 0 < x <= 30
            for x in (self.delay, self.deadline)
        ):
            raise ConfigurationError("Invalid retry deadline")


DEFAULT_RETRY = RetryPolicy()


async def connect_with_retry(
    host, port, provider, limits=DEFAULT_LIMITS, retry: RetryPolicy = DEFAULT_RETRY
):
    async with asyncio.timeout(retry.deadline):
        for attempt in range(retry.attempts):
            try:
                return await connect(host, port, provider, limits)
            except ConnectivityError:
                if attempt + 1 == retry.attempts:
                    raise
                await asyncio.sleep(retry.delay)
    raise ConnectivityError("Connection attempts exhausted")


async def connect(
    host: str, port: int, provider: CryptographicProvider, limits: Limits = DEFAULT_LIMITS
) -> Session:
    if provider.role is not Role.CLIENT:
        raise ConfigurationError("A client provider is required")
    if (
        not isinstance(host, str)
        or not 1 <= len(host) <= 253
        or any(x.isspace() for x in host)
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        raise ConfigurationError("Invalid client endpoint")
    writer = None
    stream = None
    try:
        # One deadline covers DNS resolution, TCP establishment, TLS and confirmation.
        async with asyncio.timeout(limits.handshake_timeout):
            try:
                reader, writer = await asyncio.open_connection(host, port, limit=32768)
            except OSError:
                raise ConnectivityError("TCP connection establishment failed") from None
            stream = TLSStream(reader, writer, provider, limits)
            await stream.establish()
            return Session(stream)
    except BaseException:
        if stream is not None:
            stream.abort()
        elif writer is not None:
            writer.transport.abort()
        raise


class Server:
    def __init__(
        self,
        provider: CryptographicProvider,
        handler: ConnectionHandler,
        limits: Limits = DEFAULT_LIMITS,
        admission: AdmissionPolicy = DEFAULT_ADMISSION,
    ):
        if provider.role is not Role.SERVER:
            raise ConfigurationError("A server provider is required")
        self._provider, self._handler, self.limits = provider, handler, limits
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task] = set()
        self._closing = False
        self._starting = False
        self._admission = Admission(admission)
        self._handshaking = 0
        self._identities: dict[str, int] = {}
        self._accepted = self._rejected = 0

    @property
    def health(self):
        return {
            "active": len(self._tasks),
            "handshaking": self._handshaking,
            "accepted": self._accepted,
            "rejected": self._rejected,
            "source_records": self._admission.source_records,
        }

    @property
    def active_connections(self) -> int:
        return len(self._tasks)

    @property
    def port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise ConfigurationError("Server has not started")
        return self._server.sockets[0].getsockname()[1]

    async def start(self, host: str = "127.0.0.1", port: int = 0):
        if self._server is not None or self._closing or self._starting:
            raise ConfigurationError("Server cannot be restarted")
        self._starting = True
        try:
            listener = await asyncio.start_server(
                self._admit, host, port, limit=32768, backlog=self.limits.max_connections
            )
            if self._closing:
                listener.close()
                await listener.wait_closed()
                raise ConfigurationError("Server closed during startup")
            self._server = listener
        finally:
            self._starting = False
        return self

    def _admit(self, reader, writer):
        # Synchronous admission runs before task creation and includes handshakes.
        if (
            self._closing
            or len(self._tasks) >= self.limits.max_connections
            or self._handshaking >= min(self.limits.max_handshakes, self.limits.max_connections)
        ):
            writer.transport.abort()
            self._rejected += 1
            logger.info("qx.capacity_rejected")
            return
        address = writer.get_extra_info("peername")
        source = str(address[0]) if address else "unknown"
        if not self._admission.enter(source):
            self._rejected += 1
            writer.transport.abort()
            logger.info("qx.admission_rejected")
            return
        self._accepted += 1
        self._handshaking += 1
        task = asyncio.create_task(self._serve(reader, writer, source))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _serve(self, reader, writer, source):
        stream = None
        handshaking = True
        principal = None
        try:
            stream = TLSStream(reader, writer, self._provider, self.limits)
            await stream.establish()
            self._handshaking -= 1
            handshaking = False
            name = stream.peer.name
            if self._identities.get(name, 0) >= self._admission.policy.max_per_identity:
                raise ResourceLimitError("Identity connection quota exhausted")
            self._identities[name] = self._identities.get(name, 0) + 1
            principal = name
            session = Session(stream)
            async with asyncio.timeout(self.limits.max_lifetime):
                await self._handler(session)
            if stream.state is State.ESTABLISHED:
                await session.close()
        except asyncio.CancelledError:
            raise
        except Exception as error:
            # Includes TLS and handler errors. Never print exception text or peer data.
            logger.info(
                "qx.connection_failed", extra={"failure": classify_failure(error).code.value}
            )
        finally:
            if handshaking:
                self._handshaking -= 1
            self._admission.leave(source)
            if principal is not None:
                self._identities[principal] -= 1
                if not self._identities[principal]:
                    del self._identities[principal]
            if stream is not None and stream.state is not State.CLOSED:
                stream.abort()
            else:
                writer.transport.abort()

    async def close(self):
        self._closing = True
        if self._server is not None:
            self._server.close()
        current = asyncio.current_task()
        tasks = tuple(task for task in self._tasks if task is not current)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.difference_update(tasks)
        # asyncio.Server.wait_closed can wait for accepted transports. First
        # cancel/abort them; a handler invoking close must finish its own session
        # before a later external close can await full listener cleanup.
        if self._server is not None and current not in self._tasks:
            await self._server.wait_closed()
