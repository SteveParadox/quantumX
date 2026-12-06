"""TCP endpoint ownership, deadlines, cancellation and bounded server admission."""

import asyncio
import logging
import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from .admission import DEFAULT_ADMISSION, Admission, AdmissionPolicy
from .engine import Session
from .errors import ConfigurationError, ConnectivityError, ResourceLimitError
from .provider import CryptographicProvider, Role
from .telemetry import DEFAULT_TELEMETRY, Event, SecurityTelemetry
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
    host: str,
    port: int,
    provider: CryptographicProvider,
    limits: Limits = DEFAULT_LIMITS,
    retry: RetryPolicy = DEFAULT_RETRY,
) -> Session:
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


@dataclass(eq=False)
class AcceptedConnection:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    task: asyncio.Task | None = None
    stream: TLSStream | None = None
    released: bool = False
    source: str | None = None
    handshaking: bool = True
    principal: str | None = None


@dataclass(frozen=True)
class ShutdownResult:
    """Snapshot at the shared deadline; health reports current worker/resource counts."""

    forced_connections: int
    pending_handlers: int
    startup_pending: bool
    listener_closed: bool

    @property
    def complete(self) -> bool:
        return not (self.pending_handlers or self.startup_pending or not self.listener_closed)


class Server:
    def __init__(
        self,
        provider: CryptographicProvider,
        handler: ConnectionHandler,
        limits: Limits = DEFAULT_LIMITS,
        admission: AdmissionPolicy = DEFAULT_ADMISSION,
        *,
        shutdown_timeout: float | None = None,
        telemetry: SecurityTelemetry = DEFAULT_TELEMETRY,
    ):
        if provider.role is not Role.SERVER:
            raise ConfigurationError("A server provider is required")
        self._provider, self._handler, self.limits = provider, handler, limits
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task] = set()
        self._closing = False
        self._starting = False
        self._startup_done = asyncio.Event()
        self._startup_done.set()
        self._admission = Admission(admission)
        self._handshaking = 0
        self._identities: dict[str, int] = {}
        self._accepted = self._rejected = 0
        self._connections: set[AcceptedConnection] = set()
        self._close_task: asyncio.Task[ShutdownResult] | None = None
        self._unresponsive: set[asyncio.Task] = set()
        self._telemetry = telemetry
        budget = limits.close_timeout if shutdown_timeout is None else shutdown_timeout
        if type(budget) not in (int, float) or not math.isfinite(budget) or not 0 < budget <= 3600:
            raise ConfigurationError("Invalid server shutdown deadline")
        self.shutdown_timeout = budget

    @property
    def health(self):
        return {
            "active": len(self._connections),
            "owned_transports": len(self._connections),
            "unresponsive_tasks": len(self._unresponsive),
            "pending_handlers": sum(not task.done() for task in self._tasks),
            "startup_pending": self._starting,
            "counters": self._telemetry.counters,
            "handshaking": self._handshaking,
            "accepted": self._accepted,
            "rejected": self._rejected,
            "source_records": self._admission.source_records,
        }

    @property
    def active_connections(self) -> int:
        return len(self._connections)

    @property
    def shutdown_result(self) -> ShutdownResult | None:
        """Final shared shutdown snapshot, including after a cancelled close waiter."""
        task = self._close_task
        if task is None or not task.done() or task.cancelled() or task.exception() is not None:
            return None
        return task.result()

    @property
    def port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise ConfigurationError("Server has not started")
        return self._server.sockets[0].getsockname()[1]

    async def start(self, host: str = "127.0.0.1", port: int = 0):
        if self._server is not None or self._closing or self._starting:
            raise ConfigurationError("Server cannot be restarted")
        self._starting = True
        self._startup_done.clear()
        listener = None
        try:
            # Publish listener ownership before it can accept connections.
            listener = await asyncio.start_server(
                self._admit,
                host,
                port,
                limit=32768,
                backlog=self.limits.max_connections,
                start_serving=False,
            )
            if self._closing:
                raise ConfigurationError("Server closed during startup")
            self._server = listener
            await listener.start_serving()
            if self._closing:
                raise ConfigurationError("Server closed during startup")
        except BaseException as error:
            if listener is not None:
                listener.close()
                if self._server is listener:
                    self._server = None
            if self._closing and not isinstance(error, asyncio.CancelledError):
                raise ConfigurationError("Server closed during startup") from None
            raise
        finally:
            self._starting = False
            self._startup_done.set()
        return self

    def _abort_writer(self, writer):
        try:
            writer.transport.abort()
        except Exception:
            try:
                writer.close()
            except Exception:
                self._telemetry.record(Event.CONNECTION_FAILED)

    def _release(self, owned):
        if owned.released:
            return
        owned.released = True
        self._connections.discard(owned)
        if owned.handshaking:
            self._handshaking -= 1
            owned.handshaking = False
        if owned.source is not None:
            self._admission.leave(owned.source)
        if owned.principal is not None:
            self._identities[owned.principal] -= 1
            if not self._identities[owned.principal]:
                del self._identities[owned.principal]
        if owned.stream is not None and owned.stream.state is not State.CLOSED:
            owned.stream.abort()
        else:
            self._abort_writer(owned.writer)

    def _done(self, owned, task):
        self._release(owned)  # Also executes when coroutine never began.
        self._tasks.discard(task)
        self._unresponsive.discard(task)
        if not task.cancelled():
            task.exception()  # Retrieve failures even after a shutdown deadline.

    def _admit(self, reader, writer):
        # Register ownership synchronously before task scheduling or TLS initialization.
        if (
            self._closing
            or len(self._connections) >= self.limits.max_connections
            or len(self._tasks) >= self.limits.max_connections
            or self._handshaking >= min(self.limits.max_handshakes, self.limits.max_connections)
        ):
            self._abort_writer(writer)
            self._telemetry.record(Event.REJECTED)
            self._rejected += 1
            return
        address = writer.get_extra_info("peername")
        source = str(address[0]) if address else "unknown"
        if not self._admission.enter(source):
            self._rejected += 1
            self._abort_writer(writer)
            self._telemetry.record(Event.REJECTED)
            return
        self._accepted += 1
        self._handshaking += 1
        owned = AcceptedConnection(reader, writer, source=source)
        self._connections.add(owned)
        self._telemetry.record(Event.ADMITTED)
        coroutine = self._serve(owned)
        try:
            task = asyncio.create_task(coroutine)
        except BaseException as error:
            coroutine.close()
            self._release(owned)
            self._telemetry.record(Event.TASK_FAILED)
            if not isinstance(error, Exception):
                raise
            return
        owned.task = task
        self._tasks.add(task)
        task.add_done_callback(lambda completed: self._done(owned, completed))

    async def _serve(self, owned):
        # Eager factories can enter before create_task returns to admission.
        owned.task = asyncio.current_task()
        self._tasks.add(owned.task)
        established = False
        try:
            if owned.released or self._closing:
                return
            stream = TLSStream(
                owned.reader, owned.writer, self._provider, self.limits, telemetry=self._telemetry
            )
            owned.stream = stream
            await stream.establish()
            if owned.released or self._closing:
                return
            established = True
            self._handshaking -= 1
            owned.handshaking = False
            peer = stream.peer
            if peer is None:
                raise ConfigurationError("Established transport has no authenticated peer")
            name = peer.name
            if self._identities.get(name, 0) >= self._admission.policy.max_per_identity:
                raise ResourceLimitError("Identity connection quota exhausted")
            self._identities[name] = self._identities.get(name, 0) + 1
            owned.principal = name
            if owned.released or self._closing:
                return
            session = Session(stream)
            async with asyncio.timeout(self.limits.max_lifetime):
                await self._handler(session)
            if stream.state is State.ESTABLISHED:
                await session.close()
        except asyncio.CancelledError:
            raise
        except Exception as error:
            self._telemetry.record(
                Event.CONNECTION_FAILED if established else Event.HANDSHAKE_FAILED
            )
            if isinstance(error, ResourceLimitError):
                self._telemetry.record(Event.CAPACITY)
        finally:
            self._release(owned)

    async def close(self) -> ShutdownResult:
        if self._close_task is None:
            self._closing = True
            if self._server is not None:
                self._server.close()
            initiator = asyncio.current_task()
            deadline = asyncio.get_running_loop().time() + self.shutdown_timeout
            forced = len(self._connections)
            if forced:
                self._telemetry.record(Event.FORCED_SHUTDOWN)
            for owned in tuple(self._connections):
                self._release(owned)
            coroutine = self._shutdown(initiator, deadline, forced)
            try:
                self._close_task = asyncio.create_task(coroutine)
            except BaseException:
                coroutine.close()
                for owned in tuple(self._connections):
                    self._release(owned)
                for task in tuple(self._tasks):
                    if task is not initiator:
                        task.cancel()
                raise
            self._close_task.add_done_callback(self._shutdown_done)
        # Cancellation of a waiter never transfers ownership or cancels cleanup.
        return await asyncio.shield(self._close_task)

    def _shutdown_done(self, task):
        if task.cancelled():
            for owned in tuple(self._connections):
                self._release(owned)
            for handler in tuple(self._tasks):
                if not handler.done():
                    handler.cancel()
        else:
            task.exception()

    async def _shutdown(self, initiator, deadline, forced):
        loop = asyncio.get_running_loop()
        # Administrative shutdown is forced: graceful Session.close is an explicit
        # application operation, never inferred from cancellation of a handler.
        if self._connections:
            self._telemetry.record(Event.FORCED_SHUTDOWN)
        # Network resources do not depend on handlers honoring cancellation.
        for owned in tuple(self._connections):
            self._release(owned)
        tasks = tuple(task for task in self._tasks if task is not initiator and not task.done())
        for task in tasks:
            task.cancel()
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=max(0, deadline - loop.time()))
            self._unresponsive.update(pending)
            if pending:
                self._telemetry.record(Event.UNRESPONSIVE)
                self._telemetry.record(Event.FORCED_SHUTDOWN)
        # No gather on stubborn tasks; registry stays bounded and tracks their eventual exit.
        listener_closed = False
        try:
            async with asyncio.timeout_at(deadline):
                await self._startup_done.wait()
                if self._server is not None:
                    await self._server.wait_closed()
            listener_closed = True
        except TimeoutError:
            self._telemetry.record(Event.FORCED_SHUTDOWN)
        self._telemetry.flush()
        return ShutdownResult(
            forced,
            sum(not task.done() for task in self._tasks),
            not self._startup_done.is_set(),
            listener_closed,
        )
