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


@dataclass(eq=False)
class _Connection:
    writer: asyncio.StreamWriter
    source: str
    task: asyncio.Task | None = None
    stream: TLSStream | None = None
    session: Session | None = None
    handshaking: bool = True
    principal: str | None = None
    released: bool = False
    network_released: bool = False


@dataclass(frozen=True)
class ShutdownResult:
    """Snapshot at the shared shutdown deadline; live accounting stays in health."""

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
        shutdown_timeout: float = 2.0,
    ):
        import math

        if provider.role is not Role.SERVER:
            raise ConfigurationError("A server provider is required")
        if (
            type(shutdown_timeout) not in (int, float)
            or not math.isfinite(shutdown_timeout)
            or not 0 < shutdown_timeout <= 3600
        ):
            raise ConfigurationError("Invalid shutdown deadline")
        self._provider, self._handler, self.limits = provider, handler, limits
        self._shutdown_timeout = shutdown_timeout
        self._server: asyncio.Server | None = None
        self._connections: set[_Connection] = set()
        self._closing = False
        self._starting = False
        self._startup_done = asyncio.Event()
        self._startup_done.set()
        self._shutdown_task: asyncio.Task | None = None
        self._admission = Admission(admission)
        self._handshaking = 0
        self._identities: dict[str, int] = {}
        self._accepted = self._rejected = 0

    @property
    def health(self):
        return {
            "active": len(self._connections),
            "handshaking": self._handshaking,
            "accepted": self._accepted,
            "rejected": self._rejected,
            "source_records": self._admission.source_records,
        }

    @property
    def active_connections(self) -> int:
        return len(self._connections)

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

    @staticmethod
    def _abort_socket(record):
        try:
            record.writer.transport.abort()
        except Exception:
            try:
                record.writer.close()
            except Exception:
                # No peer-controlled details and no logging failure may
                # interrupt cleanup of other connections.
                try:
                    logger.error("qx.socket_cleanup_failed")
                except Exception:
                    pass

    @classmethod
    def _abort_connection(cls, record):
        if record.network_released:
            return
        record.network_released = True
        try:
            if record.stream is not None and record.stream.state not in (
                State.FAILED,
                State.CLOSED,
            ):
                if record.session is not None:
                    record.session.abort()
                else:
                    record.stream.abort()
        except Exception:
            pass  # Still attempt the independently owned socket cleanup.
        finally:
            if not record.writer.is_closing():
                cls._abort_socket(record)

    def _release(self, record):
        if record.released:
            return
        record.released = True
        self._connections.remove(record)
        if record.handshaking:
            self._handshaking -= 1
        self._admission.leave(record.source)
        if record.principal is not None:
            count = self._identities[record.principal] - 1
            if count:
                self._identities[record.principal] = count
            else:
                del self._identities[record.principal]
        self._abort_connection(record)

    def _completed(self, record, task):
        try:
            self._release(record)
        finally:
            if not task.cancelled():
                task.exception()

    def _admit(self, reader, writer):
        if (
            self._closing
            or len(self._connections) >= self.limits.max_connections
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

        # Own reservations and the socket before scheduling, even with eager tasks.
        record = _Connection(writer, source)
        self._connections.add(record)
        self._handshaking += 1
        operation = self._serve(reader, record)
        try:
            task = asyncio.create_task(operation)
        except BaseException:
            operation.close()
            self._release(record)
            self._rejected += 1
            raise
        record.task = task
        self._accepted += 1
        task.add_done_callback(lambda done: self._completed(record, done))

    async def _serve(self, reader, record):
        # Eager task factories may enter here before create_task returns.
        record.task = asyncio.current_task()
        try:
            if self._closing:
                return
            stream = TLSStream(reader, record.writer, self._provider, self.limits)
            record.stream = stream
            await stream.establish()
            if self._closing:
                return
            self._handshaking -= 1
            record.handshaking = False
            name = stream.peer.name
            if self._identities.get(name, 0) >= self._admission.policy.max_per_identity:
                raise ResourceLimitError("Identity connection quota exhausted")
            self._identities[name] = self._identities.get(name, 0) + 1
            record.principal = name
            session = Session(stream)
            record.session = session
            async with asyncio.timeout(self.limits.max_lifetime):
                await self._handler(session)
            if stream.state is State.ESTABLISHED:
                await session.close()
        except asyncio.CancelledError:
            raise
        except Exception as error:
            logger.info(
                "qx.connection_failed", extra={"failure": classify_failure(error).code.value}
            )
        # The task completion callback releases every resource, even if this
        # coroutine never starts. It retains reservations until the task exits.

    async def close(self) -> ShutdownResult:
        if self._shutdown_task is None:
            self._closing = True
            if self._server is not None:
                self._server.close()
            current = asyncio.current_task()
            initiator = next(
                (record for record in self._connections if record.task is current), None
            )
            deadline = asyncio.get_running_loop().time() + self._shutdown_timeout
            operation = self._shutdown(deadline, initiator)
            try:
                self._shutdown_task = asyncio.create_task(operation)
            except BaseException:
                operation.close()
                for record in tuple(self._connections):
                    self._abort_connection(record)
                    if record.task is not None and record.task is not current:
                        record.task.cancel()
                raise
            self._shutdown_task.add_done_callback(self._observe_shutdown)
        return await asyncio.shield(self._shutdown_task)

    def _observe_shutdown(self, task):
        if task.cancelled():
            for record in tuple(self._connections):
                self._abort_connection(record)
                if record.task is not None and not record.task.done():
                    record.task.cancel()
        else:
            task.exception()

    async def _shutdown(self, deadline, initiator):
        loop = asyncio.get_running_loop()
        forced = 0
        listener_closed = False
        records = tuple(self._connections)
        try:
            # Abort network access first, then cancel tasks. A handler may ignore
            # cancellation, but it cannot regain its authenticated transport.
            for record in records:
                if record is initiator:
                    continue
                if record.task is not None and record.task.done():
                    self._completed(record, record.task)
                    continue
                self._abort_connection(record)
                forced += 1
                if record.task is not None:
                    record.task.cancel()

            # Preserve the handler-initiated graceful-close contract without
            # waiting on the handler that is itself waiting for shutdown.
            if initiator is not None and initiator.session is not None:
                try:
                    async with asyncio.timeout_at(deadline):
                        await initiator.session.close()
                except Exception:
                    self._abort_connection(initiator)
                    forced += 1
            elif initiator is not None:
                self._abort_connection(initiator)
                forced += 1

            tasks = {
                record.task
                for record in records
                if record is not initiator and record.task is not None and not record.task.done()
            }
            if tasks:
                await asyncio.wait(tasks, timeout=max(0, deadline - loop.time()))
            for record in records:
                if record.task is not None and record.task.done():
                    self._completed(record, record.task)

            try:
                async with asyncio.timeout_at(deadline):
                    await self._startup_done.wait()
                    if self._server is not None:
                        await self._server.wait_closed()
                listener_closed = True
            except TimeoutError:
                pass
        finally:
            # No indefinite wait for cancellation-resistant application code.
            # Keep unfinished tasks in the registry until their done callbacks.
            for record in tuple(self._connections):
                if record.stream is None or record.stream.state not in (State.FAILED, State.CLOSED):
                    self._abort_connection(record)
        return ShutdownResult(
            forced,
            len(self._connections),
            not self._startup_done.is_set(),
            listener_closed,
        )
