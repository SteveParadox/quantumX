"""TCP endpoint ownership, deadlines, cancellation and bounded server admission."""

import asyncio
import logging
from collections.abc import Awaitable, Callable

from .engine import Session
from .errors import ConfigurationError, QuantumXError
from .provider import CryptographicProvider, Role
from .transport import Limits, State, TLSStream

logger = logging.getLogger("quantumx")
ConnectionHandler = Callable[[Session], Awaitable[None]]
DEFAULT_LIMITS = Limits()


async def connect(
    host: str, port: int, provider: CryptographicProvider, limits: Limits = DEFAULT_LIMITS
) -> Session:
    if provider.role is not Role.CLIENT:
        raise ConfigurationError("A client provider is required")
    writer = None
    stream = None
    try:
        # One deadline covers DNS resolution, TCP establishment, TLS and confirmation.
        async with asyncio.timeout(limits.handshake_timeout):
            reader, writer = await asyncio.open_connection(host, port, limit=32768)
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
    ):
        if provider.role is not Role.SERVER:
            raise ConfigurationError("A server provider is required")
        self._provider, self._handler, self.limits = provider, handler, limits
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task] = set()
        self._closing = False
        self._starting = False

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
        if self._closing or len(self._tasks) >= self.limits.max_connections:
            writer.transport.abort()
            logger.info("qx.capacity_rejected")
            return
        task = asyncio.create_task(self._serve(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _serve(self, reader, writer):
        stream = None
        try:
            stream = TLSStream(reader, writer, self._provider, self.limits)
            await stream.establish()
            session = Session(stream)
            async with asyncio.timeout(self.limits.max_lifetime):
                await self._handler(session)
            if stream.state is State.ESTABLISHED:
                await session.close()
        except asyncio.CancelledError:
            raise
        except (QuantumXError, OSError, TimeoutError):
            logger.info("qx.connection_failed")
        except Exception:
            # Includes TLS and handler errors. Never print exception text or peer data.
            logger.info("qx.connection_failed")
        finally:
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
