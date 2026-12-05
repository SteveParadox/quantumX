"""Sequential, bounded receive/authorize/dispatch above a secure byte transport."""

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager

from .errors import (
    BackpressureError,
    ConfigurationError,
    ProtocolError,
    ResourceLimitError,
    StateError,
    sanitized_application_failure,
)
from .framing import HEADER, Kind, encode_frame, parse_header
from .identity import PeerIdentity
from .transport import SecureTransport, State

Handler = Callable[[PeerIdentity, bytes], Awaitable[None]]


class Session:
    """Per-connection replay protection. Business deduplication across sessions is separate."""

    def __init__(self, transport: SecureTransport):
        if transport.state is not State.ESTABLISHED or transport.peer is None:
            raise StateError("Cannot create a session before authentication")
        self._transport = transport
        self._send_sequence = self._recv_sequence = 0
        self._send_lock, self._recv_lock = asyncio.Lock(), asyncio.Lock()
        self._pending = 0
        self._close_task = None

    @asynccontextmanager
    async def _operation(self, lock, deadline):
        if self._pending >= self._transport.limits.max_pending_operations:
            raise BackpressureError("Pending operation capacity exhausted")
        self._pending += 1
        try:
            async with asyncio.timeout(deadline), lock:
                yield
        except BaseException:
            self._transport.abort()
            raise
        finally:
            self._pending -= 1

    @property
    def security(self):
        self._check()
        return self._transport.security

    def channel_binding(self) -> bytes:
        self._check()
        binding = getattr(self._transport, "channel_binding", None)
        if binding is None:
            raise ConfigurationError("Secure transport does not implement RFC 9266")
        return binding()

    def request_key_update(self):
        self._check()
        raise ConfigurationError(
            "This binding cannot initiate TLS KeyUpdate; reconnect with fresh TLS"
        )

    @property
    def peer(self) -> PeerIdentity | None:
        return self._transport.peer

    @property
    def state(self) -> State:
        return self._transport.state

    def _check(self):
        if self.state is not State.ESTABLISHED or self.peer is None:
            raise StateError("Session is not authenticated and established")

    async def _send(self, kind: Kind, payload: bytes):
        async with self._operation(self._send_lock, self._transport.limits.write_timeout):
            try:
                self._check()
                if self._send_sequence >= self._transport.limits.max_messages:
                    raise ResourceLimitError("Message budget exhausted")
                frame = encode_frame(
                    kind, self._send_sequence, payload, self._transport.limits.max_payload
                )
                await self._transport.write(frame)
                self._check()
                self._send_sequence += 1
            except BaseException:
                self._transport.abort()
                raise

    async def send(self, payload: bytes):
        await self._send(Kind.DATA, payload)

    async def _receive(self) -> bytes | None:
        self._check()
        limits = self._transport.limits
        # One absolute frame deadline covers header AND body, including slow fragments.
        async with asyncio.timeout(limits.frame_timeout):
            header = parse_header(
                await self._transport.read_exactly(HEADER.size), limits.max_payload
            )
            if self._recv_sequence >= limits.max_messages:
                raise ResourceLimitError("Message budget exhausted")
            if header.sequence != self._recv_sequence:
                raise ProtocolError("Replayed or out-of-order frame")
            payload = await self._transport.read_exactly(header.length)
        self._check()
        # No await between the replay check, authorization/state recheck and commit.
        self._recv_sequence += 1
        if header.kind is Kind.CLOSE:
            await self._transport.close()
            return None
        return payload

    async def receive(self) -> bytes | None:
        async with self._operation(self._recv_lock, self._transport.limits.frame_timeout):
            try:
                return await self._receive()
            except BaseException:
                self._transport.abort()
                raise

    async def dispatch_once(self, handler: Handler) -> bool:
        # Keep the lock through the handler: concurrent dispatch cannot reorder delivery.
        async with self._operation(
            self._recv_lock,
            self._transport.limits.frame_timeout + self._transport.limits.handler_timeout,
        ):
            try:
                payload = await self._receive()
                if payload is None:
                    return False
                self._check()
                try:
                    async with asyncio.timeout(self._transport.limits.handler_timeout):
                        await handler(self.peer, payload)
                except (TimeoutError, asyncio.CancelledError):
                    raise
                except Exception as error:
                    raise sanitized_application_failure(error) from None
                self._check()
                return True
            except BaseException:
                self._transport.abort()
                raise

    async def run(self, handler: Handler):
        while await self.dispatch_once(handler):
            pass

    def abort(self):
        self._transport.abort()

    async def close(self):
        if self._close_task is None:
            self._close_task = asyncio.create_task(self._close())
        try:
            async with asyncio.timeout(self._transport.limits.close_timeout):
                await asyncio.shield(self._close_task)
        except BaseException:
            self._close_task.cancel()
            self.abort()
            await asyncio.gather(self._close_task, return_exceptions=True)
            raise

    async def _close(self):
        if self.state in (State.CLOSING, State.FAILED, State.CLOSED):
            return
        # Serialize CLOSE with outstanding writes. Close/cancellation interrupts readers;
        # a reader rechecks lifecycle before returning plaintext or calling a handler.
        await self._send(Kind.CLOSE, b"")
        await self._transport.close()
