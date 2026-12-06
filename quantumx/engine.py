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
from .policy import NegotiatedSecurity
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
        self._close_task: asyncio.Task[None] | None = None
        self._closing = False
        self._pending = 0
        self._partial_frame = False

    @asynccontextmanager
    async def _operation(self, lock, deadline):
        if self._pending >= self._transport.limits.max_pending_operations:
            raise BackpressureError("Pending operation capacity exhausted")
        self._pending += 1
        try:
            async with asyncio.timeout(deadline), lock:
                yield
        except BaseException as error:
            self._operation_failed(error)
            raise
        finally:
            self._pending -= 1

    @property
    def security(self) -> NegotiatedSecurity:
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
        return None if self._closing else self._transport.peer

    @property
    def state(self) -> State:
        if self._closing and self._transport.state is State.ESTABLISHED:
            return State.CLOSING
        return self._transport.state

    def _check(self, *, allow_closing=False):
        if (
            (self._closing and not allow_closing)
            or self._transport.state is not State.ESTABLISHED
            or self._transport.peer is None
        ):
            raise StateError("Session is not authenticated and established")

    async def _write_frame(self, kind: Kind, payload: bytes):
        self._check(allow_closing=kind is Kind.CLOSE)
        if self._send_sequence >= self._transport.limits.max_messages:
            raise ResourceLimitError("Message budget exhausted")
        frame = encode_frame(kind, self._send_sequence, payload, self._transport.limits.max_payload)
        await self._transport.write(frame)
        self._check(allow_closing=True)
        self._send_sequence += 1

    async def _send(self, kind: Kind, payload: bytes):
        async with self._operation(self._send_lock, self._transport.limits.write_timeout):
            await self._write_frame(kind, payload)

    async def send(self, payload: bytes) -> None:
        self._check()  # Reject after close initiation, before writer-lock wait.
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
            self._partial_frame = header.kind is Kind.DATA
            payload = await self._transport.read_exactly(header.length)
        self._check()
        self._partial_frame = False
        # No await between the replay check, authorization/state recheck and commit.
        self._recv_sequence += 1
        if header.kind is Kind.CLOSE:
            await self._join_close(send_marker=False)
            return None
        return payload

    async def receive(self) -> bytes | None:
        async with self._operation(
            self._recv_lock,
            self._transport.limits.frame_timeout + self._transport.limits.handler_timeout,
        ):
            try:
                return await self._receive()
            except BaseException as error:
                self._operation_failed(error)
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
                async with asyncio.timeout(self._transport.limits.handler_timeout):
                    try:
                        peer = self.peer
                        if peer is None:
                            raise StateError("Authenticated peer is unavailable")
                        await handler(peer, payload)
                    except (TimeoutError, asyncio.CancelledError):
                        raise
                    except Exception as error:
                        raise sanitized_application_failure(error) from None
                self._check()
                return True
            except BaseException as error:
                self._operation_failed(error)
                raise

    async def run(self, handler: Handler) -> None:
        while await self.dispatch_once(handler):
            pass

    def _operation_failed(self, error):
        if (
            (
                isinstance(error, StateError)
                or isinstance(error, asyncio.CancelledError)
                and getattr(error, "_qx_close_waiter", False) is True
                and self._close_task is not None
            )
            and self._closing
            and self.state in (State.ESTABLISHED, State.CLOSING, State.CLOSED)
        ):
            return  # Expected rejection of operations invalidated by graceful close.
        self._transport.abort()

    def abort(self) -> None:
        self._closing = True
        self._transport.abort()

    async def close(self) -> None:
        await self._join_close(send_marker=True)

    async def _join_close(self, *, send_marker):
        if self._close_task is None:
            self._closing = True  # Atomic initiation before any await; reject new writes.
            deadline = asyncio.get_running_loop().time() + self._transport.limits.close_timeout
            coroutine = self._close(send_marker, deadline)
            try:
                self._close_task = asyncio.create_task(coroutine)
            except BaseException:
                coroutine.close()
                self.abort()
                raise
            self._close_task.add_done_callback(self._close_done)
        # Propagate cancellation without letting enclosing receive/dispatch wrappers
        # mistake a cancelled close joiner for cancelled data I/O and abort cleanup.
        try:
            await asyncio.shield(self._close_task)
        except asyncio.CancelledError as error:
            # Preserve the exact standard cancellation type so outer asyncio
            # deadline contexts can still translate their own expiry correctly.
            error.__dict__["_qx_close_waiter"] = True
            raise

    def _close_done(self, task):
        if task.cancelled():
            self.abort()
        else:
            task.exception()

    async def _close(self, send_marker, deadline):
        if self.state in (State.FAILED, State.CLOSED):
            return
        try:
            async with asyncio.timeout_at(deadline):
                self._check_frame_completion()
                if send_marker:
                    # One internal owner, bounded by the close deadline. It must
                    # not compete for ordinary application admission slots.
                    async with self._send_lock:
                        if self._transport.state in (State.FAILED, State.CLOSED):
                            return
                        await self._write_frame(Kind.CLOSE, b"")
                trailer = (
                    encode_frame(
                        Kind.CLOSE, self._recv_sequence, b"", self._transport.limits.max_payload
                    )
                    if send_marker
                    else b""
                )
                self._check_frame_completion()
                await self._transport.close(expected_trailer=trailer)
        except BaseException:
            self.abort()
            raise

    def _check_frame_completion(self):
        if self._partial_frame:
            raise ProtocolError("Cannot gracefully close an incomplete application frame")
