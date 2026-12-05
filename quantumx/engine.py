"""Sequential, bounded receive/authorize/dispatch above a secure byte transport."""

import asyncio
from collections.abc import Awaitable, Callable

from .errors import ProtocolError, ResourceLimitError, StateError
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
        async with self._send_lock:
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
        async with self._recv_lock:
            try:
                return await self._receive()
            except BaseException:
                self._transport.abort()
                raise

    async def dispatch_once(self, handler: Handler) -> bool:
        # Keep the lock through the handler: concurrent dispatch cannot reorder delivery.
        async with self._recv_lock:
            try:
                payload = await self._receive()
                if payload is None:
                    return False
                self._check()
                async with asyncio.timeout(self._transport.limits.handler_timeout):
                    await handler(self.peer, payload)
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
        if self.state in (State.CLOSING, State.FAILED, State.CLOSED):
            return
        # Serialize CLOSE with outstanding writes. Close/cancellation interrupts readers;
        # a reader rechecks lifecycle before returning plaintext or calling a handler.
        await self._send(Kind.CLOSE, b"")
        await self._transport.close()
