"""Bounded asynchronous TLS memory-BIO adapter over byte streams."""

import asyncio
import logging
import math
import time
from dataclasses import dataclass
from enum import StrEnum
from time import monotonic
from typing import Protocol

from OpenSSL import SSL

from .errors import (
    AuthenticationError,
    ConfigurationError,
    ResourceLimitError,
    StateError,
    TransportError,
)
from .identity import PeerIdentity
from .provider import CryptographicProvider, Role

logger = logging.getLogger("quantumx")
READ_CHUNK = 16384
READY = {Role.CLIENT: b"QX3 client ready\n", Role.SERVER: b"QX3 server ready\n"}


@dataclass(frozen=True)
class Limits:
    handshake_timeout: float = 10.0
    frame_timeout: float = 30.0
    write_timeout: float = 10.0
    handler_timeout: float = 30.0
    close_timeout: float = 2.0
    max_lifetime: float = 3600.0
    max_payload: int = 65536
    max_handshake_bytes: int = 262144
    max_session_bytes: int = 1 << 30
    max_messages: int = 1 << 20
    max_connections: int = 32
    authentication_timeout: float = 5.0
    idle_timeout: float = 60.0
    max_pending_operations: int = 16
    max_handshakes: int = 8

    def __post_init__(self):
        for name in (
            "handshake_timeout",
            "frame_timeout",
            "write_timeout",
            "handler_timeout",
            "close_timeout",
            "max_lifetime",
            "authentication_timeout",
            "idle_timeout",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not (math.isfinite(value) and 0 < value <= 3600)
            ):
                raise ConfigurationError("Invalid deadline")
        for name, ceiling in (
            ("max_payload", 65536),
            ("max_handshake_bytes", 1 << 20),
            ("max_session_bytes", 1 << 30),
            ("max_messages", 1 << 20),
            ("max_connections", 1024),
            ("max_pending_operations", 64),
            ("max_handshakes", 1024),
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ConfigurationError("Invalid resource limit")


class State(StrEnum):
    NEW = "new"
    HANDSHAKING = "handshaking"
    VERIFYING = "verifying"
    CONFIRMING = "confirming"
    ESTABLISHED = "established"
    CLOSING = "closing"
    FAILED = "failed"
    CLOSED = "closed"


class SecureTransport(Protocol):
    """Engine boundary. Implementations must authenticate before exposing any plaintext."""

    limits: Limits

    @property
    def state(self) -> State: ...
    @property
    def peer(self) -> PeerIdentity | None: ...
    async def read_exactly(self, count: int) -> bytes: ...
    async def write(self, data: bytes) -> None: ...
    def abort(self) -> None: ...
    async def close(self) -> None: ...


class TLSStream:
    """One event-loop-owned TLS connection. Never share it across threads/event loops."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        provider: CryptographicProvider,
        limits: Limits,
    ):
        self._reader, self._writer = reader, writer
        self._provider = provider
        self.limits = limits
        self._tls: SSL.Connection | None = provider.new_connection()
        self._state = State.NEW
        self._peer: PeerIdentity | None = None
        self._read_lock, self._write_lock = asyncio.Lock(), asyncio.Lock()
        self._start = monotonic()
        self._handshake_bytes = 0
        self._received = self._sent = 0
        self._wire_received = 0
        self._binding = None
        self._security = None
        self._unsubscribe = None
        self._unsubscribe_credentials = None
        self._idle_handle = None
        writer.transport.set_write_buffer_limits(high=32768, low=8192)
        self._expiry_handle = asyncio.get_running_loop().call_later(limits.max_lifetime, self.abort)

    @property
    def state(self) -> State:
        return self._state

    @property
    def peer(self) -> PeerIdentity | None:
        return self._peer

    @property
    def security(self):
        self._live()
        return self._security

    def channel_binding(self) -> bytes:
        """RFC 9266 tls-exporter, public channel-binding data; never an encryption key."""
        self._live()
        if self._binding is None:
            raise StateError("Channel binding is unavailable")
        return self._binding

    def _activity(self):
        if self._idle_handle:
            self._idle_handle.cancel()
        self._idle_handle = asyncio.get_running_loop().call_later(
            self.limits.idle_timeout, self.abort
        )

    def _transition(self, expected: State, target: State):
        if self._state is not expected:
            self.abort()
            raise StateError("Invalid connection lifecycle transition")
        self._state = target

    def _live(self):
        try:
            if self._state is not State.ESTABLISHED or self._tls is None:
                raise StateError("An authenticated established connection is required")
            if monotonic() - self._start >= self.limits.max_lifetime:
                raise ResourceLimitError("Connection lifetime exhausted")
            self._provider.check_active()
            self._provider.revocations.check(self._peer.spki_sha256)
            if time.time() >= self._peer.expires_at:
                raise AuthenticationError("Peer certificate expired")
        except BaseException:
            self.abort()
            raise

    def _flush(self):
        # No await between a libssl operation, draining its BIO and writer.write:
        # TLS ciphertext order is preserved across concurrent send/receive tasks.
        if self._tls is None:
            raise StateError("TLS connection is closed")
        while True:
            try:
                data = self._tls.bio_read(READ_CHUNK)
            except SSL.WantReadError:
                break
            self._writer.write(data)

    async def _drain(self):
        async with asyncio.timeout(self.limits.write_timeout):
            await self._writer.drain()

    async def _feed(self):
        # Yield even when StreamReader already contains data: crypto/control-record
        # floods must not indefinitely defer deadlines or other connections.
        await asyncio.sleep(0)
        data = await self._reader.read(READ_CHUNK)
        if not data:
            raise TransportError("Unexpected end of TLS stream")
        if self._state is not State.ESTABLISHED:
            self._handshake_bytes += len(data)
            if self._handshake_bytes > self.limits.max_handshake_bytes:
                raise ResourceLimitError("Handshake byte budget exhausted")
        if self._tls is None:
            raise StateError("TLS connection is closed")
        self._tls.bio_write(data)
        self._wire_received += len(data)
        if (
            self._wire_received
            > self.limits.max_session_bytes * 4 + self.limits.max_handshake_bytes
        ):
            raise ResourceLimitError("TLS wire-byte budget exhausted")

    async def establish(self):
        self._transition(State.NEW, State.HANDSHAKING)
        try:
            async with asyncio.timeout(self.limits.handshake_timeout):
                while True:
                    if self._tls is None:
                        raise StateError("TLS connection is closed")
                    try:
                        self._tls.do_handshake()
                        self._flush()
                        await self._drain()
                        break
                    except SSL.WantReadError:
                        self._flush()
                        await self._drain()
                        await self._feed()
                async with asyncio.timeout(self.limits.authentication_timeout):
                    self._transition(State.HANDSHAKING, State.VERIFYING)
                    self._peer = self._provider.verify(self._tls)
                    self._security = self._provider.security(self._tls)
                    # RFC 9266's fixed label, zero-length context, 32-byte output.
                    self._binding = self._tls.export_keying_material(
                        b"EXPORTER-Channel-Binding", 32, b""
                    )
                    self._transition(State.VERIFYING, State.CONFIRMING)
                    # TLS Finished confirms keys. This encrypted application preface
                    # additionally confirms both endpoints accepted local trust/group policy.
                    if self._provider.role is Role.CLIENT:
                        await self._write_plain(READY[Role.CLIENT])
                        actual = await self._read_plain(len(READY[Role.SERVER]))
                        expected = READY[Role.SERVER]
                    else:
                        actual = await self._read_plain(len(READY[Role.CLIENT]))
                        expected = READY[Role.CLIENT]
                        if actual == expected:
                            await self._write_plain(READY[Role.SERVER])
                    if actual != expected:
                        raise TransportError("Invalid authenticated protocol preface")
                self._transition(State.CONFIRMING, State.ESTABLISHED)
                loop = asyncio.get_running_loop()
                self._unsubscribe = self._provider.revocations.subscribe(
                    self._peer.spki_sha256, lambda: loop.call_soon_threadsafe(self.abort)
                )
                self._unsubscribe_credentials = self._provider.subscribe_credentials(
                    lambda: loop.call_soon_threadsafe(self.abort)
                )
                self._live()  # Recheck credentials after readiness, before any handler access.
                self._activity()
                remaining = min(
                    self.limits.max_lifetime - (monotonic() - self._start),
                    self._peer.expires_at - time.time(),
                    self._provider.credential_expiration - time.time(),
                )
                self._expiry_handle.cancel()
                self._expiry_handle = loop.call_later(max(0, remaining), self.abort)
                logger.info(
                    "qx.established",
                    extra={
                        "policy": self._security.policy_revision,
                        "authentication": self._security.authentication,
                        "group": self._security.group,
                        "cipher": self._security.cipher,
                    },
                )
        except SSL.Error:
            self.abort()
            raise AuthenticationError("TLS establishment failed") from None
        except BaseException:
            self.abort()
            raise

    async def _read_plain(self, count: int) -> bytes:
        result = bytearray()
        while len(result) < count:
            if self._tls is None:
                raise StateError("TLS connection is closed")
            try:
                chunk = self._tls.recv(min(READ_CHUNK, count - len(result)))
                if not chunk:
                    raise TransportError("Unexpected empty TLS record")
                result.extend(chunk)
                self._flush()
            except SSL.WantReadError:
                self._flush()
                await self._drain()
                await self._feed()
            except SSL.ZeroReturnError as exc:
                raise TransportError("TLS closed before application termination") from exc
            except SSL.Error:
                raise TransportError("TLS record authentication failed") from None
        return bytes(result)

    async def _write_plain(self, data: bytes):
        offset = 0
        while offset < len(data):
            if self._tls is None:
                raise StateError("TLS connection is closed")
            # TLS 1.3 has no renegotiation. Unexpected WANT_READ/WRITE is fatal.
            sent = self._tls.send(data[offset : offset + READ_CHUNK])
            if sent <= 0:
                raise TransportError("TLS write made no progress")
            offset += sent
            self._flush()
            await self._drain()
            await asyncio.sleep(0)

    async def read_exactly(self, count: int) -> bytes:
        try:
            async with asyncio.timeout(self.limits.frame_timeout), self._read_lock:
                self._live()
                if type(count) is not int or not 0 <= count <= self.limits.max_payload + 20:
                    raise ResourceLimitError("Invalid read size")
                if self._received + count > self.limits.max_session_bytes:
                    raise ResourceLimitError("Receive byte budget exhausted")
                async with asyncio.timeout(
                    min(
                        self.limits.frame_timeout,
                        self.limits.max_lifetime - (monotonic() - self._start),
                    )
                ):
                    result = await self._read_plain(count)
                self._live()
                self._received += count
                self._activity()
                return result
        except BaseException:
            self.abort()
            raise

    async def write(self, data: bytes):
        try:
            async with asyncio.timeout(self.limits.write_timeout), self._write_lock:
                self._live()
                if not isinstance(data, bytes) or len(data) > self.limits.max_payload + 20:
                    raise ResourceLimitError("Invalid write size")
                if self._sent + len(data) > self.limits.max_session_bytes:
                    raise ResourceLimitError("Send byte budget exhausted")
                async with asyncio.timeout(
                    min(
                        self.limits.write_timeout,
                        self.limits.max_lifetime - (monotonic() - self._start),
                    )
                ):
                    await self._write_plain(data)
                self._live()
                self._sent += len(data)
                self._activity()
        except BaseException:
            self.abort()
            raise

    def _detach_subscriptions(self):
        callbacks = (self._unsubscribe, self._unsubscribe_credentials)
        self._unsubscribe = self._unsubscribe_credentials = None
        for callback in callbacks:
            if callback:
                try:
                    callback()
                except Exception:
                    logger.info("qx.subscription_cleanup_failed")

    def abort(self):
        if self._state is not State.CLOSED:
            self._state = State.FAILED
        self._peer = None
        self._tls = None
        self._binding = self._security = None
        self._expiry_handle.cancel()
        if self._idle_handle:
            self._idle_handle.cancel()
        self._detach_subscriptions()
        try:
            self._writer.transport.abort()
        except Exception:
            try:
                self._writer.close()
            except Exception:
                logger.info("qx.socket_cleanup_failed")  # State is already invalidated.
        logger.info("qx.terminated")  # Fixed event code only: no payloads, keys or exception text.

    async def close(self):
        if self._state in (State.CLOSING, State.CLOSED, State.FAILED):
            return
        was_established = self._state is State.ESTABLISHED
        # Reject new application operations before any await in termination.
        self._state = State.CLOSING
        self._peer = None
        self._expiry_handle.cancel()
        if self._idle_handle:
            self._idle_handle.cancel()
        self._detach_subscriptions()
        self._binding = self._security = None
        try:
            if self._tls is not None and was_established:
                self._tls.shutdown()
                self._flush()
                await self._drain()
            self._tls = None
            self._writer.close()
            async with asyncio.timeout(self.limits.close_timeout):
                await self._writer.wait_closed()
            if self._state is State.CLOSING:
                self._state = State.CLOSED
        except BaseException:
            self.abort()
            raise
