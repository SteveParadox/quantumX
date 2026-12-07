"""Bounded asynchronous TLS memory-BIO adapter over byte streams."""

import asyncio
import math
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from time import monotonic
from typing import Protocol

from OpenSSL import SSL

from .errors import (
    AuthenticationError,
    AuthorityContentionError,
    ConfigurationError,
    ResourceLimitError,
    RevokedIdentityError,
    StateError,
    TransportError,
    WorkerAdmissionError,
)
from .identity import PeerIdentity
from .policy import NegotiatedSecurity
from .provider import CryptographicProvider, Role
from .revocation import PersistentRevocations
from .telemetry import DEFAULT_TELEMETRY, Event, SecurityTelemetry
from .workers import Workload, run_blocking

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
    credential_lease: float = 1.0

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
            "credential_lease",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not (math.isfinite(value) and 0 < value <= 3600)
            ):
                raise ConfigurationError("Invalid deadline")
        if self.credential_lease > 5:
            raise ConfigurationError("Credential lease must not exceed five seconds")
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
    @property
    def security(self) -> NegotiatedSecurity: ...
    async def read_exactly(self, count: int) -> bytes: ...
    async def write(self, data: bytes) -> None: ...
    def abort(self) -> None: ...
    async def close(self, *, expected_trailer: bytes = b"") -> None: ...


class TLSStream:
    """One event-loop-owned TLS connection. Never share it across threads/event loops."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        provider: CryptographicProvider,
        limits: Limits,
        *,
        telemetry: SecurityTelemetry = DEFAULT_TELEMETRY,
    ):
        self._reader, self._writer = reader, writer
        self._provider = provider
        self.limits = limits
        self._tls: SSL.Connection | None = None
        self._validated_until = 0.0
        self._authority_handle: asyncio.TimerHandle | None = None
        self._monitor_task: asyncio.Task[None] | None = None
        self._credential_expiration = 0.0
        self._refresh_lock = asyncio.Lock()
        self._state = State.NEW
        self._peer: PeerIdentity | None = None
        self._read_lock, self._write_lock = asyncio.Lock(), asyncio.Lock()
        self._start = monotonic()
        self._handshake_bytes = 0
        self._received = self._sent = 0
        self._telemetry = telemetry
        self._io_end, self._abort_event = asyncio.Event(), asyncio.Event()
        self._close_task: asyncio.Task[None] | None = None
        self._termination_reason: str | None = None
        self._peer_notified = False
        self._wire_received = 0
        self._pending_ciphertext: bytes | None = None
        self._interrupted_plaintext = False
        self._binding: bytes | None = None
        self._security: NegotiatedSecurity | None = None
        self._unsubscribe: Callable | None = None
        self._unsubscribe_credentials: Callable | None = None
        self._idle_handle: asyncio.TimerHandle | None = None
        writer.transport.set_write_buffer_limits(high=32768, low=8192)
        self._expiry_handle = asyncio.get_running_loop().call_later(limits.max_lifetime, self.abort)

    @property
    def state(self) -> State:
        return self._state

    @property
    def peer(self) -> PeerIdentity | None:
        return self._peer

    @property
    def termination_reason(self):
        return self._termination_reason

    @property
    def peer_close_notified(self):
        return self._peer_notified

    def _connection(self, *, closing=False):
        allowed = (
            (State.CLOSING,)
            if closing
            else (
                State.NEW,
                State.HANDSHAKING,
                State.VERIFYING,
                State.CONFIRMING,
                State.ESTABLISHED,
            )
        )
        if self._tls is None or self._state not in allowed:
            raise StateError("TLS operation interrupted by termination")
        return self._tls

    async def _io(self, operation, *, closing=False, completed=None):
        # Race bounded I/O against termination. A consumed network read must be
        # handed to its next owner even if termination/cancellation wins this race.
        event = self._abort_event if closing else self._io_end
        if event.is_set():
            operation.close()
            raise StateError("TLS operation interrupted by termination")
        try:
            pending = asyncio.ensure_future(operation)
        except BaseException:
            operation.close()
            raise
        ended = None
        try:
            waiting = event.wait()
            try:
                ended = asyncio.create_task(waiting)
            except BaseException:
                waiting.close()
                raise
            done, _ = await asyncio.wait((pending, ended), return_when=asyncio.FIRST_COMPLETED)
            if ended in done or event.is_set():
                raise StateError("TLS operation interrupted by termination")
            result = await pending
            self._connection(closing=closing)
        except TimeoutError:
            raise  # Preserve deadline classification (TimeoutError is also an OSError).
        except OSError:
            raise TransportError("TLS network operation failed") from None
        finally:
            tasks = (pending,) if ended is None else (pending, ended)
            for task in tasks:
                if not task.done():
                    task.cancel()
            try:
                await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                if (
                    completed is not None
                    and pending.done()
                    and not pending.cancelled()
                    and pending.exception() is None
                ):
                    completed(pending.result())
        self._connection(closing=closing)
        return result

    def _preserve_ciphertext(self, data):
        if self._state in (State.FAILED, State.CLOSED):
            return
        if self._pending_ciphertext is not None or len(data) > READ_CHUNK:
            raise ResourceLimitError("TLS ciphertext handoff capacity exhausted")
        # Includes b"" so a consumed abrupt EOF cannot become authenticated closure.
        self._pending_ciphertext = data

    def _operation_failed(self, error):
        if isinstance(error, StateError) and self._state in (State.CLOSING, State.CLOSED):
            return
        self.abort()

    @property
    def security(self) -> NegotiatedSecurity:
        self._live()
        if self._security is None:
            raise StateError("Negotiated security properties are unavailable")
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
            if self._state is not State.ESTABLISHED or self._tls is None or self._peer is None:
                raise StateError("An authenticated established connection is required")
            if monotonic() - self._start >= self.limits.max_lifetime:
                raise ResourceLimitError("Connection lifetime exhausted")
            if asyncio.get_running_loop().time() >= self._validated_until:
                self._authority_expired()
                raise AuthenticationError("Authoritative credential lease expired")
            self._provider.revocations.check_local(self._peer.spki_sha256)
            if time.time() >= min(self._peer.expires_at, self._credential_expiration):
                raise AuthenticationError("Authenticated credential expired")
        except RevokedIdentityError:
            self._authority_failure(Event.IDENTITY_REVOKED)
            raise
        except BaseException:
            self.abort()
            raise

    async def _refresh_authority(self):
        # A retry never resets the attempt age or extends the previous valid lease.
        async with self._refresh_lock:
            self._connection()
            loop = asyncio.get_running_loop()
            started = loop.time()
            peer = self._peer
            live = self._authority_handle is not None
            lease_deadline = started + self.limits.credential_lease
            attempt_deadline = started + min(
                self.limits.authentication_timeout, self.limits.credential_lease / 3
            )
            if live:
                attempt_deadline = min(attempt_deadline, self._validated_until)
            authority = self._provider.revocations

            def validate():
                self._provider.check_active()
                if peer is not None:
                    # Preserve custom authority/subclass check semantics. The built-in
                    # local backend can release worker slots between short read attempts.
                    if live and type(authority) is PersistentRevocations:
                        authority.check_live(peer.spki_sha256)
                    else:
                        authority.check(peer.spki_sha256)
                expiration = self._provider.credential_expiration
                if (
                    type(expiration) not in (int, float)
                    or not math.isfinite(expiration)
                    or expiration <= time.time()
                ):
                    raise AuthenticationError("Authoritative credential expiration is invalid")
                return expiration

            for attempt in range(16):
                self._connection()
                remaining = attempt_deadline - loop.time()
                if remaining <= 0:
                    raise TimeoutError("Authoritative validation deadline exhausted")
                try:
                    expiration = await run_blocking(
                        validate, budget=remaining, workload=Workload.AUTHORITY
                    )
                    break
                except (AuthorityContentionError, WorkerAdmissionError):
                    # Known lock-acquisition or pre-submission admission failure.
                    # Never retry ambiguous storage errors or abandoned work.
                    # Stagger retries so monitors do not resubmit in lockstep.
                    ceiling = min(0.005 * (2 ** attempt), 0.02)
                    delay = ceiling * (0.5 + secrets.randbelow(1001) / 2000)
                    if attempt == 15 or loop.time() + delay >= attempt_deadline:
                        raise
                    self._telemetry.record(Event.AUTHORITY_RETRY)
                    await asyncio.sleep(delay)
            else:
                raise TimeoutError("Authoritative validation retries exhausted")

            self._connection()
            if loop.time() >= min(attempt_deadline, lease_deadline):
                raise AuthenticationError("Authoritative validation completed too late")
            # Keep the old timer armed until a fresh complete read is accepted.
            self._validated_until = lease_deadline
            self._credential_expiration = expiration
            if self._authority_handle:
                self._authority_handle.cancel()
            if self._state is State.ESTABLISHED:
                self._authority_handle = loop.call_at(lease_deadline, self._authority_expired)

    async def _initial_authority_refresh(self):
        try:
            await self._refresh_authority()
        except RevokedIdentityError:
            self._authority_failure(Event.IDENTITY_REVOKED)
            raise
        except Exception:
            self._authority_failure(Event.AUTHORITY_UNAVAILABLE)
            raise

    async def _monitor_authority(self):
        try:
            while self._state is State.ESTABLISHED:
                await asyncio.sleep(self.limits.credential_lease / 3)
                if self._state is State.ESTABLISHED:
                    await self._refresh_authority()
        except asyncio.CancelledError:
            return
        except RevokedIdentityError:
            self._authority_failure(Event.IDENTITY_REVOKED)
        except Exception:
            self._authority_failure(Event.AUTHORITY_UNAVAILABLE)

    def _authority_failure(self, event: Event):
        # Callback, timer, monitor and fast guard may race; attribute termination once.
        if self._state not in (
            State.HANDSHAKING, State.VERIFYING, State.CONFIRMING, State.ESTABLISHED, State.CLOSING
        ):
            return
        self._termination_reason = event.value
        self._telemetry.record(Event.AUTHORITY_FAILED)
        self._telemetry.record(event)
        self.abort()

    def _authority_expired(self):
        self._authority_failure(Event.AUTHORITY_LEASE_EXPIRED)

    def _peer_revoked(self):
        self._authority_failure(Event.IDENTITY_REVOKED)

    def _credential_invalidated(self):
        # A local lifecycle callback also covers retirement/destruction.
        self._authority_failure(Event.CREDENTIAL_INVALIDATED)

    def _stop_authority(self):
        try:
            current = asyncio.current_task()
        except RuntimeError:
            current = None
        for operation in (self._authority_handle, self._monitor_task):
            if operation is not None and operation is not current:
                try:
                    operation.cancel()
                except Exception:
                    # Secondary cleanup failure cannot retain authenticated state/socket.
                    self._telemetry.record(Event.CONNECTION_FAILED)

    def _flush(self, *, closing=False):
        # No await between a libssl operation, draining its BIO and writer.write:
        # TLS ciphertext order is preserved across concurrent send/receive tasks.
        connection = self._connection(closing=closing)
        while True:
            self._connection(closing=closing)
            try:
                data = connection.bio_read(READ_CHUNK)
            except SSL.WantReadError:
                break
            self._writer.write(data)

    async def _drain(self, *, closing=False):
        self._connection(closing=closing)
        async with asyncio.timeout(self.limits.write_timeout):
            await self._io(self._writer.drain(), closing=closing)

    async def _feed(self, *, closing=False):
        self._connection(closing=closing)
        if self._pending_ciphertext is None:
            await self._io(
                self._reader.read(READ_CHUNK), closing=closing, completed=self._preserve_ciphertext
            )
        connection = self._connection(closing=closing)
        data = self._pending_ciphertext
        self._pending_ciphertext = None
        if not data:
            self._termination_reason = "abrupt_eof"
            raise TransportError("Unexpected end of TLS stream")
        if self._state not in (State.ESTABLISHED, State.CLOSING):
            self._handshake_bytes += len(data)
            if self._handshake_bytes > self.limits.max_handshake_bytes:
                raise ResourceLimitError("Handshake byte budget exhausted")
        if connection.bio_write(data) != len(data):
            raise TransportError("TLS input made incomplete progress")
        self._wire_received += len(data)
        if (
            self._wire_received
            > self.limits.max_session_bytes * 4 + self.limits.max_handshake_bytes
        ):
            raise ResourceLimitError("TLS wire-byte budget exhausted")
        return len(data)

    async def establish(self):
        self._transition(State.NEW, State.HANDSHAKING)
        try:
            async with asyncio.timeout(self.limits.handshake_timeout):
                connection = await run_blocking(
                    self._provider.new_connection,
                    budget=self.limits.authentication_timeout,
                    workload=Workload.HANDSHAKE,
                )
                if self._state is not State.HANDSHAKING:
                    raise StateError("TLS initialization interrupted by termination")
                self._tls = connection
                await self._initial_authority_refresh()
                while True:
                    try:
                        self._connection().do_handshake()
                        self._flush()
                        await self._drain()
                        break
                    except SSL.WantReadError:
                        self._flush()
                        await self._drain()
                        await self._feed()
                async with asyncio.timeout(self.limits.authentication_timeout):
                    self._transition(State.HANDSHAKING, State.VERIFYING)
                    connection = self._connection()

                    def authenticate():
                        combined = getattr(self._provider, "authenticate", None)
                        if combined is not None:
                            return combined(connection)
                        # Compatibility with providers implementing the original contract.
                        return self._provider.verify(connection), self._provider.security(
                            connection
                        )

                    peer, security = await run_blocking(
                        authenticate,
                        budget=self.limits.authentication_timeout,
                        workload=Workload.HANDSHAKE,
                    )
                    self._connection()
                    self._peer = peer
                    self._security = security
                    # RFC 9266's fixed label, zero-length context, 32-byte output.
                    self._binding = self._connection().export_keying_material(
                        b"EXPORTER-Channel-Binding", 32, b""
                    )
                    self._transition(State.VERIFYING, State.CONFIRMING)
                    # TLS Finished confirms keys. This encrypted application preface
                    # confirms protocol readiness, never remote policy attestation.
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
                    self._peer.spki_sha256, lambda: loop.call_soon_threadsafe(self._peer_revoked)
                )
                self._unsubscribe_credentials = self._provider.subscribe_credentials(
                    lambda: loop.call_soon_threadsafe(self._credential_invalidated)
                )
                await self._initial_authority_refresh()
                self._live()  # Fresh authority after readiness/subscriptions, before publication.
                monitoring = self._monitor_authority()
                try:
                    self._monitor_task = asyncio.create_task(monitoring)
                except BaseException:
                    monitoring.close()
                    raise
                self._activity()
                remaining = min(
                    self.limits.max_lifetime - (monotonic() - self._start),
                    self._peer.expires_at - time.time(),
                    self._credential_expiration - time.time(),
                )
                self._expiry_handle.cancel()
                self._expiry_handle = loop.call_later(max(0, remaining), self.abort)
                self._telemetry.record(Event.ESTABLISHED)
        except SSL.Error:
            self.abort()
            raise AuthenticationError("TLS establishment failed") from None
        except RevokedIdentityError:
            self._authority_failure(Event.IDENTITY_REVOKED)
            raise
        except (AuthorityContentionError, WorkerAdmissionError):
            self._authority_failure(Event.AUTHORITY_UNAVAILABLE)
            raise
        except BaseException:
            self.abort()
            raise

    async def _read_plain(self, count: int) -> bytes:
        result: bytearray | None = None
        remaining = count
        consumed = False
        try:
            while remaining:
                try:
                    chunk = self._connection().recv(min(READ_CHUNK, remaining))
                    if not chunk:
                        raise TransportError("Unexpected empty TLS record")
                    consumed = True
                    self._flush()
                    if result is None and len(chunk) == count:
                        return chunk  # Already authenticated immutable bytes; no accumulation copy.
                    if result is None:
                        result = bytearray()
                    result.extend(chunk)
                    remaining -= len(chunk)
                except SSL.WantReadError:
                    self._flush()
                    await self._drain()
                    await self._feed()
                except SSL.ZeroReturnError:
                    self._peer_notified = True
                    self._termination_reason = "peer_notify_before_application_close"
                    raise TransportError(
                        "TLS close_notify preceded complete application CLOSE"
                    ) from None
                except SSL.Error:
                    self._termination_reason = "tls_record_failed"
                    raise TransportError("TLS record processing failed") from None
            return bytes(result) if result is not None else b""
        except BaseException:
            if consumed:
                self._interrupted_plaintext = True
            raise

    async def _write_plain(self, data: bytes):
        offset = 0
        while offset < len(data):
            # TLS 1.3 has no renegotiation. Unexpected WANT_READ/WRITE is fatal.
            sent = self._connection().send(data[offset : offset + READ_CHUNK])
            if sent <= 0:
                raise TransportError("TLS write made no progress")
            offset += sent
            self._flush()
            await self._drain()

    async def read_exactly(self, count: int) -> bytes:
        result = b""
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
        except BaseException as error:
            if result:
                self._interrupted_plaintext = True
            self._operation_failed(error)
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
        except BaseException as error:
            self._operation_failed(error)
            raise

    def _detach_subscriptions(self):
        callbacks = (self._unsubscribe, self._unsubscribe_credentials)
        self._unsubscribe = self._unsubscribe_credentials = None
        for callback in callbacks:
            if callback:
                try:
                    callback()
                except Exception:
                    self._telemetry.record(Event.CONNECTION_FAILED)

    def abort(self):
        if self._state is State.CLOSED:
            return
        self._state = State.FAILED
        self._stop_authority()
        self._termination_reason = self._termination_reason or "aborted"
        self._peer = None
        self._tls = None
        self._pending_ciphertext = None
        self._binding = None
        self._security = None
        self._detach_subscriptions()
        if self._idle_handle:
            self._idle_handle.cancel()
        self._io_end.set()
        self._abort_event.set()
        self._expiry_handle.cancel()
        try:
            self._writer.transport.abort()
        except Exception:
            try:
                self._writer.close()
            except Exception:
                self._telemetry.record(Event.CONNECTION_FAILED)
        self._telemetry.record(Event.TERMINATED)

    async def close(self, *, expected_trailer: bytes = b""):
        if not isinstance(expected_trailer, bytes) or len(expected_trailer) > 20:
            raise ConfigurationError("Invalid shutdown trailer policy")
        if self._close_task is None:
            if self._state in (State.FAILED, State.CLOSED):
                return
            if self._state is not State.ESTABLISHED:
                self.abort()
                return
            self._state = State.CLOSING
            self._stop_authority()
            self._peer = None
            self._binding = self._security = None
            self._detach_subscriptions()
            if self._idle_handle:
                self._idle_handle.cancel()
            self._io_end.set()  # Wake reads/writes; cleanup has independent ownership.
            self._expiry_handle.cancel()
            deadline = asyncio.get_running_loop().time() + self.limits.close_timeout
            coroutine = self._close(expected_trailer, deadline)
            try:
                self._close_task = asyncio.create_task(coroutine)
            except BaseException:
                coroutine.close()
                self.abort()
                raise
            self._close_task.add_done_callback(self._close_done)
        await asyncio.shield(self._close_task)

    def _close_done(self, task):
        if task.cancelled():
            self.abort()
        else:
            task.exception()

    async def _close(self, expected_trailer, deadline):
        try:
            async with (
                asyncio.timeout_at(deadline),
                self._read_lock,
                self._write_lock,
            ):
                connection = self._connection(closing=True)
                if self._interrupted_plaintext:
                    raise TransportError("Application read was interrupted before completion")
                # SSL_shutdown sends local close_notify. SSL_read processes peer's
                # authenticated alert and any preceding in-flight application bytes.
                received = 0
                while True:
                    connection = self._connection(closing=True)
                    try:
                        complete = connection.shutdown()
                        self._flush(closing=True)
                        await self._drain(closing=True)
                        break
                    except (SSL.WantReadError, SSL.WantWriteError):
                        self._flush(closing=True)
                        await self._drain(closing=True)
                        self._connection(closing=True)
                        if connection.want_read():
                            received += await self._feed(closing=True)
                            if received > self.limits.max_handshake_bytes:
                                raise ResourceLimitError("Shutdown wire budget exhausted") from None
                trailer = bytearray()
                while not complete:
                    self._connection(closing=True)
                    try:
                        data = connection.recv(READ_CHUNK)
                        trailer.extend(data)
                        if len(trailer) > len(expected_trailer):
                            raise TransportError("Unexpected application data during shutdown")
                    except SSL.ZeroReturnError:
                        self._peer_notified = True
                        complete = connection.shutdown()
                        self._flush(closing=True)
                        await self._drain(closing=True)
                    except SSL.WantReadError:
                        self._flush(closing=True)
                        await self._drain(closing=True)
                        received += await self._feed(closing=True)
                        if received > self.limits.max_handshake_bytes:
                            raise ResourceLimitError("Shutdown wire budget exhausted") from None
                    except SSL.WantWriteError:
                        self._flush(closing=True)
                        await self._drain(closing=True)
                if trailer and bytes(trailer) != expected_trailer:
                    raise TransportError("Invalid or truncated application termination trailer")
                self._peer_notified = True
                self._connection(closing=True)
                self._writer.close()
                await self._io(self._writer.wait_closed(), closing=True)
                self._connection(closing=True)
                self._tls = None
                self._pending_ciphertext = None
                self._state = State.CLOSED
                self._termination_reason = "reciprocal_close_notify"
        except TimeoutError:
            self._termination_reason = "shutdown_timeout"
            self.abort()
            raise
        except (SSL.Error, OSError):
            self._termination_reason = "tls_shutdown_failed"
            self.abort()
            raise TransportError("Authenticated TLS shutdown failed") from None
        except BaseException:
            self.abort()
            raise
