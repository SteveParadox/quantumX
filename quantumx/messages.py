"""Canonical replay-sensitive application messages, carried only inside v3 TLS DATA."""

import re
import secrets
import struct
import time
from dataclasses import dataclass

from .errors import ConfigurationError, ProtocolError

MESSAGE = struct.Struct("!4sB32s16sQQBBI")
MESSAGE_MAGIC = b"QXM1"


@dataclass(frozen=True)
class MessagePolicy:
    tenant: str
    audience: str
    max_age: int = 300
    max_ttl: int = 300
    clock_skew: int = 30
    max_body: int = 60000

    def __post_init__(self):
        for scope in (self.tenant, self.audience):
            if not isinstance(scope, str) or not re.fullmatch(r"[a-zA-Z0-9._/-]{1,64}", scope):
                raise ConfigurationError("Invalid application scope")
        for value, maximum in (
            (self.max_age, 3600),
            (self.max_ttl, 3600),
            (self.max_body, 60000),
            (self.clock_skew, 60),
        ):
            if type(value) is not int or not 0 <= value <= maximum:
                raise ConfigurationError("Invalid application message bound")
        if not self.max_age or not self.max_ttl or not self.max_body:
            raise ConfigurationError("Application message bounds must be positive")


@dataclass(frozen=True)
class ApplicationMessage:
    binding: bytes
    message_id: bytes
    sent_at: int
    expires_at: int
    tenant: str
    audience: str
    body: bytes


def validate_freshness(message: ApplicationMessage, policy: MessagePolicy, now: int):
    if (
        message.tenant != policy.tenant
        or message.audience != policy.audience
        or message.sent_at > now + policy.clock_skew
        or now - message.sent_at > policy.max_age
        or message.expires_at < now - policy.clock_skew
        or not 1 <= message.expires_at - message.sent_at <= policy.max_ttl
    ):
        raise ProtocolError("Application message scope or validity is invalid")


def encode_message(message: ApplicationMessage, policy: MessagePolicy) -> bytes:
    if (
        type(message.sent_at) is not int
        or type(message.expires_at) is not int
        or not 0 <= message.sent_at < message.expires_at < 1 << 63
        or not isinstance(message.binding, bytes)
        or len(message.binding) != 32
        or not isinstance(message.message_id, bytes)
        or len(message.message_id) != 16
        or message.message_id == bytes(16)
        or not isinstance(message.body, bytes)
        or len(message.body) > policy.max_body
        or message.tenant != policy.tenant
        or message.audience != policy.audience
    ):
        raise ProtocolError("Invalid application message")
    tenant, audience = message.tenant.encode("ascii"), message.audience.encode("ascii")
    return (
        MESSAGE.pack(
            MESSAGE_MAGIC,
            1,
            message.binding,
            message.message_id,
            message.sent_at,
            message.expires_at,
            len(tenant),
            len(audience),
            len(message.body),
        )
        + tenant
        + audience
        + message.body
    )


def decode_message(data: bytes, policy: MessagePolicy) -> ApplicationMessage:
    if (
        not isinstance(data, bytes)
        or not MESSAGE.size <= len(data) <= MESSAGE.size + 128 + policy.max_body
    ):
        raise ProtocolError("Invalid application message size")
    magic, version, binding, message_id, sent, expires, nt, na, length = MESSAGE.unpack(
        data[: MESSAGE.size]
    )
    if (
        magic != MESSAGE_MAGIC
        or version != 1
        or not 1 <= nt <= 64
        or not 1 <= na <= 64
        or length > policy.max_body
        or len(data) != MESSAGE.size + nt + na + length
    ):
        raise ProtocolError("Invalid canonical application message")
    offset = MESSAGE.size
    try:
        tenant = data[offset : offset + nt].decode("ascii")
        audience = data[offset + nt : offset + nt + na].decode("ascii")
    except UnicodeDecodeError:
        raise ProtocolError("Invalid application scope encoding") from None
    result = ApplicationMessage(
        binding, message_id, sent, expires, tenant, audience, data[offset + nt + na :]
    )
    # Reuse the exact canonical validation, including integer and scope checks.
    if encode_message(result, policy) != data:
        raise ProtocolError("Noncanonical application message")
    return result


class ApplicationChannel:
    """At-most-once reservation precedes handlers; failed handlers are not automatically retried."""

    def __init__(self, session, replay_store, policy: MessagePolicy, *, clock=time.time):
        if replay_store.policy != policy:
            raise ConfigurationError("Replay store and channel policies must agree")
        self._session, self._store, self.policy, self._clock = session, replay_store, policy, clock
        session.channel_binding()  # Fail explicitly on an unsupported/inactive secure transport.

    async def send(self, body: bytes, *, message_id: bytes | None = None, ttl: int = 60) -> bytes:
        if type(ttl) is not int or not 1 <= ttl <= self.policy.max_ttl:
            raise ConfigurationError("Invalid message lifetime")
        now = int(self._clock())
        message_id = message_id if message_id is not None else secrets.token_bytes(16)
        message = ApplicationMessage(
            self._session.channel_binding(),
            message_id,
            now,
            now + ttl,
            self.policy.tenant,
            self.policy.audience,
            body,
        )
        await self._session.send(encode_message(message, self.policy))
        return message_id

    async def dispatch_once(self, handler) -> bool:
        async def authorized(peer, payload):
            message = decode_message(payload, self.policy)
            if message.binding != self._session.channel_binding():
                raise ProtocolError("Application message belongs to another TLS channel")
            validate_freshness(message, self.policy, int(self._clock()))
            await self._store.claim_async(peer.name, message)
            # Cancellation/revocation while persistence ran cannot dispatch a handler.
            self._session.channel_binding()
            await handler(peer, message)

        return await self._session.dispatch_once(authorized)
