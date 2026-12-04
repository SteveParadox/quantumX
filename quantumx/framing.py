"""QX3 framing is only valid inside an authenticated TLS connection."""

import struct
from dataclasses import dataclass
from enum import IntEnum

from .errors import ProtocolError

HEADER = struct.Struct("!4sBBHQI")
MAGIC, VERSION = b"QX3\x00", 3


class Kind(IntEnum):
    DATA = 1
    CLOSE = 2


@dataclass(frozen=True)
class FrameHeader:
    kind: Kind
    sequence: int
    length: int


def parse_header(data: bytes, max_payload: int) -> FrameHeader:
    if len(data) != HEADER.size:
        raise ProtocolError("Invalid frame header size")
    magic, version, kind, flags, sequence, length = HEADER.unpack(data)
    if magic != MAGIC or version != VERSION or flags != 0:
        raise ProtocolError("Invalid frame parameters")
    try:
        message_type = Kind(kind)
    except ValueError as exc:
        raise ProtocolError("Unknown frame type") from exc
    if length > max_payload or (message_type is Kind.CLOSE and length != 0):
        raise ProtocolError("Invalid frame length")
    return FrameHeader(message_type, sequence, length)


def encode_frame(kind: Kind, sequence: int, payload: bytes, max_payload: int) -> bytes:
    if not isinstance(kind, Kind) or type(sequence) is not int or not 0 <= sequence < 1 << 64:
        raise ProtocolError("Invalid frame type or sequence")
    if not isinstance(payload, bytes) or len(payload) > max_payload:
        raise ProtocolError("Invalid payload")
    if kind is Kind.CLOSE and payload:
        raise ProtocolError("Close frames cannot contain data")
    return HEADER.pack(MAGIC, VERSION, kind, 0, sequence, len(payload)) + payload
