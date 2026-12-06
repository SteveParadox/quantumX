"""Coverage-guided parser harness. Seed files are public canonical .hex fixtures."""

import sys
import tempfile
from pathlib import Path

import atheris

from quantumx.checkpoint import ProtectedState
from quantumx.errors import AuthenticationError, ProtocolError
from quantumx.framing import parse_header
from quantumx.messages import ApplicationMessage, MessagePolicy, decode_message, encode_message

parse_header = atheris.instrument_func(parse_header)
decode_message = atheris.instrument_func(decode_message)
encode_message = atheris.instrument_func(encode_message)
canonical_policy = atheris.instrument_func(ProtectedState.canonical_policy)
POLICY = MessagePolicy("tenant", "orders")


@atheris.instrument_func
def test_one_input(data: bytes):
    if not data:
        return
    payload = data[1:]
    if data[0] % 3 == 2:
        try:
            canonical_policy(payload.decode("utf-8"))
        except (UnicodeError, AuthenticationError):
            return
    elif data[0] % 3 == 1:
        try:
            parsed = decode_message(payload, POLICY)
        except ProtocolError:
            return
        assert encode_message(parsed, POLICY) == payload
    else:
        try:
            parsed = parse_header(payload, 65536)
        except ProtocolError:
            return
        assert 0 <= parsed.length <= 65536


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="quantumx-parser-corpus-") as directory:
        for seed in Path("fuzz/corpus").glob("*.hex"):
            Path(directory, seed.stem).write_bytes(bytes.fromhex(seed.read_text().strip()))
        from quantumx import messages

        maximum = ApplicationMessage(
            bytes(32), b"1" * 16, 100, 110, "tenant", "orders", bytes(POLICY.max_body)
        )
        Path(directory, "maximum-body").write_bytes(
            b"\1" + messages.encode_message(maximum, POLICY)
        )
        Path(directory, "oversized-message").write_bytes(b"\1" + bytes(60204))
        atheris.Setup([sys.argv[0], directory, *sys.argv[1:]], test_one_input)
        atheris.Fuzz()
