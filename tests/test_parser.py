import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from quantumx.errors import ProtocolError
from quantumx.framing import HEADER, Kind, encode_frame, parse_header


@given(st.binary(max_size=70000))
@settings(max_examples=1000, deadline=None)
def test_parser_fuzz_is_total_and_bounded(data):
    try:
        parsed = parse_header(data, 65536)
    except ProtocolError:
        return
    assert len(data) == HEADER.size
    assert 0 <= parsed.length <= 65536
    assert isinstance(parsed.kind, Kind)


@given(st.binary(max_size=65536), st.integers(min_value=0, max_value=(1 << 64) - 1))
@settings(max_examples=200, deadline=None)
def test_framing_roundtrip(payload, sequence):
    encoded = encode_frame(Kind.DATA, sequence, payload, 65536)
    parsed = parse_header(encoded[: HEADER.size], 65536)
    assert parsed.sequence == sequence and parsed.length == len(payload)
    assert encoded[HEADER.size :] == payload


@given(st.binary(min_size=20, max_size=20))
@settings(max_examples=1000)
def test_fixed_length_header_fuzz(data):
    try:
        parsed = parse_header(data, 1024)
        assert parsed.length <= 1024
    except ProtocolError:
        pass


@pytest.mark.parametrize("sequence", [-1, 1 << 64, True])
def test_invalid_sequences_rejected(sequence):
    with pytest.raises(ProtocolError):
        encode_frame(Kind.DATA, sequence, b"", 65536)
