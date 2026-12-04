import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem


def test_nist_acvp_fips203_mlkem768_keygen_known_answer():
    vector = json.loads(Path("tests/vectors/nist_mlkem768_keygen.json").read_text())
    seed = bytes.fromhex(vector["d"] + vector["z"])
    key = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
    assert key.public_key().public_bytes_raw() == bytes.fromhex(vector["ek"])


def test_mlkem768_real_encapsulation_and_implicit_rejection():
    key = mlkem.MLKEM768PrivateKey.generate()
    secret, ciphertext = key.public_key().encapsulate()
    assert len(ciphertext) == 1088 and len(secret) == 32
    assert secret == key.decapsulate(ciphertext)
    modified = bytearray(ciphertext)
    modified[-1] ^= 1
    # FIPS 203 specifies implicit rejection, not an error, for altered full-size CTs.
    assert key.decapsulate(modified) != secret


@pytest.mark.parametrize("size", [0, 31, 32, 63, 65, 1087, 1089])
def test_mlkem768_invalid_ciphertext_and_seed_lengths(size):
    key = mlkem.MLKEM768PrivateKey.generate()
    with pytest.raises(ValueError):
        key.decapsulate(bytes(size))
    with pytest.raises(ValueError):
        mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(size))


def test_mlkem768_invalid_public_key_format():
    with pytest.raises(ValueError):
        mlkem.MLKEM768PublicKey.from_public_bytes(bytes(1183))
    # Fixed length but coefficients outside the FIPS 203 modulus.
    with pytest.raises(ValueError):
        mlkem.MLKEM768PublicKey.from_public_bytes(b"\xff" * 1184)
