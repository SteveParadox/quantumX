import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa


def test_qx005_nist_acvp_mldsa65_keygen():
    vector = json.loads(Path("tests/vectors/nist_mldsa65_keygen.json").read_text())["test"]
    key = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(vector["seed"]))
    assert key.public_key().public_bytes_raw() == bytes.fromhex(vector["pk"])


def test_qx005_nist_acvp_mldsa65_signature_verification():
    vector = json.loads(Path("tests/vectors/nist_mldsa65_sigver.json").read_text())["test"]
    public = mldsa.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(vector["pk"]))
    signature, message, context = (
        bytes.fromhex(vector[x]) for x in ("signature", "message", "context")
    )
    assert public.verify(signature, message, context) is None
    modified = bytearray(signature)
    modified[-1] ^= 1
    with pytest.raises(InvalidSignature):
        public.verify(modified, message, context)
