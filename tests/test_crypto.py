import importlib.util
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from OpenSSL import SSL

from quantumx.errors import AuthenticationError
from quantumx.provider import CIPHER, HYBRID_GROUP

from .conftest import drain_bio, handshake


def test_qx001_qx002_real_hybrid_key_confirmation_and_session_isolation(endpoints):
    cp, sp = endpoints
    c, s, public_transcript = handshake(cp, sp)
    c2, s2, _ = handshake(cp, sp)
    assert c.get_group_name() == s.get_group_name() == HYBRID_GROUP
    assert c.get_cipher_name() == s.get_cipher_name() == CIPHER
    label = b"EXPORTER-quantumx-test-only"
    secret = c.export_keying_material(label, 32)
    assert secret == s.export_keying_material(label, 32)
    assert c2.export_keying_material(label, 32) == s2.export_keying_material(label, 32)
    assert secret != c2.export_keying_material(label, 32)
    assert secret != c.export_keying_material(label + b"-other-domain", 32)
    legacy_public_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=public_transcript[:32],
        info=b"transcript-binding:app-key;transport:public",
    ).derive(b"handshake-transcript")
    assert secret != legacy_public_key


def test_qx003_confidentiality_tamper_and_directional_key_separation(endpoints):
    c, s, _ = handshake(*endpoints)
    plaintext = b"secret-marker-not-on-the-wire-" * 50
    c.send(plaintext)
    record = drain_bio(c)
    assert plaintext[:40] not in record
    s.bio_write(record)
    assert s.recv(65536) == plaintext
    # Reflecting a client record at the client fails: inbound/outbound TLS keys differ.
    c.bio_write(record)
    with pytest.raises(SSL.Error):
        c.recv(65536)
    c, s, _ = handshake(*endpoints)
    c.send(plaintext)
    record = bytearray(drain_bio(c))
    record[-1] ^= 1
    s.bio_write(record)
    with pytest.raises(SSL.Error):
        s.recv(65536)


def test_qx003_truncated_record_releases_no_partial_plaintext(endpoints):
    c, s, _ = handshake(*endpoints)
    c.send(b"private message")
    record = drain_bio(c)
    s.bio_write(record[:-1])
    with pytest.raises(SSL.WantReadError):
        s.recv(65536)
    s.bio_shutdown()
    with pytest.raises(SSL.Error):
        s.recv(65536)


def test_qx001_transcript_tampering_is_fatal(endpoints):
    changed = False

    def mutate(direction, data):
        nonlocal changed
        if direction == 0 and not changed:
            # ClientHello.random is public and not semantically constrained.
            data = bytearray(data)
            data[20] ^= 1
            changed = True
            return bytes(data)
        return data

    with pytest.raises(SSL.Error):
        handshake(*endpoints, mutate=mutate)
    assert changed


def test_qx001_missing_key_confirmation_cannot_establish(endpoints):
    cp, _ = endpoints
    with pytest.raises(AuthenticationError):
        cp.verify(cp.new_connection())


@pytest.mark.parametrize("defect", ["invalid_mlkem_encoding", "zero_x25519", "wrong_share_length"])
def test_qx002_malformed_hybrid_key_share_is_rejected_by_provider(endpoints, defect):
    changed = False

    def mutate(direction, data):
        nonlocal changed
        if direction != 0 or changed:
            return data
        record = bytearray(data)
        # Parse the real provider-produced TLS ClientHello in test code only.
        offset = 5 + 4 + 2 + 32
        offset += 1 + record[offset]
        offset += 2 + int.from_bytes(record[offset : offset + 2], "big")
        offset += 1 + record[offset]
        end = offset + 2 + int.from_bytes(record[offset : offset + 2], "big")
        offset += 2
        while offset < end:
            ext_type = int.from_bytes(record[offset : offset + 2], "big")
            size = int.from_bytes(record[offset + 2 : offset + 4], "big")
            if ext_type == 51:
                share = offset + 6
                while share < offset + 4 + size:
                    group = int.from_bytes(record[share : share + 2], "big")
                    length = int.from_bytes(record[share + 2 : share + 4], "big")
                    if group == 0x11EC:
                        assert length == 1216  # RFC 10024, ML-KEM-768 EK + X25519.
                        if defect == "invalid_mlkem_encoding":
                            record[share + 4 : share + 7] = b"\xff\xff\xff"
                        elif defect == "zero_x25519":
                            record[share + 4 + length - 32 : share + 4 + length] = bytes(32)
                        else:
                            record[share + 2 : share + 4] = (length - 1).to_bytes(2, "big")
                        changed = True
                        return bytes(record)
                    share += 4 + length
            offset += 4 + size
        raise AssertionError("Provider did not produce a hybrid key share")

    with pytest.raises(SSL.Error):
        handshake(*endpoints, mutate=mutate)
    assert changed


def test_qx001_cross_session_record_confusion_is_rejected(endpoints):
    c, _, _ = handshake(*endpoints)
    _, s2, _ = handshake(*endpoints)
    c.send(b"cannot transfer ciphertext to a different connection")
    s2.bio_write(drain_bio(c))
    with pytest.raises(SSL.Error):
        s2.recv(65536)


def test_aes256_gcm_nist_known_answer():
    # NIST CAVP GCM, AES-256, all-zero key/IV, empty PT/AAD, full tag.
    key, nonce = bytes(32), bytes(12)
    expected = bytes.fromhex("530f8afbc74536b9a963b4f1c4cb738b")
    assert AESGCM(key).encrypt(nonce, b"", b"") == expected
    assert AESGCM(key).decrypt(nonce, expected, b"") == b""


def test_legacy_paths_are_not_importable_or_packaged():
    assert importlib.util.find_spec("encryption") is None
    assert importlib.util.find_spec("identity") is None
    assert not hasattr(__import__("quantumx"), "HandshakeTranscript")
    assert not list(Path("quantumx").glob("*oqs*"))


def test_original_defects_reproduced_from_inert_archive():
    # Deliberate test-only execution: archived protocol is not installed/importable.
    path = Path("research/archive/encryption.py.txt")
    namespace = {"__name__": "inert_regression_fixture"}
    exec(compile(path.read_bytes(), str(path), "exec"), namespace)  # noqa: S102
    a, b = namespace["HandshakeTranscript"](), namespace["HandshakeTranscript"]()
    for transcript in (a, b):
        transcript.append_frame(b"identical-public-information")
    assert a.derive_transcript_key(b"app-key", b"public") == b.derive_transcript_key(
        b"app-key", b"public"
    )
    payload = b"original-plaintext-leak"
    encoded = namespace["WireFormat"].encode_late_message(
        namespace["MessageType"].APPLICATION_DATA, "2.1", 0, payload, b"x" * 32
    )
    assert payload in encoded
    with pytest.raises(NotImplementedError):
        namespace["MockTransport"]().send(b"test")
