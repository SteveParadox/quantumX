import os
import tempfile
import secrets
import base64
import json
import time
import threading
from typing import Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from kybercffi import KyberKEM

# -----------------------------
# CONFIG / PQ SETTINGS
# -----------------------------
KYBER_SECURITY_LEVEL = 5
kyber = KyberKEM.create(security_level=KYBER_SECURITY_LEVEL)

SUPPORTED_VERSION = "2.1"
SUPPORTED_KEX = "x25519-kyber"

# -----------------------------
# NEW HELPERS / REPLAY CACHE
# -----------------------------
def _hkdf_info_bytes(session_id: str, timestamp: int) -> bytes:
    ts_bytes = int(timestamp).to_bytes(8, "big")
    return b"session=" + session_id.encode("utf-8") + b";ts=" + ts_bytes

def _make_envelope_aad(version: str, kex: str, session_id: str, timestamp: int,
                       x25519_pub_b64: str, hkdf_salt_b64: str) -> bytes:
    return (
        b"version=" + version.encode("utf-8") +
        b";kex=" + kex.encode("utf-8") +
        b";session=" + session_id.encode("utf-8") +
        b";ts=" + int(timestamp).to_bytes(8, "big") +
        b";x25519_pub=" + x25519_pub_b64.encode("utf-8") +
        b";hkdf_salt=" + hkdf_salt_b64.encode("utf-8")
    )

class ReplayCache:
    def __init__(self):
        self._store = {}
        self._lock = threading.Lock()

    def is_replay(self, session_id: str) -> bool:
        now = time.time()
        with self._lock:
            expiry = self._store.get(session_id)
            if expiry is None:
                return False
            if expiry < now:
                del self._store[session_id]
                return False
            return True

    def mark_seen(self, session_id: str, ttl: int):
        expiry = time.time() + ttl
        with self._lock:
            self._store[session_id] = expiry

DEFAULT_REPLAY_CACHE = ReplayCache()

# -----------------------------
# KEY MANAGEMENT
# -----------------------------
def secure_wipe(buf: bytearray):
    for i in range(len(buf)):
        buf[i] = 0

class HybridPQKeyManager:
    def __init__(self):
        # X25519 KEX keys
        self.x25519_priv = x25519.X25519PrivateKey.generate()
        self.x25519_pub = self.x25519_priv.public_key()
        # Kyber KEM keys (raw bytes)
        self.kyber_pub, self.kyber_priv = kyber.generate_keypair()
        # Ed25519 signing keys for authentication/identity
        self.ed25519_priv = ed25519.Ed25519PrivateKey.generate()
        self.ed25519_pub = self.ed25519_priv.public_key()

    def export_keys(self) -> dict:
        return {
            "x25519_priv": base64.b64encode(
                self.x25519_priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption()
                )
            ).decode(),
            "x25519_pub": base64.b64encode(
                self.x25519_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            ).decode(),
            "kyber_pub": base64.b64encode(self.kyber_pub).decode(),
            "kyber_priv": base64.b64encode(self.kyber_priv).decode(),
            "ed25519_pub": base64.b64encode(
                self.ed25519_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            ).decode(),
            "ed25519_priv": base64.b64encode(
                self.ed25519_priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption()
                )
            ).decode()
        }

    @staticmethod
    def import_keys(data: dict):
        manager = HybridPQKeyManager.__new__(HybridPQKeyManager)
        manager.x25519_priv = x25519.X25519PrivateKey.from_private_bytes(
            base64.b64decode(data["x25519_priv"])
        )
        manager.x25519_pub = x25519.X25519PublicKey.from_public_bytes(
            base64.b64decode(data["x25519_pub"])
        )
        manager.kyber_pub = base64.b64decode(data["kyber_pub"])
        manager.kyber_priv = base64.b64decode(data["kyber_priv"])
        manager.ed25519_pub = ed25519.Ed25519PublicKey.from_public_bytes(
            base64.b64decode(data["ed25519_pub"])
        )
        manager.ed25519_priv = ed25519.Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(data["ed25519_priv"])
        )
        return manager

    def export_for_persistence(self) -> bytearray:
        data = {
            "x25519_priv": base64.b64encode(
                self.x25519_priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption()
                )
            ).decode(),
            "x25519_pub": base64.b64encode(
                self.x25519_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            ).decode(),
            "kyber_pub": base64.b64encode(self.kyber_pub).decode(),
            "kyber_priv": base64.b64encode(self.kyber_priv).decode(),
            "ed25519_pub": base64.b64encode(
                self.ed25519_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            ).decode(),
            "ed25519_priv": base64.b64encode(
                self.ed25519_priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption()
                )
            ).decode()
        }
        raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return bytearray(raw)
        
    def key_fingerprints(self) -> dict:
        """
        Return human-readable fingerprints for all public keys.
        """
        return {
            "x25519": fingerprint_key(
                self.x25519_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            ),
            "kyber": fingerprint_key(self.kyber_pub),
            "ed25519": fingerprint_key(
                self.ed25519_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            )
        }


# -----------------------------
# AES-GCM UTILS
# -----------------------------
def encrypt_aes_gcm(plaintext: str, key: bytes = None) -> dict:
    key = key or secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return {
        "key": base64.b64encode(key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ct).decode()
    }

# -----------------------------
# HYBRID PQ ENCRYPTION (WITH SIGNING)
# -----------------------------
def hybrid_encrypt(plaintext: str, peer_keys: HybridPQKeyManager,
                   session_id: Optional[str] = None, signer: Optional[HybridPQKeyManager] = None) -> dict:
    """
    Encrypt and sign a message. `peer_keys` are the recipient's public keys.
    Includes sender Ed25519 fingerprint for quick human verification.
    """
    session_id = session_id or secrets.token_hex(16)
    timestamp = int(time.time())

    # Ephemeral X25519 keypair for forward secrecy
    eph_x25519_priv = x25519.X25519PrivateKey.generate()
    eph_x25519_pub = eph_x25519_priv.public_key()

    # X25519 shared secret and Kyber KEM
    x25519_shared = eph_x25519_priv.exchange(peer_keys.x25519_pub)
    kyber_ct, kyber_shared = kyber.encapsulate(peer_keys.kyber_pub)

    # Derive outer AES key from combined secrets via HKDF
    hkdf_salt = secrets.token_bytes(16)
    hkdf_info = _hkdf_info_bytes(session_id, timestamp)
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hkdf_salt,
        info=hkdf_info,
        backend=default_backend()
    ).derive(x25519_shared + kyber_shared)

    # Encode ephemeral X25519 pub and hkdf_salt for envelope
    x25519_pub_b64 = base64.b64encode(
        eph_x25519_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
    ).decode("utf-8")
    hkdf_salt_b64 = base64.b64encode(hkdf_salt).decode("utf-8")

    # Outer AAD includes all envelope metadata + Kyber ciphertext (raw bytes)
    aad = _make_envelope_aad(
        version=SUPPORTED_VERSION,
        kex=SUPPORTED_KEX,
        session_id=session_id,
        timestamp=timestamp,
        x25519_pub_b64=x25519_pub_b64,
        hkdf_salt_b64=hkdf_salt_b64
    ) + b";kyber_ct=" + base64.b64encode(kyber_ct)

    nonce2 = secrets.token_bytes(12)
    aesgcm_outer = AESGCM(derived_key)

    # Outer encryption: encrypt plaintext directly
    double_ct = aesgcm_outer.encrypt(nonce2, plaintext.encode("utf-8"), aad)

    # Signing: sign (aad || b";double_ct=" || double_ct) with Ed25519 sender private key
    if signer is None:
        raise RuntimeError("Signer key manager (with Ed25519 private key) must be provided for authentication.")

    sig_input = aad + b";double_ct=" + double_ct
    signature = signer.ed25519_priv.sign(sig_input)

    # Compute sender Ed25519 fingerprint
    ed25519_pub_bytes = signer.ed25519_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    ed25519_fp = fingerprint_key(ed25519_pub_bytes)

    # Wipe ephemeral secrets
    secure_wipe(bytearray(x25519_shared))
    secure_wipe(bytearray(kyber_shared))
    secure_wipe(bytearray(derived_key))

    return {
        "version": SUPPORTED_VERSION,
        "kex": SUPPORTED_KEX,
        "session_id": session_id,
        "timestamp": timestamp,
        "x25519_pub": x25519_pub_b64,
        "kyber_ct": base64.b64encode(kyber_ct).decode("utf-8"),
        "hkdf_salt": hkdf_salt_b64,
        "nonce": base64.b64encode(nonce2).decode("utf-8"),
        "double_ciphertext": base64.b64encode(double_ct).decode("utf-8"),
        # Signature and sender signing pubkey for authentication
        "ed25519_pub": base64.b64encode(ed25519_pub_bytes).decode("utf-8"),
        "signature": base64.b64encode(signature).decode("utf-8"),
        "ed25519_fingerprint": ed25519_fp  # 🔹 Added fingerprint
    }


# -----------------------------
# HYBRID PQ DECRYPTION (WITH SIGNATURE VERIFICATION)
# -----------------------------
def hybrid_decrypt(envelope: dict, my_keys: HybridPQKeyManager,
                   replay_cache: Optional[ReplayCache] = None,
                   allowed_skew: int = 3600,
                   replay_ttl: int = 3600,
                   expected_sender_ed_pub_b64: Optional[str] = None,
                   verify_fingerprint: bool = False) -> tuple[str, str]:
    """
    Decrypt and verify envelope.
    Returns (plaintext, sender_ed25519_fingerprint).

    Optionally:
    - Supply expected_sender_ed_pub_b64 (base64 string) to enforce a specific sender.
    - Set verify_fingerprint=True to check the fingerprint against the sender pubkey.
    """
    try:
        if replay_cache is None:
            replay_cache = DEFAULT_REPLAY_CACHE

        # Validate envelope fields
        required_fields = ("version", "kex", "x25519_pub", "kyber_ct",
                           "hkdf_salt", "nonce", "double_ciphertext",
                           "session_id", "timestamp", "ed25519_pub", "signature")
        for f in required_fields:
            if f not in envelope:
                raise RuntimeError(f"Malformed envelope: missing field {f}.")

        if envelope["version"] != SUPPORTED_VERSION:
            raise RuntimeError("Unsupported envelope version.")
        if envelope["kex"] != SUPPORTED_KEX:
            raise RuntimeError("Unsupported key-exchange algorithm.")

        session_id = envelope["session_id"]
        timestamp = int(envelope["timestamp"])
        now = int(time.time())
        if abs(now - timestamp) > allowed_skew:
            raise RuntimeError("Message expired or potential replay detected.")
        if replay_cache.is_replay(session_id):
            raise RuntimeError("Replay detected: session_id already seen.")

        # Decode envelope fields
        x25519_pub = x25519.X25519PublicKey.from_public_bytes(
            base64.b64decode(envelope["x25519_pub"])
        )
        kyber_ct = base64.b64decode(envelope["kyber_ct"])
        hkdf_salt = base64.b64decode(envelope["hkdf_salt"])
        nonce2 = base64.b64decode(envelope["nonce"])
        double_ct = base64.b64decode(envelope["double_ciphertext"])

        # Sender ed25519 public key and signature
        sender_ed_pub_bytes = base64.b64decode(envelope["ed25519_pub"])
        signature = base64.b64decode(envelope["signature"])

        # Optional: verify sender matches expected
        if expected_sender_ed_pub_b64 is not None:
            expected_bytes = base64.b64decode(expected_sender_ed_pub_b64)
            if expected_bytes != sender_ed_pub_bytes:
                raise RuntimeError("Sender identity mismatch (ed25519 public key does not match expected).")

        # Reconstruct shared secrets
        x25519_shared = my_keys.x25519_priv.exchange(x25519_pub)
        kyber_shared = kyber.decapsulate(kyber_ct, my_keys.kyber_priv)

        # Derive outer AES key
        hkdf_info = _hkdf_info_bytes(session_id, timestamp)
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=hkdf_salt,
            info=hkdf_info,
            backend=default_backend()
        ).derive(x25519_shared + kyber_shared)

        # Outer AAD must be built exactly as the sender did
        aad = _make_envelope_aad(
            version=envelope["version"],
            kex=envelope["kex"],
            session_id=session_id,
            timestamp=timestamp,
            x25519_pub_b64=envelope["x25519_pub"],
            hkdf_salt_b64=envelope["hkdf_salt"]
        ) + b";kyber_ct=" + base64.b64encode(kyber_ct)

        # Verify signature before decrypting
        sig_input = aad + b";double_ct=" + double_ct
        sender_ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(sender_ed_pub_bytes)
        try:
            sender_ed_pub.verify(signature, sig_input)
        except Exception:
            raise RuntimeError("Signature verification failed: authentication/identity check failed.")

        # Compute human-readable fingerprint
        sender_fp = fingerprint_key(sender_ed_pub_bytes)
        if verify_fingerprint:
            if envelope.get("ed25519_fingerprint") != sender_fp:
                raise RuntimeError("Fingerprint mismatch detected.")

        # Outer decryption
        aesgcm_outer = AESGCM(derived_key)
        plaintext_bytes = aesgcm_outer.decrypt(nonce2, double_ct, aad)
        plaintext = plaintext_bytes.decode("utf-8")

        # Mark session_id seen
        replay_cache.mark_seen(session_id, ttl=replay_ttl)

        # Wipe ephemeral secrets
        secure_wipe(bytearray(x25519_shared))
        secure_wipe(bytearray(kyber_shared))
        secure_wipe(bytearray(derived_key))

        return plaintext, sender_fp

    except Exception as e:
        raise RuntimeError(f"Hybrid PQ decryption failed: {str(e)}")


# -----------------------------
# SAVE / LOAD KEYS
# -----------------------------
def _derive_key_from_passphrase(passphrase: bytes, salt: bytes) -> bytes:
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1,
        backend=default_backend()
    )
    return kdf.derive(passphrase)

def _atomic_write_bytes(filename: str, data: bytes, mode: int = 0o600):
    dirpath = os.path.dirname(os.path.abspath(filename)) or "."
    fd, tmp_path = tempfile.mkstemp(dir=dirpath)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, filename)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass

def save_keys(manager: HybridPQKeyManager, filename: str,
              passphrase: Optional[str] = None, enforce_mode: bool = True):

    exported_buf = manager.export_for_persistence()
    try:
        exported_bytes = bytes(exported_buf)

        if passphrase is not None:
            pass_b = passphrase.encode("utf-8")
            salt = secrets.token_bytes(16)
            key = _derive_key_from_passphrase(pass_b, salt)
            aesgcm = AESGCM(key)
            nonce = secrets.token_bytes(12)
            ct = aesgcm.encrypt(nonce, exported_bytes, None)

            payload = {
                "encrypted": True,
                "kdf": "scrypt",
                "salt": base64.b64encode(salt).decode("utf-8"),
                "nonce": base64.b64encode(nonce).decode("utf-8"),
                "ciphertext": base64.b64encode(ct).decode("utf-8")
            }

            out = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            _atomic_write_bytes(filename, out, mode=0o600 if enforce_mode else 0o644)

        else:
            _atomic_write_bytes(filename, exported_bytes,
                                mode=0o600 if enforce_mode else 0o644)

        # 🔹 Print fingerprints after saving
        fps = manager.key_fingerprints()
        print(f"[SAVE] Key fingerprints: X25519={fps['x25519']}, Kyber={fps['kyber']}, Ed25519={fps['ed25519']}")

    finally:
        secure_wipe(exported_buf)
        del exported_bytes


def load_keys(filename: str, passphrase: Optional[str] = None) -> HybridPQKeyManager:
    with open(filename, "rb") as f:
        raw = f.read()

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        raise RuntimeError("Failed to parse key file.")

    if isinstance(parsed, dict) and parsed.get("encrypted") is True:
        if passphrase is None:
            raise RuntimeError("Passphrase required to decrypt key file.")
        if parsed.get("kdf") != "scrypt":
            raise RuntimeError("Unsupported KDF in key file.")
        salt = base64.b64decode(parsed["salt"])
        nonce = base64.b64decode(parsed["nonce"])
        ct = base64.b64decode(parsed["ciphertext"])
        key = _derive_key_from_passphrase(passphrase.encode("utf-8"), salt)
        aesgcm = AESGCM(key)
        try:
            decrypted = aesgcm.decrypt(nonce, ct, None)
        except Exception:
            raise RuntimeError("Failed to decrypt key file.")
        data = json.loads(decrypted.decode("utf-8"))
        manager = HybridPQKeyManager.import_keys(data)
    else:
        manager = HybridPQKeyManager.import_keys(parsed)

    # 🔹 Print fingerprints after loading
    fps = manager.key_fingerprints()
    print(f"[LOAD] Key fingerprints: X25519={fps['x25519']}, Kyber={fps['kyber']}, Ed25519={fps['ed25519']}")

    return manager


