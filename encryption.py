import secrets
import base64
import json
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from kybercffi import KyberKEM

# -----------------------------
# CONFIG / PQ SETTINGS
# -----------------------------
KYBER_SECURITY_LEVEL = 5  # Kyber1024
kyber = KyberKEM.create(security_level=KYBER_SECURITY_LEVEL)

# -----------------------------
# KEY MANAGEMENT
# -----------------------------
class HybridPQKeyManager:
    """Manages X25519 + Kyber key pairs and provides serialization."""

    def __init__(self):
        self.x25519_priv = x25519.X25519PrivateKey.generate()
        self.x25519_pub = self.x25519_priv.public_key()
        self.kyber_pub, self.kyber_priv = kyber.generate_keypair()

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
            "kyber_priv": base64.b64encode(self.kyber_priv).decode()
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
        return manager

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
# HYBRID PQ ENCRYPTION WITH PRACTICAL ENHANCEMENTS
# -----------------------------
def hybrid_encrypt(plaintext: str, peer_keys: HybridPQKeyManager,
                   session_id: str = None) -> tuple[dict, str, bytes]:
    """Encrypt using X25519 + Kyber hybrid KEX with protocol versioning, HKDF metadata binding, and replay protection."""
    
    session_id = session_id or secrets.token_hex(16)
    timestamp = int(time.time())

    # Ephemeral X25519 + Kyber keys
    eph_x25519_priv = x25519.X25519PrivateKey.generate()
    eph_x25519_pub = eph_x25519_priv.public_key()
    eph_kyber_pub, eph_kyber_priv = kyber.generate_keypair()

    # Inner AES
    inner = encrypt_aes_gcm(plaintext)

    # Shared secrets
    x25519_shared = eph_x25519_priv.exchange(peer_keys.x25519_pub)
    kyber_ct, kyber_shared = kyber.encapsulate(peer_keys.kyber_pub)

    # Hybrid key derivation with metadata binding
    hkdf_salt = secrets.token_bytes(16)
    hkdf_info = f"session:{session_id},ts:{timestamp}".encode()
    combined = x25519_shared + kyber_shared
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hkdf_salt,
        info=hkdf_info,
        backend=default_backend()
    ).derive(combined)

    # Outer AES-GCM
    nonce2 = secrets.token_bytes(12)
    aesgcm2 = AESGCM(derived_key)
    double_ct = aesgcm2.encrypt(nonce2, json.dumps(inner).encode("utf-8"), None)

    envelope = {
        "version": "2.1",
        "kex": "x25519-kyber",
        "session_id": session_id,
        "timestamp": timestamp,
        "x25519_pub": base64.b64encode(eph_x25519_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )).decode(),
        "kyber_ct": base64.b64encode(kyber_ct).decode(),
        "hkdf_salt": base64.b64encode(hkdf_salt).decode(),
        "nonce": base64.b64encode(nonce2).decode(),
        "double_ciphertext": base64.b64encode(double_ct).decode()
    }

    return envelope, inner["key"], eph_kyber_priv

# -----------------------------
# HYBRID PQ DECRYPTION
# -----------------------------
def hybrid_decrypt(envelope: dict, my_keys: HybridPQKeyManager) -> tuple[str, str]:
    """Decrypt a hybrid envelope using own X25519 + Kyber keys, verifying session metadata."""
    try:
        # Extract fields
        x25519_pub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(envelope["x25519_pub"]))
        kyber_ct = base64.b64decode(envelope["kyber_ct"])
        hkdf_salt = base64.b64decode(envelope["hkdf_salt"])
        nonce2 = base64.b64decode(envelope["nonce"])
        double_ct = base64.b64decode(envelope["double_ciphertext"])
        session_id = envelope.get("session_id")
        timestamp = envelope.get("timestamp")

        # Optionally validate timestamp/replay
        if abs(int(time.time()) - timestamp) > 3600:  # 1h replay window
            raise RuntimeError("Message expired or potential replay detected.")

        # Shared secrets
        x25519_shared = my_keys.x25519_priv.exchange(x25519_pub)
        kyber_shared = kyber.decapsulate(kyber_ct, my_keys.kyber_priv)

        # Hybrid key derivation
        hkdf_info = f"session:{session_id},ts:{timestamp}".encode()
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=hkdf_salt,
            info=hkdf_info,
            backend=default_backend()
        ).derive(x25519_shared + kyber_shared)

        # Decrypt outer AES
        aesgcm2 = AESGCM(derived_key)
        inner_json = aesgcm2.decrypt(nonce2, double_ct, None)
        inner = json.loads(inner_json.decode("utf-8"))

        # Decrypt inner AES
        inner_key = base64.b64decode(inner["key"])
        inner_nonce = base64.b64decode(inner["nonce"])
        inner_ct = base64.b64decode(inner["ciphertext"])
        aesgcm1 = AESGCM(inner_key)
        plaintext_bytes = aesgcm1.decrypt(inner_nonce, inner_ct, None)
        plaintext = plaintext_bytes.decode("utf-8")

        return plaintext, inner["key"]

    except Exception as e:
        raise RuntimeError(f"Hybrid PQ decryption failed: {e}")

# -----------------------------
# UTILITY: SAVE / LOAD KEYS
# -----------------------------
def save_keys(manager: HybridPQKeyManager, filename: str):
    with open(filename, "w") as f:
        json.dump(manager.export_keys(), f)

def load_keys(filename: str) -> HybridPQKeyManager:
    with open(filename, "r") as f:
        data = json.load(f)
    return HybridPQKeyManager.import_keys(data)
