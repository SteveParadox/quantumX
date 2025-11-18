import base64
from typing import Optional
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from main import HybridPQKeyManager, hybrid_encrypt, hybrid_decrypt, ReplayCache  # Adjust import if needed

# -----------------------------
# LONG-TERM SIGNING KEY (IDENTITY)
# -----------------------------
class IdentityKeyManager:
    def __init__(self):
        self.sign_priv = ed25519.Ed25519PrivateKey.generate()
        self.sign_pub = self.sign_priv.public_key()

    def sign(self, message: bytes) -> bytes:
        """Sign a message with the private key."""
        return self.sign_priv.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify a message signature using the public key."""
        try:
            self.sign_pub.verify(signature, message)
            return True
        except Exception:
            return False

    def export_keys(self) -> dict:
        """Export Ed25519 keys as base64-encoded strings."""
        return {
            "sign_priv": base64.b64encode(
                self.sign_priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption()
                )
            ).decode(),
            "sign_pub": base64.b64encode(
                self.sign_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            ).decode()
        }

    @staticmethod
    def import_keys(data: dict):
        """Import Ed25519 keys from base64-encoded strings."""
        manager = IdentityKeyManager.__new__(IdentityKeyManager)
        manager.sign_priv = ed25519.Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(data["sign_priv"])
        )
        manager.sign_pub = ed25519.Ed25519PublicKey.from_public_bytes(
            base64.b64decode(data["sign_pub"])
        )
        return manager


# -----------------------------
# HYBRID ENCRYPTION WITH SIGNATURE
# -----------------------------
def hybrid_encrypt_with_signature(
    plaintext: str,
    peer_keys: HybridPQKeyManager,
    identity_keys: IdentityKeyManager,
    session_id: Optional[str] = None
) -> dict:
    """
    Encrypt a message with PQ hybrid scheme and attach a signature
    of the ephemeral X25519 public key.
    """
    envelope = hybrid_encrypt(plaintext, peer_keys, session_id)

    eph_pub_bytes = base64.b64decode(envelope["x25519_pub"])
    signature = identity_keys.sign(eph_pub_bytes)
    envelope["x25519_pub_sig"] = base64.b64encode(signature).decode("utf-8")

    return envelope


# -----------------------------
# HYBRID DECRYPTION WITH SIGNATURE VERIFICATION
# -----------------------------
def hybrid_decrypt_with_signature(
    envelope: dict,
    my_keys: HybridPQKeyManager,
    peer_identity_pub: ed25519.Ed25519PublicKey,
    replay_cache: Optional[ReplayCache] = None,
    allowed_skew: int = 3600,
    replay_ttl: int = 3600
) -> str:
    """
    Verify the ephemeral X25519 pubkey signature before decrypting.
    Raises RuntimeError if verification fails.
    """
    eph_pub_bytes = base64.b64decode(envelope["x25519_pub"])
    sig_bytes = base64.b64decode(envelope.get("x25519_pub_sig", ""))

    if not peer_identity_pub.verify(sig_bytes, eph_pub_bytes):
        raise RuntimeError("Ephemeral X25519 pubkey signature verification failed! Possible MITM.")

    return hybrid_decrypt(envelope, my_keys, replay_cache, allowed_skew, replay_ttl)
