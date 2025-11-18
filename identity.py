from cryptography.hazmat.primitives.asymmetric import ed25519

# -----------------------------
# LONG-TERM SIGNING KEY (IDENTITY)
# -----------------------------
class IdentityKeyManager:
    def __init__(self):
        self.sign_priv = ed25519.Ed25519PrivateKey.generate()
        self.sign_pub = self.sign_priv.public_key()

    def sign(self, message: bytes) -> bytes:
        return self.sign_priv.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self.sign_pub.verify(signature, message)
            return True
        except Exception:
            return False

    def export_keys(self) -> dict:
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
        manager = IdentityKeyManager.__new__(IdentityKeyManager)
        manager.sign_priv = ed25519.Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(data["sign_priv"])
        )
        manager.sign_pub = ed25519.Ed25519PublicKey.from_public_bytes(
            base64.b64decode(data["sign_pub"])
        )
        return manager

# -----------------------------
# UPDATED HYBRID ENCRYPT WITH SIGNATURE
# -----------------------------
def hybrid_encrypt_with_signature(plaintext: str, peer_keys: HybridPQKeyManager,
                                  identity_keys: IdentityKeyManager,
                                  session_id: Optional[str] = None) -> dict:
    envelope = hybrid_encrypt(plaintext, peer_keys, session_id)

    # Sign the ephemeral X25519 pub key
    eph_pub_bytes = base64.b64decode(envelope["x25519_pub"])
    signature = identity_keys.sign(eph_pub_bytes)
    envelope["x25519_pub_sig"] = base64.b64encode(signature).decode("utf-8")
    return envelope

# -----------------------------
# UPDATED HYBRID DECRYPT WITH VERIFICATION
# -----------------------------
def hybrid_decrypt_with_signature(envelope: dict, my_keys: HybridPQKeyManager,
                                  peer_identity_pub: ed25519.Ed25519PublicKey,
                                  replay_cache: Optional[ReplayCache] = None,
                                  allowed_skew: int = 3600,
                                  replay_ttl: int = 3600) -> str:
    # Verify ephemeral X25519 pub signature
    eph_pub_bytes = base64.b64decode(envelope["x25519_pub"])
    sig_bytes = base64.b64decode(envelope.get("x25519_pub_sig", ""))
    if not peer_identity_pub.verify(sig_bytes, eph_pub_bytes):
        raise RuntimeError("Ephemeral X25519 pubkey signature verification failed! Possible MITM.")

    # Proceed with standard hybrid decryption
    return hybrid_decrypt(envelope, my_keys, replay_cache, allowed_skew, replay_ttl)
