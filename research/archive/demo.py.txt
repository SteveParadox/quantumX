import time
from pprint import pprint

# Assuming the previous module is imported as pq

# -----------------------------
# SETUP TWO PARTIES
# -----------------------------
alice = HybridPQKeyManager()
bob = HybridPQKeyManager()

# Optional: save/load keys for persistence
# pq.save_keys(alice, "alice_keys.json", passphrase="secret")
# pq.save_keys(bob, "bob_keys.json", passphrase="secret")

# -----------------------------
# SHARED REPLAY/COUNTER CACHE
# -----------------------------
replay_cache = ReplayCache()
sender_counter_cache = {}

# -----------------------------
# ALICE SENDS MESSAGE TO BOB
# -----------------------------
plaintext = "Hello Bob! This is a confidential PQ message."
envelope = hybrid_encrypt(
    plaintext=plaintext,
    peer_keys=bob,
    signer=alice,
    session_id=None,
    use_ephemeral_kyber=True,
    sender_counter=1
)

print("=== Envelope Sent ===")
pprint(envelope)

# -----------------------------
# BOB RECEIVES MESSAGE
# -----------------------------
decrypted_text, sender_fp = hybrid_decrypt(
    envelope=envelope,
    my_keys=bob,
    replay_cache=replay_cache,
    allowed_skew=3600,
    replay_ttl=3600,
    expected_sender_ed_pub_b64=envelope["ed25519_pub"],
    verify_fingerprint=True,
    sender_counter_cache=sender_counter_cache
)

print("\n=== Decrypted Message at Bob ===")
print("Message:", decrypted_text)
print("Sender Fingerprint:", sender_fp)

# -----------------------------
# REPLAY TEST
# -----------------------------
try:
    hybrid_decrypt(
        envelope=envelope,
        my_keys=bob,
        replay_cache=replay_cache,
        sender_counter_cache=sender_counter_cache
    )
except Exception as e:
    print("\nReplay detection test:", e)

# -----------------------------
# SEND SECOND MESSAGE WITH COUNTER INCREMENT
# -----------------------------
envelope2 = hybrid_encrypt(
    plaintext="Second message, counter increments!",
    peer_keys=bob,
    signer=alice,
    session_id=None,
    use_ephemeral_kyber=True,
    sender_counter=2
)

decrypted_text2, _ = hybrid_decrypt(
    envelope=envelope2,
    my_keys=bob,
    replay_cache=replay_cache,
    sender_counter_cache=sender_counter_cache
)
print("\n=== Decrypted Second Message ===")
print(decrypted_text2)
