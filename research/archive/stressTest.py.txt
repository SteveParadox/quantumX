# -----------------------------
# SIMULATE MITM / IMPERSONATION ATTEMPT
# -----------------------------
print("\n=== MITM Attack Simulation ===")

# Eve tries to impersonate Alice
eve = HybridPQKeyManager()  # Attacker generates her own keys

# Eve intercepts Alice's envelope and tries to resend it
try:
    # Eve modifies envelope (pretend she is Alice)
    tampered_envelope = envelope.copy()
    # Optionally, she could replace the ed25519_pub with her own
    tampered_envelope["ed25519_pub"] = base64.b64encode(
        eve.ed25519_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
    ).decode()

    # Bob attempts decryption
    hybrid_decrypt(
        envelope=tampered_envelope,
        my_keys=bob,
        replay_cache=replay_cache,
        sender_counter_cache=sender_counter_cache,
        expected_sender_ed_pub_b64=envelope["ed25519_pub"],  # Expect Alice, not Eve
        verify_fingerprint=True
    )
except Exception as e:
    print("MITM attack detected:", e)

# -----------------------------
# MITM WITH COUNTER REUSE
# -----------------------------
try:
    # Eve tries to resend a previously valid envelope without modification
    hybrid_decrypt(
        envelope=envelope,
        my_keys=bob,
        replay_cache=replay_cache,
        sender_counter_cache=sender_counter_cache
    )
except Exception as e:
    print("Replay/counter protection triggered:", e)
