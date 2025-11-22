Sender Side
───────────────
1. Generate ephemeral X25519 keypair
2. Compute X25519 shared secret with recipient’s X25519 pubkey
3. Generate Kyber KEM ciphertext & shared secret
4. Derive AES key via HKDF from (X25519 shared + Kyber shared)
5. Encrypt plaintext using AES-GCM with derived key
6. Prepare AAD (metadata + ephemeral pubkeys + Kyber ct)
7. Sign (AAD || ciphertext) with sender’s Ed25519 private key
8. Package envelope:
    - version, kex, session_id, timestamp
    - ephemeral X25519 pub
    - Kyber ciphertext
    - hkdf_salt
    - nonce
    - double_ciphertext
    - sender Ed25519 pub
    - signature
    - Ed25519 fingerprint
9. Send envelope to recipient

─────────────────────────────
Recipient Side
─────────────────────────────
1. Receive envelope
2. Check required fields, version, kex, timestamp, replay cache
3. Optionally verify sender Ed25519 pub matches expected
4. Recompute AES key:
    - X25519 exchange with ephemeral pub
    - Kyber decapsulation
    - HKDF derivation
5. Rebuild AAD exactly as sender did
6. Verify Ed25519 signature on (AAD || ciphertext)
    - Fails ⇒ reject (MITM prevented)
7. Optionally verify fingerprint matches sender pubkey
8. Decrypt AES-GCM ciphertext using derived key
9. Mark session_id in replay cache
10. Return plaintext and sender fingerprint
