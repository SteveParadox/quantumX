# Critical remediation findings register

Date: 2026-12-04. Base: main at a774ea8598d04f64c846343c5fa7746bebdfcab8.
Branch: security/critical-cryptographic-remediation.

**Classification remains experimental.** Resolved below means the identified vulnerable
execution path has been removed/replaced and the stated regression evidence passes.
It does not mean the implementation has external cryptographic approval or certification.

## Critical findings

| Finding | Status | Remediation | Supporting automated evidence |
|---|---|---|---|
| QX-001: keys derived from public constant input | Resolved | Custom transcript HKDF/Finished removed from executable code. OpenSSL TLS 1.3 uses genuine ephemeral hybrid establishment, transcript authentication, Finished and separate directional traffic keys. No production secret export. | test_qx001_qx002_real_hybrid_key_confirmation_and_session_isolation; test_qx001_transcript_tampering_is_fatal; test_qx001_missing_key_confirmation_cannot_establish; reflection/cross-session ciphertext rejection |
| QX-002: advertised but incomplete hybrid KEX | Resolved | Real OpenSSL X25519MLKEM768 required; legacy Kyber and OQS are inert research. Actual negotiated group/cipher/version/ALPN checked. Classical negotiation is rejected before confirmation/application access. | Independent Go client and server interop; classical-only peer rejection; NIST ACVP ML-KEM-768 KAT; real encapsulation/decapsulation; malformed ML-KEM encoding, zero X25519 and bad key-share length tests |
| QX-003: HMAC-protected plaintext | Resolved | TLS_AES_256_GCM_SHA384 record encryption replaces all late-message encoding. TLS authenticates before releasing record plaintext; complete frames are validated before handler delivery. | Wire plaintext-marker absence; real bidirectional echo; modified/truncated/reflected TLS records rejected with no partial application return |
| QX-004: incoming message establishes its own trust | Resolved | Mandatory mutual TLS, independent CA roots, exact configured DNS SAN and SPKI pin, leaf KU/EKU/validity/key policy. Explicit pin denylist and optional CRLs. | Valid mutual identities; key/name substitution, unknown root, invalid signature/usage, expired/revoked certificates/pins and missing client certificate rejected; network tests prove no handler on policy failure |
| QX-011: incomplete server handshake lifecycle | Resolved | Role-aware client/server TLS adapter, separate application lifecycle, encrypted policy readiness, deadlines, idle expiry, cancellation, terminal failure and cleanup. | Full sockets lifecycle; no pre-auth I/O; invalid transition/reuse rejected; interrupted/slow handshakes; shutdown/start races, idle expiry and active socket cleanup |
| QX-012: absent receive/dispatch pipeline | Resolved | SecureTransport boundary; strict bounded binary framing; sequenced authenticated receive/dispatch; atomic replay commit and ordered handlers; bounded time/bytes/connections/backpressure. | Fragmentation/coalescing; unknown types/flags/version, oversize/replay/order rejection; concurrent dispatch exactly once per sequence; parser property/fuzz tests; handler timeout and admission/byte budgets |

Details are in tests/test_crypto.py, test_conformance.py, test_identity.py,
test_engine.py, test_parser.py and test_interop.py. [Verification report](docs/VERIFICATION.md)
records the actual commands, backend versions, outcomes and evidence limitations.

## Supporting findings and disposition

| Item | Status | Disposition |
|---|---|---|
| Broken imports / undefined hybrid interfaces | Resolved in active scope | Installed quantumx package and configured demo use defined interfaces; removed v2 modules cannot be imported |
| Incorrect boolean interpretation of verify() | Resolved in active scope | Legacy signature wrappers removed; OpenSSL performs TLS proof/signature verification and failures terminate |
| MockTransport.send always raises | Resolved in active scope | Broken executable mock removed; preserved as text/evidence; real TLS/socket tests replace it |
| Secrets in diagnostic output | Resolved in active scope | No key logging or secret export configured; fixed telemetry codes only; historical secret-printing demo is inert |
| Replay state mutated before authentication / non-atomic caches | Resolved in active scope | TLS authentication precedes parsing; connection-local lock covers complete-frame check and commit |
| Unbounded permissive binary parsing | Resolved in active scope | Exact 20-byte header, known kind/version/flags, length cap before body read, absolute frame deadline |
| Unencrypted/mismatched key persistence | Resolved in active scope | Encrypted PKCS#8 only, key/cert match validated, bounded file, POSIX ownership/mode checks; no export API |
| Startup/close race and self-wait/cancellation | Resolved | Startup reservation, close-during-start handling, cancel-before-wait cleanup, handler self-exclusion; regression tests |
| Closing still appears established / idle sessions persist | Resolved | CLOSING set before termination awaits, identity cleared; independent idle expiry timer |
| Unreproducible dependencies / no CI | Partially Resolved | Exact locks and locally validated automated workflow implemented; hosted startup_failure occurs before jobs, with no diagnostic available through the connected API |

No historical implementation is asserted to be cryptographically sound. The pre-overwrite
OQS code performed genuine library exchanges but retained optional trust, unsafe replay
updates, long-term KEM recipient keys, unreviewed application composition and ineffective
wiping. It was recovered for comparison, not reinstated as a provider.

## Remaining risks and limitations

| Risk | Status / effect | Next action |
|---|---|---|
| External independent cryptographic review | Unresolved assurance requirement; experimental status retained | Commission a reviewer independent of this implementation |
| Post-quantum authentication | Unimplemented; future active quantum impersonation remains possible against classical certificates | Evaluate reviewed ML-DSA/hybrid TLS authentication and PKI deployment |
| Group offer restrictions | Binding-dependent limitation; rejected classical TLS handshakes may occur, no weaker application session is allowed | Adopt a public maintained binding group-list API when available and keep post-checks |
| Revocation/rotation operations | Snapshot policies only, optional supplied CRLs, no OCSP or automatic refresh | Integrate managed issuance, CRL freshness and controlled provider replacement; terminate revoked live sessions |
| Memory/endpoint compromise | No verified zeroization or hardware key isolation | Review HSM/KMS adapters, OS hardening, core-dump policy and secret-manager integration |
| Distributed operation replay | Per-session sequencing only; fresh-session resubmission is possible | Add application operation IDs and transactional durable idempotency if needed |
| DDoS / hostile authorized peers | Local limits are implemented; no global DoS guarantee or quantified load capacity | Broader load/soak tests and infrastructure admission/rate limits |
| Dependency and provider vulnerabilities | Automated advisory check is point-in-time evidence, not absence proof | Monitor advisories, patch locked versions, repeat provider/interop validation |
| Hosted CI startup / platform coverage | Unresolved verification blocker: push/PR runs fail before jobs; local Linux/Python 3.12 checks and workflow lint pass | Owner must inspect Actions startup diagnostic; then validate Python 3.12/3.13/3.14 matrix and broader platforms |
| Wire/API backward compatibility | Deliberate v2 break; no insecure compatibility mode | Migrate callers explicitly to v3 sessions |

No newly discovered critical/high-severity defect is intentionally left open in the
remediated shipped paths. Broader assurance, operational gaps and unsupported features
remain explicitly listed above. See [separate adversarial pass](docs/ADVERSARIAL_REVIEW.md).
