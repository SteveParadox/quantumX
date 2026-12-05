# High-severity remediation matrix

Date: 2026-12-05. Branch: security/high-severity-remediation.
Base: main c6bcc83d64a35fcc018632c22ca6197087a26414, merging critical PR #1
(head 00a84f5dc8ca3d2c4cb9942df41d53905b4af123, tree
6520833909d50e008d1ca89ea58f1f0a9d2edbd6). The branch was initially prepared above
that head, then moved to the identical-tree merged main baseline. Main was observed
merged during implementation; neither PR was merged by this remediation agent.

The complete six-finding critical baseline passed 90 tests before this phase.
The final expanded suite reruns that baseline with explicit classical fixture policy
and adds real strict-PQ authentication tests. No old protocol is restored.
**Experimental classification remains. The phase definition of done is not met**
where mandatory capabilities/verification remain partial below.

Resolved means the applicable defect is addressed within the documented tested scope,
not external cryptographic approval. Superseded means the vulnerable path is inert/
removed and the replacement is actually tested. Unsupported optional profiles fail
explicitly; they are not simulated implementations.

| Finding | Status | Implementation and observable evidence |
|---|---|---|
| QX-005 PQ authentication/signatures | **Partially Resolved** | Maintained FIPS 204 ML-DSA-65; strict default mutual ML-DSA TLS and entire verified chain, contextual standalone signatures, independent trusted pins. NIST keygen/sigver vectors, Go bidirectional primitive interop and real OpenSSL network tests pass. Strict Go PQ mutual TLS fails certificate-algorithm compatibility and is tested as rejection, not success. Composite/hybrid authentication and SLH-DSA unavailable and explicitly rejected. TLS ML-DSA integration remains draft/provider-dependent. tests/test_high_crypto.py, test_high_conformance.py, test_high_examples.py, test_interop.py. |
| QX-006 key custody/lifecycle | Resolved | EncryptedKeyVault/opaque handles, encrypted PKCS#8, atomic private storage, import consistency, purpose separation, CSR, activation/expiry/rotation/revocation/destruction, bounded lock/records, forbidden plaintext export and opt-in encrypted backups. Actual key/signature/managed-TLS tests cover corruption, mismatches, restart, invalidation and secret-manager errors. No external adapter/hardware erasure claim. test_high_custody_release.py; test_high_crypto.py. |
| QX-007 replay/sequencing | Resolved | TLS + independent ordered directional frame state retained; RFC9266-bound scoped application IDs; atomic durable SQLite claim before handler, finite retention/clock rollback/capacity fail-closed. Concurrent duplicate/restart/state-machine/real-network cross-channel/tenant tests. Exactly-once business transactions remain application responsibility. test_high_replay.py; test_engine.py. |
| QX-008 forward secrecy | Resolved | Fresh ephemeral hybrid TLS enforced; resumption/tickets/cache/early-data APIs unavailable, long-term identities separate from traffic keys. Independent-session/compromise assumptions documented accurately; no PCS claim. test_crypto.py isolation/record reflection; test_high_crypto.py independent bindings; THREAT_MODEL.md. |
| QX-009 separation/session lifecycle | **Partially Resolved** | Provider directional secrets inaccessible, authenticated RFC9266 binding only; terminal cleanup, idle/credential/lifetime/byte/message caps, concurrent close/state isolation tested. Public pyOpenSSL API cannot initiate TLS KeyUpdate; required config/API request explicitly fails. Incoming provider KeyUpdate has no new independent test here. Must adopt reviewed public provider API and test updates before closing. test_high_operations.py; test_engine.py. |
| QX-013 transport correctness | Superseded | Broken custom MockTransport removed from executable/installed scope in critical PR; real TLS byte adapter has explicit contract, no superclass failure or configurable mock. Real sockets, partial-write fault injection, fragmentation, cancellation, backpressure and cleanup tests exercise actual encryption. test_engine.py; test_high_operations.py; test_interop.py. |
| QX-014 verification semantics | Superseded | Broken boolean legacy verify wrapper is inert text. TLS verification and MLDSA65 verify use exception-based semantics (None is success); NIST valid/invalid vectors, context/substitution and Go verification cover replacement. test_high_conformance.py; test_high_crypto.py; test_high_examples.py. |
| QX-015 imports/dependencies | Superseded | Undefined old interfaces removed from active package; explicit quantumx API exports real implementations; no implicit research/OQS imports. Clean wheel install and subprocess example succeed; distribution excludes research/tests. test_high_examples.py and artifact checks. |
| QX-016 executable examples | Resolved | Explicit independently trusted mutual-PQ config; protected passphrase input/inherited FD; installed-wheel separate server/client echo tested. No incoming self-asserted expected identity. test_high_examples.py. |
| QX-017 parsing/serialization | Resolved | Exact v3 + QXM1 schemas, bounds before allocation, canonical field/algorithm/size checks, no unsafe deserialization/trailing bytes. Hypothesis parser/stateful testing and Atheris1M runs with regression corpus. Native provider memory safety is outside Python fuzz coverage. test_parser.py; test_high_replay.py; fuzz/parsers.py. |
| QX-018 channel binding | Resolved | RFC9266 exporter fixed label/context/32-byte output, only from authenticated session. Independent Go/Python endpoints agree in both roles, independent sessions differ; channel transplant fails. test_interop.py; test_high_crypto.py; test_high_replay.py. |
| QX-019 deadlines/cancellation | Resolved | Monotonic connection/handshake/auth/read/write/idle/lifetime/close/handler deadlines, lock waits included, queue admission/cancellation fatal. Real stalled handshake/readiness, backpressure, expiry, lock deadline and interrupted operations tested. Trusted blocking handlers/filesystem calls require operational isolation. test_engine.py; test_high_operations.py; test_high_custody_release.py. |
| QX-020 fail-closed execution | Resolved | Central sanitized failure classes; state/identity/binding invalidated before cleanup; fatal failures never retry/weaken policy. Handler secrecy, socket-secondary failure, readiness invalidation, terminal state tests. test_high_operations.py; test_engine.py. |
| QX-021 authenticated errors/control | Resolved | TLS alerts delegated, sequenced CLOSE inside encrypted transport; no unauthenticated application error handler. Fixed local categories only; handler exceptions sanitized without arbitrary text. Existing truncation/CLOSE/invalid record tests and telemetry regression. test_crypto.py; test_engine.py; test_high_operations.py. |
| QX-022 resource resilience | Resolved | Connection/handshake/source/identity admission, bounded token history/queues/frames/wire/session bytes, cooperative yields/backpressure, durable store/vault caps. Real hostile sockets, backlog/queue/timeouts, finite replay capacity and isolated60s soak/flood measurements. No global DDoS capacity claim. test_high_operations.py; tests/soak.py; high-verification-results.json. |
| QX-023 agility/downgrades | Resolved | Immutable versioned central policy, explicit compatibility profile, strict configured algorithms/revision/types; actual negotiated properties checked before handlers. No hybrid-auth/SLH/required-KeyUpdate/classical-KEX fallback; policy snapshot telemetry. test_high_crypto.py; test_interop.py; test_crypto.py. |
| QX-024 network transport | Resolved | Real async verified client/server adapters retained/hardened; bounded retry only before TLS, admission/health/cancellation; independent Go hybrid/classical-certificate interop plus PQ Python endpoints and installed CLI. No pooling needed for single-owner sessions. test_interop.py; test_high_examples.py; test_high_operations.py. |
| QX-026 supply chain/CI | **Partially Resolved** | Exact locks, pinned build/actions/tools, least privilege and scheduled scans, lint/static/security/tests/examples/fuzz/resilience workflow, CycloneDX runtime SBOM + source hashes + tested detached MLDSA release-signing mechanism. Local checks pass. Hosted main startup_failure and high-branch pre-step matrix failures prevent hosted verification; production release trust must be provisioned independently. No release was signed/published. docs/RELEASING.md; test_high_custody_release.py. |
| QX-027 documentation/assurance | Resolved | README/SECURITY/threat/architecture/provider/wire/custody/release/evidence/register updated with exact profiles, assumptions, partial findings and experimental gates. No certification/formal-proof/full-independent-PQ-TLS claim. This matrix and HIGH_VERIFICATION.md. |

## Critical regression reconciliation

QX-001/002/003/004/011/012 remain resolved in the merged critical foundation and
proposed high branch under the tested scope. TLS still exclusively owns confidential
key establishment and AEAD; required hybrid selection, independent trust, Finished,
readiness and authenticated bounded dispatch remain mandatory. The public RFC9266
binding is not used as an encryption secret. Default PQ policy strengthens identities;
existing classical certificates require explicit compatibility, never automatic retry.
The entire original90-test suite was retained (fixture policy now explicit).

## Blockers and next priorities

1. Resolve provider-compatible strict ML-DSA mutual TLS interoperability and remove
   deprecated loading bridge when a maintained public binding is available. Evaluate
   reviewed composite authentication/SLH only after actual provider support and tests.
2. Adopt a public reviewed TLS KeyUpdate API; add independent incoming/outgoing update,
   epoch/usage/lifecycle tests. Existing bounded termination/reconnect remains enforced.
3. Inspect repository Actions startup diagnostics, rerun all hosted matrix jobs and
   establish protected review/release trust. No startup reason is inferred from missing logs.
4. Obtain genuinely independent external cryptographic/implementation review, expand
   fuzz duration/native sanitizers, platform/provider/network failure testing and load
   measurements. Local same-agent adversarial review is not independent assurance.
5. Integrate managed PKI/CRL freshness/rotation and optional external custody through
   reviewed interfaces. Deployment supervisors must bound blocking code/storage and
   supply network-edge DDoS controls. Durable business transactions need application design.
