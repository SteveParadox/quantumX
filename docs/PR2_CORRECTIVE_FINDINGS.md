# PR #2 corrective findings register

Baseline: merged main d250efeb08f0bf4d7d3dd140785f3c458d1d3f60 (PR #2 head f6d0fc7cfdaa364c9849a5af27fa84cc0d88ed71).

This is an incremental corrective branch, not completion of the remediation programme. Source observations are not runtime reproductions. No tests have been executed in the authoring environment; the repository could not be cloned there. Retain the experimental classification.

| Finding | Severity | Component / observation | Disposition |
|---|---|---|---|
| QX-R2-001 | High | keystore.py: direct VaultTLSCredentials construction bypassed the factory purpose guard; configure called a lifecycle-only check | Partially resolved: authoritative transport-purpose checks cover configure, active check, expiration and subscriptions; managed key SPKI and metadata algorithm validated; regression cases added in tests/test_high_custody_release.py; execution and alternate adapter audit pending |
| QX-R2-002 | High | transport.py: synchronous provider.check_active on networking path | Unresolved; bounded async validation and freshness design pending |
| QX-R2-003 | High | network.py: create_task after admission | Partially resolved: bounded authoritative connection records precede scheduling; task completion owns idempotent socket/reservation cleanup, including pre-start cancellation and failed task creation; runtime verification pending |
| QX-R2-004 | High | network.py: close gathers tasks without independent completion deadline | Partially resolved: one shielded shutdown coordinator, configurable absolute deadline, forced network invalidation and retained unfinished task accounting; runtime verification pending |
| QX-R2-005 | High | engine.py: close exception path cancels shared close task | Partially resolved: one close owner, admission barrier before scheduling, shielded waiters, absolute owner deadline and serialized local/remote termination; runtime verification pending |
| QX-R2-006 | Medium | keystore/provider/revocation/transport: cross-process invalidation | Unresolved; runtime reproduction pending |
| QX-R2-007 | Medium | keystore.py: validation and PEMKeyStore.configure are separate operations | Partially resolved: supported vault lifecycle mutations serialized with loading; revalidation before/after configuration and before provider publication; encrypted key snapshot bound to authoritative SPKI; runtime and independent-process verification pending |
| QX-R2-008 | Medium | revocation.py: durable peer state | Unresolved; runtime reproduction pending |
| QX-R2-009 | Medium | replay/messages: durable recovery and policy consistency | Unresolved; source and runtime investigation pending |
| QX-R2-010 | Medium | network.py: per-rejection logging | Unresolved |
| QX-R2-011 | Medium | identity.py: bounded read without actual length validation; common filesystem handling pending | Partially resolved: actual private-key read bound enforced and ML-DSA provider consumes a validated encrypted snapshot; broader filesystem abstraction pending |
| QX-R2-012 | Medium | transport.py: single TLS shutdown invocation | Unresolved |
| QX-R2-013 | Medium | release.py: independently trusted release authorization | Unresolved; source and runtime investigation pending |
| QX-R2-014 | Reconciliation | PR #1 lifecycle findings R-001 through R-009 | Unresolved; reconcile rather than duplicate implementations |

## Verification and limitations

- Original PR #2 workflow run 47495791001 failed; jobs for Python 3.12, 3.13 and 3.14 reported failure without step summaries. Administrative root cause not established.
- No new runtime, cryptographic, interoperability, fuzzing, multi-process, performance or hosted verification is claimed.
- QX-005, QX-009 and QX-026 remain partially resolved per the previous PR; no new evidence changes that disposition. Reassess all 27 original findings before claiming completion.
- Preserve mandatory standardized hybrid TLS, strict ML-DSA authentication, independent peer trust and fail-closed behavior.
- Remaining integration, migration, assurance and PR #1 reconciliation are mandatory merge gates for the full remediation programme.

## PR #3 follow-up review

- The initial purpose-only guard did not bind the loaded private key to the vault record. A substituted matching certificate/key pair could otherwise satisfy TLS key consistency. The local loader now validates the actual key SPKI and uses the validated encrypted bytes for ML-DSA provider loading; TLS private-key consistency binds the loaded certificate to that key.
- Metadata parsing rejects algorithm/SPKI inconsistencies, noncanonical SPKI encoding and classical signing purposes. Direct managed TLS subscription and expiration access enforce transport purpose and active lifecycle state.
- Supported lifecycle operations share the vault lock during configuration. Active state is rechecked after secret resolution, after TLS loading, and immediately before provider context publication. Existing per-operation checks remain mandatory.
- The vault metadata does not encode a local DNS authorization policy; matching SPKI is not independent authorization of a certificate's asserted name. Peer PKI and independent peer pin/name checks remain unchanged.
- Vault directory ownership is still the administrative trust boundary. This is not protection against malicious replacement of authoritative metadata, arbitrary code running in the process, or every filesystem rollback. A raw caller-supplied SSL.Context must be discarded if configuration raises; only TLSProvider controls publication of its own context. The final check does not make future revocation instantaneous across processes. Synchronous credential loading and network activity checks remain separate unresolved concerns.
- Added real-key tests for matching-pair substitution, malformed algorithm metadata, expiry during resolution/loading, revocation before provider publication, and mutation of the original key after validation. The existing active managed TLS roundtrip remains positive coverage. Fault injection controls scheduling/file changes, not cryptographic primitives. Tests are unexecuted in this environment.

## Lifecycle hardening follow-up

- Connection records own the accepted writer, source reservation, handshake reservation, authenticated identity reservation, stream, session and task. Registration precedes scheduling; completion callbacks release quotas even when the coroutine never starts. Failed task creation closes the unstarted coroutine and rolls back active reservations; consumed rate-limit tokens are deliberately not refunded.
- Server shutdown is terminal and shared. `Server(..., shutdown_timeout=2.0)` configures an absolute deadline independent of individual connection deadlines. `await server.close()` returns a `ShutdownResult` snapshot: forced connections, pending handlers, startup pending, listener closed and complete. An unfinished handler retains its registry slot until it exits, even after network access is invalidated. A handler initiating shutdown can complete its own graceful session close without awaiting itself; its task may therefore appear pending in the snapshot. Repeated close calls return the same snapshot; current accounting remains available via health.
- Listener startup uses a non-serving listener until ownership is established. A listener arriving after shutdown is closed without serving. A stalled startup can outlive the shutdown deadline and is reported explicitly.
- Session close marks an admission barrier before scheduling one owner, shares that owner with remote application CLOSE, shields it from individual caller cancellation, and bounds lock acquisition and transport shutdown with an absolute deadline. Already admitted writes may finish; queued and new application operations are rejected. Pending I/O errors or fatal abort win over graceful closure. The internal termination owner bypasses ordinary pending-operation admission, but still enforces frame sequence and byte limits.
- Resumed TLS I/O checks that the provider connection still exists. Reciprocal TLS close_notify, simultaneous shutdown interoperability and full truncation classification remain QX-R2-012 work; the application CLOSE owner is not evidence of clean reciprocal TLS closure.
- Cooperative event-loop scheduling and nonblocking transport cleanup are required. Python cannot forcibly stop arbitrary application code, blocking native calls or a stalled event loop; use process isolation for stronger termination guarantees. Shutdown results do not claim such termination. Application handlers may retain previously delivered data or perform unrelated side effects after cancellation; they cannot regain access through the invalidated session.
- Added `tests/test_lifecycle_hardening.py` for real TCP/TLS admission, cancellation before execution, eager scheduling, task creation failure, queued/late operations, waiter isolation, single CLOSE emission, fatal precedence, cancellation-resistant handlers, handler-initiated shutdown, pending startup and deadline validation. Existing regression tests remain mandatory. No runtime or hosted success is claimed.
