> Historical source snapshot; see [current verification](VERIFICATION.md) and [PR5 follow-up](PR5_REVIEW.md). Its case counts and fingerprints are not evidence for later revisions.

# Joint review of open PRs #3 and #4

Reviewed 2026-12-05 at the repository owner's instruction to revise and merge.
Original reviewed heads: #3 059cfe3e799d27b95bc537afa25bdecf0ff87a2b;
#4 2102a5c92176abb96ae485f42c9e79a55155fe5e. Main baseline1bb4893.
This is a separate same-agent adversarial pass, not external cryptographic review.

## Changes and reproduced regressions

| Observation | Evidence and correction |
|---|---|
| Conflicting lifecycle implementations in both PRs | Compared every changed file. Narrow #3 to custody and provider-publication guards; retain its useful lifecycle cases in #4. Preserve stronger file mutation rejection, reciprocal TLS shutdown, fixed telemetry and existing public APIs; add ShutdownResult as a compatible return value. |
| Public session remains established during close intent | A real TLS queued-write/waiter regression fails at original #4. state now reports CLOSING and peer=None immediately, with guarded internal transport access for admitted writes and cleanup. |
| Saturated application admission can defeat orderly close | With max_pending_operations=1 and a queued writer, the original close owner fails. Its single internal writer path now bypasses application admission while retaining sequence/byte/absolute deadline enforcement. |
| Cancelled termination owner before execution leaves invalid intermediate state | Both Session and TLSStream owner cancellation cases fail at original #4. Completion callbacks now abort deterministically, including owners that never run. Waiter cancellation remains shielded. |
| Startup cancellation and shutdown race | Listener ownership previously followed automatically serving start_server. Non-serving creation publishes ownership before start_serving; cancellation closes it. Shutdown waits for startup only until its deadline and reports pending startup, including late listeners. Real listener/barrier tests exercise the paths. |
| Callback and logging failure interrupts other revocation notifications | Confirmed pre-fix: revoke raises from logger and never invokes the next callback. Bounded exception-contained telemetry now records notification failures; subsequent callbacks execute and the committed revocation stays enforced. |
| Shutdown result and worker/resource accounting differ | New integration contract tests, not claims of exploitable defects. One immutable result snapshot is shared, while health distinguishes resources from live handlers. Forced cleanup invalidates the initiating handler too. |

Four focused behavior tests fail against original #4 before corrections; the
revocation logger test separately fails before its fix. Tests use real PQ TLS for
lifecycle paths. Fault injection controls tasks, locks, file mutation or callbacks,
not cryptographic primitives. Original critical and high-stage tests are retained.

## Verification

- Custody-only #3:154 tests passed, Ruff lint/format and Bandit passed.
- Combined #4:213 tests passed on each of Linux/Python3.12.16,3.13.5,3.14.10;
  zero failures, errors or skips. Independent Go1.27.4 TLS client/server tests retain
  mandatory hybrid KEX, authenticated classical identity compatibility, RFC9266 binding
  and reciprocal close_notify; independent ML-DSA operations and NIST KATs pass.
- One million Atheris parser executions, no crash, cov61/features76,53MiB. Native
  sanitizer hooks unavailable; no claim of instrumenting native TLS or ML-KEM.
-30.008-second controlled churn:13,608 fresh connections/four concurrent/cap8;
  peak19 sampled asyncio tasks/42,296KiB RSS; FDs7 before/after; no remaining owned
  connections or connection tasks. Increased finite test admission bursts are explicit.
- Ruff lint/format, Bandit, Go vet/gofmt, actionlint, redacted Gitleaks pass.
  Complete locked dependency advisory scan: no known vulnerabilities. Wheel/sdist
  isolation and runtime CycloneDX SBOM verified. Two documented normalized builds
  are byte-identical. No dependency changes. CI audits the complete locked export,
  including optional fuzz dependencies, without redundant pip re-resolution; failures
  remain fatal.

## Merge and assurance limits

Merge order: custody-only #3 then integrated #4. Latest main's documentation is
preserved. No cryptographic provider/primitive/key schedule was replaced. TLS remains
responsible for hybrid establishment, key derivation, Finished, record AEAD and alerts.
Local policies, PKI/name/SPKI authorization, replay and bounds remain mandatory.

GitHub's visible run47495791001 annotation explicitly identifies an account billing
lock; subsequent workflow jobs have no steps. Hosted CI has not passed. No required
checks are disabled and no branch protections are changed. The owner must resolve
the lock through Billing and licensing/Support and rerun the complete matrix.
The owner's subsequent merge instruction does not establish full hosted verification.
R-009 stays partially resolved. No financial/account changes were made.

Strict-PQ Go TLS certificate compatibility and initiating KeyUpdate remain unsupported
and fail explicitly. Synchronous custody requires responsive trusted storage/resolvers;
cross-process invalidation is not instantaneous, and revocation registries must be
repopulated under the deployment's trust policy after restart. Administrative server
stop forcibly invalidates network access; arbitrary Python tasks/side effects cannot
be killed or rolled back. Use process isolation for enforceable worker termination.
Other PR #3 source observations remain tracked without being promoted to verified
exploits or resolved findings. quantumX remains experimental pending external review.
