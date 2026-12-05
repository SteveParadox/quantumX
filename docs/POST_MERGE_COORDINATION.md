# Coordination with high-severity remediation

The original base was main c6bcc83d64a35fcc018632c22ca6197087a26414. PR #2 head
f6d0fc7cfdaa364c9849a5af27fa84cc0d88ed71 was reviewed for overlap before changes.
It already provided shared close tasks, nonblocking key opening, deadline/queue limits,
managed credentials, strict policy and replay facilities. It did not cover pre-start
socket ownership, bounded stubborn-handler shutdown, independent close waiters or full
reciprocal TLS closure. Its correct controls were preserved, not replaced with weaker
standalone variants.

A detached local integration worktree was used to test the combined architecture;
no high-severity branch ref was updated. Seven conflicts were observed in network,
engine, transport, identity, workflow and two independent harness files. They were
resolved preserving high-stage policy/credential/subscription/expiry/exporter/queue/
wire-budget controls together with synchronous resource ownership and termination.
No application key derivation or new crypto provider was added.

The owner subsequently merged PR #2 into latest main
d250efeb08f0bf4d7d3dd140785f3c458d1d3f60, which has the same source tree as that head.
The corrective branch was moved to that baseline and uses the tested combined result.
The final PR therefore targets current main and does not require a future merge into
the high-severity branch. Neither PR #1 nor #2 was merged by this implementation agent.

Preserved integration contracts:

- Strict default ML-DSA-65 full-chain authentication, explicit classical compatibility,
  mandatory hybrid TLS, immutable policy, independently trusted identities and sanitized
  errors remain unchanged.
- RFC9266 bindings, durable replay/SQLite, key-purpose lifecycle, managed key revocation,
  local/peer expiry and subscription cleanup remain enforced during new termination.
- Admission source/identity/handshake/token budgets remain checked and are released
  exactly once through AcceptedConnection ownership, including pre-start cancellation.
- Engine _operation keeps high-stage queue/deadline/backpressure controls while allowing
  expected close-interrupted operations to fail without cancelling shared cleanup.
- New KeyStore file loading retains the existing isolated ML-DSA public deprecated
  bridge, now using the validated key descriptor. No private CFFI access is introduced.
- Independent Go tests retain both role/exporter/KEX/PQ-incompatibility checks and now
  authenticate reciprocal close_notify. The strict PQ Go interoperability limitation
  remains partial; it was not hidden by the lifecycle changes.
- Existing fuzzing, advisory, static, SBOM, packaging and artifact checks are retained;
  lifecycle churn/report retention is added. No existing check was disabled.

The integrated churn test explicitly configures a finite larger admission burst because
its purpose is lifecycle cleanup, not exceeding production default rate limits. Production
admission defaults are unchanged. Other tests continue validating those default budgets.

Remaining high-stage QX-005 independent strict-PQ TLS compatibility, QX-009 KeyUpdate API
and QX-026 hosted verification limitations are not relabeled resolved. R-009 establishes
the actual billing-lock reason for hosted failure, requiring account-owner action.
Re-run all checks after any further concurrent main changes; temporary integration is
not external independent cryptographic approval or production certification.

## Joint review of PR #3 and PR #4

The owner subsequently requested reviewing and merging both PRs. PR #3 was narrowed
to independently testable managed-key custody/provider-publication guards (154 tests).
Its competing lifecycle changes were withdrawn to prevent conflicting implementations.
The useful startup, eager scheduling, queue, cancellation and shutdown-result tests
were transferred and reconciled here; the current loader deliberately rejects source
mutation rather than adopting PR #3's weaker positive mutation expectation.

PR #4 retains the stronger filesystem, reciprocal TLS and bounded telemetry controls,
and now adds non-serving startup ownership, ShutdownResult snapshots, immediate
CLOSING/peer=None visibility and an internal termination path independent of application
admission capacity. Active network counts remain distinct from pending worker counts.
Administrative shutdown stays forced for every session, including the initiating handler.

The combined result passes 213 tests on each of Python 3.12, 3.13 and 3.14 locally.
Merge order is #3 then #4. Both preserve latest main's README architecture update.
Neither original high-severity branch nor PR #1/#2 is changed. Unrelated source
observations and the billing/strict-PQ interoperability/KeyUpdate limitations remain
explicitly tracked. See PR_REVIEW.md for the final evidence and limitations.
