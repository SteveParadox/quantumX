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

## Continuation and concurrent PR #3

Latest main1bb4893aaf4029672a0ac95378168337ec0ec2d3 adds README architecture/benchmark
documentation only. This branch was rebased onto it, preserving that work. Concurrent
draft PR #3, security/post-pr2-corrective-hardening at059cfe3e799d27b95bc537afa25bdecf0ff87a2b,
contains overlapping lifecycle candidates plus relevant managed-key custody guards.
Its branch/PR was not modified or merged.

The focused purpose, canonical metadata, SPKI binding and lifecycle revalidation guards
were reused here because they directly affect credential loading. PEMKeyStore retains
configure(context) and adds the private expected-SPKI loading path; ML-DSA loads the
validated encrypted snapshot. The stricter post-load filesystem mutation rejection is
retained. Four pre-guard real-key control tests fail; the corrected suite passes194.
This is not wholesale adoption or verification of PR #3's competing lifecycle code.

PR #3 must be reconciled after choosing/merging this tested lifecycle implementation;
avoid replaying duplicate network/engine/transport edits or overwriting the loader's
expected-SPKI/snapshot path. Its ShutdownResult API is not introduced here. Other PR #3
findings (asynchronous custody validation, broader durable revocation/replay/release
concerns) remain outside this narrowly verified correction and require their own review.
