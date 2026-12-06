> Historical source snapshot; see [current verification](VERIFICATION.md) and [PR5 follow-up](PR5_REVIEW.md). Its case counts and fingerprints are not evidence for later revisions.

# Authoritative-state verification

Date2026-12-05. Baseline main b1da9263809c12efc29aa7ae7a647768295e9603.
Package0.5.0, branch security/authoritative-state-hardening. All results here are LOCAL;
no hosted execution or external independent security review is claimed by this report.
Historical reports for earlier branches are not evidence for this source tree.

## Automated behavior

**251 tests pass on each of CPython3.12.16,3.13.5 and3.14.10**, with zero
failures/errors/skips (753 executions). Linux x86-64; pyOpenSSL26.5.1,
cryptography51.0.1/OpenSSL4.1.1, Go1.27.4 and uv0.13.9.

The original critical/high/lifecycle suite remains active. Existing direct-constructor
negative credential tests now pass an explicit persistent authority so rejection still
tests the intended certificate/key defect, rather than accidentally passing because
the new authority argument is absent. Installed-wheel standalone client/server examples
use actual provisioned checkpointed authorities and encrypted credential descriptors.

Five behavior regressions fail against the exact baseline: synchronous event-loop
credential validation, peer revocations forgotten on restart, replay DB loss silently
reinitialized, accepted replay after whole-DB rollback and incompatible retention
policies. A small test factory adapts the old bootstrap API; no crypto operations are
mocked. These same cases pass after correction.

New tests cover actual independent processes revoking idle PQ-authenticated sessions
through peer and managed-key authorities, plus concurrent independent-process replay
claims (exactly one reservation). Controlled storage blocking leaves another real TLS
session responsive, and invalidates the stalled session. Cancellation retains all16
occupied worker slots until real work exits. Committed reservations survive cancellation.
Checkpoint-before-commit fault injection makes reopened state unavailable instead of
silently discarding security history. Missing/rolled-back/corrupt checkpoints and
incompatible policy/capacity fail closed. Active replay policy is immutable.

Release tests generate actual ML-DSA keys, sign real manifests and verify their artifacts.
The historical signature still verifies while DeploymentGate rejects its old sequence.
Policy generation/floor rollback, expired/unlisted releases, clock rollback and database
rollback fail. Strict parser cases reject duplicate keys, noncanonical/nonfinite values
and oversized allowlists. Existing stateful replay and parser properties exercise the
new persistence backend too.

Independent Go/Python tests retain both TLS roles with actual required hybrid KEX,
mutual classical certificate compatibility, matching RFC9266 bindings and reciprocal
TLS close_notify. Independent bidirectional ML-DSA operations and NIST known-answer
cases pass. Strict-PQ Go TLS certificate compatibility remains unsupported and its
negative tests remain enforced; this is not full-PQ Go TLS interoperability evidence.

## Adversarial follow-up

A newly introduced cached-validation expiry boundary failed before correction: the
fast guard must compare cached LOCAL expiration as well as peer expiration, even before
timer delivery. It now does. Invalid/past/nonfinite expiry cannot establish a session.
Bounded shared/exclusive process locks protect paired database/checkpoint reads and
writes from transient split-state observations. Secondary authority timer/task cleanup
errors cannot prevent state invalidation or socket cleanup.

This pass is the same implementation agent reviewing separate execution paths, not an
external independent audit or proof. Checkpoint trust assumptions and unsupported
co-rollback/selective restores remain foregrounded in AUTHORITATIVE_STATE.md.

## Fuzzing, resource and supply-chain evidence

- Atheris/libFuzzer1,000,000 executions; no crash; Python coverage76/features91,
  peak54MiB. Includes framing, application messages and stored deployment allowlists.
  Native sanitizer hooks unavailable; native OpenSSL/SQLite implementations were not
  instrumented by this run.
- Final30.000-second isolated churn:2,932 completed fresh TLS connections, four
  concurrent under cap8; peak32 sampled asyncio tasks,45,520KiB RSS. FDs7 before/after;
  no remaining owned connections or connection tasks. This benchmark explicitly uses
  the classical-certificate compatibility profile while requiring genuine hybrid KEX;
  strict PQ authentication is exercised by other network tests. Finite admission bursts
  are increased only for this cleanup workload. No production-capacity claim.
- Ruff lint/format, Bandit, Go vet/gofmt, actionlint and redacted Gitleaks pass.
  uv lock --check passes. Full locked runtime/dev/fuzz advisory enumeration finds no
  known vulnerabilities; runtime CycloneDX SBOM generation is retained.
- Runtime bounds now explicitly support Python>=3.12,<3.15. Locked third-party package
  versions are unchanged; only this project's0.5.0 metadata and unsupported3.15 wheel
  alternatives/resolution markers changed. No new runtime dependency/provider.
- Two same-source/same-platform builds compare byte-for-byte after the documented
  SOURCE_DATE_EPOCH/sdist normalization; wheel/sdist exclude research and test modules.
  Private signing keys are not generated for release publication by these checks.

Exact per-case/runtime results, source fingerprints, baseline failures and workload
measurements are in authoritative-verification-results.json. Reproduce using the same
commands as docs/VERIFICATION.md, including QUANTUMX_GO when Go is outside PATH. CI
retains all mandatory checks and adds lock consistency; no advisory or interoperability
check is made optional to obtain a passing result. This report does not claim hosted CI.
