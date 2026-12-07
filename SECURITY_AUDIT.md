> Current follow-up: [PR5 review and R4-001..003 matrix](docs/PR5_REVIEW.md). Earlier stage registers and case counts below retain their historical scope.

# Security findings register

Updated 2026-12-05. Classification: **experimental**; no independent cryptographic
approval, formal proof, FIPS validation or production certification is claimed.

The critical remediation was merged in PR #1, main commit
c6bcc83d64a35fcc018632c22ca6197087a26414. Its source tree matches the tested critical
branch head00a84f5dc8ca3d2c4cb9942df41d53905b4af123. The second-stage remediation is a
separate proposed branch above that merged baseline; its new guarantees do not apply
to main until reviewed merge.

## Critical findings retained and reverified

| Finding | Status | Mechanism / evidence |
|---|---|---|
| QX-001 public constant key derivation | Resolved | Insecure path inert; TLS ephemeral hybrid schedule/Finished; session isolation/transcript mutation/missing confirmation/reflection tests |
| QX-002 simulated hybrid KEX | Resolved | Actual required X25519MLKEM768; independent Go KEX both roles, downgrade rejection, NIST ML-KEM KAT/invalid inputs |
| QX-003 MAC-only plaintext | Resolved | TLS AES-256-GCM only; captured-wire confidentiality, modification/truncation/no partial return tests |
| QX-004 self-asserted trust | Resolved | Verified mutual chain + configured exact SAN/pin/KU/EKU/validity/revocation; default PQ authentication adds strict key/chain checks |
| QX-011 incomplete lifecycle | Resolved | Both roles, provider-owned handshake, readiness and role-aware terminal lifecycle, deadlines/cancellation/resource cleanup tests |
| QX-012 missing receive/dispatch | Resolved | Authenticated bounded framing, ordering/atomic replay checks, locked handlers, malformed/fragmented/concurrent/timeout tests |

The original90 tests passed before high-stage changes. The expanded full suite retains
them and exercises actual cryptography/network endpoints; no crypto mock substitutes
for positive functionality. Historical recovery/assessment remains in
[HISTORY_INVESTIGATION.md](docs/HISTORY_INVESTIGATION.md); old research is inert and
excluded from distributions. It was evaluated, not assumed secure or reinstated.

## All 19 high findings

The authoritative per-ID status, implementation and test evidence are in
[HIGH_SEVERITY_REMEDIATION.md](docs/HIGH_SEVERITY_REMEDIATION.md).

- Partially Resolved: QX-005 (independent strict-PQ TLS incompatibility/provider limits),
  QX-009 (no initiation API for TLS KeyUpdate), QX-026 (hosted CI cannot start).
- Superseded with replacement tests: QX-013, QX-014, QX-015.
- Resolved in documented scope: QX-006, QX-007, QX-008, QX-016, QX-017, QX-018,
  QX-019, QX-020, QX-021, QX-022, QX-023, QX-024, QX-027.

The phase is not declared complete while mandatory requirements remain partial.
No silent fallback, simulated primitive or fabricated verification closes those gaps.

## Residual risks and assurance limits

Provider/draft interoperability and deprecated ML-DSA loading, hosted verification,
external independent review, runtime/platform breadth, memory zeroization, external
hardware custody, automatic PKI status/issuance, distributed business idempotency and
global DDoS protection remain limited or unsupported. Trusted clocks, storage, roots,
pins and cooperative handlers are assumptions. Local encrypted storage does not
protect a compromised process or rollback of authoritative state. Finite replay
retention does not provide indefinite exactly-once execution.

[Threat model](THREAT_MODEL.md), [verification](docs/HIGH_VERIFICATION.md),
[custody](docs/KEY_CUSTODY.md), [providers](docs/PROVIDERS.md) and
[adversarial pass](docs/ADVERSARIAL_REVIEW.md) distinguish implemented controls from
provider guarantees, operational assumptions and unresolved work.

## Post-merge lifecycle corrections

[Dedicated R-001..R-009 register](docs/POST_MERGE_FINDINGS.md) confirms controlled
reproductions against the PR #1 source tree and tracks corrections on latest main
including merged PR #2. R-001..R-008 are resolved within the documented supported
scope. R-009 is partially resolved: actual hosted blocker identified as account
billing lock, but owner action and successful hosted verification remain outstanding.
The implementation remains experimental and not fully verified for merge.

Joint PR review (2026-12-05): see [review evidence](docs/PR_REVIEW.md) for
startup ownership, lifecycle visibility, queue-independent shared termination and
exception-contained revocation notifications. The combined suite passes213 tests
on each supported local Python3.12/3.13/3.14 runtime. Earlier test counts are historical.
The account billing lock still blocks hosted verification; merging at the owner's
request does not resolve R-009 or imply production certification. Linux/procfs,
responsive trusted storage, cooperative scheduling and nonblocking callbacks remain
assumptions; arbitrary worker termination and cross-process instantaneous revocation
are not implemented. quantumX remains experimental.

## Authoritative-state correction in0.5.0

The earlier reports describe their historical source snapshots. Current live
validation uses bounded daemon workers, nonblocking fast guards and monotonic
authority leases (default1s, maximum5s), including idle cross-process invalidation.
TLS requires explicit durable peer RevocationAuthority. Checkpointed peer/replay/
deployment stores open without creating missing history and enforce fixed policy.
Raw verify_manifest authenticates artifacts; DeploymentGate is required for current
local deployment authorization. No TLS primitive, key schedule or v3 wire changes.

The [state/recovery contracts](docs/AUTHORITATIVE_STATE.md), [five-finding register](docs/AUTHORITATIVE_FINDINGS.md)
and [current local verification](docs/AUTHORITATIVE_VERIFICATION.md) supersede older
synchronous/process-local or signature-only descriptions for these paths. Matching
rollback of both DB and checkpoint, selective table restoration, privileged edits,
instantaneous global revocation, arbitrary worker termination and automatic lost-history
reconstruction are not provided. Vault metadata remains an administrative trust boundary.
Blocking16 workers can deny unrelated validation; overload fails closed. File checkpoints
require independent operational protection; no hardware/distributed authority or TUF
implementation is claimed. The implementation remains experimental.

## PR5 follow-up: current corrections

QX-R4-001 preserves consumed encrypted reads/EOF across shutdown ownership transfer;
all shutdown read phases share the wire budget. QX-R4-002 moves sink invocation to
a separate bounded daemon dispatcher, contains clock/sink failures and exposes fixed
drop counters. QX-R4-003 replaces obsolete active architecture/threat/security statements
and indexes historical evidence separately. Additional telemetry-clock admission and
first-phase wire-budget regressions are included. See docs/PR5_REVIEW.md for source
references, negative controls, final verification and exact limits.

Mandatory hybrid TLS, independent peer identity, authority leases and checkpoint
contracts remain unchanged. No broader certification, native preemption or durable
log-delivery guarantee is added.

## SDK surface, 0.6.0

The additive Core API v1 wraps existing authenticated TLS and session ownership.
It introduces no new cryptographic primitives, wire negotiation or trust bootstrap.
Actual-endpoint SDK regression coverage includes fresh session separation, concurrent
configuration reuse, cancellation, identity mismatch, deadlines and failed authority
startup. See [SDK verification](docs/SDK_VERIFICATION.md). Earlier findings retain
their documented status; API compatibility is separate from security assurance.

## PR6 SDK follow-up (0.6.1)

[R6 review](docs/R6_REVIEW.md) tracks terminal-state validation, explicit provider
refresh, nondefault durable authority capacity, retained shutdown results and static
analysis enforcement. Credential refresh is not session revocation; publication and
existing-session ownership are documented separately. Full strict implementation-wide
annotations remain an assurance limitation despite the new all-module checker gate.

## Workload isolation and model checking (2026-12-06)

| Scope | Status and evidence | Limitations |
|---|---|---|
| Security workload interference | Isolated bounded handshake/authority/storage lanes; real TLS succeeds with saturated replay workers; cancellation retains admission | Class isolation, not tenant/process isolation; native GIL blocking remains |
| Duplicate peer validation | One full verification per endpoint via connection-specific authenticate; standalone security remains validating | Distinct credential freshness boundaries retained intentionally |
| Allocation and throughput | Single-chunk authenticated bytes reused; repeatable benchmark and raw evidence | Idle pools retain memory; no overall RSS reduction claimed |
| Authentication/lifecycle/replay model | TLC positive checks and four required counterexample controls | Finite abstraction; no cryptographic or implementation refinement proof |

See [performance](docs/PERFORMANCE.md), [formal scope](docs/FORMAL_VERIFICATION.md)
and [verification](docs/VERIFICATION.md). No cryptographic/wire policy changes.
