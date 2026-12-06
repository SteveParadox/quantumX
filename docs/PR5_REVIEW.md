# PR5 follow-up review: shutdown, telemetry and documentation

Reviewed 2026-12-06 against original PR5 head
`2d0fdfa9edda16c122bd412956221fd112e20d0a` and base main `b1da926`.
This is a separate same-agent adversarial pass, not external cryptographic approval.
Current package is 0.5.0; v3 framing, mandatory hybrid TLS and identity policy are retained.

| Finding | Status | Source evidence, correction and regression coverage |
|---|---|---|
| QX-R4-001: TLS shutdown read race | Resolved in supported scope | `_io` discarded a successful StreamReader result when termination won the completion race. Bytes already consumed from the socket, including close_notify, were unavailable to shutdown. One bounded ciphertext/EOF slot now records completion before the read lock transfers; closing consumes it before another read. Genuine encrypted coalesced CLOSE/alert tests pass with normal and eager scheduling. |
| QX-R4-002: Blocking telemetry | Resolved for sink I/O and contained failures | `flush` called logger.info directly from admission, TLS and shutdown. A blocked sink stalled the event loop. Fixed counters now submit best-effort summaries to one separate daemon worker,64 queued plus one active, and one pending summary per telemetry object. Full/coalesced summaries increment fixed drop counts; no security-worker capacity is consumed. Real TLS and administrative shutdown proceed while the logger is blocked. |
| QX-R4-003: Outdated documentation | Resolved | Active architecture still claimed package0.4, replay-only SQLite and next-I/O cross-process checks; mixed historical reports appeared current. Architecture/security/threat text now describes0.5 authority leases, all persistent stores, ciphertext ownership and asynchronous logging. The verification index separates original90/146/194/213/251 snapshots from current evidence. |

## Additional confirmed defects corrected

- A telemetry clock exception could escape `record` after admission resource registration,
  before task scheduling. This could strand ownership/capacity. Throwing/nonfinite readings
  now drop a logging opportunity without interrupting admission or cleanup. Invalid initial
  clock configuration is rejected. A real authenticated echo/admission/cleanup case covers it.
- The first provider shutdown WANT_READ phase did not debit the shutdown receive budget.
  Both phases now share the counter. The test invokes actual provider alert generation and
  injects a documented WANT_READ condition; it does not emulate record cryptography.
- Interrupted plaintext/frame progress could be forgotten during close. After an accepted
  DATA header, an authorized hostile peer could make its body equal the expected CLOSE;
  similarly, a partial header could be discarded before a CLOSE-looking tail. Both were
  incorrectly reported CLOSED. The engine tracks incomplete DATA frames and transport
  tracks interrupted authenticated reads; graceful completion now fails closed. Real TLS
  tests reproduce both false-completion paths. No plaintext authentication bypass is claimed.
- A scheduling-failure regression asserted an absolute process-global counter. It now uses
  a dedicated per-listener telemetry object so test order cannot alter the assertion.
  Existing log assertions explicitly await asynchronous sink completion before inspection;
  they still verify exact counts, bounded rate and failure accounting.

Seven targeted behavior cases fail against the exact original PR5 head and pass after
correction: normal/eager consumed-read races, blocking sink, throwing clock, first-phase
budget, DATA-body substitution and interrupted-header substitution. Negative controls run
from a separate worktree and verify that the imported package belongs to that snapshot.
Documentation staleness is a confirmed source observation, not a claimed runtime exploit.

## Current verification

The full suite passes **260 tests on each CPython3.12.16,3.13.5 and3.14.10**, zero
failures/errors/skips (780 local executions). Critical/high/authority/lifecycle regressions,
NIST known-answer cases, real TCP/PQ authentication, installed-wheel examples, stateful
replay and parser properties remain active. Positive Go/Python TLS tests require real
hybrid KEX, explicit classical certificate compatibility, matching RFC9266 binding and
reciprocal alerts. Independent ML-DSA signatures pass; strict-PQ Go certificate compatibility
remains a separately tested unsupported configuration, not a hidden fallback.

Ruff lint/format, Bandit, Go vet/gofmt, actionlint, lock consistency, complete locked
dependency advisory checks, redacted secret scan, normalized reproducible wheel/sdist builds
and artifact isolation are run. One million Python-parser fuzz executions (coverage76/features91, peak54MiB) and a
30.013-second churn (3,068 completed connections, peak33 sampled asyncio tasks,45,768KiB
RSS, FDs7 before/after, no remaining owned connections or connection tasks) are recorded in [pr5-review-results.json](pr5-review-results.json),
including actual workload counts, resource readings, baseline failures and source hashes.
Native sanitizer hooks are unavailable; native TLS/SQLite implementations are not instrumented.
No production-capacity or native memory-safety claim follows from these experiments.

## Exact operational limits

Only encrypted socket input is handed to shutdown. It is bounded to one16KiB read; EOF
remains abnormal. Interrupted authenticated application reads/frames cannot be discarded
and reinterpreted as control trailers. No plaintext is returned after invalidation.
Application CLOSE/reciprocal TLS closure still does not prove business completion.

`flush` now means submission, not synchronous delivery. Pending summaries coalesce;
`logging_dropped` counts lost/coalesced opportunities rather than lost individual events.
Cumulative fixed counters remain available. A stuck sink can suppress all subsequent log
emission until it recovers or the process restarts; queue/resource growth stays bounded.
Shutdown never waits for this sink. There is no durable audit delivery guarantee.
Custom clocks must remain nonblocking; arbitrary native/GIL-holding callbacks and a stalled
event loop are not forcibly preemptible. Use supervised process isolation for hard isolation.

The sixteen security workers and authority/checkpoint contracts are unchanged. Co-restoring
a database and checkpoint, selective restoration preserving guard tokens, privileged data
rewriting and vault-metadata rollback remain outside the file backend's guarantees. Missing
history cannot be repaired by silently emptying stores. DeploymentGate is not an installer,
TUF or secure boot. KeyUpdate initiation, strict-PQ Go TLS compatibility and external
independent review remain outstanding. No new dependency, primitive, cipher or key schedule
is introduced. Hosted success, formal verification, FIPS validation and production
certification are not claimed; quantumX remains experimental.

Python logging's own interpreter-exit hooks or handler locks may still block process
exit. Bounded Server.close does not promise bounded interpreter termination; use a
supervisor/separate logging process when that stronger guarantee is required.
