# Adversarial review index

The current PR5 follow-up review, confirmed read/logging races, corrected paths and
limits are in [PR5_REVIEW.md](PR5_REVIEW.md). This was a separate same-agent review,
not external independent cryptographic approval. Current architecture is in
[ARCHITECTURE.md](../ARCHITECTURE.md); measurements are in [VERIFICATION.md](VERIFICATION.md).

The material below is a chronological historical review record. References to next-I/O
revocation, synchronous logging assumptions or earlier case counts describe those older
source snapshots, not the current implementation.

---

# Separate adversarial implementation pass

Reviewer: implementation agent, after the initial replacement and end-to-end tests.
This is a separate review pass, **not an external independent cryptographic review**.
An independent third-party reviewer remains an explicit assurance requirement.

## Attack-oriented checks

| Area | Review and evidence |
|---|---|
| Cryptographic misuse | No production HKDF/combiner/AEAD construction; maintained TLS exclusively; direct TLS version/group/cipher/ALPN enforcement |
| Authentication bypass | Default chain verification has no override callback; both roles require configured pins/name, certificate proof, usages and readiness |
| Downgrade | TLS 1.2 and independent classical-only Go peer rejected; no application data sent on rejected negotiations |
| Identity substitution | Valid same-CA replacement key fails pin authorization; exact configured SAN prevents self-asserted-name trust |
| Key lifecycle | New SSL Connection per session; no resumption/reconnect reuse API; provider credentials separated from session objects; no key-log callback |
| Early/partial plaintext | No Session before confirmation; damaged/truncated records rejected; partial frames never returned or dispatched |
| Replay/race | Exact per-direction sequence, check/commit lock; concurrent duplicate dispatch delivers only once and fails connection |
| Connection state | No pre-auth I/O; terminal states cannot establish; close enters CLOSING before awaits; identity cleared on failure/close |
| Exhaustion | Admission before task creation; handshake byte/deadline, full-frame deadline, traffic/message/lifetime caps, bounded parsing and sequential dispatch |
| Cleanup/cancellation | Cancelled read/write/handler aborts; idle expiry timer; cancel sessions before waiting for listener cleanup |
| Logging/errors | Fixed event codes only, no exception/payload interpolation or cryptographic material in runtime diagnostics |
| Dependencies/artifacts | Exact locks; SHA-pinned CI actions; advisory/static checks; vulnerable research excluded from wheel and sdist |
| Compatibility | Deliberate v2 break documented; no insecure fallback for former callers |

## Additional defects found and fixed

1. Concurrent start calls could create multiple listeners and lose ownership of one.
   Startup now reserves state before awaiting. Close during startup closes the listener.
2. Server shutdown could wait for accepted sockets before cancelling their tasks.
   Cancellation/abort now precedes wait_closed, with a prompt-idle-shutdown regression.
3. Handler-triggered server close could cancel or wait on its own task/transport.
   Current handler is excluded from self-cancellation and finishes its own session;
   later external close can await full listener cleanup.
4. Termination could remain ESTABLISHED while awaiting write drainage.
   CLOSING is set and identity cleared before awaits, blocking new application operations.
5. Idle client sessions could outlive the usage deadline until another I/O call.
   A dedicated expiry callback now aborts them independently of application activity.
6. Negotiated-group lookup before TLS completion can be unsafe on some provider builds.
   Finished evidence is checked before querying negotiated group information.
7. DNS policy validation accepted malformed label syntax. Configuration now validates
   canonical ASCII DNS labels and length before provider use.

Each change has targeted regression coverage or is exercised by existing complete
connection tests. Checks were rerun after the fixes and provider patch upgrade.
For the critical-stage path, no newly discovered critical/high defect was intentionally
left open at that stage; the second-stage partial findings below remain explicit. Remaining limitations are in [the audit register](../SECURITY_AUDIT.md)
and [threat model](../THREAT_MODEL.md); tests are not formal verification.

## Second-stage pass — 2026-12-05

This is a separate attack-oriented pass by the same implementation agent, not an
external independent review. The expanded execution surface (policy, ML-DSA loading,
custody, lifecycle, admission, durable replay and release verification) was re-read
against concrete misuse, failure and concurrent-state scenarios.

New defects identified and remediated during this pass:

1. Credential changes during encrypted readiness could precede Session handoff without
   a final liveness check. Establishment now rechecks credentials/revocation/expiry
   after readiness and subscriptions, before any application handler. A real TLS race
   injection regression proves no client session is returned.
2. Managed own-key revocation/rotation initially only blocked later I/O/new connections.
   Active local streams now subscribe to invalidation; lifetime timers include managed
   key/certificate expiry. Other processes still recheck persistent state on next I/O;
   immediate cross-process notification is not claimed.
3. Vault lock reentry could deadlock nested metadata checks. Reentrant thread/process
   locking now has bounded acquisition, validated by an actual competing flock test.
4. Key-file creation before metadata could leave unregistered crash leftovers. INACTIVE
   metadata is reserved first, bounding incomplete imports and preventing activation.
5. A secret resolver could leak its custom exception text. It now emits only a fixed
   sanitized error; explicit regression checks exception context suppression.
6. Cancellation of durable replay persistence could leave an unobserved future error.
   Persistence remains shielded/reserved, with completion exceptions retrieved even
   if the awaiting session is cancelled; handler dispatch still fails closed.
7. Secondary unsubscribe/socket errors could interrupt cleanup. Security state clears
   first; notification/socket cleanup failures emit only fixed event codes and cannot
   reactivate sessions. Actual network socket-cleanup fault injection tests cover this.
8. Metadata schema accepted boolean version1; strict integer version validation now
   rejects it. Imports validate bounded trusted public material and actual consistency.
9. Queue-cap rejection was conflated with fatal active-operation failure. New local work
   rejected before queueing uses BackpressureError (nonfatal, no automatic retry);
   actual operation/security/persistence failures remain fatal. No state/sequence is
   changed by pre-queue rejection.
10. The first independent PQ TLS test exposed real provider incompatibility rather
    than success. Go's certificate-signature advertisement rejects strict ML-DSA mutual
    TLS. This is preserved as negative coverage, and QX-005 is partial. Positive tests
    separately prove bidirectional independent ML-DSA signatures and hybrid TLS with
    explicit classical certificate policy. No negotiation override was introduced.

The review also checked algorithm/purpose/identity confusion, bounded parser allocation,
replay retention/clock rollback, no live-cache eviction, cross-session binding, retry
boundaries, policy immutability, package isolation and release key substitution.
Real peer key substitution proves authentication failures are never retried.
The local Bandit subprocess exceptions are limited to fixed git commands with an
absolute trusted executable, no shell and finite timeout in the offline release tool;
no authentication/cryptographic exception is suppressed to satisfy tests.

Remaining provider/assurance limitations are explicitly partial in the findings matrix.
The implementation is experimental; this pass is not formal security analysis or
independent cryptographic approval. Native-provider fuzzing, external review and
broader load/platform verification remain required.

A final termination check also found that close_timeout only bounded socket shutdown,
while Session.close could wait on its writer lock for a longer write deadline. The
complete Session.close await now has its own configured close deadline; expiration
cancels the shared close task, invalidates state and releases resources. A real-network
locked-writer regression verifies the short total deadline. Other admitted operations
retain their existing independent deadlines.

## Post-merge lifecycle pass — 2026-12-05

Separate same-agent attack-oriented review covered all affected execution paths after
integration with merged PR #2. This is not external independent cryptographic assurance.
Before corrections, seven regressions against the PR #1 source tree failed for real
socket/cancellation, close, shutdown, invalid TLS access, missing alerts, log amplification
and FIFO-open behavior. Existing90 critical tests passed on that original baseline.

The review checked ownership before task scheduling, exceptions in task creation,
pre-start cancellation, eager task completion, idempotent release, full-duplex locks,
shared close/shutdown tasks, per-waiter cancellation, lifetime/credential invalidation,
OpenSSL alert semantics, exact simultaneous CLOSE trailers, queue/buffer/time limits,
fixed telemetry labels and credential descriptor lifetimes. Real cryptography remained
active during integration tests. Administrative stop is explicitly forced cleanup,
not a fabricated successful application EOF.

An additional combined-path bug was reproduced: if initialization suppresses cancellation
and returns after its owner has been released, decrementing handshake accounting again
makes it negative. The post-await ownership/shutdown guard now runs before accounting,
identity reservation or Session construction; a targeted regression failed before the
fix and passes afterward. Released initialization cannot dispatch an application handler.

Close/shutdown absolute deadlines now originate at public initiation, before scheduling
shared jobs, so task scheduling delay cannot renew their budgets. Server resources are
invalidated synchronously at initiation; shared task cleanup is independent of cancelled
waiters. Terminal state checks surround TLS/BIO and suspended I/O. Temporary event/I/O
tasks are cancelled/retrieved even when task creation fails.

The independent Go harness's former one-way Close could issue a TCP reset before a
reciprocal alert was authenticated. It now uses Go's documented CloseWrite and reads
authenticated EOF. Both role tests retain hybrid KEX/trust/exporter validation and
also require reciprocal-close-notify output; missing/tampered alerts still fail locally.
This tightens the test peer rather than bypassing TLS shutdown checks.

Credential review confirmed Linux/procfs-only enforcement, bounded regular-file reads,
no final symlink traversal, metadata consistency, supported maintained key parsing and
stable native-loader descriptors. Malicious parent directories/filesystems, privileged
attackers, secure memory and non-Linux ACL backends remain outside the supported scope.
Telemetry exceptions are contained; blocking Python/logging/filesystem code cannot be
forcibly preempted, and must be isolated operationally where enforceable termination is required.

Hosted CI remains an explicit administrative blocker. Visible GitHub annotations identify
an account billing lock; no workflow check was disabled, and no billing setting/payment
was changed. Broader operational validation and independent external review remain gates.

A final remote-close joiner regression found that cancelling receive while it awaited
shared close could still abort cleanup through the enclosing receive/dispatch failure
wrapper. The test failed before correction. Close-joiner cancellation is now explicitly
distinguished from cancelled data I/O while preserving the standard CancelledError type;
shared cleanup retains ownership, data-I/O cancellation remains fatal, and all186
combined tests pass. No raw exception details or secret material are added to telemetry.

Continuation also reviewed the concurrent PR #3 credential changes against this loader.
Four real-key pre-guard controls reproduced purpose/substitution/metadata failures.
Authoritative managed purpose, canonical metadata and expected-SPKI checks were reused,
with locked lifecycle revalidation and encrypted snapshot loading; the filesystem
adapter still rejects concurrent source mutation before activation. All194 combined
tests pass. PR #3's branch and separate lifecycle implementation remain untouched.

Joint PR review (2026-12-05): see [review evidence](PR_REVIEW.md) for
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

The [state/recovery contracts](AUTHORITATIVE_STATE.md), [five-finding register](AUTHORITATIVE_FINDINGS.md)
and [current local verification](AUTHORITATIVE_VERIFICATION.md) supersede older
synchronous/process-local or signature-only descriptions for these paths. Matching
rollback of both DB and checkpoint, selective table restoration, privileged edits,
instantaneous global revocation, arbitrary worker termination and automatic lost-history
reconstruction are not provided. Vault metadata remains an administrative trust boundary.
Workload lanes isolate storage pressure from live validation. Authority-lane
saturation can still deny unrelated validation; overload fails closed. File checkpoints
require independent operational protection; no hardware/distributed authority or TUF
implementation is claimed. The implementation remains experimental.

## Performance and finite-state assurance follow-up

Peer identity and negotiated properties now share one connection-specific verification;
no reusable trust-proof cache is introduced. Storage, handshake and live authority work
use separately bounded reusable pools. Single-chunk plaintext avoids accumulation copies
while public read freshness guards remain mandatory. See [measured trade-offs](PERFORMANCE.md)
and [finite TLA+ checks](FORMAL_VERIFICATION.md). External review and implementation
refinement proofs remain outstanding; hosted CI status is reported separately.
