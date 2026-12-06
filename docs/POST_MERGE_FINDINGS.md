> Historical findings snapshot. Current authoritative-state dispositions are in [AUTHORITATIVE_FINDINGS.md](AUTHORITATIVE_FINDINGS.md); shutdown/telemetry/documentation corrections are in [PR5_REVIEW.md](PR5_REVIEW.md).

# Post-merge lifecycle findings register

Date: 2026-12-05. Branch: security/post-merge-lifecycle-hardening.
Reviewed PR #1 head00a84f5dc8ca3d2c4cb9942df41d53905b4af123 has the same source tree as
its merge main c6bcc83d64a35fcc018632c22ca6197087a26414. Initial baseline:90 passing
tests. Seven new behavior regressions were run **before** corrections on that baseline;
all seven failed, including the FIFO subprocess deadline and actual accepted sockets.
These are controlled reproductions of source observations, not proof of exploited deployments.

PR #2 was initially an unmerged draft at f6d0fc7cfdaa364c9849a5af27fa84cc0d88ed71.
During this work the owner merged it into **latest main
d250efeb08f0bf4d7d3dd140785f3c458d1d3f60** (same source tree). The corrective branch
was moved onto that merge and preserves its crypto/policy/custody/replay controls.
The high-severity branch itself was never modified or merged by this implementation.

| Finding / severity | Original source evidence and reproduction | Correction / status | Regression coverage and limits |
|---|---|---|---|
| R-001 High / network | _admit creates a task; accepted writer cleanup only in _serve.finally. Cancelling before the coroutine's first step leaves the real socket open (EOF deadline fails). | **Resolved.** Synchronous bounded AcceptedConnection ownership before task creation; idempotent release in coroutine and done callback; task-creation failure closes coroutine and socket. Shutdown releases all owners independently. | test_r001_cancel_before_first_coroutine_step_releases_socket; task creation/init cancellation; churn FD/task equality. Ownership/task registries remain bounded even with eager completion. |
| R-002 High / engine | close checks state before send lock; barrier-controlled eight close callers produce conflicting errors. PR #2 shares a close task but cancels it when one waiter is cancelled and admits writes while initiation waits. | **Resolved.** Atomic close intent before await, one shared cleanup/result, shielded independent waiters, immediate new-write rejection, admitted writes serialized before one CLOSE, abort precedence and terminal states. | Concurrent/duplicate close, waiter cancellation, pending writer, simultaneous peers, abort, fragmented receive and repeated terminal close. Graceful close may fail if application responses are abandoned; it never claims business commit. |
| R-003 High / network | close gathers cancelled handlers indefinitely. An event-controlled handler suppressing cancellation prevents shutdown completing. | **Resolved.** Absolute configurable shutdown budget, immediate listener closure and forced invalidation of all owned transports, bounded wait on cancelled tasks, retained bounded unresponsive task tracking; initiator excluded from self-wait. Shared cleanup survives waiter cancellation. | Idle/handshake/application shutdown, temporary cancellation suppression, self/concurrent/cancelled callers. Administrative Server.close is forced shutdown, distinct from graceful Session.close. Asyncio cannot kill blocking/cancellation-ignoring Python code; process isolation is required for that. |
| R-004 Medium / transport | _write_plain resumes after drain and directly calls self._tls.send after abort clears it; real write barrier reproduces unexpected invalid-object exception. | **Resolved.** Connection/state guards at every SSL/BIO access and after suspension; bounded I/O raced against close/abort events; independent read/write locks and close acquisition; no plaintext return after invalidation. | Abort/expiry waking reads, abort during actual write, fragmented receive/close, simultaneous traffic/termination, cleanup and factory faults. One event loop per stream remains required. |
| R-005 Medium / transport | shutdown return value ignored, then TCP closed. A parked authenticated peer with no reciprocal notify was reported CLOSED. | **Resolved.** OpenSSL shutdown/recv WANT_READ/WANT_WRITE processing, bounded reciprocal close_notify, strict termination trailer for simultaneous sequenced CLOSE, explicit abnormal reasons; no quiet-shutdown/ignore-EOF option. | Missing/tampered alerts, abrupt EOF, incomplete frames, simultaneous peers and both independent Go roles. Go harness now uses CloseWrite + Read(io.EOF); its former fast close could reset before authenticating reciprocal notification. |
| R-006 Medium / network+transport | Each rejected connection logs once;10000 calls generate10000 records. Other connection events can similarly amplify logs. | **Resolved.** Fixed-cardinality saturating counters and interval-limited aggregate logging across network/TLS events, thread-safe accounting, no per-peer metric labels; logging-handler exceptions cannot bypass cleanup/admission. |10000 rejections,16000 concurrent counter updates, actual socket rejections with failing logger, bounded frequency/labels and no secret diagnostics. Logger handlers must be nonblocking; synchronous blocking code cannot be preempted. |
| R-007 Medium / credentials | Private file open can block before fstat (FIFO subprocess times out); POSIX checks have no equivalent Windows backend; metadata-only bound and path reopen need hardening. PR #2 already added nonblocking open for private keys. | **Resolved within explicitly supported Linux backend.** Regular-file lstat/fstat consistency, O_NONBLOCK/NOFOLLOW/CLOEXEC, bounded read and post-load mutation checks, exact encrypted PKCS8 envelope, matching maintained key parser, stable procfs descriptors for native file parsers. Public certificate/root/CRL paths bounded too. Unsupported platforms fail explicitly. | FIFO/special paths, symlink, ownership/mode, over-size/metadata mismatch, mutation, malformed/trailing bytes, wrong passphrase, key mismatch and simulated unsupported-platform rejection. No Windows ACL/reparse validation is claimed. Trusted parent directories/storage remain assumptions. |
| R-008 Medium / readiness assurance | Comment/docs claim remote policy acceptance. An authenticated TLS peer can send the exact preface without invoking its own application pin verifier; this is not remote attestation. | **Resolved.** Documentation and comments describe authenticated peer-reported readiness only. Each endpoint independently enforces local TLS/group/identity policy before prefaces; wire format/ALPN unchanged and no capability downgrade added. | Invalid/application-before-ready bytes, unauthorized identity/group cases, dishonest ready-peer counterexample and independent Go. No local authentication bypass was claimed/reproduced. |
| R-009 Hosted verification blocker | Historical main startup_failure; subsequent jobs have no steps/runner and missing API logs. GitHub check annotations exist but the connector disallows annotation endpoint. | **Partially resolved.** Actual visible annotation confirmed: account locked due to a billing issue. Workflow lint and immutable references verified; all security/interop checks retained; reports/churn artifacts retained. Hosted jobs cannot run until owner removes lock. | [Verified run47495791001](https://github.com/SteveParadox/quantumX/actions/runs/47495791001): all three annotations state “The job was not started because your account is locked due to a billing issue.” Owner must resolve GitHub account billing lock (Billing and licensing / GitHub Support), then rerun full matrix. No financial/account setting was changed, and no hosted pass is claimed. |

The R-001..R-007 reproductions are in tests/test_post_reproductions.py; expanded cases
are in test_post_lifecycle.py, test_post_shutdown.py, test_post_credentials_telemetry.py
and test_post_readiness.py. The original before-fix outcomes and final per-case evidence
are in post-merge-verification-results.json. All cryptographic positive paths use real
maintained providers, sockets and independent Go; fault injection changes scheduling,
short I/O/cleanup or file metadata, not cryptographic correctness.

## Adjacent findings and decisions

- Close waiter cancellation must not cancel shared security cleanup; fixed in addition
  to the original duplicate-close race. Explicit abort remains terminal and wins over
  a graceful operation that has not completed.
- A listener-close caller inside its own handler must not await itself. Administrative
  stop now invalidates that session too; the old test's expected graceful EOF was
  corrected to a forced transport failure. Authenticated CLOSE+reciprocal alert is the
  only successful graceful receive termination, and cannot be inferred from cancellation.
- Pending completed tasks with delayed callbacks can accumulate under eager task
  execution. Admission checks both owned transports and task-registry capacity.
- I/O event-wait/task-creation failure paths close unscheduled coroutines and cancel
  temporary tasks; no background read may outlive its socket owner accidentally.
- Unread or truncated application bytes during shutdown cannot be accepted as an
  arbitrary trailer. Only the exact next sequenced peer CLOSE is allowed for simultaneous
  initiation; receiving application CLOSE permits no trailing application bytes.
- Credential changes while native parsers load must fail provider construction before
  context activation. Original trust/key source paths are not reopened after validation.

No new primitive, key schedule, signature format, downgrade or production provider was
introduced. Broader peer authorization, native provider vulnerabilities and noncooperative
application execution remain outside these targeted fixes and documented assumptions.

## Verification and coordination

See [POST_MERGE_VERIFICATION.md](POST_MERGE_VERIFICATION.md) and
[POST_MERGE_COORDINATION.md](POST_MERGE_COORDINATION.md) for combined test results,
resource measurements, exact integration scope and remaining limitations. The original
critical and all merged high-stage tests run together. This phase is **not fully verified**
while R-009 blocks hosted execution. Experimental classification and external independent
cryptographic/operational review requirements remain unchanged.

A further combined-path regression reproduced negative handshake accounting after
cancellation-suppressing initialization returned from a released owner. The post-await
owner guard now precedes all accounting and Session construction; this is included in
test_r001_cancel_suppression_cannot_double_release_admission_accounting. Close and server
shutdown budgets begin at public initiation, before shared task scheduling.

The final R-002 pass also reproduced cancellation of a remote-CLOSE receive joiner
incorrectly aborting shared cleanup through the receive wrapper. Joiner cancellation
is now classified separately from cancelled data I/O, with unchanged standard asyncio
cancellation semantics and bounded independently owned cleanup. Coverage:
test_r002_cancelled_remote_close_waiter_preserves_shared_cleanup.

Immutable original source references: [network](https://github.com/SteveParadox/quantumX/blob/00a84f5dc8ca3d2c4cb9942df41d53905b4af123/quantumx/network.py),
[engine](https://github.com/SteveParadox/quantumX/blob/00a84f5dc8ca3d2c4cb9942df41d53905b4af123/quantumx/engine.py),
[transport](https://github.com/SteveParadox/quantumX/blob/00a84f5dc8ca3d2c4cb9942df41d53905b4af123/quantumx/transport.py),
[identity](https://github.com/SteveParadox/quantumX/blob/00a84f5dc8ca3d2c4cb9942df41d53905b4af123/quantumx/identity.py).

Continuation base: latest main1bb4893aaf4029672a0ac95378168337ec0ec2d3 (README-only
change above the merged high stage). Concurrent PR #3 is separately documented in the
coordination report. Its custody-only revision and this integrated lifecycle revision
are reviewed together under the owner's subsequent merge instruction.

Related credential finding confirmed and resolved: direct VaultTLSCredentials could
bypass factory purpose checks, and a substituted matching key/certificate pair was not
bound to authoritative vault SPKI. Canonical algorithm/SPKI metadata, authoritative
transport-purpose checks, locked/revalidated lifecycle state, expected-SPKI loading and
validated encrypted ML-DSA snapshots now cover this path. Four actual pre-guard control
tests failed; new expiry/substitution/revocation cases and the full213-test suite pass.
These focused guards reuse PR #3's work; unrelated PR #3 observations are not labeled
resolved by this lifecycle PR.

Final joint review retains R-001..R-008 as resolved within the documented supported
scope and R-009 partially resolved/administratively blocked. Listener startup ownership,
immediate public closing state, queue-independent termination, cancellation of owner
tasks before execution and revocation notification logging were additionally tested
and corrected. PR_REVIEW.md distinguishes confirmed failures from new API assertions.
