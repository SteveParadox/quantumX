> Historical source snapshot; see [current verification](VERIFICATION.md) and [PR5 follow-up](PR5_REVIEW.md). Its case counts and fingerprints are not evidence for later revisions.

# Post-merge verification evidence

Date2026-12-05. Final base main 1bb4893aaf4029672a0ac95378168337ec0ec2d3, including
merged PR #1 and #2. Supported local environment: Linux x86-64/Python3.12.16,
pyOpenSSL26.5.1, cryptography51.0.1/OpenSSL4.1.1, Go1.27.4, uv0.13.9.
No new runtime/development dependency or cryptographic primitive was introduced.

The initial PR #1 baseline passed90 tests. All seven new R-001..R-007 behavior
regressions failed before corrections. R-008's assurance overclaim was confirmed with
an authenticated independently behaving test peer; no local policy bypass is claimed.
A later combined-path double-release/accounting regression also failed before its fix.

The final combined suite, including critical/high-stage and post-merge cases, passes
**213 tests with zero failures/errors/skips on each of Python 3.12.16, 3.13.5 and 3.14.10**. Exact case count, timings, source hashes, before-fix outcomes and churn
metrics are in [post-merge-verification-results.json](post-merge-verification-results.json).
The historical90/146-test reports are retained separately; they do not describe this
new source tree.

## Verified behavior

- Real TCP sessions establish actual mandatory hybrid encrypted mutual authentication;
  independent Go client/server tests retain policy and RFC9266 binding checks and add
  reciprocal TLS closure. Positive ML-DSA and NIST ACVP/KAT coverage from PR #2 remains.
- Deterministic barriers exercise pre-start cancellation, failed scheduling, initialization
  cancellation/suppression, interrupted real I/O, concurrent/local/remote closure,
  independent close waiters and bounded stubborn-handler shutdown. Repeated terminal
  calls cannot reactivate sessions or produce duplicate control frames.
- Server stop releases owned transports even if application handlers suppress cancellation.
  Such tasks remain bounded/tracked until exit. No arbitrary Python termination is claimed.
- Strict missing/tampered close_notify, abrupt EOF, partial application data and unexpected
  termination trailers fail without returning partial application plaintext or false EOF.
- Credential tests reject unsafe paths/permissions/ownership, FIFO/special-file blocking,
  oversized/metadata-inconsistent/mutated inputs, malformed/trailing PKCS8, mismatches,
  wrong passphrases and unsupported backend platforms. The Windows check proves explicit
  rejection under a simulated platform gate, not Windows ACL support.
- Fixed telemetry counters aggregate10000 rejection calls and16000 concurrent updates;
  an actual connection-rejection test with a throwing logger proves enforcement persists.
  Counter/log cardinality and frequency are bounded; no arbitrary error text is logged.
- A100-connection churn regression compares actual /proc/self/fd and asyncio task sets
  before/after. A30-second controlled loopback churn experiment additionally measures
  fresh handshakes, peak task/socket ownership, process RSS and complete cleanup.
  Rate bursts are deliberately increased within validated finite policy for this isolated
  benchmark; production defaults and their rejection tests remain unchanged.

Ruff lint/format, Bandit, Go vet/gofmt, actionlint, locked dependency advisory scan,
redacted Gitleaks, wheel/sdist build and artifact isolation are run locally. Existing
Python parser property tests and optional Atheris harness remain active in the workflow.
The unchanged native provider is not fuzz-instrumented by this remediation, and tests
are not formal proof or certification.

## Hosted blocker (R-009)

[Observed run47495791001](https://github.com/SteveParadox/quantumX/actions/runs/47495791001)
shows the same annotation on all three matrix jobs: “The job was not started because
your account is locked due to a billing issue.” This was read directly on GitHub's
rendered workflow page, rather than inferred from missing logs. The connector exposed
check annotation links but rejected the annotation endpoint; the browser fallback
provided the actual reason. All job steps are empty/no runner is allocated.

The owner must resolve the account billing lock in GitHub Billing and licensing or
with GitHub Support, then rerun the complete PR matrix. No account/payment change was
made by this implementation. The three pinned checkout/setup-python/setup-go commits
resolve through official GitHub APIs; local workflow lint/toolchain tests pass. No
other organization/repository restrictions or billing root details are inferred.

The full suite also passed locally on Python3.13.5 and3.14.10 during joint review.
Actual hosted execution remains unverified until that lock is removed.
CI retains mandatory crypto/interoperability/security checks, adds lifecycle churn and
always retains available machine-readable reports/artifacts. It has no continue-on-error
for security checks. Local success cannot substitute for hosted success. The owner requested merging after
local review; the hosted verification blocker and experimental classification remain.

## Reproduce

```sh
uv sync --frozen --extra dev
uv run --frozen --extra dev ruff check quantumx tests demo.py tools fuzz
uv run --frozen --extra dev ruff format --check quantumx tests demo.py tools fuzz
uv run --frozen --extra dev bandit -r quantumx demo.py tools -q
uv run --frozen --extra dev pytest -q --junitxml=test-results.xml
uv run --frozen --extra dev python -m tests.post_churn
go vet tests/interop_peer.go
go vet tests/signature_peer.go
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 .github/workflows/security.yml
```

Set QUANTUMX_GO if Go is outside PATH. Missing Go remains a failure, not a skip.
[Release/dependency checks](RELEASING.md) remain applicable. Independent TLS harness
plaintext test-key conversion is test-only; shipped custody still rejects plaintext.
See [findings](POST_MERGE_FINDINGS.md), [coordination](POST_MERGE_COORDINATION.md) and
[adversarial review](ADVERSARIAL_REVIEW.md). Experimental classification remains.

Final30-second churn:13,576 completed connections, peak4 owned connections under cap8,
peak19 sampled asyncio tasks,41,820KiB process RSS; file descriptors7 before/after,
zero remaining owned connections or connection tasks. The final Python-parser fuzz
run completed1,000,000 executions without crash (coverage61/features76,peak53MiB);
native sanitizer hooks were unavailable and native TLS was not instrumented.

On continuation, main had a README-only update at1bb4893, which was preserved.
Concurrent PR #3 custody guards were reviewed and incorporated into this loader without
modifying that branch. A detached pre-guard control reproduced four failing purpose/
matching-pair/metadata tests; the corrected combined suite passes194. New real-key cases
cover expiration/revocation during loading and before provider publication. Concurrent
source mutation is rejected by this stricter filesystem adapter, rather than activating
a context whose input changed.

## Final joint PR review

The initial 194-test evidence above predates the joint review. The current source
passes 213 tests per runtime (639 executions total), with added non-serving startup,
ShutdownResult, queue-independent close, immediate lifecycle visibility and cancelled
owner cleanup coverage. Four focused tests fail against original PR #4 head2102a5c;
the throwing-logger revocation regression also failed before correction. API-only
ShutdownResult differences are integration assertions, not claimed exploits.

Final repeat: 1,000,000 parser executions, cov61/features76, 53MiB, no crash;
30.008-second churn completed13,608 connections, peak19 sampled tasks/42,296KiB RSS,
FDs7 before/after and zero owned connections/tasks afterward. Locked complete
runtime/dev/fuzz advisory enumeration found no known vulnerabilities using pip-audit
--disable-pip --no-deps on the fully enumerated uv export. This avoids redundant
resolver work and does not omit locked dependencies. Ruff/Bandit/Go/actionlint and
redacted Gitleaks pass; wheel/sdist isolation and runtime SBOM are verified again.
See PR_REVIEW.md and the updated machine-readable source/case report.
