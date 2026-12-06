# PR6 SDK follow-up review — 0.6.1

Review base: merged main 5da01220eebbb0d54ec25cd99671181abfce560d.
Date: 2026-12-06. quantumX remains experimental. Local test results are not hosted
execution, external review, formal verification or production certification.

## Findings register

The two originally unnumbered low-severity observations are tracked here as
QX-R6-003 (authority capacity) and QX-R6-004 (shutdown visibility).

| Finding | Severity / status | Confirmed evidence and remediation | Regression evidence |
| --- | --- | --- | --- |
| QX-R6-001 | Medium / Resolved | `Client.session` checked failure only before awaiting close; `Session._close` can legitimately return early after another task aborts. A real authenticated session with deterministic invalidation between those operations reproduced a false successful exit. SDK now requires terminal CLOSED after close and aborts any other terminal outcome. | `test_r6_001_failure_between_exit_check_and_close_is_not_success` fails before correction and passes afterward |
| QX-R6-002 | Medium / Resolved | Provider configuration was cached without a refresh API. `await client.refresh(tls=...)` serializes provider replacement; `refresh()` reloads the last successful configuration. Failure/cancellation after replacement begins invalidates the cache and requires explicit recovery. | Actual ML-DSA credential rotation, retained independently owned old session, failed refresh, cancellation and concurrent connect publication tests |
| QX-R6-003 | Low / Resolved | `RevocationFiles` omitted the persisted nondefault capacity. Added bounded, keyword-only `capacity=1024`, passed unchanged to the authority's policy-checked open. | Nondefault capacity reopens with revoked identities preserved; mismatch and invalid bounds reject |
| QX-R6-004 | Low / Resolved | `serve` awaited but discarded the shutdown return value. The yielded Server now exposes the shared task's immutable final `shutdown_result`, including after scope exit. | Complete and deliberately uncooperative handler cleanup snapshots over actual TCP; network ownership released despite incomplete task cleanup |
| QX-R6-005 | Low / Resolved: verification baseline established | Typing metadata previously had no checker enforcement. Pinned mypy, check all 23 runtime modules including unannotated bodies, enforce strict rules for the SDK module and consumer examples, and run gates in CI. Corrected all 37 initial checker errors without file exclusions or ignored-error directives. | `test_entire_runtime_and_strict_sdk_consumer_typecheck` requires a clean runtime and positive consumer check; three intentional API errors must be rejected |

QX-R6-005 establishes a tested static-analysis baseline. It does **not** establish full
strict annotations for every implementation function, absence of Any in provider/native
boundaries, or a proof of runtime safety. Those remain assurance work; the shipped
metadata must not be read as such a claim.

## Lifecycle and rotation contracts

Provider capture and refresh publication are serialized on the same loop-owned client
lock. Provider initialization runs off-loop within existing worker capacity and deadline
limits. A connect that captured its provider before refresh may finish with that
provider; already established sessions retain their existing authenticated identity.
Refreshing does not revoke live sessions. Use authoritative credential/peer revocation
when retiring a key must terminate old sessions. Independently validate replacement
configuration; refresh never supplies discovered trust or weakens algorithm policy.

Failure, timeout or cancellation after acquiring the replacement lock leaves future
connects blocked until a successful explicit refresh. Invalid arguments and timeouts
before acquiring the lock have not begun replacement. `client.config.tls` remains the
last successful configuration on failure. Retrying a different failed candidate requires
passing it again. No automatic retry falls back to that last configuration.

`shutdown_result` is None until successful completion of the shared shutdown task.
It is a final deadline snapshot; `health` remains the current live status. Handler
cancellation is cooperative. Pending application tasks cannot keep network sessions
alive, but Python cannot forcibly stop arbitrary handler code. Shutdown failures still
propagate through awaited close/scope exit; a property read is not a replacement for
observing those failures.

## Adjacent review and compatibility

Static checking exposed assumptions about optional peer/security state, negotiated TLS
parameter availability, task/timer handles and platform locking. Added explicit fail-closed
checks or accurate types, including the authentication provider's required DNS name.
No cryptographic primitive, framing or trust-root policy changed. Worker return values
now preserve their generic type through the existing bounded executor.

The redacted secret scan identified a false positive in the historical SDK report: the
API-contract filename adjacent to its SHA-256 fingerprint matched a generic API-key
rule. Re-encoded the same historical fingerprints as structured records; no scanner
rule was disabled and no secret was found or removed. Historical hash values are
preserved. Existing root imports, Core API v1, quantumx/3 and explicit authentication
profiles remain compatible; the capacity field is additive and keyword-only.

## Verification

All **297 tests pass on each CPython 3.12.16, 3.13.5 and 3.14.10**. Existing 284
checks remain, plus 13 follow-up cases, including actual hybrid/PQ-authenticated TCP,
NIST/provider conformance, independent Go TLS/signatures and installed-wheel examples.
Strict-PQ Go certificate interoperability remains unsupported; positive Go TLS uses
explicit classical authentication with mandatory hybrid key establishment.

Ruff lint/format, Bandit, Go vet/gofmt, actionlint, redacted Gitleaks and the locked
runtime/development/fuzz dependency advisory scan pass locally. The five-package checker toolchain (mypy 2.4.1 plus four dependencies) replace no runtime cryptographic dependencies.
The checker is development-only; the lockfile records exact transitive versions.

[Machine-readable evidence](r6-results.json) records source fingerprints, test case
names, test counts, fuzz/churn results and analysis scope. Reproduce checks with
[VERIFICATION.md](VERIFICATION.md); typing tests include both valid and deliberately
invalid examples. The normal pytest run requires the negative example to fail static
checking with exactly its three expected argument errors.

Hosted CI is a separate result. No hosted success, external security approval, Python
process termination guarantee or complete strict typing proof is claimed here.
