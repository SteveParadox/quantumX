# SDK 0.6.0 verification

Local verification on 2026-12-06. Core API v1 is an integration compatibility
contract; quantumX remains experimental. This report does not claim hosted CI
success, external cryptographic review or production certification.

## Scope and implementation review

The branch starts from merged main a2f3f167fb6a16277999a7e4273742dade6b583f.
No other open pull requests were present at investigation time. The SDK is additive:
`quantumx.core` defines supported application imports, `quantumx.sdk` manages validated
configuration and resource scopes, and `quantumx.infrastructure` explicitly exposes
existing advanced facilities. TLS operations, identity validation, durable authority
leases and framing continue through the existing implementations. The package version
is 0.6.0; no third-party dependency version changed.

Review covered initialization cancellation, deadline composition, loop ownership,
concurrent configuration reuse, secret-safe representations, independent trust,
failed-context exit, listener cleanup and installed-package boundaries. The SDK does
not create missing authority history or retry authentication failures.

A full-suite run on Python 3.14 exposed an existing error classification defect:
TCP reset during encrypted readiness escaped as raw ConnectionResetError. The
connection already failed closed. Deterministic send/receive fault-injection tests
on genuine authenticated sessions failed before the fix (2 failures), then passed
after `_io` normalized OSError into sanitized TransportError. TimeoutError retains
its deadline classification and failures do not become retryable ConnectivityError.
No trust check was removed and the original rejection regression remains unchanged.

## Automated evidence

All 284 tests pass on each of CPython 3.12.16, 3.13.5 and 3.14.10. This includes
the existing 260 security tests and 24 new SDK/contract cases. Exact case names,
source SHA-256 fingerprints and run summaries are in [sdk-results.json](sdk-results.json).
Actual cryptographic tests include ML-KEM/ML-DSA conformance and known-answer checks,
independent Go/Python signatures, and TLS/channel-binding/reciprocal-close
interoperability. Go TLS uses the explicit classical certificate authentication
profile with mandatory hybrid establishment; strict-PQ Go certificate compatibility
remains unsupported and rejected. SDK round trips and the installed-wheel two-process
CLI use strict ML-DSA-65 authentication.

| Boundary | Exercised behavior |
| --- | --- |
| Core compatibility | Fixed API version, supported exports, configuration field contract, retained legacy imports |
| Configuration | Immutable config, invalid endpoints, invalid provider deadlines, rejected in-memory authority |
| Session isolation | Fresh channel bindings, independent sessions, concurrent client calls sharing only provider setup |
| Trust and policy | Actual mutual PQ authentication, wrong SPKI rejection without retry or weakened profile |
| Ownership | Cancellation aborts scoped session; failed session cannot appear to complete normally; listener scope cleanup |
| Deadlines | Stalled real TCP peer times out; initialization and retries remain within overall deadline |
| Documentation and packaging | Executed guide handler over actual TLS; installed wheel carries Core API, infrastructure module and py.typed; separate SDK client/server processes |
| Failure boundary | Deterministic TCP reset injection after actual TLS establishment; sanitized errors and invalidated sessions |

Ruff lint/format, Bandit, Go vet/gofmt, actionlint and redacted Gitleaks pass.
The pinned development/fuzz dependency advisory scan reports no known vulnerabilities
at check time; it is not proof of absence. The one-million-input parser fuzz run
completed without a crash. Isolated lifecycle churn and soak results are included in
the JSON report. They measure loopback behavior and bounded cleanup, not production
capacity or distributed delivery guarantees.

## Reproduction

Follow [VERIFICATION.md](VERIFICATION.md) for the complete mandatory test, independent
Go, fuzz, churn, security and release commands. `tests/test_sdk.py` is part of the
normal suite; `tests/test_high_examples.py` builds and installs a wheel before running
the public SDK example in independent processes. The regular hosted workflow already
executes these cases on all three supported Python versions. Hosted execution remains
a separate verification result and is not implied by local success.

The annotated wheel and source distribution are rebuilt with fixed SOURCE_DATE_EPOCH;
artifact isolation excludes research and tests. Reproducibility applies to the
recorded build environment, not all toolchains/platforms.

## Remaining boundaries

Core API v1 freezes the documented 0.6.x application contract, not every infrastructure
adapter or private method. Linux/procfs credential requirements, anti-rollback trust
assumptions, cooperative cancellation limits, unsupported initiated KeyUpdate and
experimental security assurance remain unchanged. No PyPI publication, hardware-backed
custody, strict whole-project typing proof or external certification is claimed.
