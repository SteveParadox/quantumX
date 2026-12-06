# Reference integration and release-preparation verification

Date: 2026-12-06. Base: merged main 4982046 (PR7 already merged). Investigation found
SDK guides, echo and soak tests, but no standalone service integration, benchmark CLI
or complete consumer release guide. This change adds those missing pieces without
modifying quantumx runtime code, dependency versions, Core API v1 or quantumx/3.

**311 tests pass on each CPython 3.12.16 / 3.13.5 / 3.14.10**. The 14 new reference
cases cover bounded schemas/property testing, duplicate/unknown/invalid fields,
UTF-8 enforcement, authenticated boolean-version substitution, protected configuration
loading and actual separately executing installed-wheel services. The original 297
crypto, identity, lifecycle, replay, typing and independent interoperability checks remain.
See [machine-readable source/case evidence](reference-results.json).

The installed-wheel service test runs offline initialization, request, credential
refresh with old/new/old session assertions, a separate administrative revocation
process, idle old-session termination, new old-key rejection, rotated-key success,
benchmark output, deterministic server cleanup and restart using existing authority
history. Revocation remains effective after restart. No cryptographic operation is
mocked. The reference uses strict PQ authentication; positive Go TLS interoperability
retains its explicitly different classical-certificate compatibility profile with
mandatory hybrid key establishment. Strict-PQ Go certificate compatibility remains
unsupported.

A separate clean environment installed the wheel plus only its five locked runtime
dependencies, with copied reference sources outside the repository/import path. Three
client/server process pairs completed 1200 application round trips without development
dependencies. Runtime configuration/protected password handling stays explicit; no
fixtures or private keys ship in the artifact. The source distribution contains
examples, demo.py and uv.lock; the wheel contains only the SDK/typing metadata.

The [benchmark methodology and results](BENCHMARKS.md) preserve raw samples and final
server cleanup/counters. A separate negative overload trial records admission refusal
and a nonzero client exit without a successful report. Its incomplete scheduled work
is not counted as completed throughput. These loopback observations are not capacity
or SLA promises.

Adversarial review corrected alternate JSON encoding acceptance and Python bool/int
receipt equality ambiguity. Both now reject; one regression uses a genuinely
authenticated peer returning an incompatible receipt. Client success receipts are
printed only after successful session-scope closure. Configuration loading uses
bounded reads, regular-file/owner/mode checks, O_NOFOLLOW and O_NONBLOCK; FIFO rejection
is exercised in a subprocess with a deadline. Parent directories remain trusted.

Ruff lint/format, Bandit, mypy runtime/SDK/consumer/examples, Go vet, actionlint, pinned
dependency advisory scanning and redacted Gitleaks pass locally. Examples are included
in CI lint/security/typing gates; installed-package lifecycle tests are in normal pytest.
The runtime remains unchanged and experimental. Full strict annotations for all library
internals, external security review and production certification remain incomplete.

Prepared artifacts use fixed-epoch wheel builds and normalized source archives.
Checksums/SBOM/unsigned manifest establish traceability, not release authenticity or
current deployment authorization. Production signing keys are not generated here.
Publication is a separate reviewed action and must preserve the hosted-CI blocker until
actual successful jobs execute. No hosted success, tag, PyPI upload or signed production
release is claimed. See [release notes](EXPERIMENTAL_RELEASE.md) and
[publication process](RELEASING.md).

## Owner-selected licensing correction

Review confirmed that the original PR source and prepared wheel/sdist had neither
a software license nor package license metadata. The owner explicitly selected
Apache-2.0. Added the canonical Apache License text, project NOTICE attribution, SPDX
License-Expression and explicit license-file configuration. The existing installed
artifact regression now builds both archives and verifies exact LICENSE/NOTICE bytes,
wheel metadata and sdist PKG-INFO metadata. CI separately asserts archive inclusion.

All 311 tests pass again on each supported Python version after this correction.
The original unlicensed prepared artifacts are superseded; regenerate clean-checkout
artifacts/SBOM/manifest from the licensed head before any distribution. This changes
licensing/packaging only and does not alter runtime cryptographic policy or supported
platforms. Third-party dependencies retain their own licenses.
