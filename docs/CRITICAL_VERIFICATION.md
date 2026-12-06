> Historical document snapshot from PR5 head `2d0fdfa9`. Inner dates and source refs define each measurement. See [current verification](VERIFICATION.md).

# Critical-stage verification evidence (historical)

This report records the first-stage90-test run. Current high-stage results and
known provider/CI blockers are in [HIGH_VERIFICATION.md](HIGH_VERIFICATION.md).

Executed 2026-12-04 on Linux with Python 3.12.16, pyOpenSSL 26.5.1,
cryptography 51.0.1 and its **OpenSSL 4.1.1 (1 Dec 2026)** backend.
The separate Go endpoint used **Go 1.27.4**, downloaded from go.dev and verified
against the release SHA-256:
7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840.
The system OpenSSL CLI is a different 3.5.9 build and is not the Python TLS backend.

## Results

| Check | Outcome |
|---|---|
| Full automated test suite | 90 passed; zero failures, errors or skips |
| Required independent interoperability | Go client -> quantumX server and quantumX client -> Go server both passed |
| Hybrid enforcement | Independent classical-only Go server rejected before readiness/application communication |
| Static lint | Ruff check passed |
| Formatting | Ruff format check passed |
| Python security analysis | Bandit passed for quantumx and demo.py |
| Dependency advisory check | pip-audit reported no known vulnerabilities in the exported locked runtime/development requirements |
| Independent Go harness analysis | go vet passed; gofmt applied |
| Workflow schema/static analysis | actionlint v1.7.12 passed |
| Build | Wheel and source distribution built successfully |
| Artifact isolation | Both distributions exclude research and tests; no legacy encryption module in wheel |
| Example entry point | demo.py --help succeeds; no hidden credential/trust generation |

The per-test list and versions are in [verification-results.json](verification-results.json).
NIST ACVP ML-KEM-768 key-generation case 26 is included as a pinned public vector:
[fixture/source and full-source checksum](../tests/vectors/nist_mlkem768_keygen.json).
The AES-256-GCM empty-message known-answer test uses the all-zero NIST CAVP example.
These checks are limited conformance evidence, not an ACVP validation certificate.

## Reproduce

```sh
uv sync --frozen --extra dev
uv run --frozen --extra dev ruff check quantumx tests demo.py
uv run --frozen --extra dev ruff format --check quantumx tests demo.py
uv run --frozen --extra dev bandit -r quantumx demo.py -q
uv run --frozen --extra dev pytest -q
uv export --frozen --extra dev --no-emit-project --format requirements-txt --output-file audit-requirements.txt --quiet
uv run --frozen --extra dev pip-audit -r audit-requirements.txt
go vet tests/interop_peer.go
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 .github/workflows/security.yml
uv build
```

Set QUANTUMX_GO when the Go binary is outside PATH. No cryptographic/authentication
operation is mocked. TLS memory-BIO tests use distinct real provider endpoints,
network lifecycle/dispatch tests use real sockets, and interop uses an executable
implemented against Go's separate crypto/tls/crypto/mlkem stack with no OpenSSL link.
Go test credentials are generated for each test; only its isolated test harness
temporarily writes a 0600 unencrypted PKCS#8 key because Go's loader does not accept
encrypted PKCS#8. The shipped PEMKeyStore rejects unencrypted keys.

The property suite exercises 2,200 generated cases per normal run across arbitrary
input, fixed-size header fuzzing and valid frame round trips. Targeted tests additionally
exercise semantic-invalid headers and real malformed hybrid TLS shares. This is not
an exhaustive fuzz campaign or full TLS conformance suite.

## Evidence limits

Record reflection rejection demonstrates directional separation; exporters test endpoint
agreement, domain separation and session isolation without exposing actual traffic keys.
Neither those tests nor the failed legacy public-key reconstruction prove cryptographic
hardness: that guarantee depends on the TLS/provider standards and their implementations.

CI is configured for Python 3.12, 3.13 and 3.14 with mandatory Go interoperability,
lint/format/static/advisory checks and artifact isolation. Hosted CI is currently
blocked: both initial push and PR runs reported startup_failure before creating any
jobs. [Observed PR run](https://github.com/SteveParadox/quantumX/actions/runs/47413732004)
and [push run](https://github.com/SteveParadox/quantumX/actions/runs/47413580862).
The API exposed neither job logs nor a diagnostic reason; workflow metadata appeared
as BuildFailed. The browser could not access this private repository without a separate
sign-in. Local actionlint v1.7.12 and YAML structure validation passed. Do not infer
that the hosted matrix passed or assume billing, permissions or syntax as the cause.
An account owner must inspect the Actions startup diagnostic before this blocker can
be resolved; no security setting was weakened to bypass it.
The adversarial pass was performed separately by the implementation agent, not an
external cryptographer. Broader platform/load/fuzz coverage, operational validation
and external independent cryptographic review remain required.

Current post-merge lifecycle verification is in [POST_MERGE_VERIFICATION.md](POST_MERGE_VERIFICATION.md).
The above90-case record is historical; it is not hosted verification of the corrected tree.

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
Blocking16 workers can deny unrelated validation; overload fails closed. File checkpoints
require independent operational protection; no hardware/distributed authority or TUF
implementation is claimed. The implementation remains experimental.
