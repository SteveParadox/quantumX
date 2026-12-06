# Verification index

Current package:0.6.1, v3 protocol, Core API v1.

The performance/model-checking follow-up has 317 passing tests on Python 3.12.16,
3.13.5 and 3.14.10, including real TCP, Go interoperability and provider/NIST conformance
cases. [Worker regression tests](../tests/test_worker_pools.py),
[raw benchmark evidence](evidence/performance.json), and
[TLA+ checks and mutation controls](FORMAL_VERIFICATION.md) describe the new scope.
Ruff, Bandit, mypy, Go vet, actionlint, advisory/secret scans, parser fuzzing,
build isolation and churn/soak results are recorded below when executed.
Hosted CI remains separate evidence; no successful hosted run is assumed.
Reference integration/release evidence: [reference verification](REFERENCE_VERIFICATION.md). SDK follow-up evidence is recorded in
[R6 review](R6_REVIEW.md); the original SDK baseline is in
[SDK verification](SDK_VERIFICATION.md). The preceding PR5 shutdown/telemetry/documentation
corrections and exact local results are in [PR5 review](PR5_REVIEW.md) and its
machine-readable [case/source report](pr5-review-results.json). Do not treat an earlier
case count or stored source fingerprint as evidence for a later code tree. Local tests
are not hosted execution, external review or production certification.

## Reproduce current checks

```sh
uv lock --check
uv sync --frozen --extra dev
uv run --frozen --extra dev ruff check quantumx tests demo.py tools fuzz examples
uv run --frozen --extra dev ruff format --check quantumx tests demo.py tools fuzz examples
uv run --frozen --extra dev bandit -r quantumx demo.py tools examples -q
uv run --frozen --extra dev mypy
uv run --frozen --extra dev mypy examples
uv run --frozen --extra dev mypy tests/typing/sdk_usage.py
uv run --frozen --extra dev pytest -q --junitxml=test-results.xml
uv run --frozen --extra dev --extra fuzz python fuzz/parsers.py -runs=1000000 -max_len=66200 -rss_limit_mb=512 -seed=1
uv run --frozen --extra dev python -m tests.post_churn
go vet tests/interop_peer.go
go vet tests/signature_peer.go
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 .github/workflows/security.yml
```

Set QUANTUMX_GO if Go is outside PATH. Go interoperability is mandatory and fails
rather than silently skipping. Atheris is supported only for Linux/Python3.12.
See [release checks](RELEASING.md) for advisory, SBOM, build/isolation and secret scans.
Record exact runtime/provider/source identity with every result.

## Historical evidence

| Snapshot | Report | Meaning |
|---|---|---|
| Critical remediation | [Critical-stage record](CRITICAL_VERIFICATION.md) / verification-results.json | Original90-test measurements; later chronological notes are explicitly historical |
| High-severity stage | [High-stage record](HIGH_VERIFICATION.md) | Original146-test stage; provider limitations remain documented |
| Lifecycle integration | [Post-merge record](POST_MERGE_VERIFICATION.md) / [joint review](PR_REVIEW.md) | Earlier194/213-test snapshots and their source/control evidence |
| Initial PR5 head2d0fdfa9 | [Authority record](AUTHORITATIVE_VERIFICATION.md) |251-test source snapshot before the follow-up corrections |

Current cryptographic tests include actual provider conformance/KAT operations and
independent Go signatures/TLS. Positive Go TLS covers mandatory hybrid KEX with explicit
classical certificate compatibility; strict-PQ Go certificate incompatibility remains
a tested rejection. No cryptographic primitive is mocked by the positive guarantees.
Native OpenSSL/SQLite memory safety and external cryptographic assurance are not proven
by Python parser coverage or local loopback measurements.

## Mandatory formal model gate

The `formal-models` workflow job uses Java 21 and pinned/checksummed TLA+ v1.7.4.
Run `python tools/check_models.py --jar /path/to/tla2tools.jar` after downloading
the artifact as documented in [formal verification](FORMAL_VERIFICATION.md).
Both positive models and all four expected named counterexamples must pass. Logs
and JSON are retained as workflow artifacts. Missing tooling is a failure, not a skip.
The model is a finite abstraction and does not replace executable security regressions.

The benchmark command is checkout-only: `PYTHONPATH=. uv run --frozen --extra dev
python tools/benchmark_security.py`. Results and resource trade-offs are in
[performance](PERFORMANCE.md). Worker limits supersede the earlier single-pool
descriptions in historical verification reports.

## Local performance/model follow-up results (2026-12-06)

- 319 tests passed on each of Python 3.12.16, 3.13.5 and 3.14.10; no skipped cases.
  The suite retains NIST/provider KATs, independent Go hybrid TLS/signature tests,
  negative policy tests, real encrypted TCP, installed examples and parser properties.
- Ruff check/format, Bandit, mypy (library/examples/SDK usage), Go vet/gofmt and
  actionlint passed. Locked runtime/dev/fuzz dependency audit found no known advisories
  at execution time. Gitleaks passed after changing a badge's algorithm description
  that the generic API-key rule incorrectly identified as a secret; no rule was disabled.
- Atheris completed 1,000,000 seeded parser executions without a finding. This is
  bounded test evidence, not proof that no parser defect exists.
- [30-second churn](evidence/churn.json): 4,396 connections, baseline/final FDs 7/7,
  zero owned connections and connection tasks remaining.
- [60-second soak](evidence/soak.json): four concurrent connections, 113,598 1 KiB
  echo round trips, zero application errors and cleanup after 100 attempted slow
  connections. Admission may reject before every attempt appears in handler counters;
  these are isolated loopback workloads, not Internet DDoS/fairness benchmarks.
- Positive TLC models checked 2,304 and 125 distinct states; all four required
  invariant-violation mutations produced their specific expected counterexamples.
- Wheel/sdist builds passed; wheel excludes formal tooling, tests and research.
  Source archive includes model specifications and the checker without bundling Java
  or TLC. Production runtime dependency pins are unchanged.

Hosted GitHub Actions execution must be checked separately for the PR head; local
success does not resolve the earlier hosted startup-failure blocker or constitute an
external security review. Experimental status and Linux/procfs limitation remain.
