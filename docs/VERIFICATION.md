# Verification index

Current package:0.6.1, v3 protocol, Core API v1.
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
