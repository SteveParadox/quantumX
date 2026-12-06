> Historical source snapshot; see [current verification](VERIFICATION.md) and [PR5 follow-up](PR5_REVIEW.md). Its case counts and fingerprints are not evidence for later revisions.

# High-stage verification evidence (historical)

Current lifecycle corrections and combined results are in
[POST_MERGE_VERIFICATION.md](POST_MERGE_VERIFICATION.md).

Executed 2026-12-05 on Linux x86-64, Python3.12.16, uv0.13.9,
pyOpenSSL26.5.1, cryptography51.0.1 with bundled OpenSSL4.1.1 (1 Dec2026),
SQLite3.53.1 and independent Go1.27.4. The system OpenSSL3.5.9 is a separate build.
Go release SHA-256 was independently checked against official release metadata:
7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840.

Base is merged critical PR #1 / main c6bcc83d64a35fcc018632c22ca6197087a26414.
The original90 tests passed before changes. The complete expanded suite currently
passes **146 tests, zero failures/errors/skips**. See
[high-verification-results.json](high-verification-results.json) for individual names,
code fingerprints, tool results, fuzz and resource measurements. First-stage evidence
is retained separately and labeled historical.

| Verification | Actual result / qualification |
|---|---|
| Critical and high regression suite | 146 passed, including actual provider crypto, real sockets, fault injection and installed-wheel subprocess examples |
| Hybrid TLS independent interop | Go client/Python server and Python client/Go server pass TLS1.3 X25519MLKEM768 AES256-GCM mutual certificates under explicit classical-auth policy |
| Channel binding | Both independent roles agree on RFC9266 values; independent sessions differ; transplanted application binding rejected |
| PQ authentication positive | Distinct real OpenSSL endpoints pass strict mutual ML-DSA-65 with ML-DSA verified chain and encrypted application messages |
| PQ TLS independent limitation | Both Go strict-PQ mutual-TLS role attempts fail; regression proves rejection/no handler, not interoperability success |
| PQ signature independent interop | Python/OpenSSL ML-DSA65 signature verifies in Go; newly generated Go signature verifies in Python; invalid signature rejected |
| Conformance | Pinned public NIST ACVP ML-DSA65 keygen/sigver cases and modified-signature rejection; retained ML-KEM KAT/invalid inputs and AES-GCM KAT. Limited vectors, no certification |
| Key custody | Real encrypted keys/imports/CSR/signing/rotation/revocation/restart/corruption/expiry/backup/export denial; managed TLS revocation and rotation terminate live sessions |
| Durable replay | Concurrent atomic claims, restart rejection, stateful Hypothesis sequence, finite capacity/clock rollback, authenticated cross-session/tenant/channel tests |
| Lifecycle/failure | Actual deadlines/backpressure, partial writes, pending queue, final readiness invalidation, retry recovery and no retry on identity substitution, secondary cleanup failure, total close timeout |
| Static/security checks | Ruff check/format, Bandit runtime/example/release tool, Go vet/gofmt and actionlint1.7.12 pass |
| Advisory/secret scans | pip-audit: no known vulnerabilities in exported runtime/dev/fuzz lock; runtime CycloneDX generated. Gitleaks8.30.1 redacted directory scan: no leaks |
| Coverage-guided fuzzing | Atheris3.1.0/libFuzzer, 1,000,000 executions, seed1, max_len66200, RSS limit512MiB; no crash. Corpus includes canonical, truncated, oversized and unknown-type cases |
| Resource resilience | Four concurrent real mutual-PQ TLS sessions,60s loopback soak,1024-byte messages; isolated100-connect slow-client attempt and bounded handshake/admission cleanup. Exact counts/RSS in JSON |
| Artifacts | Wheel/sdist build; research/tests excluded; clean installed-wheel CLI echo passes. SOURCE_DATE_EPOCH controls build timestamps; same-platform normalized build comparison recorded in PR |
| Hosted CI | Previously observed startup_failure before any jobs/logs. New PR status must be checked separately; local success is not hosted matrix success |

Fuzzing instruments the actual Python framing/application encode/decode functions.
The final run observed coverage61/features76 and peak53MiB. The bundled fuzzer emitted
warnings about unavailable native sanitizer hooks. It does not instrument OpenSSL or
establish native-provider memory safety. One million runs are a short campaign, not
exhaustive parser assurance; expand duration and native sanitizer coverage separately.

The flood script submits100 TCP connects; the OS/asyncio accept callback need not admit
or count every completed kernel connect. Reported accepted/rejected counters describe
observed callbacks, not a claim that all100 reached cryptographic processing. Hard
connection/handshake bounds are separately regression-tested. Process RSS is ru_maxrss
on this Linux process, not an exact per-connection bound or global DDoS capacity claim.

## Reproduce

```sh
uv sync --frozen --extra dev
uv run --frozen --extra dev ruff check quantumx tests demo.py tools fuzz
uv run --frozen --extra dev ruff format --check quantumx tests demo.py tools fuzz
uv run --frozen --extra dev bandit -r quantumx demo.py tools -q
uv run --frozen --extra dev pytest -q --junitxml=test-results.xml
uv run --frozen --extra dev --extra fuzz python fuzz/parsers.py -runs=1000000 -max_len=66200 -rss_limit_mb=512 -seed=1
uv run --frozen --extra dev python -m tests.soak
go vet tests/interop_peer.go
go vet tests/signature_peer.go
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 .github/workflows/security.yml
go run github.com/zricethezav/gitleaks/v8@v8.30.1 dir --redact --no-banner .
```

Use QUANTUMX_GO for a Go executable outside PATH. Missing Go is a failure, not a skip.
The independent TLS test harness temporarily writes mode0600 test-only plaintext keys
for Go's loader; active quantumX custody rejects plaintext keys. No production crypto
operation is mocked. Partial-write and cleanup fault injection alter real transports;
real cryptography remains in use. Test certificates/keys are generated ephemerally;
known-answer seeds are explicitly public test vectors.

[Release reproduction/SBOM/signing](RELEASING.md) and
[the per-finding matrix](HIGH_SEVERITY_REMEDIATION.md) describe remaining blockers.
[The adversarial pass](ADVERSARIAL_REVIEW.md) is separate same-agent review, not
independent external cryptographic assurance. Experimental classification remains.

The merged main push run [47490676800](https://github.com/SteveParadox/quantumX/actions/runs/47490676800)
also completed with startup_failure before jobs. This confirms the hosting blocker
persists after the critical merge; no reason or remedy is inferred without diagnostics.

Two builds with SOURCE_DATE_EPOCH=1796453193 produced identical wheel bytes and,
after bounded tar/gzip metadata normalization, identical source archive bytes.
This comparison covers this Linux environment, not all platforms/toolchains.

## Published branch hosted verification

[PR #2 run47495629714](https://github.com/SteveParadox/quantumX/actions/runs/47495629714)
and [push47495563672](https://github.com/SteveParadox/quantumX/actions/runs/47495563672)
report failure. Unlike the historical main startup_failure, these expose three matrix
job records. All have empty steps, runner_id0 and no runner name; job-log retrieval
returns404 BlobNotFound. No test/build/security step executed, and no diagnostic
reason is available through the connected API. This is a hosting execution blocker,
not evidence that a test failed or passed. Owner inspection remains necessary.

Clean-checkout runtime SBOM and source-commit manifest packaging also ran locally.
Repeating package_release.py preserved identical manifest bytes (idempotent provider
metadata). No production release key was generated, and no artifact was signed or
published. Detached signing/verification remains covered with real ephemeral test keys.
