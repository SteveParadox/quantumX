# Reference benchmark methodology

This is an application round-trip benchmark over actual strict-PQ authenticated TCP,
not a cryptographic primitive benchmark or production-capacity certification.
[Raw JSON evidence](reference-benchmark.json) includes every timing sample, actual
security properties, package/runtime/platform, configured workload, source fingerprints
and each server's final counters/RSS/cleanup snapshot.

## Reproduce

Follow [QUICKSTART.md](QUICKSTART.md) to provision a disposable lab and start its
server. Do not benchmark revoked credentials. Run a fresh client process:

```sh
uv run --frozen python -m examples.receipt_service benchmark --config qx-lab/client/config.json --port 8443 --connections 8 --concurrency 4 --messages 50 --payload-bytes 128 > benchmark.json
```

For the recorded three runs, a fresh server process was started for each run with
port zero (the readiness JSON provides the selected port). The same preprovisioned
PKI/authority history was retained; each client was a fresh process. Stop each server
with SIGTERM after all benchmark connections close and preserve its final JSON event.
Run the same command three times against those independently started process pairs.
Also record `git rev-parse HEAD`, lockfile, hardware/container quotas, OS/runtime and
background load. Do not compare a changed source/provider profile against these samples
as though it were the same experiment.

All runs use Linux loopback, strict ML-DSA-65 authentication and mandatory
X25519MLKEM768 establishment. No classical-authentication fallback is offered by this
reference CLI. Existing independent Go tests use a separately documented compatibility
profile; they are not these measurements.

Connection timing starts after the client-side concurrency slot is acquired and ends
when the authenticated SDK session is available. It includes cold provider/key/authority
setup on first use, TCP/TLS/readiness and subsequent reused-provider setup. It excludes
server provisioning/startup and waiting for a concurrency slot. Round-trip timing covers
JSON request generation, authenticated send/receive, server dispatch/hash computation,
JSON parsing and receipt validation. Overall elapsed time includes all connection and
graceful-close work; reported throughput is completed application round trips per second,
not encrypted wire bandwidth. There is no warmup phase or subtraction of overhead.

Percentiles use nearest rank: sorted_samples[ceil(p*N)-1]. Handshake p99 here has only
eight samples per run and is effectively a maximum, not a defensible tail-latency SLA.
Round-trip percentiles use 400 samples per run. Raw samples preserve variation and do
not establish confidence intervals or long-term stability. RSS is the Linux process
high-water mark, not a complete memory allocation or per-connection measurement.

## Recorded local observations (2026-12-06)

| Run | Round trips/sec | Connection p50 / p95 / p99 ms | Round-trip p50 / p95 / p99 ms | Client peak RSS KiB |
| --- | --- | --- | --- | --- |
| 1 | 3863.8 | 17.452 / 20.497 / 20.497 | 0.562 / 1.391 / 2.764 | 34748 |
| 2 | 3576.8 | 18.120 / 25.842 / 25.842 | 0.562 / 0.894 / 3.586 | 34872 |
| 3 | 3098.8 | 17.465 / 26.808 / 26.808 | 0.826 / 1.213 / 2.049 | 35000 |

These short, isolated observations are not promised service capacity, an internet-path
measurement or evidence of superiority over another SDK. The recorded runtime/platform
and backend appear in JSON; virtualized host load and scheduling affect measurements.
Record available CPU/cgroup budgets and workload shape for any deployment comparison.

## Limits, overload and interpretation

CLI work is bounded to 128 connections, eight concurrent connections, 100 messages per
connection, 2048 payload bytes and 120 seconds overall. The server retains its existing
admission limits: eight concurrent handshakes, per-source burst16/refill8 per second,
global burst32/refill16 per second, per-source/identity active limits16 and total32.
Defaults deliberately stay within these budgets. Legitimate admission refusal can
occur when increasing offered load or repeating bursts too quickly. It exits nonzero
and yields no successful benchmark report. No retry weakens authentication or admission.

A negative trial configured 128 connections/eight concurrent starts/one message each.
It exited nonzero after admission refusal, emitted no successful report and released
all owned transports. Early failure cancels remaining work, so not all 128 configured
connections reached admission. The raw JSON records actual rejection counters.
The recorded positive profile uses eight connections and independent process-pair runs;
controls were not increased to conceal overload. Use the existing resilience/soak tests for hostile
admission workloads. Higher limits require separate resource review and measurements,
not an inference from this bounded reference profile.

Before production planning, run longer workloads on intended hardware/network paths,
separate strict-PQ and explicitly classical-authentication results, test credential
rotation/revocation under load and collect rejection/error counts and independent
resource monitoring. Independent cryptographic review remains a separate requirement.
