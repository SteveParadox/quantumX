# Security workload performance

Measured on 2026-12-06 against main `be55a669ec281100cb104be58ee5f5cb5baa447b`.
These are instrumented loopback development measurements, not deployment capacity
promises. The SDK remains experimental and Linux/procfs requirements remain unchanged.

## Implementation and resource contract

Three process-wide lazy daemon pools separate blocking work:

| Lane | Maximum threads | Maximum queued plus executing jobs | Callers |
|---|---:|---:|---|
| handshake | 8 | 16 | TLS provider construction, connection initialization, peer verification |
| authority | 8 | 16 | Live credential/peer validation, durable authority initialization |
| storage | 16 | 16 | Replay reservations and default `run_blocking` callers |

A thread is reused after completion. No executor with an unbounded submission queue
is used. Admission is immediate; saturation raises ResourceLimitError. A cancelled
or timed-out caller **does not free admission** until its queued/executing operation
really completes. Queued work can therefore execute after caller cancellation;
in particular a replay reservation can commit without dispatch. Retry/idempotency
and authoritative-state recovery contracts are unchanged. Late results are discarded.
Idle threads release job/operation/result references. `worker_stats()` exposes only
fixed lane names and bounded counters, not identities or arguments.

The maximum is 32 security threads (previously 16 shared threads); queues plus running
work total at most 48 jobs. Threads are lazy and remain idle until process exit.
This explicit resource cost buys workload separation. A blocked storage pool cannot
consume handshake or authority slots. Slow authority work can still exhaust its own
lane and invalidate other sessions; this is not tenant isolation, fair scheduling,
process isolation, or protection against native code holding the GIL. Initialize
security pools and clients inside spawned workers; inheriting live sessions or
already-started thread pools across `fork()` is unsupported. TLS provider
initialization and verification still perform credential checks inside the handshake
lane. Native memory-BIO TLS operations remain on the event loop. Separate supervised
processes are required for enforceable execution/memory isolation.

`TLSProvider.authenticate()` returns peer identity and negotiated properties after
one full verification of that connection. No reusable authentication-proof cache is
introduced. Standalone `security()` still verifies. Custom providers implementing the
original interface remain supported, and overridden `security()` policy hooks retain
the original validation path rather than being bypassed for the optimization. Live authority checks, post-readiness checks,
certificate expiration and monotonic leases remain enforced; lease age starts before
storage work, never at completion. Checks protecting distinct freshness boundaries
are intentionally retained.

For a complete one-chunk read, authenticated immutable provider bytes are returned
without an intermediate bytearray and second bytes copy. Fragmented reads retain
bounded accumulation and interruption handling; the public read guard still rechecks
session validity before returning any plaintext.

## Reproducing measurements

From a clean checkout with supported runtime/dev dependencies:

```sh
uv sync --frozen --extra dev
PYTHONPATH=. uv run --frozen --extra dev python tools/benchmark_security.py
```

The checkout-only tool uses ephemeral real ML-DSA-65 certificates and hybrid TLS,
32 fresh TCP sessions, concurrency four, and 1,024 128-byte echo round trips.
It verifies 32 distinct channel bindings and an empty final connection registry.
Admission rates are explicitly raised **only in the benchmark**, without modifying
production defaults. Thread starts and real provider calls are instrumented;
tracemalloc runs throughout the workload. Baseline and modified code used the same
workload in three fresh processes each. Raw measurements are in
[evidence/performance.json](evidence/performance.json).

| Median / per-run count | Baseline | Changed |
|---|---:|---:|
| Echo round trips / second | 752.0 | 798.7 |
| Elapsed seconds | 1.362 | 1.282 |
| Worker thread starts | 320 | 15–16 |
| Full peer verifications | 128 | 64 |
| Credential active checks | 320 | 256 |
| Peak traced Python bytes | 651,384 | 663,089 |
| Remaining traced Python bytes | 122,421 | 190,060 |
| Peak RSS, KiB | 47,444 | 48,536 |
| Final file descriptors | 7 | 7 |

Median throughput improved 6.2% in this limited run. Peak traced memory increased
1.8%; reusable idle worker state increases retained memory. Removing plaintext copies
is a specific allocation improvement, not evidence of lower overall RSS. Host noise,
tracemalloc, payload size and concurrency affect these numbers; no statistical or
production performance guarantee is inferred. No secrets are included in measurements.

## Regression coverage

`tests/test_worker_pools.py` uses actual blocked workers, deterministic events/barriers,
real PQ TLS endpoints, thread-start fault injection, weak-reference reclamation and
provider-byte identity checks. It verifies lane isolation during real communication,
cancelled capacity accounting, bounded queuing, thread reuse, failed-start recovery,
one verification per peer and the single-chunk allocation path. Existing critical,
revocation, replay, cancellation, truncation, saturation and package tests remain gates.
