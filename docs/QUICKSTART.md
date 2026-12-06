# Experimental Linux quickstart

This is a disposable two-process service lab, **not production PKI or a production
security certification**. Linux with mounted procfs and CPython 3.12–3.14 is required.
The tested platform is Linux x86-64. Windows/macOS credential backends are unsupported.
Use a private local filesystem; do not put this lab or authority files on shared storage.

## Install a reviewed source revision

```sh
git clone https://github.com/SteveParadox/quantumX.git
cd quantumX
git checkout REVIEWED_COMMIT
uv sync --frozen
```

Replace REVIEWED_COMMIT with a reviewed full SHA or verified experimental release tag.
The release checklist must be completed before using a tag as a trusted source. uv
0.13.9 is the recorded development tool. There is no claim that quantumx is available
on PyPI. This source workflow includes the reference integration; wheels install only
the library. See [installation/release notes](EXPERIMENTAL_RELEASE.md) for wheel installs.

## Explicit offline lab provisioning

```sh
uv run --frozen python -m examples.receipt_service init --directory qx-lab
```

Enter a protected passphrase of 12–1024 bytes. Each command prompts through protected
getpass. Use the same passphrase for this disposable lab. It is never stored in source,
config, argv or environment. Automation may use a dedicated inherited
`--password-fd N` (N >= 3); do not put passwords on the command line or shell history.

Initialization refuses an existing directory, even if empty. It creates private
0700 endpoint/state/checkpoint directories and 0600 files, encrypted ML-DSA-65
PKCS#8 endpoint keys, strict ML-DSA certificate chains and independently configured
DNS/SPKI trust. The in-memory lab CA key is not persisted. Leaf credentials expire
after two days; the root expires after seven. A second client identity is preprovisioned
for the rotation exercise. All private keys share one password only for this lab.

CA/peer trust is established by this local offline provisioning operation, never by
an incoming message. Checkpoint files are in separate directories but share this lab's
OS trust boundary; this does not establish independent administrative rollback protection.
Production must use separately administered PKI, secret management and authority anchors.

## Start the service and submit a request

Terminal A:

```sh
uv run --frozen python -m examples.receipt_service server --config qx-lab/server/config.json --port 8443
```

Terminal B:

```sh
uv run --frozen python -m examples.receipt_service request --config qx-lab/client/config.json --port 8443
```

The service listens on 127.0.0.1 by default. A successful client prints an authenticated
receipt with a correlation ID, content length, SHA-256 digest and the public client
identity accepted by the server. No arbitrary code is executed. The application is
stateless; correlation IDs are not durable idempotency/replay reservations. TLS/session
ordering and record protection apply, but business-level exactly-once execution is not
claimed. Use the separate ApplicationChannel/ReplayStore contracts for replay-sensitive
applications with side effects.

## Rotate, revoke and reconnect

```sh
uv run --frozen python -m examples.receipt_service rotate --config qx-lab/client/config.json --replacement qx-lab/rotated/config.json --port 8443
```

The same client factory establishes an old session, refreshes its provider, opens a
new session with the rotated identity, and proves the already owned old session can
still communicate. Three receipts show old/new/old accepted public identities. Server
trust in both client pins was independently provisioned; refresh does not enroll trust.

In terminal B, optionally hold an old authenticated connection open:

```sh
uv run --frozen python -m examples.receipt_service hold --config qx-lab/client/config.json --port 8443
```

The holding event is provisional authenticated-channel status; normal request/rotation
success output is emitted only after all session scopes close successfully.

In terminal C, copy the original client's `own_pin` from the private local
`qx-lab/client/config.json`, then revoke it through the server's administrative state:

```sh
uv run --frozen python -m examples.receipt_service revoke --config qx-lab/server/config.json --pin OLD_CLIENT_PIN
```

Replace OLD_CLIENT_PIN with those 64 hex digits. The administrative operation runs in
another process. The old held channel fails within the documented authority-lease/
connection-deadline behavior; its nonzero exit is expected. Disconnect alone does not
prove revocation, so also verify that a new old-key request fails and a rotated-key
request succeeds:

```sh
uv run --frozen python -m examples.receipt_service request --config qx-lab/client/config.json --port 8443
uv run --frozen python -m examples.receipt_service request --config qx-lab/rotated/config.json --port 8443
```

Stop terminal A with Ctrl-C, then restart the same server command. Revocation must
remain enforced after restart. A fresh rotated-key request must still succeed.
Requests are not automatically retried or treated as completed across interruption.
The integration test performs these positive and negative assertions automatically.

## Bounded benchmark

Before revocation, or using the rotated config after revocation:

```sh
uv run --frozen python -m examples.receipt_service benchmark --config qx-lab/rotated/config.json --port 8443 --connections 8 --concurrency 4 --messages 50 --payload-bytes 128 > benchmark.json
```

See [benchmark methodology](BENCHMARKS.md). Current admission limits remain active;
repeated bursts may legitimately be refused. A failed run exits nonzero instead of
reporting partial success or weakening authentication. Allow admission buckets to
refill between runs. The example's application text is bounded to 2048 UTF-8 bytes and
request/receipt JSON to 4096 bytes. Benchmark work is bounded by a 120-second overall
budget, 128 connections, eight concurrent connections and 100 messages per connection.

Server Ctrl-C/SIGTERM produces a final sanitized shutdown snapshot and counters.
Incomplete handler cleanup is not reported as successful service shutdown. Read the
[deployment checklist](DEPLOYMENT_CHECKLIST.md) before attempting a non-lab deployment.
