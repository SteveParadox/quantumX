# quantumX

**Experimental. Independent cryptographic review and broader validation are required.
No formal verification, FIPS validation or production certification is claimed.**

Package 0.5.0 hardens the v3 communication foundation: TLS 1.3 with actual
X25519MLKEM768 establishment, AES-256-GCM records, mutual verified X.509 identities,
independently configured DNS SANs and SPKI pins. The default authentication policy
requires ML-DSA-65 endpoint keys and an ML-DSA-65 verified certificate chain.
Classical authentication requires an explicit compatibility policy. Hybrid key
establishment remains mandatory under both policies.

This branch builds on merged [critical remediation PR #1](https://github.com/SteveParadox/quantumX/pull/1),
main commit c6bcc83d64a35fcc018632c22ca6197087a26414. See the
[19-finding remediation matrix](docs/HIGH_SEVERITY_REMEDIATION.md) for evidence and blockers.
The phase is not declared complete: initiating TLS KeyUpdate is unavailable through
the binding; strict PQ TLS interoperability with Go is incompatible; hosted CI has
failed before executing steps. No fallback conceals these limitations.

## Architecture and assurance at a glance

~~~mermaid
flowchart TD
    A[Application handler] --> M[Bounded session and framing]
    A --> R[Replay-sensitive application channel]
    R --> S[(SQLite replay reservations)]
    R --> M
    M --> T[Authenticated TLS transport]
    P[Local trust policy and peer pins] --> T
    K[Encrypted key custody] --> T
    T --> O[OpenSSL TLS 1.3 hybrid key establishment]
    O --> N[Network]
~~~

OpenSSL owns cryptographic protocol operations; application framing, admission and durable replay are separate boundaries. Strict PQ authentication trades interoperability for explicit algorithm assurance. Local SQLite reservations are not distributed exactly-once delivery.

**Recorded evidence:** the [high-stage verification report](docs/HIGH_VERIFICATION.md) documents a local 146-test run, one million parser fuzz executions and a 60-second concurrent loopback soak. These are historical measurements in the stated environment, not results of the current documentation edit. Hosted CI startup failure, strict Go PQ TLS interoperability and binding-level KeyUpdate limitations remain explicitly documented.

**Benchmark extension:** use the pinned verification environment and existing soak command below; record handshake p50/p95/p99, message throughput, peak RSS, concurrency and admission rejections with fixed payloads and durations. Report classical-compatibility and strict PQ authentication separately. Retain raw output and commit identity. Line coverage, external security review and production deployment certification are not established by the recorded fuzz coverage.

## Verify

Supported tested environment: Linux x86-64, Python 3.12.16, uv 0.13.9,
pyOpenSSL 26.5.1, cryptography 51.0.1 / bundled OpenSSL 4.1.1, Go 1.27.4.
Python 3.13/3.14 are also tested locally; only CPython3.12 through3.14 is supported. Linux procfs is
required for the current ML-DSA TLS credential-loading bridge.

```sh
uv sync --frozen --extra dev
uv run --frozen --extra dev pytest -q
uv run --frozen --extra dev ruff check quantumx tests demo.py tools fuzz
uv run --frozen --extra dev ruff format --check quantumx tests demo.py tools fuzz
uv run --frozen --extra dev bandit -r quantumx demo.py tools -q
uv run --frozen --extra dev --extra fuzz python fuzz/parsers.py -runs=1000000 -max_len=66200 -rss_limit_mb=512 -seed=1
uv run --frozen --extra dev python -m tests.soak
```

Set QUANTUMX_GO if Go is outside PATH. Its absence fails the mandatory independent
interoperability tests. The system openssl CLI can use a different library from Python.

## Secure configuration

Provision each endpoint with its own encrypted PKCS#8 key, CA-issued certificate
chain, trusted roots, expected peer DNS SAN and independently verified SHA-256 DER
SPKI pin. Certificates require digitalSignature KU, role-appropriate EKU and CA=false.
Default PQ authentication requires an entirely ML-DSA-65 verified chain, including
the root. Never derive trust from incoming certificates, envelopes or addresses.

```python
from pathlib import Path
from quantumx import PEMKeyStore, PersistentRevocations, PinnedPeer, Role, TLSProvider, connect

async def exchange(passphrase: bytes, revocations: PersistentRevocations):
    provider = await TLSProvider.create_async(
        revocations=revocations,
        role=Role.CLIENT,
        keys=PEMKeyStore(Path("client-chain.pem"), Path("client.key"), passphrase),
        trust_roots=Path("roots.pem"),
        peer=PinnedPeer("server.example", frozenset(["REPLACE_WITH_VERIFIED_SPKI_SHA256"])),
    )
    session = await connect("server.example", 8443, provider)
    try:
        await session.send(b"authenticated confidential request")
        return await session.receive()
    finally:
        await session.close()
```

Replace the pin placeholder with the actual independently provisioned 64 lowercase
hex digits. The example fails validation until configured. Passphrases belong in a
secret manager, not source, command arguments, environment dumps or logs.

The executable echo example prompts only through protected getpass, or accepts a
bounded passphrase through a dedicated inherited `--password-fd N` (N >= 3).
Both endpoints require independently configured trust and existing persistent
revocation authorities. Bootstrap them offline following [the state guide](docs/AUTHORITATIVE_STATE.md);
normal startup never initializes missing history:

```sh
uv run python demo.py server --cert server-chain.pem --key server.key --ca roots.pem --revocation-state server-state/peers.db --checkpoint server-checkpoints/peers.checkpoint --peer-name client.example --peer-spki CLIENT_SPKI_SHA256
uv run python demo.py client --cert client-chain.pem --key client.key --ca roots.pem --revocation-state client-state/peers.db --checkpoint client-checkpoints/peers.checkpoint --peer-name server.example --peer-spki SERVER_SPKI_SHA256
```

For deliberately classical certificates, configure `CryptoPolicy.classical_compatibility()`
or the example's `--authentication classical-compatibility` at both endpoints.
This provides no PQ authentication. `hybrid-required` authentication and SLH-DSA
are unavailable and fail explicitly; no invented composite signature is offered.

## Application and custody APIs

Session provides bounded ordered send/receive/dispatch above authenticated TLS.
`channel_binding()` exposes the public RFC 9266 binding, never traffic secrets.
For replay-sensitive operations, use ApplicationChannel with a private persistent
ReplayStore with an independently protected Checkpoint and fixed MessagePolicy tenant/audience. Durable
reservation precedes handlers, survives reconnect/restart, and is separate from
business transaction idempotency. See [message specification](docs/PROTOCOL.md).

EncryptedKeyVault provides encrypted, atomic local storage, opaque signing/TLS
handles, CSRs, activation, expiry, rotation, revocation and destruction. Encrypted
backup is opt-in; plaintext export is prohibited. See [custody](docs/KEY_CUSTODY.md).

[Architecture](ARCHITECTURE.md), [providers/policies](docs/PROVIDERS.md),
[threat model](THREAT_MODEL.md), [findings register](SECURITY_AUDIT.md),
[verification](docs/HIGH_VERIFICATION.md) and [release process](docs/RELEASING.md)
define the supported security boundary and remaining work.

Legacy v2/OQS code remains inert text in research/archive, excluded from artifacts.
There is no executable legacy, plaintext or classical-only key-exchange fallback.
The v2 API/wire break is intentional. Hardware custody, automatic PKI renewal/OCSP,
distributed exactly-once delivery and post-compromise security are not implemented.

## Post-merge lifecycle corrections

The separate corrective branch adds deterministic accepted-socket ownership, atomic
shared close operations, bounded forced server shutdown, reciprocal TLS closure,
rate-limited security telemetry and Linux/procfs credential loading. See the
[R-001..R-009 findings/evidence](docs/POST_MERGE_FINDINGS.md). It builds on merged
high-severity PR #2 and preserves its cryptographic policies. GitHub's account billing
lock prevents hosted execution. The owner requested merging after local review;
this does not establish hosted verification. R-009 stays open until the full matrix
runs successfully. The implementation remains experimental. See the [joint PR review](docs/PR_REVIEW.md).

## Authoritative state in0.5.0

Live credential checks run off-loop with bounded1-second default authority leases,
including idle cross-process revocation checks. TLS requires an explicitly configured
persistent peer-revocation authority. Replay stores persist their complete policy and
reject lost/rolled-back state instead of silently recreating it. DeploymentGate adds
current administrative release authorization beyond signature verification.

See the [findings matrix](docs/AUTHORITATIVE_FINDINGS.md), [state/recovery and migration
contract](docs/AUTHORITATIVE_STATE.md) and [verification](docs/AUTHORITATIVE_VERIFICATION.md).
File checkpoints are independently protected commit markers, not hardware anti-rollback
roots: co-restoring DB and checkpoint, selective table restores and privileged edits
remain outside the trust boundary. Lost history is not repaired by discarding it.
The v3 wire remains compatible; explicit authority bootstrap is a deliberate API change.
