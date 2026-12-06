# quantumX

**Developer-first post-quantum security SDK and infrastructure toolkit for Python.**

Embed authenticated encrypted communication in services using a supported core API,
then add explicit custody, revocation, replay and deployment controls as needed.
Start with the [SDK guide and API contract](docs/SDK.md).
For a runnable service pair, use the [Linux quickstart](docs/QUICKSTART.md).
[Experimental release preparation](docs/EXPERIMENTAL_RELEASE.md),
[compatibility policy](docs/COMPATIBILITY.md), [deployment checklist](docs/DEPLOYMENT_CHECKLIST.md)
and [reproducible benchmarks](docs/BENCHMARKS.md) define the next integration steps.
`quantumx.core` provides the Core API v1 stability contract for the 0.6.x patch line;
`quantumx.infrastructure` exposes explicit advanced integration tools.

**Experimental. Independent cryptographic review and broader validation are required.
No formal verification, FIPS validation or production certification is claimed.**

Package 0.6.1 provides Core API v1 and managed client/server scopes over the v3 foundation: TLS 1.3 with actual
X25519MLKEM768 establishment, AES-256-GCM records, mutual verified X.509 identities,
independently configured DNS SANs and SPKI pins. The default authentication policy
requires ML-DSA-65 endpoint keys and an ML-DSA-65 verified certificate chain.
Classical authentication requires an explicit compatibility policy. Hybrid key
establishment remains mandatory under both policies.

The provider-owned TLS architecture builds on merged critical/high/lifecycle remediation.
Current implementation and evidence are described in [architecture](ARCHITECTURE.md),
[verification](docs/VERIFICATION.md) and the [PR5 follow-up register](docs/PR5_REVIEW.md).
Initiating TLS KeyUpdate and strict-PQ Go certificate compatibility remain unsupported;
no weaker fallback conceals those limitations.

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

**Recorded evidence:** [SDK follow-up checks](docs/R6_REVIEW.md),
[SDK baseline](docs/SDK_VERIFICATION.md) and the preceding
[security checks](docs/PR5_REVIEW.md) cover actual crypto,
independent interoperability, concurrent shutdown, blocked log sinks, parser fuzzing
and bounded churn. [Historical reports](docs/VERIFICATION.md#historical-evidence) are
scoped to their original source snapshots. Tests do not establish production capacity,
external security approval or formal certification.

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
from quantumx.core import Client, ClientConfig, PEMKeyStore, PinnedPeer, RevocationFiles, TLSConfig

async def exchange(passphrase: bytes):
    tls = TLSConfig(
        credentials=PEMKeyStore(Path("client-chain.pem"), Path("client.key"), passphrase),
        trust_roots=Path("roots.pem"),
        peer=PinnedPeer("server.example", frozenset({"REPLACE_WITH_VERIFIED_SPKI_SHA256"})),
        revocations=RevocationFiles("client-state/peers.db", "client-checkpoints/peers.checkpoint"),
    )
    client = Client(ClientConfig("server.example", 8443, tls))
    async with client.session() as session:
        await session.send(b"authenticated confidential request")
        reply = await session.receive()
    return reply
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

## Lifecycle and telemetry

Accepted sockets have synchronous ownership and deterministic cleanup. Graceful session
closure requires reciprocal authenticated TLS alerts and preserves encrypted input
consumed by a racing read. Administrative server shutdown forcibly invalidates owned
sessions within its cooperative deadline; it does not prove business completion.

Fixed counters and interval-limited summaries feed a separate bounded logging worker.
Sink failure or blocking cannot consume security-worker slots or make shutdown wait.
Summary delivery is best effort: overload/coalescing is counted and a permanently stuck
sink can suppress later logs. Custom clocks/native plugins remain trusted dependencies;
Python cannot forcibly terminate arbitrary GIL-blocking code.

## Authoritative state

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

## License

quantumX is licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
Third-party dependencies retain their own licenses. The experimental security
classification and supported-platform limitations remain unchanged.
