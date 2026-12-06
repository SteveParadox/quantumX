# Developer SDK and Core API v1

quantumX 0.6.1 is an embeddable Python SDK and infrastructure toolkit. Its security
assurance remains experimental. API compatibility is a separate commitment from
cryptographic review, FIPS validation or production certification.

## Install and supported platforms

Install from a reviewed tag or immutable repository commit with Python 3.12–3.14:

```sh
uv pip install 'quantumx @ git+https://github.com/SteveParadox/quantumX.git@REVIEWED_COMMIT'
```

Replace REVIEWED_COMMIT with a reviewed full commit SHA. This is a repository
installation example, not a claim that a PyPI release has been published. For
reproducible development, clone that revision and use `uv sync --frozen --extra dev`.
The lockfile pins the tested dependency set; applications should lock their own
resolved graph too. Linux with procfs is required by the current credential bridge.
Windows and macOS are not supported credential backends. See [providers](PROVIDERS.md).

## Supported core surface

Import application-facing APIs from `quantumx.core`. `CORE_API_VERSION == 1`
identifies this contract. The 0.6.x patch line preserves these imports, configuration
fields and documented behaviors. A future incompatible contract requires a new
core API version and documented migration. Prefer keyword arguments for optional
configuration. Necessary fail-closed security corrections can reject previously
accepted unsafe inputs; they are documented even within a patch release.

| API | Supported behavior |
| --- | --- |
| `TLSConfig(credentials, trust_roots, peer, revocations, policy=CryptoPolicy(), crl_bundle=None)` | Frozen validated configuration; default strict ML-DSA-65 authentication; mandatory hybrid TLS |
| `RevocationFiles(database, checkpoint, *, capacity=1024)` | Descriptor for existing durable authority and independently protected checkpoint with its original capacity; `await open(budget=5)` opens off-loop |
| `ClientConfig(host, port, tls, limits=Limits(), retry=RetryPolicy())` | Frozen endpoint, limits and retry configuration |
| `ServerConfig(tls, host="127.0.0.1", port=0, limits=Limits(), admission=AdmissionPolicy(), shutdown_timeout=None)` | Frozen listener configuration; port zero chooses an ephemeral port |
| `Client(config).session()` | Async context manager owning one authenticated session and its cleanup |
| `await Client(config).refresh(tls=None)` | Reload current credentials or publish explicit replacement TLS configuration for future connections |
| `await Client(config).connect()` | Returns an authenticated `Session`; caller explicitly owns close/abort |
| `serve(config, async_handler)` | Async context manager owning listener startup and bounded administrative shutdown; yields `Server` |
| `Session.send(bytes)`, `receive()`, `dispatch_once(handler)`, `run(handler)` | Bounded ordered messages; receive returns bytes or None for authenticated protocol closure |
| `Session.close()`, `abort()` | Shared graceful termination or synchronous fail-closed invalidation |
| `Session.state`, `peer`, `security`, `channel_binding()` | Lifecycle, verified identity, negotiated properties and public RFC 9266 binding; no raw traffic secrets |
| `Server.port`, `health`, `active_connections`, `shutdown_result`, `await close()` | Listener status and bounded cleanup; close returns `ShutdownResult`, retained in `shutdown_result` after context exit |

Message handlers accept `(verified_peer, payload)`; connection handlers accept a
`Session`. Their type aliases `Handler` and `ConnectionHandler` are exported.

Core also exports `Limits`, `State`, `Role`, `RetryPolicy`, `ShutdownResult`,
`KeyStore`, `PEMKeyStore`, `PinnedPeer`, `PeerIdentity`, `spki_pin`, `CryptoPolicy`,
`AuthenticationMode`, `NegotiatedSecurity` and the error hierarchy. The exact
supported export set is regression-tested. Inline annotations and `py.typed` are
shipped for editor support; all 23 runtime modules undergo mypy checking including unannotated function bodies,
SDK definitions require annotations, and consumer examples use strict per-module rules.
Full strict annotation coverage of every implementation function remains incomplete. Existing root imports and low-level modules remain available for
migration. Private attributes and internal TLS/BIO methods are outside this contract.

## Minimal authenticated exchange

Provision **both endpoints** independently: encrypted PKCS#8 credentials, CA roots,
expected peer DNS identity and verified SHA-256 SPKI pins. Establish separate durable
revocation state and protected checkpoint offline using the
[state provisioning guide](AUTHORITATIVE_STATE.md). Normal SDK startup never creates
missing authority history. Private-key permissions, regular-file checks, certificate
constraints and supported algorithms remain enforced by the existing provider.

```python
import asyncio
from pathlib import Path
from quantumx.core import (
    Client, ClientConfig, PEMKeyStore, PinnedPeer, RevocationFiles,
    ServerConfig, TLSConfig, serve,
)


def tls_config(name: str, expected_name: str, verified_pin: str, password: bytes):
    # These paths and pins come from trusted deployment configuration.
    return TLSConfig(
        credentials=PEMKeyStore(
            Path(f"{name}-chain.pem"), Path(f"{name}.key"), password,
        ),
        trust_roots=Path("roots.pem"),
        peer=PinnedPeer(expected_name, frozenset({verified_pin})),
        revocations=RevocationFiles(
            Path(f"{name}-state/peers.db"),
            Path(f"{name}-checkpoints/peers.checkpoint"),
        ),
    )


async def request(client_tls: TLSConfig) -> bytes | None:
    client = Client(ClientConfig("server.example", 8443, client_tls))
    async with client.session() as session:
        await session.send(b"hello")
        reply = await session.receive()
    return reply


async def echo(session):
    async def reply(_peer, payload: bytes):
        await session.send(payload)
    await session.run(reply)


async def listen(server_tls: TLSConfig):
    async with serve(ServerConfig(server_tls, port=8443), echo):
        await asyncio.Event().wait()  # Framework cancellation exits the scope.
```

Passphrases must come from a protected secret source, never literal source or CLI
arguments. `demo.py` is an executable SDK integration with protected passphrase input;
its installed-wheel test starts separate strict-PQ client and server processes.
The TLS configuration must differ by role: own credentials and independently expected
peer identity. A transport hostname is not automatically a trusted identity.

For deliberately classical certificate deployments, explicitly set
`policy=CryptoPolicy.classical_compatibility()`. This retains mandatory
X25519MLKEM768 key establishment and does **not** provide PQ authentication.
Unsupported hybrid signature policies fail; the SDK does not invent a composite format.

## Ownership, concurrency and failures

A `Client` belongs to one event loop. Reuse it for concurrent requests on that loop;
it caches only provider configuration. Every connection creates independent TLS state
and traffic secrets. No pool, session resumption or shared mutable message sequence
state is introduced. For framework lifespans, construct a client per worker/event loop
and use `async with client.session()` for each owned request or stream. Finish all
request tasks before framework shutdown. Never share a `Session` across tenants.

The overall connection deadline includes provider construction, waiting for provider
initialization, DNS, TCP, retries and authentication. Security-sensitive initialization
runs in the existing bounded worker executor. `Limits` controls read/write/idle/session
budgets. Only connectivity failures qualify for the configured bounded retry policy;
authentication failures cannot trigger a weaker profile or another trust policy.

Normal session context exit awaits reciprocal application/TLS closure. Body exceptions
and cancellation abort the session and propagate. An already failed session causes
context exit to fail rather than report successful completion. A successful close does
not prove completion of a business transaction. `serve` context exit performs bounded
administrative cleanup and can abort active sessions; handlers must complete their
application protocol and graceful close before returning if that completion matters.
Python cancellation is cooperative; isolate blocking application workloads in processes
when termination must be enforceable. Status counters are bounded, sanitized and do
not establish a monitoring SLA.

Catch `QuantumXError` for security/protocol/configuration failures and `TimeoutError`
for exhausted asynchronous deadlines; propagate `asyncio.CancelledError`. Fatal errors
invalidate the session. Do not retry authenticated application operations automatically:
transport retries, replay protection and business idempotency are different properties.

## Infrastructure toolkit

Import advanced facilities explicitly from `quantumx.infrastructure`:

| Facility | Integration guide and boundary |
| --- | --- |
| `EncryptedKeyVault`, custody handles and signature providers | [Key custody](KEY_CUSTODY.md); encrypted local keys, ML-DSA-65 signatures, explicit activation/revocation; no implemented hardware backend |
| `PersistentRevocations`, `FileCheckpoint`, authority interfaces | [Authoritative state](AUTHORITATIVE_STATE.md); bounded cross-process checks, independently protected state, explicit recovery |
| `ApplicationChannel`, `ReplayStore`, `MessagePolicy` | [Protocol](PROTOCOL.md); durable reservation scoped to tenant/audience, separate from transaction idempotency |
| `AdmissionPolicy`, `SecurityTelemetry`, `Event` | [Architecture](../ARCHITECTURE.md); bounded admission and best-effort nonblocking log delivery |
| `DeploymentGate` | [Release policy](RELEASING.md); administrative deployment authorization beyond a signed manifest |

Infrastructure adapters have the documented contracts of their individual guides;
they are not all frozen by Core API v1. Nothing provisions PKI, creates authority
history, deploys releases or initializes experimental cryptography implicitly.

## Migration from 0.5

Existing `TLSProvider`, `connect`, `Server`, session methods and root imports remain.
Replace manual provider assembly with `TLSConfig`, and manual client cleanup with
`Client.session()`. Use `serve` to scope listeners. Custom integrations may continue
using the low-level APIs, with their existing ownership obligations. Version 0.6 adds
no wire-format change: quantumx/3 and the independent Go interoperability peer remain
compatible. It adds no cryptographic dependencies or insecure fallback.

API stability does not remove known limitations: provider-initiated KeyUpdate,
strict-PQ Go certificate interoperability, hardware-backed anti-rollback, distributed
exactly-once semantics, automatic PKI renewal and post-compromise security remain
unsupported. See the security findings and threat model before deployment.

## Credential refresh and shutdown observation (0.6.1)

Use `await client.refresh()` to rebuild the provider from current credential paths or
managed handles. Use `await client.refresh(tls=replacement_tls)` to deliberately
replace credentials/trust configuration. Replacement configuration must independently
satisfy the same constructor and provider validation as initial configuration. Refresh
and provider capture by connects are serialized; subsequent connects wait for
publication. A connect that already captured its provider can still finish using it.
Existing sessions are independently owned and are not reauthenticated by refresh.
Revoke retired credentials through the authoritative revocation system when existing
sessions must be invalidated. Refresh is not an emergency session-revocation API.

Once a refresh attempt begins under the lock, failure, timeout or cancellation
discards the cached provider and blocks future connects until an explicit refresh
succeeds. It never silently reuses old credentials. A timeout before acquiring the
lock or an invalid argument has not begun replacement and leaves current configuration
intact. The last successfully published TLSConfig remains `client.config.tls` after
failure; provide the replacement again to retry it. The overall handshake budget
includes lock waiting and the authentication budget bounds provider work. File updates
should follow the trusted-directory, encrypted-key and atomic provisioning contracts.

`RevocationFiles.capacity` is keyword-only and defaults to 1024. Supply the exact
capacity used during offline provisioning. The durable store verifies its persisted
policy on open; a mismatch fails rather than recreating state or evicting tombstones.

After a `serve` scope, inspect `listener.shutdown_result` (None until shutdown
completes) for the immutable final `ShutdownResult`. `result.complete` can be false
when a handler suppresses cancellation even though its network resources were aborted.
`listener.health` reports live counters afterward; the final snapshot is not rewritten
when that handler eventually exits. Cancellation of one shutdown waiter does not cancel
the cleanup coordinator; the property becomes available when the coordinator completes.

```python
async with serve(server_config, handler) as listener:
    await stop_event.wait()
result = listener.shutdown_result
if result is not None and not result.complete:
    # Integrate this bounded status with your service supervisor.
    pending_handlers = result.pending_handlers
```

Normal client session exit now requires terminal `State.CLOSED` after awaiting close.
A concurrent failure cannot be mistaken for successful scope completion. Reciprocal
closure still does not prove completion of a business transaction.
