# Architecture

Package 0.5.0 retains the v3 provider-owned hybrid TLS protocol. It adds explicit
persistent security authorities, bounded off-loop validation and local deployment
permission. This describes current code; older measurements are indexed separately
in [verification](docs/VERIFICATION.md). The implementation remains experimental.

| Boundary | Modules/interfaces | Enforced behavior |
|---|---|---|
| TLS provider | provider.CryptographicProvider / TLSProvider | OpenSSL owns hybrid KEX, transcript/Finished, key schedule, directional secrets and record AEAD; actual negotiated policy is checked |
| Identity/policy | identity.AuthenticationProvider / PinnedPeer; policy.CryptoPolicy | Mandatory PKI, exact configured SAN/SPKI authorization, immutable local algorithm policy; no peer-selected trust |
| Credential custody | identity.KeyStore; keystore handles/vault | Encrypted regular-file loading, purpose/lifecycle/consistency checks, no plaintext private-key export |
| Live authority | workers; transport authority monitor; revocation.RevocationAuthority | Bounded asynchronous credential/peer checks and monotonic freshness leases, including idle sessions |
| Persistent state | checkpoint.ProtectedState / Checkpoint; PersistentRevocations; ReplayStore | Bounded local SQLite for peer tombstones, scoped replay reservations and deployment state, checked against an independently protected checkpoint |
| Secure byte transport | transport.SecureTransport / TLSStream | Memory-BIO TLS, authenticated lifecycle, bounded I/O, expiry, reciprocal authenticated shutdown |
| Application messages | framing; engine.Session; messages.ApplicationChannel | Strict framing/order, channel/tenant/audience/ID binding, reservation before dispatch, bounded pending work |
| Network ownership | network; admission | Synchronous accepted-socket ownership, bounded tasks/admission, deadlines, forced administrative shutdown and health counters |
| Release authorization | release.DeploymentGate; signature interfaces | Independently trusted ML-DSA integrity plus separately administered expiring allowlist and monotonic deployment floor |
| Telemetry | telemetry.SecurityTelemetry | Fixed saturating counters, interval-limited/coalesced summaries, separate bounded best-effort sink dispatcher |

These are trusted in-process extension contracts, not isolation from arbitrary plugins.
SQLite is used for explicit persistent replay, peer revocation and deployment authority;
no external database, microservice or distributed-consensus service is introduced.

## Connection and cryptographic ownership

OpenSSL owns its internal TLS state machine. The application lifecycle is NEW →
HANDSHAKING → VERIFYING → CONFIRMING → ESTABLISHED → CLOSING → CLOSED. Fatal failure
invalidates authentication and moves to FAILED. Terminal sessions cannot reactivate.
TLS Finished, mandatory local policy, independent peer authorization and encrypted
role-specific readiness must succeed before Session creation or application dispatch.
Readiness proves receipt of an authenticated preface, not remote policy attestation.

Each TLSStream/Session/Server belongs to one asyncio event loop. Independent SSL
connections share an immutable configured provider context. Configuration and
credential/identity checks run in bounded workers; native TLS protocol calls still
execute through the provider and are not forcibly preemptible. Output-BIO draining
and socket.write have no intervening await, preserving ciphertext order. Directional
locks retain full duplex; parser/sequence commit and handler dispatch are serialized.

The fast live guard performs no filesystem access. It checks terminal state, cached
local/peer expiry, local notifications and a monotonic authority lease. Refresh age
starts BEFORE storage work. Default lease is 1s, maximum 5s, with monitor interval and
worker wait budget at most lease/3. A separate timer expires stalled validation.
Local callbacks accelerate revocation; other local workers also observe persistent
changes while idle. This is bounded staleness, not instantaneous business authorization.

## Receive ownership and termination

There is one network-read owner under the transport read lock. A completed socket
read belongs to the stream even if close/cancellation wins the caller's completion
race. One bounded slot preserves at most 16KiB of encrypted input (or consumed EOF)
before that lock transfers to shutdown. Closing consumes this input before issuing
another read. It never releases discarded application-read plaintext to handlers.
Aborted streams clear the slot. EOF remains abnormal; it cannot impersonate close_notify.

Session.close publishes CLOSING/peer=None before awaits, rejects queued/new work and
shares one shielded cleanup result. An admitted write may finish before one sequenced
CLOSE. Cleanup has its own bounded writer path independent of application queue slots.
Individual waiter cancellation cannot cancel the shared owner. Explicit abort and
fatal failures win. Cancelled data operations remain fatal except expected close
interruption. Application-level CLOSE is not proof of business completion.

TLS shutdown takes directional locks, processes provider WANT_READ/WANT_WRITE under
an absolute deadline and requires reciprocal authenticated close_notify. Both shutdown
phases share a receive-wire budget. Only the exact next sequenced peer CLOSE is a
permitted simultaneous-close trailer. Unexpected data, truncation, missing/tampered
alerts and abrupt EOF fail. No quiet-shutdown or plaintext fallback is introduced.

Server registers accepted resources before scheduling, and task-done cleanup covers
pre-start cancellation or task creation failure. Listener startup is non-serving until
ownership is registered. Administrative Server.close stops admission and invalidates
all network resources immediately, then waits only within an absolute shutdown budget.
ShutdownResult is a shared historical snapshot; health distinguishes owned sockets from
pending handlers. Cancellation-ignoring Python cannot be forcibly terminated. Previously
delivered data/identity copies and side effects cannot be revoked from application memory.

## Persistent policy and recovery

Three process-wide lazy daemon pools isolate handshake, authority and storage work.
Thread caps are 8/8/16; each lane admits at most 16 queued plus executing jobs. Replay
also bounds local admission. Cancelled/timed-out jobs retain admission until actual
completion. Saturation fails closed within the affected lane. Idle threads are reused
and do not retain completed job references. See [performance](docs/PERFORMANCE.md)
for memory costs, queue semantics and residual cross-session interference.
Use separate supervised processes when hard workload isolation is needed.

ProtectedState uses bounded cross-process shared/exclusive locks around SQLite AND
checkpoint reads/writes. Replay persists its exact scope/retention/capacity; peer
revocation retains permanent bounded tombstones; deployment policy retains generation,
expiry, allowed digests and floor. Normal opens never create missing history. Explicit
bootstrap is an offline administrative operation, not automatic recovery.

The checkpoint must be independently protected outside database restore operations.
Matching rollback of BOTH files, selective table restoration preserving tokens and
privileged edits are outside this file backend's guarantees. Interrupted dual writes
fail closed rather than discarding history. Vault JSON remains trusted administrative
metadata and must not be rolled back to ACTIVE. There is no implemented hardware or
distributed checkpoint backend. See [state and recovery contracts](docs/AUTHORITATIVE_STATE.md).

## Telemetry and bounds

Counters have fixed labels and saturate; no payload, key material or arbitrary exception
text enters them. record/flush update memory and make nonblocking logging submissions.
One process-wide daemon sink worker has a queue of at most 64 summaries plus one active
job. Each telemetry object has at most one pending summary; later opportunities coalesce
and increment logging_dropped. Cumulative counters remain available through health.
Queue overflow, sink exceptions and invalid/failing clock readings cannot bypass
admission, validation or cleanup. No security-worker capacity is used for logging.

flush submits best-effort work; it does not wait for emission. Shutdown never joins a
blocked sink. A permanently stuck sink can prevent later logs until recovery/restart,
but the queue stays bounded. Custom clock callbacks must be fast/nonblocking; arbitrary
native code holding the GIL or a stalled event loop cannot be preempted by Python threads.
This is not durable audit logging, guaranteed delivery or process isolation.

Frames, BIO chunks, receive buffers, wire/session bytes, lifetimes, queues, connection
counts, handshakes, source/identity records and databases are bounded. OS/provider
buffers still vary. There is no global DDoS capacity or exact total-memory guarantee.
Raw traffic secrets remain inaccessible, RFC9266 bindings are public channel identity,
and provider KeyUpdate initiation remains unsupported. Strict-PQ Go TLS certificate
compatibility is still limited; no weaker retry conceals it. Archived v2/OQS research
remains inert text excluded from installed artifacts.

Python logging's own interpreter-exit hooks or handler locks may still block process
exit. Bounded Server.close does not promise bounded interpreter termination; use a
supervisor/separate logging process when that stronger guarantee is required.

## Developer SDK boundary (0.6.0)

`quantumx.core` defines Core API v1 over the existing transport/session architecture.
Frozen TLS/client/server configuration validates policy and identity inputs. `Client`
caches provider configuration per event loop, creates fresh sessions and owns them
through async scopes; `serve` owns listener startup and administrative shutdown.
`quantumx.infrastructure` exposes advanced custody, replay, state, telemetry and
deployment adapters explicitly. No cryptographic protocol or framing is duplicated.
See [the SDK contract](docs/SDK.md) for compatibility, deadlines and ownership.

SDK 0.6.1 serializes provider refresh and provider capture by new connects. Failed
replacement blocks future connects pending explicit recovery; existing sessions keep
their independently owned TLS state and require authority revocation when retired keys
must be invalidated. Server shutdown retains its final snapshot through
`shutdown_result`. See [R6 review](docs/R6_REVIEW.md) for these boundaries and type-check
coverage; the cryptographic transport and wire format are unchanged.

## Model-checking scope

[Bounded TLA+ models](docs/FORMAL_VERIFICATION.md) check application lifecycle,
authentication guards, sequencing and cancelled-worker accounting. They assume verified
TLS and trusted identity configuration; they do not prove the Python implementation
or cryptographic protocol. Concrete regression and interoperability tests remain required.
