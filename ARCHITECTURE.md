# Architecture

The v3 TLS architecture from the critical remediation is retained. Package 0.4.0
adds custody, authentication policy, replay-sensitive application messages and
bounded operational controls above that foundation.

| Boundary | Modules/interfaces | Enforcement |
|---|---|---|
| Cryptographic provider | provider.CryptographicProvider / TLSProvider | OpenSSL owns hybrid KEX, TLS key schedule, transcript/Finished, AEAD, nonces and directional secrets; actual negotiation checked |
| Authentication policy | policy.CryptoPolicy; identity.AuthenticationProvider / PinnedPeer | Immutable local profile; verified roots, exact SAN, pins, usage and algorithm; no peer-selected policy |
| Signature provider | signatures.SignatureProvider / SigningHandle | Maintained FIPS 204 ML-DSA-65; trusted key pin and bounded identity/audience/purpose context |
| Custody | identity.KeyStore; keystore handles/vault | Encrypted atomic local persistence; purpose/state/expiry checks; TLS loading and CSR without raw application key export |
| Secure byte transport | transport.SecureTransport / TLSStream | TLS memory BIO over asyncio streams; authenticated state, deadlines, expiry and terminal cleanup |
| Ordered messages | framing; engine.Session | Strict bounded v3 frames; directional locks/sequences; authenticated dispatch and bounded pending operations |
| Durable replay-sensitive operations | messages.ApplicationChannel; replay.ReplayStore | Canonical channel/tenant/audience/ID envelope; SQLite atomic scoped reservation before handler |
| Network ownership | network; admission | Client/server sockets, bounded pre-TLS retry, connection/handshake/source/identity budgets, cleanup and health counters |
| Artifact integrity | release; tools/package_release.py | Canonical SHA-256 manifest and independently trusted detached ML-DSA release signing |

These are in-process trusted extension interfaces. Arbitrary in-process plugins are
not an attacker boundary. No microservices or distributed infrastructure are added.
SQLite exists only for the explicitly requested atomic persistent replay state.

## Lifecycle and concurrency

OpenSSL owns TLS's internal state machine. The separate application lifecycle is
NEW → HANDSHAKING → VERIFYING → CONFIRMING → ESTABLISHED → CLOSING → CLOSED.
Failure/cancellation invalidates the session as FAILED. Terminal sessions cannot
reactivate. TLS Finished, all local policies and encrypted role-specific readiness
must succeed before constructing Session or invoking a network handler.

Each TLSStream/Session/Server belongs to one asyncio event loop. SSL calls and draining
output BIO are synchronous without intervening awaits, preserving record order.
Directional locks serialize sequence allocation and receive/commit; dispatch retains
the receive lock through the handler. Queue admission happens before lock waits,
and deadlines include those waits. No unbounded message task queue exists.

Received data is bounded before body allocation. StreamReader's 32 KiB limit can
overshoot by a bounded platform transport read; BIO feed chunks are 16 KiB and frames
at most 64 KiB. TLS/control-record wire bytes, session plaintext bytes, messages,
lifetime, idle time, pending operations, admitted connections and handshakes are capped.
OS/OpenSSL buffers still vary; no exact total-memory or global DDoS bound is claimed.

Server admission runs before task/crypto creation. Source addresses drive rate limits,
never identity. Authenticated identity caps apply before the application handler.
Global/source token buckets retain active or unrefilled records; capacity failure
rejects rather than forgetting rate history. Network health exposes counts only.

Vault operations use process/thread serialization and bounded lock acquisition.
Managed rotation commits old retirement/new activation together. Local subscriptions
abort active sessions; other processes recheck persisted state on their next I/O.
Replay uses SQLite BEGIN IMMEDIATE and a unique scoped key across threads/processes;
bounded asynchronous workers preserve reservations even if awaiting dispatch is cancelled.
Event-loop operations and trusted secret-manager/filesystem calls must be cooperative;
blocking handlers or stalled storage require OS/service isolation outside this library.

## Failure and identity ownership

Fatal errors clear identity, binding and TLS references before socket cleanup. Handler
errors are converted to sanitized categories, and telemetry never stringifies errors.
Cancellation is fatal. CLOSE is authenticated; unauthenticated wire errors do not
invoke application control handlers. Only pre-TLS connectivity failure can retry,
with bounded attempts/deadline and an unchanged provider.

One provider authorizes one configured peer name and up to 16 provisioned rotation pins.
Providers are immutable policy snapshots; new policy/credentials require a fresh
provider/connection. Existing sessions never inherit an accidental weaker update.
Raw traffic secrets are inaccessible. The public RFC 9266 binding is channel identity,
not an application encryption key. Provider-defined key-update initiation is unsupported
by this binding; reconnect under strict policy before lifetime/usage limits.

The old v2/OQS implementation remains inert archived text, excluded from wheels/sdists.
No config/import path promotes it to the active runtime.

## Post-merge ownership and termination correction

AcceptedConnection registers each reader/writer synchronously before creating its
handler task. A bounded owner registry and task registry hold deterministic release
paths in both finally and task-done callbacks; cancellation before coroutine startup
and task-creation failure still abort the socket. Cleanup is idempotent and restores
admission/identity/handshake accounting exactly once.

Session.close records intent before awaiting, rejects new writes, and shares a single
owned cleanup task/result. Cancelling one waiter does not cancel cleanup. Already
admitted writes serialize before the single CLOSE marker. Failed/closed states remain
terminal. TLSStream separately owns bounded reciprocal TLS shutdown; every SSL/BIO
operation rechecks state around suspension, and close/abort events wake pending I/O
without cancelling unrelated caller tasks. Full-duplex reads/writes remain separate.

Server.close is an administrative forced stop: listener admission stops immediately,
all owned transports/identities are invalidated, and cancelled handlers are waited on
only until the absolute shutdown_timeout budget (default Limits.close_timeout).
Unresponsive tasks remain tracked in a bounded registry until they exit. A handler
calling close is excluded from self-wait, but its network session is also invalidated.
Graceful application shutdown should use Session.close before administrative stop.
Caller cancellation does not abandon the independently owned server cleanup task.
Python cannot forcibly stop arbitrary blocking code; isolate untrusted/noncooperative
workloads in supervised processes. Event-loop progress and nonblocking callbacks/storage
remain assumptions.

SecurityTelemetry uses fixed saturating counters and at most one aggregate log per
configured interval, with no source/identity labels. The default aggregator is shared
process-wide; pass a dedicated instance for listener-specific counters. Logging errors
cannot bypass enforcement; handlers must be nonblocking (use bounded operational log
queues when appropriate). No raw exception strings or cryptographic material are logged.

## Joint PR integration review

Listener creation is non-serving until the Server owns it. Cancellation during
start_serving closes the listener; a late startup result after shutdown is closed
without accepting clients. Server.close returns an immutable ShutdownResult snapshot
(forced_connections, pending_handlers, startup_pending, listener_closed, complete).
Repeated callers share it; health reports current counts. active/owned_transports count
network resources; pending_handlers counts live tasks, including a shutdown initiator
until it exits. Released network slots cannot admit new work after shutdown begins.

Session.state reports CLOSING and peer becomes None as soon as closure starts, even
while an already admitted write finishes. Internal transport state remains private.
The single termination owner bypasses application queue admission, still subject to
sequence, byte and absolute close budgets. Cancellation before an owner's first step
invalidates the session. Revocation callback failures use bounded, exception-contained
telemetry, allowing remaining notifications to run. See docs/PR_REVIEW.md.

## Authoritative-state correction in0.5.0

The earlier reports describe their historical source snapshots. Current live
validation uses bounded daemon workers, nonblocking fast guards and monotonic
authority leases (default1s, maximum5s), including idle cross-process invalidation.
TLS requires explicit durable peer RevocationAuthority. Checkpointed peer/replay/
deployment stores open without creating missing history and enforce fixed policy.
Raw verify_manifest authenticates artifacts; DeploymentGate is required for current
local deployment authorization. No TLS primitive, key schedule or v3 wire changes.

The [state/recovery contracts](docs/AUTHORITATIVE_STATE.md), [five-finding register](docs/AUTHORITATIVE_FINDINGS.md)
and [current local verification](docs/AUTHORITATIVE_VERIFICATION.md) supersede older
synchronous/process-local or signature-only descriptions for these paths. Matching
rollback of both DB and checkpoint, selective table restoration, privileged edits,
instantaneous global revocation, arbitrary worker termination and automatic lost-history
reconstruction are not provided. Vault metadata remains an administrative trust boundary.
Blocking16 workers can deny unrelated validation; overload fails closed. File checkpoints
require independent operational protection; no hardware/distributed authority or TUF
implementation is claimed. The implementation remains experimental.
