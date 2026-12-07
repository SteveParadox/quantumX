# quantumX v3 protocol and message specification

## Transport and readiness

TLS 1.3 is mandatory; required group, cipher, ALPN and identity policy are specified
in [PROVIDERS.md](PROVIDERS.md). TLS authenticates/encrypts the entire byte stream,
including application framing metadata. No v2 framing or plaintext pre-negotiation
protocol is accepted. TLS errors/alerts are handled by OpenSSL.

Only after TLS Finished and local peer/group policy verification:

1. Client sends the exact UTF-8/ASCII bytes "QX3 client ready" followed by LF (0x0A).
2. Server reads and compares the full 17-byte client preface.
3. Server sends "QX3 server ready" followed by LF (also 17 bytes).
4. Client compares the full server preface.

Each preface is **17 bytes**: QX3 (3), space (1), client/server (6),
space (1), ready (5), LF (1). No terminating NUL is sent.
All steps use the TLS record layer; readiness contains no keys or self-asserted
identities. Invalid, interrupted or missing readiness is fatal.

OpenSSL does the cryptographic handshake. The application lifecycle is:
NEW -> HANDSHAKING -> VERIFYING -> CONFIRMING -> ESTABLISHED ->
CLOSING -> CLOSED. Any active failure leads to FAILED. No transitions leave CLOSED
or FAILED. Application data/control frames are accepted only in ESTABLISHED.

## Frame header

All integers are unsigned, in network byte order. Fixed header: 20 bytes, Python
struct format !4sBBHQI.

| Offset | Width | Field | Constraint |
|---|---|---|---|
| 0 | 4 | Magic | 51 58 33 00 (QX3 + NUL) |
| 4 | 1 | Version | 3 |
| 5 | 1 | Kind | 1=DATA, 2=CLOSE |
| 6 | 2 | Flags | Zero; unknown bits are fatal |
| 8 | 8 | Sequence | Exact next per-direction value, starting at zero |
| 16 | 4 | Payload length | <= configured max_payload; CLOSE length must be zero |
| 20 | length | Payload | Opaque bytes for DATA |

Empty DATA is valid and distinct from CLOSE. No header extension, trailing signature,
application MAC, negotiated algorithm string or unauthenticated envelope is present.
Frame boundaries are independent of TLS/TCP record boundaries. Exact bounded reads
reassemble fragmentation and correctly consume coalesced frames.

Sequence validation and advancement are serialized by a connection-local receive
lock. Duplicate, skipped and out-of-order sequences are fatal. Advancement occurs
only after the entire bounded authenticated frame is read and state is rechecked.
Concurrent dispatch holds that lock through the handler, preserving delivery order.
The sender sequence is serialized separately. There is no reset or reconnect reuse.

CLOSE is an authenticated, sequenced, zero-length application termination marker.
TLSStream then exchanges bounded reciprocal close_notify before reporting graceful closure. It waits only within the complete close deadline
for an authenticated reciprocal close_notify. EOF/TLS termination before a complete CLOSE is a failure;
an incomplete frame is never returned. Sending CLOSE is not an acknowledgment that
previous operations were committed by the remote application.

## Defaults and upper bounds

| Limit | Default | Maximum configurable |
|---|---|---|
| Payload | 65,536 bytes | 65,536 bytes |
| Input handshake bytes, including readiness | 262,144 | 1,048,576 |
| Plaintext traffic bytes per direction, including framing | 1 GiB | 1 GiB |
| Messages per direction, including CLOSE | 1,048,576 | 1,048,576 |
| Connections per Server, including incomplete handshakes | 32 | 1,024 |
| DNS/TCP/TLS/readiness deadline | 10 seconds | 3,600 seconds |
| Complete frame deadline | 30 seconds | 3,600 seconds |
| Write/backpressure deadline | 10 seconds | 3,600 seconds |
| Handler deadline | 30 seconds | 3,600 seconds |
| Complete Session.close deadline (including writer lock) | 2 seconds | 3,600 seconds |
| Connection lifetime, starting at TLSStream creation | 3,600 seconds | 3,600 seconds |

All configured limits must be positive and finite. Fractional positive timeouts are
allowed; integer limits reject booleans. Budgets are hard termination boundaries.
One absolute frame deadline includes header and all body fragments, preventing
per-fragment timeout renewal. Cancellation of an active read/write/handler is fatal.
An expiry timer terminates even an idle connection without waiting for another API call.

Flow control uses sequential parsing/handlers and awaited writes. No automatic post-TLS retry,
out-of-order buffering, background delivery queue or handler-side transaction retry
is provided. Business authorization beyond the pinned peer and transactional operation
idempotency remain application responsibilities. Durable replay-sensitive messages
are provided by the optional ApplicationChannel below.

## Stage-two authenticated channel and application schema

The v3 frame format and ALPN remain unchanged. Package 0.4.0 adds an optional canonical
application envelope inside DATA, not another cryptographic record layer. Both peers
compute RFC 9266 tls-exporter using label `EXPORTER-Channel-Binding`, zero-length context,
32 bytes. It is public channel-binding data tied to the authenticated TLS transcript;
it is neither a traffic secret nor an application encryption key. Local socket IDs,
addresses and names are not substitutes. Fresh reconnects produce different bindings;
resumption and migration are unavailable.

ApplicationChannel requires independent MessagePolicy and a shared authoritative local
ReplayStore. DATA sent by raw Session remains opaque; the receiving application must
select this stricter schema explicitly for replay-sensitive operations.

Application header uses network-order `!4sB32s16sQQBBI` (75 bytes):

| Offset | Width | Value |
|---|---|---|
| 0 | 4 | ASCII QXM1 |
| 4 | 1 | Version 1 |
| 5 | 32 | RFC 9266 binding for this authenticated channel |
| 37 | 16 | Nonzero application message ID |
| 53 | 8 | sent_at UTC epoch seconds |
| 61 | 8 | expires_at UTC epoch seconds |
| 69 | 1 | Tenant length 1..64 |
| 70 | 1 | Audience length 1..64 |
| 71 | 4 | Body length 0..60000 |
| 75 | variable | Tenant, audience, then body with exact lengths |

The offset table is normative; no padding is permitted.
Tenant/audience are canonical ASCII `[a-zA-Z0-9._/-]`, each matches local policy exactly.
No trailing bytes or alternate encodings are accepted. Timestamps are integers with
0 <= sent < expiry < 2^63. Local defaults: max_age300s, max_ttl300s, allowed skew30s;
maximum age/TTL3600s/skew60s. Expired/future/overlong messages fail before persistence.
The sender's default TTL is60s. Bodies are opaque bytes, with no unsafe deserialization.

The authenticated stable peer.name, tenant, audience and ID form the durable replay key.
A SQLite BEGIN IMMEDIATE transaction checks persisted clock highwater, freshness,
existing ID, live capacity and inserts a reservation. Updates are atomic before the
handler; cancellation cannot undo an already committed reservation. Recheck session
binding/state after persistence before dispatch. Live entries survive reconnects,
processes and restarts sharing this local database. Cross-tenant/audience/channel
copies fail validation, never establish authorization from message metadata.

Retention ends after accepted expiry + configured skew; only expired rows are evicted.
No security-weakening live-cache eviction occurs. Capacity defaults10000/max100000;
worker admission defaults8/max16, advisory lock wait200ms plus SQLite wait50ms,
DB limit8192pages (~32MiB plus bounded
rollback journal/SQLite overhead). Clock rollback fails closed. The parent must be
owned0700 and DB0600. ReplayStore requires an independent Checkpoint and explicit
one-time bootstrap. Complete MessagePolicy/capacity must match on every open. Missing
history is never silently recreated; normal opens use SQLite mode=rw. Trusted
storage/clock and preserving the authoritative database/checkpoint pair are prerequisites. No distributed exactly-once or indefinite business-ID dedup exists.

Additional operational defaults: authentication/readiness deadline5s, idle60s,
pending operations16(max64), handshakes8(max1024), source/identity connections16,
source records1024, global admission burst32/refill16s^-1, source burst16/refill8s^-1.
All bounds validate strict types. Absolute operation deadlines include lock waits;
wire bytes are also capped. Crypto/control floods yield to the event loop.
Only pre-TLS TCP failures can retry (explicit RetryPolicy, max3 attempts and <=30s
policy deadline). Any TLS/authentication/integrity/policy failure is fatal and cannot
select a weaker profile. TLS errors remain provider alerts; application CLOSE remains
authenticated and sequenced. Security telemetry uses fixed error categories.

Pre-queue local BackpressureError rejects new work without changing session state;
it is recoverable by caller scheduling, with no automatic retry. Capacity exhaustion
during an admitted authenticated operation remains fatal.

## Corrected readiness and closure semantics

The readiness exchange authenticates the peer's preface bytes on the TLS connection.
It cannot prove that remote code enforced its claimed policies. Every endpoint must
independently enforce local group/cipher/protocol/chain/SAN/pin requirements. A malicious
authorized peer can send the expected bytes without enforcing equivalent authorization;
no remote attestation or capability guarantee follows. No new capability negotiation
or downgrade path is introduced, and the fixed v3 prefaces/ALPN are unchanged.

Session.close atomically rejects subsequent application writes, sends at most one
sequenced CLOSE, and awaits one shared result. Cancelling one waiter only cancels
that wait; explicit abort/fatal failure invalidates the connection and wins over
unfinished graceful cleanup. close_timeout bounds the complete Session close including
writer-lock wait, marker and transport shutdown. Repeated close observes the same result.

Graceful success requires reciprocal authenticated TLS close_notify. OpenSSL shutdown
and recv handle WANT_READ/WANT_WRITE under that deadline. Abrupt TCP EOF, invalid TLS
records, missing alerts or truncated application frames fail. At simultaneous local
close, only the exact next sequenced peer CLOSE may remain as a bounded20-byte trailer;
no arbitrary application data is silently discarded and called successful completion.
Receiving application CLOSE permits no trailing application bytes. Local close with
unreceived responses may fail; graceful transport termination never proves business commit.

Administrative Server.close forces network cleanup, with a separate configurable
absolute shutdown_timeout (defaults to close_timeout). It is not represented as peer
application CLOSE or successful business completion. It releases resources under a
cooperative event loop even if a handler suppresses cancellation; the Python task may
remain alive and is counted until exit. Self-initiated server stop follows the same rule.
Termination reason values are fixed local classifications such as reciprocal_close_notify,
abrupt_eof, peer_notify_before_application_close, shutdown_timeout, tls_shutdown_failed
or aborted; no untrusted detail is interpolated into telemetry.

The application lifecycle exposes CLOSING/peer=None from close initiation. This
does not erase identity copies already delivered to application code. Termination
uses its own bounded writer-lock path even when application admission is saturated.
Server.close returns ShutdownResult, a historical deadline snapshot, not a promise
that arbitrary Python workers have stopped. health pending_handlers remains live;
active_connections/owned_transports count network resources. In-progress non-serving
listener creation is reported as startup_pending and closed upon its eventual return.

## Authoritative-state correction in0.5.0

The earlier reports describe their historical source snapshots. Current live
validation uses bounded daemon workers, nonblocking fast guards and monotonic
authority leases (default1s, maximum5s), including idle cross-process invalidation.
TLS requires explicit durable peer RevocationAuthority. Checkpointed peer/replay/
deployment stores open without creating missing history and enforce fixed policy.
Raw verify_manifest authenticates artifacts; DeploymentGate is required for current
local deployment authorization. No TLS primitive, key schedule or v3 wire changes.

The [state/recovery contracts](AUTHORITATIVE_STATE.md), [five-finding register](AUTHORITATIVE_FINDINGS.md)
and [current local verification](AUTHORITATIVE_VERIFICATION.md) supersede older
synchronous/process-local or signature-only descriptions for these paths. Matching
rollback of both DB and checkpoint, selective table restoration, privileged edits,
instantaneous global revocation, arbitrary worker termination and automatic lost-history
reconstruction are not provided. Vault metadata remains an administrative trust boundary.
Isolated worker lanes prevent replay storage from consuming authority slots.
Authority-lane saturation can still deny unrelated validation; overload fails closed.
See [worker limits](PERFORMANCE.md). File checkpoints
require independent operational protection; no hardware/distributed authority or TUF
implementation is claimed. The implementation remains experimental.

## Read ownership and telemetry corrections

A completed network read is retained in one stream-owned ciphertext slot (at most
16KiB) even if termination/cancellation wins the pending operation race. The read
lock does not transfer until that handoff is complete. Shutdown consumes retained
ciphertext or EOF before another socket read; EOF is never authenticated closure.
Both TLS shutdown phases share the configured receive-wire budget.

Telemetry flush submits best-effort aggregate work; it does not synchronously emit
or guarantee delivery. One daemon logging worker and64 queued summaries are separate
from the16 security workers. Counter snapshots/drop/failure counts remain available;
blocked/failing sinks cannot make connection cleanup wait. Custom clocks must still
be nonblocking; bad/throwing readings drop logging opportunities without changing
protocol state. See [current review](PR5_REVIEW.md).

## SDK integration

Package 0.6.0 Core API v1 is additive and changes no quantumx/3 wire bytes. Managed
client/server scopes delegate establishment and framing to the same provider/session
implementation. Local API compatibility does not imply remote policy attestation.
See [SDK.md](SDK.md) for the application ownership contract.
