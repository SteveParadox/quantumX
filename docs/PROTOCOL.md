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
TLSStream then emits close_notify and closes its stream. It does not wait indefinitely
for a peer's close_notify. EOF/TLS termination before a complete CLOSE is a failure;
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
| Socket close deadline | 2 seconds | 3,600 seconds |
| Connection lifetime, starting at TLSStream creation | 3,600 seconds | 3,600 seconds |

All configured limits must be positive and finite. Fractional positive timeouts are
allowed; integer limits reject booleans. Budgets are hard termination boundaries.
One absolute frame deadline includes header and all body fragments, preventing
per-fragment timeout renewal. Cancellation of an active read/write/handler is fatal.
An expiry timer terminates even an idle connection without waiting for another API call.

Flow control uses sequential parsing/handlers and awaited writes. No automatic retry,
out-of-order buffering, background delivery queue or handler-side transaction retry
is provided. Business authorization beyond the pinned peer and durable operation
deduplication across sessions are application responsibilities.
