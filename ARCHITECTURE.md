# Architecture

## Boundaries

| Module | Responsibility | Security boundary |
|---|---|---|
| provider | OpenSSL TLS configuration, actual negotiation validation | TLS owns ephemeral X25519/ML-KEM, transcript authentication, Finished, directional traffic keys, AEAD and nonces |
| identity | KeyStore and AuthenticationProvider interfaces; encrypted PEM storage; PinnedPeer | Configured roots, DNS name and pins originate outside the network connection |
| transport | TLS memory BIO over bounded asynchronous byte streams | Exposes application plaintext only after policy and readiness confirmation |
| framing | 20-byte v3 header and strict bounded parser | Framing has no independent encryption/authentication; it requires secure transport |
| engine | Session sequencing, receive, dispatch and termination | Only established authenticated transports can create sessions |
| network | Client connection, server admission and task ownership | Caps active connections including handshakes; aborts on fatal errors/cancellation |

The engine depends on SecureTransport rather than TCP. TLSStream is the only shipped
implementation. CryptographicProvider, AuthenticationProvider and KeyStore are trusted
extension points: new implementations require security review. Passing arbitrary
in-process code is not a network authentication boundary.

## Application lifecycle

NEW -> HANDSHAKING -> VERIFYING -> CONFIRMING -> ESTABLISHED.
Failure/cancellation from any active state leads to FAILED; orderly termination moves
through CLOSING to CLOSED. CLOSED and FAILED are terminal and cannot be re-established.

OpenSSL owns the internal TLS handshake state machine. VERIFYING enforces negotiated
TLS/group/cipher/ALPN, certificate proof of possession and local peer authorization.
CONFIRMING exchanges fixed role-specific encrypted readiness prefaces after those
checks. Client waits for server readiness; server sends readiness only after receiving
the client's. Session objects and application handlers become accessible only afterward.
This preface confirms acceptance of policy, not a new cryptographic key schedule.

TLS CertificateVerify authenticates the handshake transcript with the peer's private
key, and Finished confirms the handshake secrets. TLS binds the ALPN and negotiation
parameters; independently configured pins bind that authenticated certificate to the
expected application peer. There are no message-supplied public keys or identity claims.

## Concurrency and resource ownership

Each connection belongs to one asyncio event loop. SSL calls and draining of their
output BIO occur without an intervening await, preserving ciphertext order. One
read lock and one write lock serialize the respective stream operations.
Session locks serialize outbound sequence allocation and inbound validation/commit.
dispatch_once holds the receive lock through the bounded handler, preserving order
under concurrent dispatch calls. Handlers must not recursively call receive/dispatch.

There is no unbounded per-message task queue. A slow handler pauses parsing and TCP
backpressure propagates. StreamReader limit is 32 KiB (asyncio may overshoot by a bounded
transport read); reads into OpenSSL are 16 KiB, payloads at most 64 KiB. Parsing checks
length before reading/allocating the body. Kernel/socket/OpenSSL buffers also consume
bounded platform-dependent memory, so this is not a claim of an exact process-memory cap.

Limits cap handshake bytes, absolute handshake time, per-frame time including all
fragments, writes, handlers, connection lifetime, traffic bytes, messages and admitted
connections. Defaults are specified in [the protocol](docs/PROTOCOL.md).
Library-controlled resource limits terminate rather than silently extending a session.
TLS AEAD nonce generation and record validation remain OpenSSL responsibilities.

The synchronous admission callback checks capacity before creating a handler task.
Server.close stops listening, cancels active tasks, lets finally blocks abort sockets,
and then waits for listener cleanup. A handler closing its own server is excluded from
self-cancellation and finishes its own connection. Startup is serialized; close during
startup closes the newly created listener before returning a startup error.

Fatal parsing, authentication, timeout, cancellation, handler or transport errors abort
the session, clear peer identity and release the SSL connection reference. Provider
credentials intentionally live with provider contexts until those contexts are released.
Python/OpenSSL object destruction is not a proven physical erasure mechanism.

## Trust and extension scope

One provider configures one expected peer identity, with up to 16 rotation pins.
Applications needing multiple authorized identities should construct reviewed routing
and policy infrastructure; this patch does not infer trust from SNI or message metadata.
Revocation state is an immutable policy snapshot. Existing sessions require explicit
termination for immediate revocation.

The old one-shot hybrid envelope, optional trust, custom HKDF and MAC record paths
are not compatible with v3. All eight original files and the last pre-overwrite OQS
implementation remain in research/archive as inert .txt files. Distribution manifests
exclude research and tests; there is no runtime switch to re-enable them.
