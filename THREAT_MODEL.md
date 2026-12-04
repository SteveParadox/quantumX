# Threat model

## Scope and assumptions

Scope is authenticated, bidirectional, online v3 application communication through the
shipped TLSProvider/TLSStream/Session/Server paths. Trusted configuration includes the
application code, installed provider, OS, RNG, clock, trust roots, independently obtained
peer names/pins, credentials, secret-manager passphrases and trusted parent directories.
Assume attackers can control all network bytes, timing, connection creation and unauthenticated
metadata, and can run their own clients/servers. Authorized malicious peers may send any
application frames and attempt resource exhaustion. They cannot alter trusted process
memory/configuration under this model.

Cryptographic claims depend on OpenSSL correctness and TLS 1.3 / X25519MLKEM768 security,
ML-KEM-768 hardness and AES-256-GCM security under applicable usage bounds. Tests provide
evidence, not proofs. The certificate/signature system is currently classical.

| Threat | Implemented protection | Assumption / unresolved risk |
|---|---|---|
| Passive interception | TLS AES-256-GCM encrypts application payloads and framing | IPs, sizes and timing remain visible; no padding/anonymity |
| Active MITM | TLS transcript signatures/Finished, chain validation, exact DNS SAN and SPKI pins | Trusted roots/configuration and classical signature hardness during establishment |
| Peer impersonation / key substitution | Presented key must match independent pin and demonstrate TLS possession | Stolen authorized signing keys permit impersonation until revoked |
| Future quantum adversary | Genuine X25519MLKEM768 required before establishment | Future active quantum attackers can defeat classical certificate authentication; no PQ authentication claim |
| Harvest now, decrypt later | Ephemeral hybrid establishment protects recorded session confidentiality under ML-KEM assumptions | Does not protect stored plaintext, endpoint compromise, or future cryptanalytic failure of all components |
| Downgrade | TLS 1.3, exact hybrid group/cipher/ALPN checked, no application fallback | Binding cannot constrain offers; classical negotiation terminates after TLS completion and before application confirmation |
| Replay | TLS record sequencing plus atomic per-direction v3 sequence checks | Authorized peers can resubmit the same business operation in a fresh session; durable idempotency is application responsibility |
| Key compromise | Fresh ephemeral provider exchanges, no session resumption API, terminal sessions, restricted encrypted key storage | No protection for an already compromised endpoint; no verified memory zeroization |
| Malformed messages | TLS authenticates records, fixed framing, strict type/version/flags/length checks | OpenSSL parser correctness is provider-dependent |
| Resource exhaustion | Deadlines, byte/message limits, bounded parsing, backpressure, admission cap | No global DDoS protection; TCP backlog/OS resources, handshake CPU and blocking application code require operational controls |
| Cross-session confusion | Independent TLS keys, connection-local immutable identity/sequence state, no reconnect reuse | Business-level cross-session correlation/deduplication is not implemented |
| Unauthorized identity substitution | No trust from incoming envelope; configured pin + exact SAN + roots | Administrative pin replacement is a trusted operation |
| Concurrent/state failures | Event-loop ownership, directional locks, atomic receive commit, serialized startup, terminal failure cleanup | No multi-thread/event-loop sharing; handlers must cooperate with cancellation and avoid blocking |
| Certificate revocation | Pin denylist; optional CRL_CHECK_ALL with fresh configured CRLs | No automatic OCSP/CRL fetching, live policy reload or immediate revocation of existing sessions |
| Handler failure | Bounded dispatch, abort on handler exception/cancellation | Cannot roll back side effects already committed by a handler; transactionality belongs to application |

## Provider-dependent guarantees

TLS handles key generation, ML-KEM key checks/implicit rejection, encapsulation/decapsulation,
the standardized hybrid combiner, key-schedule labels, directional secrets, CertificateVerify,
Finished, AEAD nonce uniqueness, record authentication and key update processing.
The application neither reproduces those mechanisms nor extracts traffic secrets.
The conservative one-GiB/one-million-message/hour session caps are additional controls,
not an independent analysis or certification of OpenSSL's encryption usage limits.

The current PKI verifier validates chains, signature constraints and validity through
OpenSSL's default verification with X509_STRICT, then enforces exact SAN, leaf usage,
allowed key type/strength, pre-provisioned pin and explicit pin revocation. TLS server
requires a client certificate. No callback converts chain errors into success.

## Exclusions and deployment gates

No formal verification, independent external audit, production certification, traffic
analysis resistance, endpoint malware resistance, key escrow protection, hardware key
isolation, guaranteed erasure, store-and-forward security or globally durable exactly-once
delivery is claimed. ML-DSA/hybrid authentication remains future work.

Before production consideration: obtain external cryptographic review, validate the
exact provider/platform build, expand fuzzing and interoperability, establish automated
revocation/rotation procedures, stress/load-test bounded memory/CPU, protect the service
with operational rate limits, and monitor dependency/provider advisories.
