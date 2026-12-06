# Cryptographic providers and policy

## Tested provider and strict configuration

TLSProvider uses pinned pyOpenSSL 26.5.1 and cryptography 51.0.1. The tested wheel
links OpenSSL 4.1.1; system CLI OpenSSL 3.5.9 is a different build. Runtime requires
OpenSSL >=3.5 and successful verification of actual negotiated properties.

| Property | Enforced value |
|---|---|
| Protocol / group | TLS 1.3; X25519MLKEM768 (4588 / 0x11EC), FIPS 203 ML-KEM-768 |
| Cipher / application | TLS_AES_256_GCM_SHA384; ALPN quantumx/3 |
| Default authentication | pq-mldsa65: ML-DSA-65 leaf and all verified chain public keys/signatures |
| Explicit compatibility | classical-compatibility: Ed25519, EC >=256 bits, RSA >=3072 bits; backend restrictions also apply |
| Unavailable authentication | hybrid-required, composite signatures and SLH-DSA fail explicitly |
| Identity | Mandatory mutual verified X.509 + independently configured SPKI pins + exact canonical DNS SAN |
| Usage / validity | CA=false, digitalSignature KU, serverAuth/clientAuth EKU for peer role, valid chain/time |
| Resumption / early data | No API; cache/tickets disabled; fresh hybrid exchange and Finished required |
| Key update initiation | Unavailable binding API; mandatory request/configuration fails; reconnect before budgets expire |

CryptoPolicy is frozen and locally selected, version 1/revision 2026-12-05. Unknown
versions/revisions/types or unsupported requirements fail validation. Provider
capabilities report required policy and actual backend, not unconditional availability.
Session.security exposes verified group/cipher/protocol/authentication/policy/backend.
Built-in aggregate telemetry emits fixed event counters, not per-connection policy
values or identities. Policy changes
require a new provider and connection; active sessions do not silently change profile.

OpenSSL implements X25519, ML-KEM, hybrid combining, TLS HKDF/Finished, independent
directional keys, record AEAD and nonce/record lifecycle. quantumX adds no primitive,
combiner or traffic-key derivation/export API. The binding has no group-list setter;
classical groups may be offered, but a classical selection is rejected before readiness
or Session access. No weaker retry is allowed.

## ML-DSA and authentication limits

Standalone SignatureProvider supports pure FIPS 204 ML-DSA-65 only: 1952-byte raw
public key, 3309-byte signature and bounded message <=1 MiB. Successful verify returns
None; any invalid signature is failure. Trusted DER-SPKI SHA-256 pin and algorithm are
configured independently, never taken as authority from a signature envelope.
FIPS 204 context binds the versioned protocol domain and length-prefixed canonical
identity, audience and purpose (each ASCII <=64 bytes). This is application domain
separation, not a new composite signature format or TLS authentication handshake.

The default TLS profile enforces ML-DSA-65 throughout the verified chain; a classical
CA cannot be mislabeled fully PQ. TLS binds proofs to its transcript and connection.
ML-DSA algorithm standardization (FIPS 204) is distinct from the
[current TLS integration draft](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/).
No claim of finalized ML-DSA TLS RFC or certified provider build is made.

The public pyOpenSSL PKey bridge cannot convert ML-DSA keys in 26.5.1. Credential
loading therefore uses its public deprecated set_passwd_cb/use_privatekey_file bridge,
a validated encrypted file and an already-open Linux /proc/self/fd descriptor. The
callback is cleared immediately. Only its documented deprecation warning is narrowly
filtered; cryptographic failures are never ignored. No private CFFI pointers are used.
This bridge is explicitly experimental and fails on unsupported platforms.

ML-DSA primitives interoperate independently with Go 1.27.4 in both directions. Strict
PQ mutual TLS does not: Go intentionally omits ML-DSA from signature_algorithms_cert
([Go issue 82536](https://go.dev/issue/82536)); the providers cannot select compatible
PQ client certificates. Both role rejection cases are regression-tested without
weakening policy. Go hybrid KEX + classical mutual identity + RFC 9266 binding succeeds
in both roles. This is not evidence of independent full-PQ TLS interoperability.

## Trust, revocation and extension interfaces

AuthenticationProvider separates authorization from discovery. No certificate override
callback can turn chain failures into success. Revoked pins override allowed pins;
optional supplied CRL bundles enable CRL_CHECK_ALL and missing/stale CRLs fail closed.
No online OCSP/CRL fetch is implemented. An explicit durable RevocationAuthority is
mandatory; PersistentRevocations supplies checkpointed local persistence. Process-local
Revocations is a notification utility and cannot satisfy TLS policy. Authority checks
run in bounded workers, including for idle sessions, while the fast guard enforces
monotonic lease/credential expiration without filesystem I/O.

CryptographicProvider, AuthenticationProvider, KeyStore, SignatureProvider and
SigningHandle are trusted adapter interfaces. Local KeyHandle separates public metadata
from operations; external HSM/KMS/OS adapters can implement those operation contracts.
No external adapter or hardware-isolation guarantee is claimed. New adapters require
review, capability validation, contract tests and equivalent fail-closed enforcement.

Historical liboqs/kybercffi functionality exists only as excluded inert text. No
experimental OQS dependency is installed or configurable as a production provider.

## Primary references

- [TLS 1.3 RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html), [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html).
- [Hybrid TLS groups RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
- [RFC 9266 channel binding](https://www.rfc-editor.org/rfc/rfc9266.html).
- [Cryptography ML-DSA API](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mldsa/).
- [pyOpenSSL public TLS API](https://www.pyopenssl.org/en/stable/api/ssl.html).
- [OpenSSL group negotiation](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/), [Go crypto/tls](https://pkg.go.dev/crypto/tls).

## Credential platform and termination correction

The local credential backend now requires Linux and /proc/self/fd. Private keys are
regular owned0600 files <=64KiB; certificate chains <=256KiB, trust roots/CRL bundles
<=1MiB each, with public files owned by root/process user and not group/world writable.
O_NONBLOCK/O_NOFOLLOW/CLOEXEC, lstat/fstat identity checks, bounded reads and post-load
mutation checks apply. Native file parsers receive the validated descriptor path, not
a reopened original path. Exactly one encrypted PKCS8 PEM envelope is accepted; maintained
libraries validate material/algorithm/key-certificate consistency. Unsupported Windows
ACL/reparse equivalents are explicitly rejected. Trusted parent directories and OS/storage
remain prerequisites; no secure-erasure or malicious-filesystem guarantee is made.

OpenSSL's public shutdown/recv API now verifies reciprocal close_notify under bounded
deadlines. No quiet shutdown or ignored unexpected EOF is enabled. Independent Go uses
its public CloseWrite and authenticated EOF read, retaining actual hybrid/provider checks.
See [OpenSSL shutdown](https://docs.openssl.org/3.5/man3/SSL_shutdown/) and
[pyOpenSSL Connection.shutdown](https://www.pyopenssl.org/en/stable/api/ssl.html).

Joint PR review (2026-12-05): see [review evidence](PR_REVIEW.md) for
startup ownership, lifecycle visibility, queue-independent shared termination and
exception-contained revocation notifications. The combined suite passes213 tests
on each supported local Python3.12/3.13/3.14 runtime. Earlier test counts are historical.
The account billing lock still blocks hosted verification; merging at the owner's
request does not resolve R-009 or imply production certification. Linux/procfs,
responsive trusted storage, cooperative scheduling and nonblocking callbacks remain
assumptions; arbitrary worker termination and cross-process instantaneous revocation
are not implemented. quantumX remains experimental.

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
Workload lanes isolate storage pressure from live validation. Authority-lane
saturation can still deny unrelated validation; overload fails closed. File checkpoints
require independent operational protection; no hardware/distributed authority or TUF
implementation is claimed. The implementation remains experimental.

## Performance and finite-state assurance follow-up

Peer identity and negotiated properties now share one connection-specific verification;
no reusable trust-proof cache is introduced. Storage, handshake and live authority work
use separately bounded reusable pools. Single-chunk plaintext avoids accumulation copies
while public read freshness guards remain mandatory. See [measured trade-offs](PERFORMANCE.md)
and [finite TLA+ checks](FORMAL_VERIFICATION.md). External review and implementation
refinement proofs remain outstanding; hosted CI status is reported separately.
