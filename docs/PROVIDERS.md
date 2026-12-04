# Cryptographic and identity providers

## Shipped implementation

TLSProvider uses pyOpenSSL 26.5.1 and cryptography 51.0.1. Cryptography wheels supply
their own OpenSSL; source builds use the linked system build. Runtime requires an
OpenSSL version >=3.5 and successful actual negotiation of all of:

| Property | Required value |
|---|---|
| Transport version | TLSv1.3 only |
| Key establishment | X25519MLKEM768, IANA group 4588 / 0x11EC |
| KEM component | FIPS 203 ML-KEM-768; not pre-standard Kyber |
| Record cipher | TLS_AES_256_GCM_SHA384 |
| Application protocol | ALPN quantumx/3 |
| Authentication | Mutual verified X.509, exact configured DNS SAN and SPKI pin |
| Leaf key policy | Ed25519; ECDSA >=256 bits; RSA >=3072 bits; additional OpenSSL restrictions apply |
| Leaf usage | CA=false, digitalSignature KU, role-appropriate serverAuth/clientAuth EKU |

There is no application implementation of ML-KEM, X25519, hybrid combining, HKDF,
Finished or AEAD record construction. OpenSSL performs ephemeral generation, key
format/parameter validation, encapsulation/decapsulation and TLS key lifecycle.
quantumX never extracts production traffic secrets or offers a traffic-key API.

Capabilities reports backend version and **required policy**, explicitly marking
availability as conditional on a verified connection. It is not a claim that a
version string proves a working algorithm. OpenSSL advertises its own implemented
capabilities in TLS; verify() rejects any negotiated group/cipher/version/ALPN outside
policy. Missing/incompatible implementations fail connection establishment rather
than substituting random bytes, legacy Kyber or classical-only security.

The public binding currently has no group-list setter. Therefore it can offer
classical groups as well as hybrid groups and may complete TLS with a classical peer.
Such a connection is terminated before sending even the readiness preface or exposing
a Session. This is an explicitly rejected negotiation, not a security fallback.
A compatible peer selecting a classical group also fails; there is no retry with a
weaker policy. The independent Go peer fixes its group list to X25519MLKEM768.

No session reuse API, PSK-only mode, early-data API or resumption cache is exposed.
Session cache is disabled, tickets are disabled where supported, and each new
connection must demonstrate TLS Finished and the required negotiated group. A future
resumption feature must separately prove fresh hybrid exchange and policy binding.

## Authentication and trust

PinnedPeer implements AuthenticationProvider. TLS default verification validates the
chain and proof of private-key possession; no verification override callback is used.
The identity policy additionally checks exact DNS SAN (no CN fallback, wildcard or
IDNA inference), validity, usage, leaf status, allowed key type and independently
configured SPKI SHA-256. Identity is bound to the TLS Connection and never parsed
from application messages.

Revoked pins always override allowed pins. Optional CRL bundles activate OpenSSL
CRL_CHECK and CRL_CHECK_ALL. Missing/stale applicable CRLs then fail closed. CRLs are
not fetched over the network. No OCSP guarantee is claimed.

The interface allows future reviewed ML-DSA or hybrid authentication providers, but
the shipped provider rejects unsupported leaf algorithms. Hybrid key establishment
does not make Ed25519/ECDSA/RSA authentication post-quantum secure.

## Key storage

KeyStore separates credential loading from session cryptography. PEMKeyStore requires
encrypted PKCS#8 and external passphrase input of at least 12 bytes, loads a matching
certificate/key pair through maintained libraries, bounds the private-key file to
64 KiB, rejects a symlink on supported platforms, and enforces user ownership and
restrictive POSIX file permissions. Use a high-entropy secret-manager passphrase;
length alone is not an entropy guarantee. Parent directories, certificate/trust files
and Windows ACLs are operator-controlled trust inputs. No private key export is exposed.
Passphrase/key objects can remain in process memory; verified erasure is not claimed.
HSM/KMS/PKCS#11 adapters are not implemented.

## Research providers

The historical kybercffi and liboqs Python implementations are preserved only as text.
They are excluded from wheels/sdists and cannot be selected through configuration.
Their legacy Kyber names, custom combination, trust and replay behavior have not been
promoted to supported providers. Do not install an unrelated PyPI package named oqs
as a substitute for a reviewed backend.

## Normative and provider references

- [TLS 1.3, RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) and [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html).
- [PQ/traditional TLS hybrid groups, RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- [OpenSSL group negotiation](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/).
- [pyOpenSSL public TLS API](https://www.pyopenssl.org/en/stable/api/ssl.html).
- [Go crypto/tls](https://pkg.go.dev/crypto/tls).

Standards alignment describes the algorithms/protocol used. It does not certify the
application, library build, deployment configuration or compliance regime.
