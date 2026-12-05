# quantumX

**Experimental communication foundation. Independent cryptographic review and broader
security validation are still required. Do not treat this as a certified production product.**

Version 3 replaces the incomplete custom handshake with maintained OpenSSL TLS 1.3,
requires genuine **X25519MLKEM768**, encrypts records with **AES-256-GCM**, and requires
**mutual X.509 authentication plus independently provisioned SPKI pins and exact DNS SANs**.
The installed package has no legacy protocol, plaintext mode, optional authentication,
classical-only fallback, OQS adapter, or application-controlled traffic-key API.

Hybrid key establishment is distinct from authentication: the current certificate
signature policy is classical. This is not post-quantum authentication.

## Install and verify

Use Python 3.12+ and uv 0.13.9. The committed lock contains exact transitive versions
and artifact hashes. Go 1.27.4 is required for the independent interoperability tests.

```sh
uv sync --frozen --extra dev
uv run --frozen --extra dev pytest -q
uv run --frozen --extra dev ruff check quantumx tests demo.py
uv run --frozen --extra dev ruff format --check quantumx tests demo.py
uv run --frozen --extra dev bandit -r quantumx demo.py -q
```

If Go is outside PATH, set QUANTUMX_GO to its executable. Missing Go is a failed
test requirement, never a skipped interoperability claim.

pyOpenSSL uses the OpenSSL library bundled with cryptography wheels; the system
`openssl version` can report a different library. The provider requires OpenSSL
3.5+ and validates the actual negotiated group, TLS version, cipher, ALPN, and identity
on every connection. Unsupported capabilities cause explicit connection failure.
The Python binding cannot restrict the offered group list; any classical negotiation
is rejected **before policy confirmation, establishment or application data**.

## Secure usage

Provision both endpoints with their own CA-issued certificate chain and encrypted
PKCS#8 private key, trust-root bundle, expected peer DNS name and SHA-256 SPKI pin.
Exchange pins through an authenticated administrative channel. Never obtain expected
trust information from an incoming message or an unverified network certificate.
Both leaf certificates need digitalSignature KU, appropriate serverAuth/clientAuth
EKU, DNS SAN, BasicConstraints CA=false and a valid chain under strict X.509 validation.
Private keys must be owned by the process user and mode 0600 on POSIX.

Compute a pin **offline from an independently trusted certificate**:

```python
from pathlib import Path
from cryptography import x509
from quantumx import spki_pin

print(spki_pin(x509.load_pem_x509_certificate(Path("trusted-server.pem").read_bytes())))
```

Run the example in two terminals. Replace pin placeholders with the independently
verified values. The passphrase is requested interactively, never in command arguments.

```sh
uv run python demo.py server --cert server-chain.pem --key server.key --ca roots.pem --peer-name client.example --peer-spki CLIENT_SPKI_SHA256
uv run python demo.py client --cert client-chain.pem --key client.key --ca roots.pem --peer-name server.example --peer-spki SERVER_SPKI_SHA256
```

For API usage, construct TLSProvider with Role.CLIENT or Role.SERVER and a PEMKeyStore,
then use connect() or Server().start(). Session.send()/receive()/run() are accessible
only after mutual TLS, identity policy and encrypted readiness confirmation succeed.
See [architecture](ARCHITECTURE.md), [provider policy](docs/PROVIDERS.md),
[wire specification](docs/PROTOCOL.md), [threat model](THREAT_MODEL.md),
[findings/evidence](SECURITY_AUDIT.md), and [verification](docs/VERIFICATION.md).

## Migration and limitations

The former encryption.py/identity.py APIs and v2 wire format are intentionally removed.
Useful historical code and all original documents are preserved as inert .txt research
artifacts, excluded from distribution packages. They contain known vulnerabilities
and unsupported security claims; see [research notes](research/README.md).
Applications must migrate to authenticated v3 sessions; there is no compatibility mode.

Revocation uses configured pin denylists and optional CRL bundles; there is no automatic
OCSP/CRL download or live revalidation of existing sessions. Pin or credential rotation
requires a new provider and reconnection. No offline encryption, store-and-forward,
durable application deduplication, hardware keystore adapter, or ML-DSA authentication
is implemented. The default lifetime is one hour and byte/message budgets are bounded.
Python process memory cannot provide a verified zeroization guarantee.
