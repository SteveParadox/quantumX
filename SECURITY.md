# Security policy

quantumX v3 is **experimental**. The security foundation delegates cryptographic
operations to OpenSSL through maintained pyOpenSSL/cryptography. No formal proof,
FIPS 140 validation, FIPS certification or production security certification is claimed.
Using FIPS 203 ML-KEM does not establish any of those certifications.

Only the quantumx package and explicitly configured v3 example are supported execution
paths. research/archive contains vulnerable, non-executable historical text, not an
alternative provider. Never rename/import it into a deployed application.

Mandatory policy is TLS 1.3, X25519MLKEM768, TLS_AES_256_GCM_SHA384, ALPN quantumx/3,
mutual verified certificate chains, exact configured DNS SANs and preconfigured SPKI
pins. No trust on first use, message-supplied trust, bypass-verification callback,
plaintext records or silent classical-only fallback is provided.

The current authentication policy permits Ed25519, ECDSA keys of at least 256 bits,
and RSA keys of at least 3072 bits, subject to OpenSSL TLS algorithm/security policy.
ML-DSA and hybrid certificate authentication are unsupported and must fail policy
checks rather than being advertised as implemented.

Keep trust files, certificate chains, private keys and application code under trusted
administrative control. Use encrypted PKCS#8, a secret-manager-provided high-entropy
passphrase, restrictive directory ACLs and 0600 key files. The process must be able to
read its keys, so a compromised process is outside this protection boundary.
Do not enable provider key logging, add payloads or exceptions to telemetry, or log
private keys, shared secrets or traffic secrets. No key-log callback is configured
by quantumX. SSLKEYLOGFILE is not consumed by this adapter.

For revocation, provision revoked_pins or a validated, fresh CRL bundle. With CRL
checking enabled, missing or expired applicable CRLs fail chain validation.
Without a bundle, no CRL/OCSP status is claimed. Revoking active sessions requires
closing them; reconnect with updated immutable policy.

Report vulnerabilities through the repository's private security advisory facility
when available, or contact the repository owner privately through an established
channel. Include affected commit, impact and a minimal reproduction without real
credentials or secret material. Do not put exploitable details into public issues
before coordinating disclosure.

See [threat model](THREAT_MODEL.md) for assumptions and [audit register](SECURITY_AUDIT.md)
for resolved findings and remaining risks. External independent cryptographic review,
broader interoperability, dependency monitoring and operational hardening are required
before considering production deployment.
