# Security policy

quantumX remains **experimental**. Only the installed quantumx package and explicitly
configured v3 example are supported. Historical research text is not a provider.
Finite application-state models are checked with TLA+/TLC; see
[the precise assurance scope](docs/FORMAL_VERIFICATION.md). No full implementation or
cryptographic proof, FIPS module validation or production security certification is claimed. Use of FIPS 203/204 algorithms is distinct from certification.

Policy version 1, revision 2026-12-05 requires TLS 1.3, X25519MLKEM768,
TLS_AES_256_GCM_SHA384, ALPN quantumx/3, mutual verified certificates, exact configured
DNS SANs and independent SPKI pins. Default authentication is pq-mldsa65, including
an ML-DSA-65 verified chain. The explicit classical-compatibility profile permits
Ed25519, ECDSA >=256 bits or RSA >=3072 bits, subject to backend restrictions.
No silent policy weakening, plaintext mode, optional authentication or TOFU exists.

ML-DSA is FIPS 204. Its TLS integration in the tested providers follows the current
[IETF ML-DSA TLS draft](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/), not a
claim of a finalized TLS authentication standard. ML-DSA signatures interoperate with
Go; strict PQ mutual TLS currently does not because Go omits ML-DSA certificate
signature advertisement. Reviewed composite authentication and SLH-DSA are unsupported.

Protect application/provider code, OS, roots, pins, clock, credential directories,
secret manager, vault metadata, replay database and backups as administrative trust
inputs. Prefer a high-entropy secret-manager passphrase, owned 0700 directories and
0600 files. Encrypted PKCS#8 uses the maintained library's password-based encryption;
length is not entropy. Python/OpenSSL memory cannot guarantee secret zeroization.
A compromised process, root account or malicious trusted extension can access secrets.

Persistent peer revocation and managed own-key invalidation have process-local
notification acceleration plus bounded off-loop authority checks for idle and active
sessions. Other local workers observe successful durable changes within their
configured authority lease, assuming event-loop progress. No synchronous storage I/O
runs in the fast guard. Cert/key
expiry has an independent timer. New credentials/certificates require a new provider
and reconnection. Revocation is never evicted to make room; full registries fail closed.
Static pin denylists and optional fresh CRL_CHECK_ALL remain supported. There is no
automatic OCSP/CRL retrieval; trust-store/CRL updates require controlled replacement.

ApplicationChannel durably reserves scoped IDs before dispatch. Retention covers
accepted message expiry plus configured skew; expired wire messages cannot re-enter.
This is not indefinite business-ID deduplication, exactly-once execution or rollback
of committed handler effects. Database loss or checkpoint mismatch fails closed. Matching rollback of both database
and checkpoint, selective table restores and privileged rewriting are not detected.
Maintain one authoritative shared local replay store for the intended service scope.

Never enable key logging or log payloads, private keys, shared/traffic secrets,
passphrases or arbitrary exception strings. Telemetry uses fixed event/error classes
and public negotiated policy values. SSLKEYLOGFILE is not consumed by this adapter.
Fatal integrity/authentication/policy/parsing failures terminate; retries are limited
to pre-TLS TCP failures with identical policy on a fresh connection.

Report vulnerabilities using the repository's private security advisory facility
when available, or contact the owner through an established private channel. Include
commit, impact and a minimal reproduction without real credentials. Coordinate
public disclosure and remediation; no response-time SLA or bug bounty is promised.

[The register](SECURITY_AUDIT.md) distinguishes resolved defects, unsupported features
and assurance limits. The implemented runtime is the 0.5.0/v3 foundation; historical
reports identify the source snapshot to which each measurement applies.
External independent review and broader platform/network validation remain release gates.

Post-merge lifecycle corrections and evidence are in
[POST_MERGE_FINDINGS.md](docs/POST_MERGE_FINDINGS.md). Credential files require the
supported Linux/procfs backend; Windows ACL equivalence is not claimed. Graceful close
requires reciprocal authenticated alerts; administrative server stop invalidates all
owned sessions and is forced cleanup. Asyncio cancellation cannot kill arbitrary code.


## Current operational boundaries

Live validation runs in bounded daemon workers, including idle cross-process checks.
The fast guard checks monotonic freshness plus cached local/peer expiry without storage
I/O. The default credential lease is 1s/max5s. Storage outages and worker saturation fail
closed; deadlines still require a responsive event loop.

Telemetry keeps fixed saturating counters and submits interval-limited/coalesced summaries
to a separate daemon worker, with at most 64 queued plus one active summary. Each object
has one pending summary; dropped opportunities and sink failures are counted. flush is
nonblocking submission, not delivery. A stuck sink cannot consume security-worker slots
or make shutdown wait; arbitrary native/GIL-blocking code is not forcibly preemptible.
Custom clocks must be nonblocking; invalid/throwing readings drop a log opportunity
without changing admission or cleanup. No durable audit-log guarantee is provided.

TLS shutdown retains completed encrypted reads across cancellation/ownership transfer.
EOF remains abnormal, shutdown wire budgets cover all phases, and unreceived application
data cannot be silently called successful completion.

The [authority/recovery contract](docs/AUTHORITATIVE_STATE.md), [current verification](docs/VERIFICATION.md)
and [PR5 follow-up register](docs/PR5_REVIEW.md) describe scope, migration and remaining
limits. Checkpoints must be independently protected outside database restoration. Vault
metadata must not be restored to an earlier ACTIVE state. Current deployment permission
requires DeploymentGate and separately administered policy; signature verification alone
is insufficient. There is no automatic reset, plaintext fallback or weak authentication
profile selected by failure handling. Local success is not hosted/external certification.

Python logging's own interpreter-exit hooks or handler locks may still block process
exit. Bounded Server.close does not promise bounded interpreter termination; use a
supervisor/separate logging process when that stronger guarantee is required.

## SDK compatibility and assurance

Core API v1 (0.6.x) provides a documented application integration contract; it is not
a production-security or certification claim. SDK configuration retains mandatory
hybrid TLS, independently configured trust and durable revocation. API migrations
and ownership are described in [docs/SDK.md](docs/SDK.md).

Security workers are isolated by workload class with bounded admission and reusable
threads. Cancellation retains capacity until actual completion; pool saturation still
fails closed. See [resource limits and performance evidence](docs/PERFORMANCE.md).
