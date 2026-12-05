# Security policy

quantumX remains **experimental**. Only the installed quantumx package and explicitly
configured v3 example are supported. Historical research text is not a provider.
No formal verification, FIPS module validation or production security certification
is claimed. Use of FIPS 203/204 algorithms is distinct from certification.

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
of committed handler effects. Database loss/rollback invalidates restart guarantees.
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
and assurance blockers. PR #1 is merged; this phase is proposed separately above that verified baseline.
External independent review and broader platform/network validation remain release gates.

Post-merge lifecycle corrections and evidence are in
[POST_MERGE_FINDINGS.md](docs/POST_MERGE_FINDINGS.md). Credential files require the
supported Linux/procfs backend; Windows ACL equivalence is not claimed. Graceful close
requires reciprocal authenticated alerts; administrative server stop invalidates all
owned sessions and is forced cleanup. Asyncio cancellation cannot kill arbitrary code.

Hosted CI currently cannot start because GitHub visibly reports an account billing
lock. The owner must resolve that lock and rerun the full matrix. No hosted success,
financial-account modification or removal of mandatory checks is claimed.

Joint PR review (2026-12-05): see [review evidence](docs/PR_REVIEW.md) for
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

The [state/recovery contracts](docs/AUTHORITATIVE_STATE.md), [five-finding register](docs/AUTHORITATIVE_FINDINGS.md)
and [current local verification](docs/AUTHORITATIVE_VERIFICATION.md) supersede older
synchronous/process-local or signature-only descriptions for these paths. Matching
rollback of both DB and checkpoint, selective table restoration, privileged edits,
instantaneous global revocation, arbitrary worker termination and automatic lost-history
reconstruction are not provided. Vault metadata remains an administrative trust boundary.
Blocking16 workers can deny unrelated validation; overload fails closed. File checkpoints
require independent operational protection; no hardware/distributed authority or TUF
implementation is claimed. The implementation remains experimental.
