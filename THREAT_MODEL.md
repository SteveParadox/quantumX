# Threat model

## Scope and trusted assumptions

The supported scope is online v3 communication on the tested Linux/Python/provider
build, including optional local custody and durable replay. Network attackers control
bytes, timing, unauthenticated metadata and connection attempts. Authorized malicious
peers may send hostile authenticated messages and exhaust their configured budgets.
Trusted inputs include the OS, RNG, provider code, application/extensions, administrative
roots/pins/policy, private owned directories, secret manager and clock. The attacker
cannot modify these or process memory within this model.

| Threat | Implemented protection | Dependency / residual risk |
|---|---|---|
| Passive interception | TLS 1.3 AES-256-GCM; framing/control inside records | Sizes, addresses and timing remain visible; no padding/anonymity |
| Active MITM / identity substitution | TLS transcript signatures/Finished, strict PKI, exact SAN, independent pins, readiness | Provider/PKI correctness and trusted provisioning; no TOFU |
| Quantum impersonation | Default requires ML-DSA-65 leaves and verified chain | ML-DSA assumptions and experimental draft TLS integration; classical profile lacks this protection; strict Go PQ TLS incompatible |
| Harvest now, decrypt later | Fresh required X25519MLKEM768, AES-256 | Hybrid/provider hardness; no protection for stored plaintext or compromised endpoints |
| Replay / downgrade | TLS sequencing, strict directional frames; optional durable IDs scoped to authenticated name/tenant/audience/channel | Raw Session alone has no business dedup across reconnects; retention finite; explicit classical auth is deliberate, not negotiated fallback |
| Key compromise | Encrypted local keys, purpose/expiry/revocation; independent ephemeral TLS | Active memory compromise reveals active state; stolen authorized credentials permit future impersonation until invalidated |
| Forward secrecy | Fresh ephemeral TLS, resumption/tickets/cache disabled, no PSK API | Long-term credential theft alone does not recover recorded traffic under hybrid assumptions; no PCS claim |
| Cross-session/protocol confusion | Fresh TLS secrets; RFC 9266 binding; fixed ALPN; contextual application signatures | Public binding proves nothing without authenticated Session; exporter data is not secret |
| Malformed messages | Authenticated bounded binary schemas, exact lengths/flags/types, absolute deadlines | Provider parser correctness; fuzzing covers Python parsers, not native-provider memory safety |
| Resource exhaustion | Admission/token budgets, queues, buffer/message/traffic caps, crypto handshake cap, cooperative deadlines | No global DDoS/fair scheduling guarantee; OS/network edge limits and trusted blocking code remain deployment concerns |
| Concurrent execution / partial state | Event-loop ownership, directional locks, SQLite atomic reservation, file locks and terminal failure | No sharing sessions across loops/threads; no handler rollback or exactly-once transaction guarantee |
| Revocation and expiry | Pin denylist, optional CRLs, live subscriptions, I/O checks, independent expiry timer | No automatic CRL/OCSP or issuance; other processes observe own-key changes at next I/O; offline rollback defeats local state |
| Disk theft / key persistence | Maintained encrypted PKCS#8, external passphrase, file modes, atomic writes | Passphrase entropy/KDF/library; no HSM/secure-memory guarantee, secure physical erase or attacker-controlled storage protection |
| Clock / restart / backup | Durable clock highwater rejects rollback, live replay retention, tombstoned key states | Trusted wall clock/storage; DB-only rollback is rejected against independent current checkpoints; co-rollback/selective restores and vault-metadata rollback are outside protection |
| Supply chain | Locked hashed deps, static/advisory/secret scans, pinned actions, SBOM and signed-manifest interfaces | Point-in-time checks only; hosted jobs have not run; provision release trust independently |

## Precise cryptographic properties

OpenSSL owns ephemeral key generation, FIPS 203 operations, standardized hybrid
combining and TLS labels/traffic secrets/Finished/record validation. Application code
never derives traffic keys from transcripts or metadata. TLS directional reflection
and independent-session ciphertext tests support isolation, not a formal proof.

Long-term certificate-key compromise after session termination should not decrypt
recorded sessions under TLS/hybrid assumptions. Active-session traffic-state theft
can expose that session. Fresh reconnects restore confidentiality only after endpoint
recovery and trusted credential replacement; no post-compromise ratchet is implemented.
PQ confidentiality and PQ authentication are separate. Classical compatibility remains
vulnerable to future active quantum forgery. No composite/hybrid signature is invented.

Resumption is intentionally unavailable. A future implementation must assess ticket
key compromise, PSK retention, fresh hybrid exchange, early-data replay and policy
revalidation. Incoming backend KeyUpdate handling is not independently certified/tested
here, and application-initiated KeyUpdate cannot be requested through this binding.
Maximum traffic/message/time budgets terminate sessions before reuse/exhaustion.

## Replay and operational limits

ApplicationChannel checks authenticated channel binding and independently configured
scope/freshness before durable reservation. ReplayStore keys by tenant, audience,
authenticated stable peer name and message ID, retaining through expiry plus skew.
Same ID within that validity cannot execute twice across connections/restarts sharing
this store. Reservation occurs before the handler: crashes may lose delivery. Expired
messages fail freshness even after eviction; fresh new operations reusing a historic
ID after retention need a separate business idempotency policy. No distributed or
indefinite deduplication claim is made. Old backup restoration must never erase newer
replay/revocation state.

The local soak/flood/fuzz runs are bounded experiments. They do not establish service
capacity, fairness under distributed attack, side-channel resistance, native memory
safety or immunity to resource exhaustion. Monotonic asyncio deadlines require a
responsive event loop; slow filesystems, CPU-blocking extensions or cancellation-ignoring
handlers require supervisor/worker-process limits.

## Assurance gates

External independent cryptographic review, broader provider/network/platform
interoperability and operational validation are outstanding. No formal verification,
FIPS validation, production certification, secure zeroization, hardware custody,
traffic-analysis resistance or endpoint-malware protection is claimed. The critical
PR #1 is merged; second-stage properties apply only to this proposed branch until merge.

## Lifecycle correction assumptions

Accepted socket ownership does not depend on coroutine startup. Forced administrative
shutdown releases transport resources and clears authenticated session state before
waiting on handlers. Cooperative deadlines bound library-controlled I/O; they do not
terminate blocking/cancellation-ignoring Python execution. Use process isolation and
supervision for enforceable worker termination. Saved application copies of identity
metadata or already-committed side effects cannot be revoked from Python memory.

Encrypted readiness authenticates a peer's protocol assertion, not its internal policy
execution. Each endpoint enforces its own policy; no remote attestation is claimed.
Reciprocal close_notify authenticates transport termination only, not transaction commit.
Unilateral/abnormal close is distinct from successful application receive completion.

The credential backend is explicitly Linux/procfs only. It rejects final symlinks and
special files, verifies ownership/modes and bounded reads, and uses stable descriptors
for native parsers with post-load mutation checks. Parent directories, filesystem/OS,
clock and administrator-controlled trust inputs remain trusted; a privileged attacker
or hostile filesystem can defeat these assumptions. Windows ACL/reparse guarantees
are not implemented, so that backend fails explicitly rather than weakening validation.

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
