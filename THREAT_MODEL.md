# Threat model

## Scope and trusted assumptions

Current scope: experimental quantumX 0.5.0/v3 on documented Linux/procfs, CPython and
provider builds. Network attackers control bytes, timing, connection churn and metadata;
malicious authorized peers can send hostile authenticated messages within resource caps.
OS/RNG/provider code, administrative roots/pins/policy, private owned directories,
secret resolution, state/checkpoint protection, clocks and application/extensions are
trusted. Arbitrary code/process-memory compromise is outside this boundary.

| Threat | Implemented protection | Dependency / residual limit |
|---|---|---|
| Passive interception | Provider TLS1.3 AES-256-GCM; application/control frames inside records | Traffic timing/sizes and endpoint data remain observable; no anonymity |
| Active MITM, impersonation, identity substitution | Provider transcript signatures/Finished; mandatory PKI, configured exact SAN and SPKI | Correct provider/PKI and independent provisioning; no TOFU |
| Future quantum impersonation | Default ML-DSA-65 endpoints and verified chain | ML-DSA assumptions and draft TLS integration; explicit classical compatibility lacks PQ authentication |
| Harvest-now-decrypt-later | Fresh required X25519MLKEM768 and AES-256 | Hybrid hardness/provider correctness; no protection for stolen plaintext or compromised endpoints |
| Replay and downgrade | TLS records, directional frame order; optional durable channel/tenant/audience/ID reservations | Finite retention; business idempotency separate; no silent weaker KEX/authentication retry |
| Cross-session/protocol confusion | Fresh TLS state, fixed ALPN, RFC9266 binding and signature contexts | Public binding is not a key or proof without authenticated Session |
| Long-term key compromise | Encrypted custody, key purpose/lifecycle, fresh ephemeral transport | Active memory theft exposes active data; stolen live identity permits impersonation until invalidated |
| Forward secrecy | Fresh ephemeral TLS; cache/tickets/resumption/PSK APIs disabled | Assumes protocol/implementation hardness; no post-compromise ratchet |
| Malformed/truncated input | Strict bounded schemas, record authentication and absolute frame deadlines | Native parser correctness; Python fuzzing does not prove native memory safety |
| Shutdown/read scheduling race | Read lock plus bounded completed-ciphertext/EOF handoff to shutdown | Requires the documented cooperative asyncio reader contract; arbitrary custom readers are trusted extensions |
| Concurrent lifecycle failures | Single close owner, shielded waiters, fail-closed terminal states and deterministic ownership | No sharing sessions across loops/threads; no rollback of application side effects |
| Cross-process revocation | Persistent peer authority and off-loop vault/peer checks for idle/active sessions; monotonic lease | Default1s/max5s under event-loop progress; not instantaneous business authorization |
| Slow/failed storage | Isolated bounded worker lanes, bounded queues, lease expiry, resource admission | Authority-lane exhaustion can deny other validation; no forced thread termination |
| Resource exhaustion | Admission/token limits, buffers/frames/traffic/counter/worker/state caps | No universal DDoS/fairness guarantee; OS/network isolation remains necessary |
| Blocked/failing log sink | Separate single daemon dispatcher,64-summary queue, one pending summary per object, fixed counters/drop visibility | Best effort; stuck sink can suppress subsequent logs; no durable audit guarantee; trusted clock/native GIL limitations |
| Clock/restart/backup failures | Durable accepted-time highwater, fixed retention policy, checkpoint consistency and tombstones | Trusted clock/current independent checkpoint; co-rollback/selective restores and vault metadata rollback remain excluded |
| Stale signed release | Separate expiring administrative allowlist, generation and deployment floor | Trusted deployment administrator/checkpoint and exact staged installation; not TUF/secure boot |
| Dependency compromise | Locked hashed dependencies, static/advisory/secret checks, pinned CI, SBOM/integrity interfaces | Point-in-time evidence; no formal certification, automatic release authorization or guarantee against compromised upstreams |

## Cryptographic and identity properties

OpenSSL owns ML-KEM/X25519 operations, hybrid combination, TLS HKDF labels, Finished,
nonce/traffic-secret lifecycle and record authentication. Application code does not
invent a handshake, derive traffic keys from public transcripts or expose raw secrets.
Provider negotiation must satisfy local policy before readiness and Session access.
Readiness authenticates a protocol preface; it cannot attest to a peer's implementation.

Long-term credential theft after termination should not decrypt recorded sessions under
TLS/hybrid assumptions. Active-state theft can expose that session. Fresh reconnects
restore confidentiality only after endpoint recovery and trusted credential replacement;
no post-compromise security is promised. PQ KEX and PQ authentication are distinct.
Classical compatibility is explicit and still requires hybrid KEX. Strict-PQ Go TLS
certificate compatibility and binding-level KeyUpdate initiation remain unsupported.

## Lifecycle, revocation and application limits

Closure preserves consumed encrypted bytes until shutdown owns them. Reciprocal
close_notify is required for graceful TLS closure; unexpected application data, partial
frames, abrupt EOF and missing/tampered alerts fail. Application CLOSE does not prove
business completion. Administrative server stop forcibly invalidates all owned network
sessions independently of handler cooperation and has a bounded wait budget.

Revocation has a bounded observation window from successful durable commit, not from a
request that failed to persist. Leases begin before storage work, never from completion
of an old lookup. Expired/invalidated sessions cannot dispatch new authenticated data.
Already delivered data, saved identity copies or application commits cannot be undone.
Handler authorization/transaction isolation remains an application responsibility.

Replay reservation precedes dispatch and may survive a cancelled request or failed
handler, losing delivery rather than duplicating work. Retention is finite; reusing an
old ID for a fresh operation after expiry requires separate business idempotency.
All workers must share exact MessagePolicy/capacity and the authoritative store pair.

FileCheckpoint is an independently protected commit marker, not a hardware root.
Database-only rollback/loss is detected while the current checkpoint survives. Matching
rollback of DB plus checkpoint, selective table restoration preserving guard tokens and
privileged rewriting are not detected. Missing/indeterminate history must remain
unavailable until independently authoritative recovery; no automatic reset is offered.
Vault JSON remains authoritative trusted custody metadata. See
[recovery contracts](docs/AUTHORITATIVE_STATE.md) before any restore or migration.

## Operational and assurance limits

Logging submissions never call the sink on the security/event-loop path. Counters are
bounded and remain readable during sink pressure. Submission/coalescing/drop counts
are not durable per-event logs. A blocked logging worker is not forcibly terminated;
custom clocks must be nonblocking, and native code monopolizing the GIL can still stall
Python. Use supervised process isolation for stronger termination and workload isolation.

Monotonic deadlines depend on cooperative event-loop progress. Native crypto, filesystem
operations, application code and logging plugins cannot be universally preempted. Local
soak/churn/fuzz tests do not establish production capacity, fairness, side-channel safety,
provider memory safety or immunity to denial of service.

External independent cryptographic review, broader provider/platform/network testing
and operational validation remain outstanding. No full implementation or cryptographic proof, FIPS validation,
production certification, secure zeroization, hardware custody or endpoint-malware
protection is claimed. Current and historical evidence are separated in
[verification](docs/VERIFICATION.md) and the [findings register](SECURITY_AUDIT.md).

## SDK integration boundary

Core API v1 adds resource ownership scopes and validated local configuration, not a
new cryptographic trust mechanism. Application configuration, credential providers and
authority backends are trusted dependencies. SDK scopes cannot repair malicious
application handlers, establish trust from a network address or guarantee transaction
completion. Reusable clients are event-loop scoped; each connection retains fresh TLS
state. See [the SDK contract](docs/SDK.md) for cancellation and deadline semantics.

## Model assumptions

Finite TLA+/TLC checks cover abstract session isolation, authentication guards,
directional replay counters, terminal-state stickiness and retained worker admission.
Authentic TLS records, trusted identity configuration and fair eventual termination
are assumptions. See [model scope and limitations](docs/FORMAL_VERIFICATION.md);
these results do not remove storage recovery, GIL, scheduling or external-review risks.
