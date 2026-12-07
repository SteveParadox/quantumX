# Authoritative state and recovery contracts (0.5.0)

This remains experimental. TLS 1.3, hybrid X25519MLKEM768, certificate/name/SPKI
verification, strict default ML-DSA authentication and provider-owned record encryption
are unchanged. The v3 wire format is unchanged. Package APIs intentionally require
explicit durable authority rather than silently accepting process-local state.

## Credential validation and cross-process revocation

TLSProvider.create_async configures credentials through a bounded worker budget.
TLSStream also creates its provider connection, verifies identity and reads managed
credential state in workers. Synchronous constructors and administrative methods are
for provisioning/startup; use quantumx.workers.run_blocking around them from async code.
A custom provider's subscription callbacks must remain nonblocking.

A live stream's fast guard reads only immutable/cached data, local notification state,
wall-clock credential expiry and a monotonic validation deadline. It performs no vault
locking or filesystem operation. An independent monitor validates authoritative local
key status and durable peer revocations, including for idle connections. The monotonic
lease starts BEFORE storage work; late results cannot extend or revive invalid state.
The default Limits.credential_lease is1 second, with a validated maximum5 seconds.
Refresh interval and worker wait budget are at most lease/3. A separate event-loop timer
invalidates the session when its lease expires, even if storage is still blocked.
For established sessions, the built-in revocation backend takes short (10 ms) shared
lock attempts rather than occupying an authority worker for the full 200 ms administrative
lock budget. Only explicitly classified lock-acquisition contention and pre-submission
worker admission rejection are retried, at most 16 attempts with jittered asynchronous
backoff (2.5–20 ms). No executing or abandoned worker is resubmitted. All attempts share the
original refresh budget, lease age and previous lease deadline; the old timer remains
armed until a complete fresh validation succeeds. No stale success, retry of an
ambiguous persistence failure, or revocation bypass is allowed. Custom authority
implementations retain their original check contract. Built-in live checks use the same
normal check entry point with a thread-scoped shorter lock budget. A sustained outage can still
terminate unrelated sessions; this is deliberate fail-closed behavior.

Cached local and peer expiration are checked before access, including expiry boundaries
before timer callbacks run. Application plaintext is never returned after invalidation.

Successful revocation commits become effective for each cooperating worker within its
configured lease under a responsive event loop. Local notifications accelerate this;
they are not the authority. This is bounded-staleness revocation, not instantaneous
linearizable authorization of business side effects. Already delivered plaintext,
saved identity copies and committed side effects cannot be revoked. Application-level
transactions need their own authorization and cancellation contracts.

At most16 daemon security workers execute process-wide. There is no waiting submission
queue. Replay stores also enforce their configured per-store work limit. Cancellation
or timeout does not release a worker slot until its operation actually exits; otherwise
repeated cancellation could create unlimited blocked work. Worker exhaustion and stale
validation fail closed. One blocked worker does not block the event loop, but exhausting
all16 can deny unrelated validation too. CPU-heavy native work and a stalled event loop
cannot be forcibly terminated. Daemon workers avoid an implicit interpreter-exit join;
process termination can interrupt persistence. Use supervised process isolation and
separate trust-domain processes when enforceable workload termination/isolation is needed.

Vault workers read the same trusted encrypted-vault metadata on shared LOCAL storage.
Other processes' revoke/rotate/expire operations therefore invalidate idle sessions too.
Vault metadata remains an authoritative administrative trust boundary; do not restore
an older ACTIVE manifest or treat these changes as hardware anti-rollback custody.
Only local acceleration subscriptions are installed on the event loop.

## Durable peer revocation

PersistentRevocations implements RevocationAuthority. Its SQLite authority contains
bounded, permanent SPKI tombstones, shared across local processes and retained on
restart. Capacity exhaustion rejects the new operation; no old entry is evicted.
TLSProvider requires an explicitly configured durable authority. Revocations remains
an explicitly process-local notification utility for custody internals and research;
it is rejected as a TLS authority. An unavailable, missing or inconsistent authority
cannot establish or maintain an authenticated session. Repeating an existing tombstone
still validates the guarded state under the writer lock but does not advance the
checkpoint or rewrite unchanged durable state.

### Authority telemetry

Fixed-cardinality counters distinguish `identity_revoked` (positive revocation),
`authority_unavailable` (failed authoritative validation), `authority_lease_expired`
(expired validation deadline), and `credential_invalidated` (local lifecycle
notification, including retirement). `authority_retry` counts scheduled contention
retries; `authority_failed` remains the aggregate terminal authority-failure counter.
These counters contain no peer pins, credential material or raw exception text.
A remote endpoint may observe only a transport error when its peer terminates it.

## ProtectedState and Checkpoint

Replay, persistent peer revocations and deployment authorization use the same bounded
SQLite/Checkpoint transaction contract. The only implemented checkpoint backend is
FileCheckpoint on Linux/procfs with private owned directories and regular0600 files.
Checkpoint is an extension interface for an independently operated CAS authority; no
TPM, HSM, remote service or hardware monotonic counter is claimed to be implemented.

An independently protected checkpoint token identifies the CURRENT complete database
state. Readers and writers use bounded cross-process shared/exclusive advisory locks
around the database AND checkpoint. SQLite uses trusted_schema=OFF, DELETE journaling,
FULL synchronization,4096-byte pages and a32MiB/8192-page bound. SQL values are parameters;
no executable serialization is used. Connection paths must retain their registered
regular-file inode during use. URI mode=rw prevents accidental recreation on open.

Writes update a random256-bit checkpoint token by compare-and-set BEFORE SQLite COMMIT.
A crash, failed fsync, indeterminate dual write or stale/missing checkpoint can leave
the pair inconsistent. Subsequent use then fails closed; the application NEVER discards
history to repair it. This deliberately sacrifices availability rather than guessing
whether a reservation/revocation/deployment was committed. Daemon work may complete
following waiter cancellation, and its result cannot revive a cancelled session.

### Trust boundary and rollback limits

Place checkpoints outside the database's backup/restore domain, with separate operational
protection and authoritative current backups. Both paths require trusted parent directories
and local filesystems honoring fsync, locking and atomic replacement. Shared network
filesystems, distributed/multi-host consensus, privileged filesystem tampering and
arbitrary code running as the service user are outside this backend's guarantees.

**Restoring BOTH the database and its checkpoint to the same old state is undetectable
by this file backend.** It is not a tamper-resistant monotonic authority. Tokens are
commit consistency markers, not MACs or Merkle roots: selective table restoration,
manual edits preserving guard metadata, or malicious database rewriting are also outside
the trusted-storage contract. Never use such operations for recovery. Whole-database
rollback/loss, checkpoint loss/rollback and policy mismatch fail closed when the
independent current checkpoint survives. Do not claim broader rollback resistance.

### Provisioning and recovery

Creation is explicit administrative bootstrap and fails if the database OR checkpoint
already exists. Normal open never creates missing state, registers a new checkpoint or
migrates old data. There is no reset, force-create or clear-history API.

```python
from pathlib import Path
from quantumx import FileCheckpoint, PersistentRevocations, ReplayStore, MessagePolicy

# Run once OFFLINE as a trusted administrator on genuinely new service state.
state = Path("/srv/quantumx/state")
anchors = Path("/srv/independent-security-checkpoints")
# Provision these owned directories with0700; keep anchors outside DB restores.
peer_checkpoint = FileCheckpoint(anchors / "peers.checkpoint")
PersistentRevocations.create(state / "peers.db", peer_checkpoint)
policy = MessagePolicy("organization", "orders/epoch-1")
ReplayStore.create(state / "replay.db", policy,
                   checkpoint=FileCheckpoint(anchors / "replay.checkpoint"))

# Normal startup: open existing records. Do this off-loop in an async application.
revocations = PersistentRevocations(state / "peers.db", peer_checkpoint)
replay = ReplayStore(state / "replay.db", policy,
                     checkpoint=FileCheckpoint(anchors / "replay.checkpoint"))
```

On damage: stop admission and affected workers; preserve evidence; recover the latest
COMPLETE authority from independently trusted records and the matching current checkpoint.
An old backup is insufficient if a later accepted message, revocation or deployment is
missing. Never move a checkpoint backwards merely to make the service start. Recovery
must preserve every still-relevant reservation, all revocations and the deployment floor.
If complete history cannot be established, remain unavailable. A separately authorized
new service/audience epoch requires an offline cutover, retirement of all old workers
and explicit client policy changes; it is a NEW security scope, not recovery of old
at-most-once business guarantees. Reconstruct peer revocations from authoritative
records before any such restart. Exactly-once business execution is not provided.

## Replay policy and cancellation

ReplayStore persists the exact MessagePolicy and capacity as authoritative configuration.
Workers opening incompatible tenant/audience/max_age/max_ttl/clock_skew/max_body or
capacity fail before making reservations. Active policy and capacity are read-only.
Expiration eviction retains every identifier until that SAME policy can no longer
accept its old message. The persisted accepted-time high-water mark rejects clock
rollback after pruning. A trustworthy clock remains required.

ReplayStore.claim_async uses bounded off-loop work; cancellation can leave a committed
reservation but cannot release a handler for the cancelled session. Same-scope retries
remain rejected while live. Message ID deduplication is separate from business idempotency.

Pre-0.5 replay databases have no trustworthy checkpoint or single-policy record. They
are NOT automatically migrated. Deployments must establish complete retained history
and independently trusted policy before an audited migration, or use an offline new
audience cutover with the limitations above. There is no migration tool claiming to
reconstruct information that the original store never recorded.

## Release authorization

verify_manifest establishes ML-DSA origin authentication and artifact integrity ONLY.
A historically valid signature is not current deployment permission. DeploymentGate
binds a configured channel and independently pinned release signer to a checkpointed
local administrative policy: increasing generation, expiry within24 hours, an explicit
allowlist of at most64 manifest SHA-256 digests and unique release sequence numbers.
The minimum sequence never decreases and advances after successful authorization.
Earlier releases fail even when their signatures and bytes remain valid.

install_policy is a privileged LOCAL control-plane operation, not an authenticated
network message handler. A release signature/key cannot invoke it or authorize a new
policy. Protect the admin caller and policy/checkpoint files separately from artifact
publication. Sequence numbers reflect administrative authorization order, not untrusted
version strings or commit dates. Deliberately assigning an old binary a new sequence
is a new administrator authorization, not an attack blocked by this gate.

```python
from quantumx import DeploymentGate
# public_key/raw ML-DSA-65, trusted_pin, key_id and channel are independently provisioned.
gate = DeploymentGate.create(database_path, independent_checkpoint,
    public_key=public_key, trusted_pin=trusted_pin, key_id=key_id, channel="stable/linux")
gate.install_policy(generation=1, floor=42, expires_at=trusted_expiry,
                    allowed={approved_manifest_sha256: 42})
gate.verify_authorized(artifact_directory, manifest_bytes, signature_bytes)
```

Normal startup uses DeploymentGate(...) rather than create. Expired/unlisted manifests,
old policy generations, lower floors, clock rollback and inconsistent/missing state fail.
The gate authorizes a digest but does not install files, prevent a later filesystem swap,
perform secure boot, rotate root signing trust or defend a compromised deployment admin.
The deployer must stage immutable verified artifacts and install those exact bytes.
No release is automatically deployed or signed by these changes.

This local control is not TUF compliance. Network update distribution, threshold root
roles, delegated/rotating update keys and richer freeze/mix-and-match protection should
use a reviewed update system such as [TUF](https://theupdateframework.github.io/specification/latest/).
No new cryptographic primitive or composite signature format was introduced.

## Telemetry and shutdown follow-up

The current read/close handoff and bounded logging dispatcher are specified in
[ARCHITECTURE.md](../ARCHITECTURE.md) and reviewed in [PR5_REVIEW.md](PR5_REVIEW.md).
Logging is separate from the16 security workers, has a64-summary queue plus one
active job and never waits for a sink during admission or shutdown. Dropped/coalesced
summaries remain visible in fixed counters. Clock failures are contained; a configured
clock must still be nonblocking. No thread/process preemption or durable audit delivery
is promised. A completed encrypted read survives ownership transfer to TLS shutdown.
