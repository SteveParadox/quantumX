# Authoritative-state corrective findings

Baseline main b1da9263809c12efc29aa7ae7a647768295e9603,2026-12-05. Branch:
security/authoritative-state-hardening. The following statuses apply to supported
single-host Linux deployments under [the explicit contracts](AUTHORITATIVE_STATE.md).
They do not claim hardware/distributed anti-rollback or external security certification.

| Finding | Status | Confirmed evidence and implemented correction | Regression evidence |
|---|---|---|---|
| QX-R2-002 | Resolved in supported scope | Baseline TLSStream._live calls synchronous provider.check_active. A real-session test proves it executes on the event-loop thread. Connection creation, certificate/policy verification and live authority checks now run in bounded workers; fast guards and independent monotonic leases do not perform storage I/O. | test_live_guard_never_calls_blocking_credential_validator; test_slow_credential_storage_cannot_stall_unrelated_tls_session; cancelled-worker capacity and expiration cases |
| QX-R2-006 | Resolved for bounded local-process invalidation | Baseline vault callbacks are process-local. Monitors now revalidate the shared authoritative vault and durable peer registry even for idle sessions; stale/blocked checks invalidate within the configured lease, under cooperative scheduling. | test_external_process_revokes_idle_authenticated_connection, peer and local-key cases, using separate Python interpreters and genuine PQ TLS |
| QX-R2-008 | Resolved for persistent authority | Baseline Revocations loses tombstones on restart. TLSProvider now requires explicit durable RevocationAuthority; PersistentRevocations provides bounded checkpointed SQLite tombstones, no eviction, restart/shared-worker enforcement and failure on state loss or rollback. Process-local Revocations is no longer an accepted TLS authority. | test_peer_revocation_survives_process_restart; persistent state-damage/capacity/default-policy cases |
| QX-R2-009 | Resolved under independent-checkpoint/trusted-storage contract | Baseline silently recreates lost DBs, accepts old snapshots and permits incompatible retention policies. ReplayStore requires explicit bootstrap, retained policy/capacity, no-create opens and checkpoint consistency; cancellation cannot clear reservations or dispatch after session invalidation. Recovery never guesses/discards history. | Three failing baseline replay cases; independent-process atomic claim; crash between checkpoint and DB commit; cancelled reservation; stateful original replay suite |
| QX-R2-013 | Resolved for the deployment authorization gate | Baseline valid signatures prove no present authorization. DeploymentGate combines original signature/hash verification with a separately administered, expiring digest allowlist and increasing policy generation/deployment floor. Raw verify_manifest remains explicitly an integrity/authenticity primitive. | Historical signature still verifies while the gate rejects rollback; expiry/unlisted/policy-generation/floor/clock/DB-rollback cases |

Five behavior regressions fail against the exact baseline and pass after remediation.
For release authorization, the baseline positive historical-signature behavior is
intentional; the added test demonstrates it is insufficient for deployment without
mocking signatures. Existing critical, high-stage and lifecycle protections are retained.

Additional review corrected a newly introduced expiry boundary: a fast cached guard
must check local credential expiration as well as peer expiration, even before the
timer fires. The regression failed before that correction. Invalid/nonfinite expiry
values cannot establish a session. Shared read/exclusive write locking prevents
checkpoint/database readers observing a partially advanced pair; all waits are bounded.

## Remaining limits and next work

- FileCheckpoint must be independently protected from DB restores. Matching rollback
  of both files, selective table restores preserving tokens and privileged data edits
  are NOT detected. No TPM/HSM/remote checkpoint backend is implemented.
- Vault JSON remains trusted authoritative custody metadata. These changes do not make
  an administrator's rollback to ACTIVE metadata safe or provide hardware key custody.
- Revocation is bounded-staleness, not instantaneous business authorization. Already
  delivered data and side effects cannot be undone. Event-loop progress is required.
- Sixteen blocked daemon workers can exhaust validation capacity; fail-closed overload
  can affect unrelated sessions. No forced thread termination or hard isolation claim.
- Lost or indeterminate authoritative history can require offline recovery or continued
  unavailability. There is deliberately no automatic empty-store/reset fallback.
- DeploymentGate is not an installer/TUF/secure boot system. Trusted administrative
  policy provisioning and immutable staging of verified artifacts remain prerequisites.
- Strict-PQ Go TLS certificate compatibility and TLS KeyUpdate initiation limitations
  are unchanged. Runtime/dependency and earlier reports are historical unless identified
  in the current [verification report](AUTHORITATIVE_VERIFICATION.md).

External independent review and broader operational validation remain required.
