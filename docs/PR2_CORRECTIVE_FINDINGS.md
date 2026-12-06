> Historical findings snapshot. Current authoritative-state dispositions are in [AUTHORITATIVE_FINDINGS.md](AUTHORITATIVE_FINDINGS.md); shutdown/telemetry/documentation corrections are in [PR5_REVIEW.md](PR5_REVIEW.md).

# PR #2 corrective findings register

Reviewed 2026-12-05 against main 1bb4893aaf4029672a0ac95378168337ec0ec2d3.
This PR is scoped to managed TLS key custody. Its competing engine/network/transport
implementation was withdrawn during the joint review of PRs #3 and #4; those changes
and useful startup/cancellation tests are reconciled in PR #4 instead. This prevents
merging two contradictory termination implementations. The original critical/high
remediation architecture and experimental classification are preserved.

| Finding | Status / evidence |
|---|---|
| QX-R2-001, QX-R2-007 | Resolved within the supported in-process vault and trusted-directory boundary. Direct TLS credential construction enforces authoritative transport purpose; the actual loaded key must match canonical algorithm/SPKI metadata. The lifecycle lock, post-secret/post-load checks and final provider publication check reject intervening expiration/revocation. `tests/test_high_custody_release.py` covers real-key substitution, purpose misuse, malformed metadata and lifecycle changes, plus positive managed TLS. |
| QX-R2-003, 004, 005, 010, 012, 014 | Coordinated with PR #4. Socket ownership, shared/bounded termination, telemetry, reciprocal TLS closure and associated lifecycle tests belong there. No resolution is claimed by this custody-only PR. |
| QX-R2-011 | Actual private-key read bound and validated encrypted ML-DSA snapshot implemented here. Comprehensive secure credential-file backend and mutation rejection are in PR #4. |
| QX-R2-002 | Unresolved source observation: synchronous custody activity checks require trusted, responsive local storage/resolver. An asynchronous freshness design is separate work; no event-loop preemption is claimed. |
| QX-R2-006, 008, 009, 013 | Unresolved source observations requiring scoped reproduction: cross-process invalidation, durable peer revocation, replay recovery/policy consistency and independently trusted release authorization. They are not verified exploits or claims of completed remediation. |

## Evidence and limits

The revised custody-only tree passes **154 tests**, including real hybrid TLS,
independent Go interoperability, ML-DSA KATs, identity and custody regressions.
Ruff lint/format and Bandit pass. Four purpose/substitution/metadata negative controls
were previously reproduced before these guards in the post-merge review. No primitive,
provider, dependency, insecure fallback or traffic-secret API was added.

Validated encrypted bytes are passed to the ML-DSA provider through a private temporary
file. Private-key/certificate consistency is checked, and a managed loaded key is bound
to its authoritative SPKI. The metadata does not authorize a local certificate DNS name;
independent peer PKI, pin and name policies remain mandatory. A caller-supplied raw
SSL.Context must be discarded when loading raises. Metadata-directory ownership is an
administrative trust boundary, not protection against privileged rollback or arbitrary
code running in the process. Future revocation is not instantaneous across processes.

Hosted Actions remain blocked: the actual annotation on run 47495791001 says
“The job was not started because your account is locked due to a billing issue.”
Local verification is not hosted success. The account owner must resolve the lock and
rerun the complete workflow. QX-005 independent strict-PQ TLS compatibility and QX-009
KeyUpdate binding limitations remain partial. No certification or external review is claimed.

##0.5.0 authoritative-state continuation

The previous unresolved dispositions for QX-R2-002/006/008/009/013 above describe the
prior main tree. They are superseded by the scoped implementation/evidence and
remaining trust assumptions in [AUTHORITATIVE_FINDINGS.md](AUTHORITATIVE_FINDINGS.md).
The0.5.0 APIs require explicit persistent peer authority and checkpointed replay state;
they do not silently upgrade a legacy empty/in-memory backend.
