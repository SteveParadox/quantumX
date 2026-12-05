# PR #2 corrective findings register

Baseline: merged main d250efeb08f0bf4d7d3dd140785f3c458d1d3f60 (PR #2 head f6d0fc7cfdaa364c9849a5af27fa84cc0d88ed71).

This is an incremental corrective branch, not completion of the remediation programme. Source observations are not runtime reproductions. No tests have been executed in the authoring environment; the repository could not be cloned there. Retain the experimental classification.

| Finding | Severity | Component / observation | Disposition |
|---|---|---|---|
| QX-R2-001 | High | keystore.py: direct VaultTLSCredentials construction bypassed the factory purpose guard; configure called a lifecycle-only check | Partially resolved: authoritative purpose check added to check_active, called by configure and TLSProvider; two parameterized real-key regression cases added in tests/test_high_custody_release.py; not executed; full metadata consistency and alternate adapter audit pending |
| QX-R2-002 | High | transport.py: synchronous provider.check_active on networking path | Unresolved; bounded async validation and freshness design pending |
| QX-R2-003 | High | network.py: create_task after admission | Unresolved; deterministic resource ownership and cancellation tests pending |
| QX-R2-004 | High | network.py: close gathers tasks without independent completion deadline | Unresolved |
| QX-R2-005 | High | engine.py: close exception path cancels shared close task | Unresolved |
| QX-R2-006 | Medium | keystore/provider/revocation/transport: cross-process invalidation | Unresolved; runtime reproduction pending |
| QX-R2-007 | Medium | keystore.py: validation and PEMKeyStore.configure are separate operations | Unresolved; do not infer atomic configuration from the purpose guard |
| QX-R2-008 | Medium | revocation.py: durable peer state | Unresolved; runtime reproduction pending |
| QX-R2-009 | Medium | replay/messages: durable recovery and policy consistency | Unresolved; source and runtime investigation pending |
| QX-R2-010 | Medium | network.py: per-rejection logging | Unresolved |
| QX-R2-011 | Medium | identity.py: bounded read without actual length validation; common filesystem handling pending | Unresolved |
| QX-R2-012 | Medium | transport.py: single TLS shutdown invocation | Unresolved |
| QX-R2-013 | Medium | release.py: independently trusted release authorization | Unresolved; source and runtime investigation pending |
| QX-R2-014 | Reconciliation | PR #1 lifecycle findings R-001 through R-009 | Unresolved; reconcile rather than duplicate implementations |

## Verification and limitations

- Original PR #2 workflow run 47495791001 failed; jobs for Python 3.12, 3.13 and 3.14 reported failure without step summaries. Administrative root cause not established.
- No new runtime, cryptographic, interoperability, fuzzing, multi-process, performance or hosted verification is claimed.
- QX-005, QX-009 and QX-026 remain partially resolved per the previous PR; no new evidence changes that disposition. Reassess all 27 original findings before claiming completion.
- Preserve mandatory standardized hybrid TLS, strict ML-DSA authentication, independent peer trust and fail-closed behavior.
- Remaining integration, migration, assurance and PR #1 reconciliation are mandatory merge gates for the full remediation programme.
