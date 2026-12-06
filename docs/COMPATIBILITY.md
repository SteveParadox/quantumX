# Compatibility and support policy

quantumX 0.6.1 is experimental. Supported API compatibility is distinct from independent
cryptographic assurance, production validation or certification.

| Boundary | Policy |
| --- | --- |
| Core API | `quantumx.core`, CORE_API_VERSION=1. The documented 0.6.x patch line preserves existing imports/configuration fields and supported behavior. Additive optional fields/methods are allowed. |
| Security corrections | Unsafe or ambiguous inputs may be rejected in a patch. Document the correction and regression evidence; compatibility cannot override mandatory trust/algorithm requirements. |
| Breaking core changes | Require an explicit API version/migration decision and release notes. Private internals are outside the supported contract. |
| Infrastructure adapters | Follow individual custody/replay/authority guides; not every adapter is frozen by Core API v1. |
| Wire protocol | quantumx/3. Both endpoints must independently enforce their local policy. Readiness is not remote attestation. |
| Default crypto | Provider-owned TLS 1.3, X25519MLKEM768, AES-256-GCM, verified ML-DSA-65 certificate chain, independently trusted DNS name and SPKI pins. |
| Compatibility crypto | Classical certificate authentication is explicit only; mandatory hybrid KEX remains. No reviewed hybrid signature composition is implemented. |
| Interoperability | Go hybrid TLS/channel binding/closure uses explicit classical-certificate compatibility. Strict-PQ Go certificate interoperability is unsupported; independent ML-DSA signature tests are separate evidence. |
| Runtime/platform | CPython 3.12–3.14; current tested builds 3.12.16/3.13.5/3.14.10 on Linux x86-64. Mounted procfs is required for the credential bridge. Windows/macOS credential backends are unsupported. |
| Dependency reproduction | uv.lock records tested versions/hashes. Applications using wheels/direct Git installs must lock their own dependency graph; no universal cross-platform byte identity is promised. |
| Stability limits | No initiated TLS KeyUpdate, hardware-backed custody/rollback proof, automatic PKI renewal, distributed exactly-once delivery or post-compromise security guarantee. |

No automatic security-profile negotiation or weaker fallback is provided. Credential
refresh changes future connections; old/in-flight sessions need authoritative revocation
when retired identities must be invalidated. Authority policy/capacity must match offline
provisioning. Missing/rolled-back state is a recovery incident, not permission to recreate
history. See [SDK](SDK.md), [state contracts](AUTHORITATIVE_STATE.md) and
[threat model](../THREAT_MODEL.md).

Reference examples and benchmark JSON are versioned experimental integrations, not
an additional stable public library API. Current reference schema identifiers are
receipt request version 1 and quantumx-benchmark/1. Changes require updated specs/tests.
