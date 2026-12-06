# Experimental deployment checklist

Use this as a review record. It is not a production-readiness certification.

## Release and host

- [ ] Confirm Apache-2.0 LICENSE/NOTICE and SPDX package metadata are present in
  source/wheel artifacts; review separately installed dependency terms.

- [ ] Use a reviewed immutable source commit/artifact; record version, commit, hashes,
  provider version, platform and dependency SBOM. Verify origin against independently
  provisioned release trust and current administrative deployment authorization.
- [ ] Preserve the distinction between checksum integrity, signature authenticity and
  DeploymentGate authorization. Reject historically signed but retired releases.
- [ ] Confirm Linux, supported CPython and mounted procfs. Reject unsupported credential
  platforms; do not introduce a Windows/macOS permission exception.
- [ ] Complete the full security, interoperability, parser, typing, artifact and example
  checks. Record hosted CI separately from local results; startup failures are not passes.
- [ ] Obtain independent security review and broader operational validation before
  considering any production promotion. The current project remains experimental.

## Identity and state

- [ ] Provision own encrypted PKCS#8/managed credentials, independently administered CA
  roots, exact peer DNS identity, role-appropriate EKU/KU and authorized SPKI pins.
  Use strict PQ authentication unless compatibility is explicitly approved/documented.
- [ ] Use protected secret input, a secret provider or custody handles. Never put
  passphrases in source, argv, environment dumps, telemetry or generated public files.
- [ ] Separate per-service OS identities/directories. Parent directories are trusted;
  prevent unauthorized changes to credentials, roots, pins, config, DBs and checkpoints.
- [ ] Provision durable revocation/replay/deployment state offline with fixed capacity
  and policy. Open existing history normally; do not auto-bootstrap missing state.
- [ ] Protect checkpoints under a genuinely independent operational trust boundary.
  Separate directories alone do not defeat same-administrator rollback. Define backup,
  selective-restore, DB-loss and privileged-compromise response procedures.
- [ ] Exercise rotation with independently preauthorized replacement pins. Confirm
  old/in-flight session behavior and authoritative revocation within lease assumptions.
- [ ] Replace all disposable-lab CA/credentials. The lab has no persisted CA key or
  certificate-renewal service and uses short-lived certificates and one shared password.

## Network, application and operations

- [ ] Restrict listener interfaces/firewalls to intended peers; addresses are not identity.
  Keep certificate validation, hybrid policy, pins and mandatory authentication enabled.
- [ ] Set and exercise handshake/authentication/read/write/idle/session/shutdown budgets,
  connection/handshake quotas, bounded frames/queues/workers and per-source/identity limits.
- [ ] Test overload without weakening controls. Treat admission failures as refusals,
  not a reason to silently increase limits or bypass identity verification.
- [ ] Scope clients per event loop and sessions per identity/tenant. Observe failed
  contexts, final shutdown_result and current health. Drain application work before
  administrative shutdown when business completion matters.
- [ ] Define operation idempotency and durable replay semantics explicitly. A TLS close,
  receipt ID or transport retry is not proof of business completion/exactly-once delivery.
- [ ] Test network interruption, interrupted frames, restart with existing authority
  history, stale credentials, rejected old identities and successful authorized reconnects.
- [ ] Keep telemetry bounded/nonblocking and free of secrets, payloads and unrestricted
  metric labels. Export fixed counters and observe incomplete shutdown/resource cleanup.
- [ ] Isolate potentially blocking application workloads in separate processes if
  enforceable termination is required; asyncio cancellation is cooperative.
- [ ] Run workload-specific benchmarks on deployment hardware and real network paths.
  Loopback observations and small-sample p99 are not production capacity/SLA evidence.

See [release process](RELEASING.md), [experimental release notes](EXPERIMENTAL_RELEASE.md),
[security policy](../SECURITY.md) and [known risks](../THREAT_MODEL.md).
