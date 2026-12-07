# Reproducible builds, dependencies and artifact integrity

Runtime dependencies remain pyOpenSSL26.5.1 and cryptography51.0.1; no OQS/experimental
crypto backend is added. Atheris3.1.0 is a Linux/Python3.12-only optional fuzz tool,
excluded from runtime installation. Existing pinned test/static/advisory tools remain.
uv.lock pins transitive versions and artifact hashes; setuptools84.2.1 pins the build.
Go1.27.4 supports independent TLS/signature tests; actionlint1.7.12 and gitleaks8.30.1
are pinned development tools. SQLite comes from the supported Python runtime.

Use uv0.13.9, a trusted locked checkout and documented Linux/runtime platform. Exact
wheel selection varies across platforms; do not infer cross-platform identical builds.

```sh
uv sync --frozen --extra dev
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
uv build
uv run --frozen --extra dev python tools/normalize_sdist.py
uv export --frozen --no-emit-project --no-dev --format requirements-txt --output-file /tmp/runtime-requirements.txt --quiet
uv run --frozen --extra dev pip-audit -r /tmp/runtime-requirements.txt -f cyclonedx-json -o dist/sbom.cdx.json
uv run --frozen --extra dev python tools/package_release.py
```

Setuptools source archives contain wall-clock metadata even with SOURCE_DATE_EPOCH.
The bounded build-only normalizer preserves member bytes and canonicalizes tar/gzip
metadata without extracting files. It rejects links/traversal/oversized archives.
Wheel timestamps follow SOURCE_DATE_EPOCH. Both normalized outputs were compared
across two same-platform builds.

The packaging tool rejects a dirty checkout. It records source commit and observed
OpenSSL provider metadata alongside the runtime CycloneDX SBOM, canonical manifest
and SHA256SUMS for wheel/sdist/SBOM. Hashes provide integrity, not origin authentication.
Keep the exact provider build/platform provenance with artifacts; a runtime SBOM does
not fully enumerate operating-system libraries or prove provider certification.

Detached signing uses an independently provisioned active RELEASE-purpose KeyHandle
and `quantumx.release.sign_manifest`. Low-level origin/integrity verification requires separately trusted public
ML-DSA-65 key/SPKI pin/key ID and `verify_manifest(directory,manifest,signature,public,pin,id)`.
Deployment authorization MUST additionally use DeploymentGate and an independently
administered current allowlist/floor/checkpoint; an old signature alone grants no
installation permission. See AUTHORITATIVE_STATE.md for the exact trust/recovery contract.
Context binds the release identity, audience quantumx-artifacts and release-signing
purpose. Verify the signature before bounded canonical manifest/path/hash checks.
Modified artifacts, altered manifests, substituted keys and unauthorized-purpose keys
fail. There is no automatic trust from an artifact's embedded key or a generated CI key.
No production release has been signed or published by this remediation.

CI has read-only contents, nonpersisted checkout credentials, immutable action revisions,
finite job timeouts and Python3.12/3.13/3.14 matrix. It runs lint/format/static checks,
Go vet, actual tests/examples, advisory and redacted secret scans, parser fuzzing,
resilience on3.12, SBOM/integrity packaging and verification artifact upload. A weekly
schedule reruns security checks when enabled on the default branch. Hosted startup
failures prevented execution in the observed repository; locally passing checks do
not count as hosted success. Owner must inspect Actions startup diagnostics.

## Upgrade and disclosure policy

Monitor upstream Python/cryptography/pyOpenSSL/OpenSSL/Go and advisory databases. Triage
reachable critical/high vulnerabilities promptly, suspend affected deployment profiles,
update direct/transitive locks in a reviewed PR, and rerun conformance, interop, crypto,
parser/failure and artifact checks. Do not blindly upgrade a TLS draft or change
algorithm identifiers. Retire algorithms through a new explicit policy revision and
provider replacement; no fallback is allowed. Set deployment-specific response SLAs;
this experimental repository promises no unsupported operational SLA.

## Authoritative-state correction in0.5.0

The earlier reports describe their historical source snapshots. Current live
validation uses bounded daemon workers, nonblocking fast guards and monotonic
authority leases (default1s, maximum5s), including idle cross-process invalidation.
TLS requires explicit durable peer RevocationAuthority. Checkpointed peer/replay/
deployment stores open without creating missing history and enforce fixed policy.
Raw verify_manifest authenticates artifacts; DeploymentGate is required for current
local deployment authorization. No TLS primitive, key schedule or v3 wire changes.

The [state/recovery contracts](AUTHORITATIVE_STATE.md), [five-finding register](AUTHORITATIVE_FINDINGS.md)
and [current local verification](AUTHORITATIVE_VERIFICATION.md) supersede older
synchronous/process-local or signature-only descriptions for these paths. Matching
rollback of both DB and checkpoint, selective table restoration, privileged edits,
instantaneous global revocation, arbitrary worker termination and automatic lost-history
reconstruction are not provided. Vault metadata remains an administrative trust boundary.
Isolated worker lanes prevent replay storage from consuming authority slots.
Authority-lane saturation can still deny unrelated validation; overload fails closed.
See [worker limits](PERFORMANCE.md). File checkpoints
require independent operational protection; no hardware/distributed authority or TUF
implementation is claimed. The implementation remains experimental.

## 0.6.1 experimental publication preparation

The [release notes](EXPERIMENTAL_RELEASE.md), [quickstart](QUICKSTART.md),
[compatibility policy](COMPATIBILITY.md) and [deployment checklist](DEPLOYMENT_CHECKLIST.md)
now form the consumer-facing release documentation. Source distributions include the
reference integration; wheels contain only the SDK. No tag, PyPI publication or
production signing is implied. Select the final reviewed commit after integration
review; follow the clean-checkout build/SBOM/manifest process above and mark any
GitHub release as a prerelease. Hosted startup failures remain a distinct verification
blocker and cannot be replaced by local test counts.

## Licensing gate

The owner-selected project license is Apache-2.0, declared by SPDX expression in
pyproject.toml. LICENSE and NOTICE must be present in the source archive and the
wheel's dist-info/licenses directory; License-Expression and License-File metadata
must match. The installed-artifact regression and CI archive checks enforce this.
Do not publish unlicensed artifacts or assume dependency licenses are replaced by
the project's license. Licensing changes require an explicit owner decision.
