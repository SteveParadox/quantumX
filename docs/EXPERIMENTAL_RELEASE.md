# quantumX 0.6.1 — experimental release preparation

**Status: documented release candidate preparation. No release tag, PyPI upload,
production signing or hosted verification is claimed by this document.** The release
publication checklist remains mandatory. Existing GitHub releases were absent at
investigation time. The SDK/security-correction base is merged main 4982046; this
reference/release work must itself be reviewed before selecting a release commit.

quantumX is a developer-first post-quantum security SDK and infrastructure toolkit.
Core API v1 supplies validated local configuration, managed client/server scopes,
explicit credential refresh and inspectable shutdown. Infrastructure adapters provide
custody, revocation, replay and deployment controls. TLS owns all key establishment,
traffic-secret derivation and record protection. The project remains experimental
pending independent external review and broader validation.

## License

The project owner selected Apache-2.0. The root LICENSE contains the standard license
text, NOTICE records project attribution, and package metadata declares the SPDX
expression Apache-2.0. Both wheel and source distribution include LICENSE and NOTICE;
automated packaging checks verify their contents and metadata. Separately installed
third-party dependencies retain their own terms. Experimental assurance does not change
with this licensing decision.

## Installation

Linux with procfs and CPython 3.12–3.14 is required. Windows/macOS credential backends
are unsupported. The recorded native provider is pyOpenSSL 26.5.1 / cryptography
51.0.1 with bundled OpenSSL 4.1.1. Verify actual runtime capabilities, not the version
of an unrelated system openssl CLI.

For an application, install from a reviewed immutable Git revision in its virtualenv:

```sh
uv pip install 'quantumx @ git+https://github.com/SteveParadox/quantumX.git@REVIEWED_FULL_COMMIT_SHA'
```

Replace the placeholder with a reviewed full SHA, then lock the application's resolved
dependencies. Alternatively, build a wheel from a clean reviewed checkout following
[RELEASING.md](RELEASING.md), verify its hashes/origin/current deployment authorization,
and install that exact local artifact:

```sh
uv pip install ./dist/quantumx-0.6.1-py3-none-any.whl
```

These commands do not assert a PyPI release or a publicly available wheel. The wheel
contains the core SDK and typing metadata; the source distribution additionally
contains the reference example and protected-input helper. Use the reviewed source
checkout/normalized sdist and `uv sync --frozen` for the [quickstart](QUICKSTART.md).
Development verification requires `uv sync --frozen --extra dev` and independent Go
1.27.4. The pinned uv version is 0.13.9.

## Included behavior and evidence

- Mandatory TLS 1.3 X25519MLKEM768, authenticated encrypted records, independently
  verified peers, strict ML-DSA-65 authentication by default and fail-closed execution.
- Core API v1, scoped resource ownership, serialized credential refresh, durable
  authority capacity reopening and retained shutdown snapshots.
- A separate-process receipt service with explicit disposable offline PKI, actual
  credential rotation/revocation/restart tests and bounded JSON benchmarks.
- [Compatibility policy](COMPATIBILITY.md), [deployment checklist](DEPLOYMENT_CHECKLIST.md),
  [benchmark methodology/evidence](BENCHMARKS.md) and [verification index](VERIFICATION.md).

The reference request is a bounded, versioned JSON object with exactly `v` (integer1),
`id` (32 lowercase hex correlation digits) and `text` (<=2048 UTF-8 bytes). JSON is
<=4096 bytes; duplicate/unknown fields, invalid encodings and unsupported versions
reject. Receipts bind the request ID, byte length/digest and server-observed authorized
client pin inside TLS. This is a stateless computation, not a signed business receipt
or durable application deduplication system. The accepted-identity field is this
implementation's authenticated assertion, not remote execution attestation. It adds
no new cryptographic protocol.

## Known limitations and publication gate

See [threat model](../THREAT_MODEL.md) for complete assumptions. File checkpoints do
not detect rollback of both DB and checkpoint or privileged selective state edits.
Python cannot guarantee secret zeroization or force termination of blocking handlers.
No initiated KeyUpdate, production PKI renewal/OCSP service, hardware custody,
distributed exactly-once delivery or post-compromise security is implemented.
Strict-PQ Go certificate interoperability remains unsupported; independent Go TLS
uses explicit classical authentication with mandatory hybrid key establishment.

Before any publication: choose the final reviewed clean commit, execute the full
verification matrix, complete hosted CI or explicitly retain its administrative blocker,
build normalized artifacts/SBOM/manifest, arrange independent release-signing trust
and current deployment authorization, and mark any GitHub release as a **prerelease**.
Do not describe local success as hosted verification or this release as production
certified. Updating documentation does not publish, sign or authorize deployment.
