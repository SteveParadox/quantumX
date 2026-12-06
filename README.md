<p align="center">
  <img src="docs/assets/quantumx-logo.png" alt="quantumX" width="640">
</p>

<p align="center">
  <strong>Encrypted messaging for Python services, built on hybrid post-quantum TLS.</strong>
</p>

<p align="center">
  <a href="docs/QUICKSTART.md">Getting started</a> &nbsp;·&nbsp;
  <a href="docs/SDK.md">Documentation</a> &nbsp;·&nbsp;
  <a href="examples/receipt_service.py">Examples</a> &nbsp;·&nbsp;
  <a href="docs/BENCHMARKS.md">Benchmarks</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <a href="docs/COMPATIBILITY.md"><img src="docs/assets/badges/python.svg" alt="Python 3.12–3.14"></a>
  <a href="docs/QUICKSTART.md"><img src="docs/assets/badges/platform.svg" alt="Platform: Linux with procfs"></a>
  <a href="LICENSE"><img src="docs/assets/badges/license.svg" alt="License: Apache-2.0"></a>
  <br>
  <a href="docs/PROVIDERS.md"><img src="docs/assets/badges/tls.svg" alt="TLS 1.3"></a>
  <a href="docs/PROVIDERS.md"><img src="docs/assets/badges/kex.svg" alt="Hybrid exchange: X25519MLKEM768"></a>
  <a href="docs/PROVIDERS.md"><img src="docs/assets/badges/auth.svg" alt="Default authentication: ML-DSA-65"></a>
  <br>
  <a href="docs/SDK.md"><img src="docs/assets/badges/core-api.svg" alt="Core API v1"></a>
  <a href="docs/EXPERIMENTAL_RELEASE.md"><img src="docs/assets/badges/status.svg" alt="Status: experimental"></a>
</p>

**Contents:** [What is quantumX?](#what-is-quantumx) · [Features](#features) ·
[Getting started](#try-it-locally) · [Library API](#use-the-library) ·
[Documentation](#find-your-way-around) · [Compatibility](#status-and-compatibility) ·
[Development](#development) · [License](#license)

---

## What is quantumX?

quantumX gives your application an async client/server API for exchanging messages
between authenticated peers. TLS handles key establishment and encryption; the library
handles connection lifecycles, message framing and the surrounding identity controls.

## Features

Use quantumX to connect Python services or workers, explore post-quantum TLS, and
integrate authenticated messaging into an existing application.

- **Encrypted connections:** TLS 1.3 with X25519MLKEM768 hybrid key establishment and
  AES-256-GCM record protection, provided by OpenSSL.
- **Verified peers:** mutual certificate authentication with independently configured
  trust roots, expected DNS identities and public-key pins. ML-DSA-65 authentication
  is the default.
- **Async messaging:** scoped client/server connections, ordered message delivery,
  deadlines, bounded buffers and connection limits.
- **Identity lifecycle tools:** encrypted key custody, credential refresh and persistent
  revocation, plus durable replay controls for applications that need them.

## Try it locally

You'll need Linux with mounted procfs, Python 3.12–3.14 and `uv`.

```sh
git clone https://github.com/SteveParadox/quantumX.git
cd quantumX
uv sync --frozen
uv run --frozen python -m examples.receipt_service init --directory qx-lab
```

Choose a passphrase when prompted. This creates disposable test credentials and local
state for the sample service. Use the same passphrase for the following commands.
Lab initialization is a separate setup step; running a service opens existing state.
If you already have a `qx-lab` directory, skip initialization and use its configuration.

Start the service:

```sh
uv run --frozen python -m examples.receipt_service server --config qx-lab/server/config.json --port 8443
```

In another terminal, from the same checkout, send a request:

```sh
uv run --frozen python -m examples.receipt_service request --config qx-lab/client/config.json --port 8443
```

The client prints an authenticated receipt after the exchange and session closure
succeed. Stop the server with Ctrl-C.

The [full quickstart](docs/QUICKSTART.md) also walks through credential rotation,
revocation, reconnecting after a restart and benchmarking. The generated lab identities
are for local evaluation; use your own independently administered credentials and
trust configuration for application deployments.

## Use the library

A client opens a fresh authenticated session for each connection. Context managers
handle session cleanup:

```python
from quantumx.core import Client, ClientConfig, TLSConfig


async def exchange(tls: TLSConfig, message: bytes) -> bytes | None:
    client = Client(ClientConfig("server.example", 8443, tls))
    async with client.session() as session:
        await session.send(message)
        response = await session.receive()
    return response
```

Supply a `TLSConfig` containing your credentials, trusted CA roots, expected peer
identity and durable revocation authority. The [API guide](docs/SDK.md) shows the
complete configuration and matching server setup using `serve()`.

For a long-running application, reuse a `Client` on its event loop. Use
`await client.refresh()` to reload its credential configuration, or
`await client.refresh(tls=replacement)` to publish new configuration for future
connections. Existing sessions keep their own identity and lifecycle; revocation
controls when retired credentials stop being accepted.

Application installs can use a reviewed Git revision or a locally built wheel.
See [installation options](docs/EXPERIMENTAL_RELEASE.md#installation).

## Find your way around

| Area | Guide |
| --- | --- |
| Client, server, sessions and Core API v1 | [SDK and API contract](docs/SDK.md) |
| Key custody and signing handles | [Key custody](docs/KEY_CUSTODY.md) |
| Persistent revocation, replay state and recovery | [Authoritative state](docs/AUTHORITATIVE_STATE.md) |
| Message framing and application replay controls | [Protocol](docs/PROTOCOL.md) |
| Provider capabilities and authentication profiles | [Providers](docs/PROVIDERS.md) |
| Performance measurements and raw results | [Benchmarks](docs/BENCHMARKS.md) |
| Deployment and release preparation | [Deployment checklist](docs/DEPLOYMENT_CHECKLIST.md) · [Release guide](docs/RELEASING.md) |

Application-facing APIs live in `quantumx.core`. Advanced custody, replay, revocation
and deployment tools are available through `quantumx.infrastructure`.

## Status and compatibility

quantumX is experimental. Independent cryptographic review and broader operational
validation are still needed before production adoption.

Core API v1 has a documented compatibility contract for the 0.6.x patch line. Current
credential support requires Linux and procfs; Windows and macOS credential backends
are not supported. See the [compatibility policy](docs/COMPATIBILITY.md).

The default profile combines hybrid post-quantum key establishment with ML-DSA-65
certificate authentication. An explicit classical-certificate compatibility profile
is available while retaining hybrid key establishment. Supported guarantees and
remaining limitations are documented in the [security policy](SECURITY.md) and
[threat model](THREAT_MODEL.md).

## Development

```sh
uv sync --frozen --extra dev
uv run --frozen --extra dev pytest -q
```

The complete suite includes real TCP connections, cryptographic conformance checks,
independent Go interoperability, lifecycle tests and installed-package examples.
Go 1.27.4 is required for the full suite; set `QUANTUMX_GO` if it is outside `PATH`.
See [verification](docs/VERIFICATION.md) for linting, typing, security scans and
reproducible build commands. [Performance measurements](docs/PERFORMANCE.md) and
[bounded protocol model checks](docs/FORMAL_VERIFICATION.md) document current evidence
and its limits.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
