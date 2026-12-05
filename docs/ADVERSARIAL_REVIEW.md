# Separate adversarial implementation pass

Reviewer: implementation agent, after the initial replacement and end-to-end tests.
This is a separate review pass, **not an external independent cryptographic review**.
An independent third-party reviewer remains an explicit assurance requirement.

## Attack-oriented checks

| Area | Review and evidence |
|---|---|
| Cryptographic misuse | No production HKDF/combiner/AEAD construction; maintained TLS exclusively; direct TLS version/group/cipher/ALPN enforcement |
| Authentication bypass | Default chain verification has no override callback; both roles require configured pins/name, certificate proof, usages and readiness |
| Downgrade | TLS 1.2 and independent classical-only Go peer rejected; no application data sent on rejected negotiations |
| Identity substitution | Valid same-CA replacement key fails pin authorization; exact configured SAN prevents self-asserted-name trust |
| Key lifecycle | New SSL Connection per session; no resumption/reconnect reuse API; provider credentials separated from session objects; no key-log callback |
| Early/partial plaintext | No Session before confirmation; damaged/truncated records rejected; partial frames never returned or dispatched |
| Replay/race | Exact per-direction sequence, check/commit lock; concurrent duplicate dispatch delivers only once and fails connection |
| Connection state | No pre-auth I/O; terminal states cannot establish; close enters CLOSING before awaits; identity cleared on failure/close |
| Exhaustion | Admission before task creation; handshake byte/deadline, full-frame deadline, traffic/message/lifetime caps, bounded parsing and sequential dispatch |
| Cleanup/cancellation | Cancelled read/write/handler aborts; idle expiry timer; cancel sessions before waiting for listener cleanup |
| Logging/errors | Fixed event codes only, no exception/payload interpolation or cryptographic material in runtime diagnostics |
| Dependencies/artifacts | Exact locks; SHA-pinned CI actions; advisory/static checks; vulnerable research excluded from wheel and sdist |
| Compatibility | Deliberate v2 break documented; no insecure fallback for former callers |

## Additional defects found and fixed

1. Concurrent start calls could create multiple listeners and lose ownership of one.
   Startup now reserves state before awaiting. Close during startup closes the listener.
2. Server shutdown could wait for accepted sockets before cancelling their tasks.
   Cancellation/abort now precedes wait_closed, with a prompt-idle-shutdown regression.
3. Handler-triggered server close could cancel or wait on its own task/transport.
   Current handler is excluded from self-cancellation and finishes its own session;
   later external close can await full listener cleanup.
4. Termination could remain ESTABLISHED while awaiting write drainage.
   CLOSING is set and identity cleared before awaits, blocking new application operations.
5. Idle client sessions could outlive the usage deadline until another I/O call.
   A dedicated expiry callback now aborts them independently of application activity.
6. Negotiated-group lookup before TLS completion can be unsafe on some provider builds.
   Finished evidence is checked before querying negotiated group information.
7. DNS policy validation accepted malformed label syntax. Configuration now validates
   canonical ASCII DNS labels and length before provider use.

Each change has targeted regression coverage or is exercised by existing complete
connection tests. Checks were rerun after the fixes and provider patch upgrade.
No newly discovered critical/high-severity finding remains intentionally open in the
remediated shipped path. Remaining limitations are in [the audit register](../SECURITY_AUDIT.md)
and [threat model](../THREAT_MODEL.md); tests are not formal verification.
