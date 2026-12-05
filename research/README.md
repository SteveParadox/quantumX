# Archived research: known insecure, not an executable fallback

archive contains exact original main files at a774ea8598d04f64c846343c5fa7746bebdfcab8
and the last pre-overwrite OQS envelope implementation at 06219a76d037f52a92107c32a0edd6fdd8dfea72.
All filenames end in .txt. They are intentionally excluded from distribution artifacts.
The original files' Git blob hashes were checked during repository recovery.

These are research records with known critical flaws and unsupported claims, including
constant-input secret derivation, MAC-only plaintext records, self-supplied trust,
missing handshake/receive paths, incorrect signature-result handling and diagnostic
secret output. They must not be imported, renamed to executable modules, or used as
examples of safe communication.

The old OQS envelope did perform real library operations, but its Kyber identifiers,
custom composition, long-term recipient key assumptions, optional trust checks,
non-atomic replay behavior and ineffective wiping make it unsuitable as a production
replacement. Recreating an OQS encapsulator does not rotate the recipient's private
KEM key or establish forward secrecy.

The original MockTransport called an abstract method that always raised. It is
preserved as evidence, and no longer participates in active code; all security tests
use genuine TLS endpoints and real sockets where lifecycle/dispatch are evaluated.

Only one explicit test executes the original archived handshake text, to reproduce
the two demonstrated vulnerabilities and broken mock. It never runs the historical
demo that prints keys. No research imports occur in the installed quantumx package.
