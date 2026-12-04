# Repository and history investigation

The full repository comprises eight files on examined main. All 21 reachable commits,
21 unique blobs and their trees were recovered through authenticated GitHub access.
Every recovered Git blob/tree/commit hash was verified while constructing the local
checkout; the implementation branch is based on the real upstream main, not a synthetic
history. The original main files are archived byte-for-byte.

| Commit | Historical change | Evaluation |
|---|---|---|
| 28a6882 | Original X25519 + kybercffi Kyber1024, layered AES-GCM, key import/export | Real library operations, but no peer authentication; inner key export, long-term recipient keys and no standardized TLS lifecycle |
| 605897b / 528cd48 | Replay cache, metadata AAD, persistence, ephemeral sender changes | Useful intentions; replay check and commit not atomic, weak trust and homegrown protocol remain |
| f4b44fd / 8e14fe0 | Separate Ed25519 identity wrappers | Imports nonexistent main; verify returns None on success but wrapper tests it as a boolean |
| 2fce845 through 2d984c3 | Signed envelopes, metadata/signature changes, key storage iterations | Signature possession alone does not establish independently trusted identity; key imports can mismatch public/private values |
| ce98742 | Replaced kybercffi with liboqs Kyber768 | Genuine encapsulation/decapsulation calls, but legacy Kyber identifiers and custom hybrid composition are not a reviewed TLS provider |
| f1c3664 / d34c830 | Demo and alleged MITM/replay tests | Missing imports/global setup; expected sender key copied from incoming envelope; not meaningful trust establishment |
| 06219a7 | Last envelope implementation before overwrite | Creating a new OQS encapsulator does not rotate recipient private KEM keys; optional expected identity; replay counter updated before signature/AEAD verification; wiping copies cannot erase original immutable secrets |
| 28eb13e | Replaced 452-line envelope code with 471-line protocol extension | Entire key manager, real hybrid operations, encryption/decryption and persistence removed; unresolved assumptions left behind |
| 3b74eba | Added wire framing, transcript binding, alerts | HKDF input is a public constant; late records contain plaintext+HMAC; only client initiation implemented; abstract mock send always raises |
| d58f12a | Added expansive security documentation | Claims exceed implementation; no basis for stated proofs, production suitability, quantum authentication or complete protocol |
| a774ea8 | Further wire/demo/test edits on current main | Continues insecure transcript key schedule, plaintext late frames and missing server/dispatch. Printed diagnostics include derived key material |

## Reproduced baseline

Before replacing active code:

- Two transcript objects with identical public input reproduced the same confidential
  application key without any shared secret.
- The application plaintext marker appeared directly in the late-message wire bytes.
- MockTransport.send raised NotImplementedError from its abstract base.
- HandshakeSession had no receive/process method capable of completing the server path.
- demo.py referenced undefined APIs and copied expected identity from its envelope;
  identity.py imported nonexistent main and mishandled signature verification success.

The archived-defect regression executes only the old handshake module in a test namespace,
reproducing key reconstruction, plaintext leakage and the broken mock. Historical OQS
code is inspected as source; no historical cryptographic correctness or operational
compatibility is claimed.

## Dependency/execution map

The old main imported cryptography but no longer contained a KEM implementation.
Historical snapshots depended first on kybercffi, later liboqs Python bindings.
There was no reproducible dependency manifest, packaging configuration, actual
network adapter or integrated CI test suite.

The new execution graph is: independently configured keys/roots/pins -> TLSProvider ->
TCP byte stream / TLSStream -> verified readiness -> Session framing -> serialized
authorized handler. Failure at any gate aborts before subsequent gates become accessible.
Provider-internal TLS state is not reimplemented. Runtime cryptographic operations are
confined to maintained libraries; active application code only hashes public SPKI bytes
for authorization and handles bounded authenticated framing.

Useful behavior retained in reviewed form includes encrypted communication, ephemeral
hybrid establishment, signing-based peer authentication, key persistence, replay/order
checks, explicit lifecycle and failure handling. The v2 APIs/wire format are intentionally
incompatible; preserving their insecure semantics would violate the remediation scope.
