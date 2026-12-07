# Key custody and lifecycle

EncryptedKeyVault is the local POSIX custody adapter. The current ML-DSA TLS bridge
requires Linux procfs. It is not a hardware enclave or a hostile-process sandbox.
Trusted administrative code and the OS can read its memory and storage.

Create a private owned 0700 directory. Supply secret_resolver(key_id) from a trusted
secret manager; each returned high-entropy passphrase must be 12..1024 bytes. The vault
uses maintained cryptography BestAvailableEncryption for encrypted PKCS#8/PBES protection;
there is no custom password KDF. No plaintext persistence or plaintext export operation
exists. Passwords/private objects remain subject to Python/OpenSSL memory limitations.

```python
from pathlib import Path
from quantumx import EncryptedKeyVault, KeyPurpose, SignatureContext

# resolve_secret is an independently configured secret-manager operation.
def prepare_signing_key(resolve_secret):
    vault = EncryptedKeyVault(Path("private-vault"), resolve_secret)
    handle = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION)
    vault.activate(handle.key_id)
    signature = handle.sign(b"order", SignatureContext("alice", "orders", "application-signing"))
    return handle.metadata, signature
```

Public metadata contains key ID, algorithm, purpose, state, creation/expiry and public
SPKI only. Opaque handles offer signing or transport credentials, never private bytes.
TRANSPORT keys cannot sign application/release messages. APPLICATION and RELEASE keys
cannot configure TLS; their signature purpose must exactly match the key purpose.
Classical Ed25519 generation/import is transport-compatibility-only.

Transport handles create a public CSR with independently supplied canonical DNS name.
An external issuer must validate organizational authority before issuing the required
KU/EKU/SAN certificate. `handle.tls_credentials(chain_path)` configures TLS after
activation and certificate/private-key matching. No automated CA is introduced.

## State and persistence

Keys begin INACTIVE after real material validation. activate() revalidates encrypted
private/public consistency and expiry. rotate(old,new) atomically retires the old key
and activates an inactive same-purpose/algorithm key; new provider/certificate/pin
provisioning and reconnect follow. Revoked, retired, destroyed and expired keys cannot
sign or establish new TLS. Revocation/rotation notify local live sessions; other
vault processes check persistent state in bounded workers even for idle sessions.
The default monotonic credential lease is1s (maximum5s), with fail-closed expiry.
The fast I/O guard performs no storage work. Cert/key expiry caps
connection lifetime. Local mutation and subscriptions are bounded/serialized.

Destroy commits revocation before unlinking encrypted data and retaining a tombstone.
It is idempotent, but does not promise physical erasure from SSDs, snapshots or backups.
At most 256 records including tombstones are retained; invalidations are never forgotten
to make room. Exhaustion needs an administrative migration preserving revocation policy.

Files are owned 0600 regular files, no symlink following, bounded reads. Writes use
same-directory temporary file + fsync + atomic replace + directory fsync. Metadata is
bounded to 1 MiB; keys to 64 KiB. Import reserves INACTIVE metadata before writing the
key, so crash leftovers stay registered/bounded. Missing/corrupt material cannot activate.
Thread/file lock acquisition has short deadlines. Stalled kernel/filesystem operations
and secret-manager calls need operational timeouts/isolation; Python cannot preempt them.

Encrypted import requires independently expected public SPKI, exact algorithm, permitted
purpose and a matching encrypted private key. Existing IDs/public keys, including
invalidated tombstones, cannot be reimported into the same vault.

## Backup, recovery and external adapters

`allow_encrypted_backup=True` explicitly enables encrypted-only backup of active,
validated keys to an administrator-selected path. Destination parents must be trusted
and private; files remain mode0600. Plaintext export always fails. Backup operators must
protect passphrases separately and preserve current tombstones/revocation/replay state.
An old backup cannot be treated as authoritative current policy. Cross-vault import is
an explicit administrative re-issuance action, not a revocation bypass guarantee.

Recovery is manual: restore encrypted data plus latest authoritative lifecycle metadata,
validate identity/pins/expiry and preserve newer invalidations. No automatic rollback,
escrow, passphrase recovery, external KMS/HSM/OS adapter or secure-memory guarantee is
implemented. External providers should implement KeyStore/SigningHandle contracts using
non-exportable handles and their native activation/revocation controls; review is required.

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
