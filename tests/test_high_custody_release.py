import asyncio
import fcntl
import json
import os
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from quantumx import MLDSA65, EncryptedKeyVault, KeyPurpose, Role, Server, State, connect
from quantumx.errors import AuthenticationError, ConfigurationError, ResourceLimitError
from quantumx.release import create_manifest, sign_manifest, verify_manifest

from .conftest import PASSWORD, Material, run
from .test_engine import echo_handler


@pytest.mark.parametrize("operation", ["revoke", "rotate"])
def test_managed_local_tls_key_invalidation_closes_active_connection(pq_pki, tmp_path, operation):
    async def scenario():
        client = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
        server = pq_pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
        vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD)
        public = client.cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        handle = vault.import_encrypted(
            client.keys.private_key.read_bytes(), "ML-DSA-65", KeyPurpose.TRANSPORT, public
        )
        vault.activate(handle.key_id)
        csr = x509.load_pem_x509_csr(handle.create_csr("client.test"))
        assert csr.is_signature_valid and csr.public_key() == client.cert.public_key()
        managed = Material(client.cert, handle.tls_credentials(client.keys.certificate_chain))
        from quantumx import CryptoPolicy

        cp = pq_pki.provider(Role.CLIENT, managed, server, policy=CryptoPolicy())
        sp = pq_pki.provider(Role.SERVER, server, client, policy=CryptoPolicy())
        listener = await Server(sp, echo_handler).start()
        try:
            session = await connect("127.0.0.1", listener.port, cp)
            await session.send(b"active handle")
            assert await session.receive() == b"active handle"
            if operation == "rotate":
                replacement = vault.generate("ML-DSA-65", KeyPurpose.TRANSPORT)
                vault.rotate(handle.key_id, replacement.key_id)
            else:
                vault.revoke(handle.key_id)
            await asyncio.sleep(0)
            assert session.state is State.FAILED and session.peer is None
            with pytest.raises(AuthenticationError):
                cp.new_connection()
        finally:
            await listener.close()

    run(scenario())


def test_vault_import_consistency_backup_restart_and_bounded_lock(tmp_path):
    directory = tmp_path / "vault"
    vault = EncryptedKeyVault(directory, lambda _: PASSWORD, allow_encrypted_backup=True)
    handle = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION)
    vault.activate(handle.key_id)
    backup = tmp_path / "backup"
    vault.backup_encrypted(handle.key_id, backup)
    assert backup.stat().st_mode & 0o777 == 0o600
    other = EncryptedKeyVault(tmp_path / "imported", lambda _: PASSWORD)
    with pytest.raises(ConfigurationError):
        other.import_encrypted(
            backup.read_bytes(), "ML-DSA-65", KeyPurpose.APPLICATION, bytes(1952)
        )
    imported = other.import_encrypted(
        backup.read_bytes(),
        "ML-DSA-65",
        KeyPurpose.APPLICATION,
        bytes.fromhex(handle.metadata.public_spki),
    )
    other.activate(imported.key_id)
    vault.revoke(handle.key_id)
    restarted = EncryptedKeyVault(directory, lambda _: PASSWORD)
    with pytest.raises(AuthenticationError):
        restarted.check_active(handle.key_id)
    with pytest.raises(ConfigurationError):
        restarted.activate("0" * 32)
    fd = os.open(directory / "vault.lock", os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        start = time.monotonic()
        with pytest.raises(ResourceLimitError):
            restarted.metadata(handle.key_id)
        assert time.monotonic() - start < 0.5
    finally:
        os.close(fd)
    path = directory / "metadata.json"
    data = json.loads(path.read_text())
    data["version"] = True
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigurationError):
        restarted.metadata(handle.key_id)


def test_release_signature_integrity_identity_and_purpose(tmp_path):
    vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD)
    handle = vault.generate("ML-DSA-65", KeyPurpose.RELEASE)
    vault.activate(handle.key_id)
    artifact = tmp_path / "quantumx.whl"
    artifact.write_bytes(b"reproducible example artifact")
    sbom = tmp_path / "sbom.json"
    sbom.write_bytes(b'{"bomFormat":"CycloneDX"}')
    manifest = create_manifest([artifact, sbom], "a" * 40)
    assert manifest == create_manifest([sbom, artifact], "a" * 40)
    signature = sign_manifest(handle, manifest)
    key = serialization.load_der_public_key(bytes.fromhex(handle.metadata.public_spki))
    public, pin = key.public_bytes_raw(), MLDSA65.public_pin(key)
    verify_manifest(tmp_path, manifest, signature, public, pin, handle.key_id)
    for bad_manifest, bad_sig, bad_pin, bad_id in [
        (manifest + b" ", signature, pin, handle.key_id),
        (manifest, signature[:-1], pin, handle.key_id),
        (manifest, signature, "0" * 64, handle.key_id),
        (manifest, signature, pin, "f" * 32),
    ]:
        with pytest.raises(AuthenticationError):
            verify_manifest(tmp_path, bad_manifest, bad_sig, public, bad_pin, bad_id)
    artifact.write_bytes(b"modified artifact")
    with pytest.raises(AuthenticationError):
        verify_manifest(tmp_path, manifest, signature, public, pin, handle.key_id)
    artifact.unlink()
    artifact.symlink_to(sbom)
    with pytest.raises(AuthenticationError):
        verify_manifest(tmp_path, manifest, signature, public, pin, handle.key_id)
    wrong = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION)
    vault.activate(wrong.key_id)
    with pytest.raises(AuthenticationError):
        sign_manifest(wrong, manifest)


@pytest.mark.parametrize("purpose", [KeyPurpose.APPLICATION, KeyPurpose.RELEASE])
def test_direct_vault_tls_credentials_reject_signing_keys(pq_pki, tmp_path, purpose):
    from OpenSSL import SSL

    from quantumx.keystore import VaultTLSCredentials

    client = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
    vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD)
    public = client.cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    handle = vault.import_encrypted(
        client.keys.private_key.read_bytes(), "ML-DSA-65", purpose, public
    )
    vault.activate(handle.key_id)
    assert vault.check_active(handle.key_id).purpose == purpose

    with pytest.raises(AuthenticationError, match="Signing keys cannot be used"):
        handle.tls_credentials(client.keys.certificate_chain)

    # A matching, active certificate and key must not bypass purpose authorization
    # when the public credential dataclass is constructed directly.
    credentials = VaultTLSCredentials(handle, client.keys.certificate_chain)
    with pytest.raises(AuthenticationError, match="Signing keys cannot be used"):
        credentials.configure(SSL.Context(SSL.TLS_CLIENT_METHOD))
    with pytest.raises(AuthenticationError, match="Signing keys cannot be used"):
        credentials.check_active()
    with pytest.raises(AuthenticationError, match="Signing keys cannot be used"):
        credentials.subscribe(lambda: None)
    with pytest.raises(AuthenticationError, match="Signing keys cannot be used"):
        _ = credentials.expires_at


def _managed_transport(pq_pki, tmp_path, *, clock=time.time, resolver=None, lifetime=86400):
    client = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
    vault = EncryptedKeyVault(
        tmp_path / "vault", resolver if resolver is not None else lambda _: PASSWORD, clock=clock
    )
    public = client.cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    handle = vault.import_encrypted(
        client.keys.private_key.read_bytes(),
        "ML-DSA-65",
        KeyPurpose.TRANSPORT,
        public,
        lifetime=lifetime,
    )
    vault.activate(handle.key_id)
    return vault, handle, client


def test_managed_tls_rejects_substituted_matching_certificate_and_key(pq_pki, tmp_path):
    from OpenSSL import SSL

    _, handle, _ = _managed_transport(pq_pki, tmp_path)
    substitute = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
    private_path = tmp_path / "vault" / (handle.key_id + ".pem")
    private_path.write_bytes(substitute.keys.private_key.read_bytes())

    # Both substituted files match each other, but not the vault's authorized SPKI.
    credentials = handle.tls_credentials(substitute.keys.certificate_chain)
    with pytest.raises(ConfigurationError, match="Private key does not match vault metadata"):
        credentials.configure(SSL.Context(SSL.TLS_CLIENT_METHOD))


def test_managed_tls_rejects_inconsistent_algorithm_metadata(pq_pki, tmp_path):
    vault, handle, _ = _managed_transport(pq_pki, tmp_path)
    path = tmp_path / "vault" / "metadata.json"
    document = json.loads(path.read_text())
    document["keys"][handle.key_id]["algorithm"] = "Ed25519"
    path.write_text(json.dumps(document))

    with pytest.raises(ConfigurationError, match="Inconsistent key metadata"):
        vault.check_active(handle.key_id)


def test_managed_tls_expiration_during_configuration(pq_pki, tmp_path):
    from OpenSSL import SSL

    now = [100]
    expire = [False]

    def resolver(_):
        if expire[0]:
            now[0] = 102
        return PASSWORD

    _, handle, client = _managed_transport(
        pq_pki, tmp_path, clock=lambda: now[0], resolver=resolver, lifetime=2
    )
    credentials = handle.tls_credentials(client.keys.certificate_chain)
    expire[0] = True

    with pytest.raises(AuthenticationError, match="inactive, expired or invalidated"):
        credentials.configure(SSL.Context(SSL.TLS_CLIENT_METHOD))


def test_managed_tls_rechecks_after_configuration_before_provider_publication(
    pq_pki, tmp_path, monkeypatch
):
    from quantumx import CryptoPolicy
    from quantumx.keystore import VaultTLSCredentials

    vault, handle, client = _managed_transport(pq_pki, tmp_path)
    server = pq_pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
    configure = VaultTLSCredentials.configure

    def configure_then_revoke(self, context):
        configure(self, context)
        vault.revoke(handle.key_id)

    monkeypatch.setattr(VaultTLSCredentials, "configure", configure_then_revoke)
    managed = Material(client.cert, handle.tls_credentials(client.keys.certificate_chain))
    with pytest.raises(AuthenticationError, match="inactive, expired or invalidated"):
        pq_pki.provider(Role.CLIENT, managed, server, policy=CryptoPolicy())


def test_managed_tls_loads_validated_snapshot_if_source_changes(pq_pki, tmp_path, monkeypatch):
    from OpenSSL import SSL

    _, handle, client = _managed_transport(pq_pki, tmp_path)
    substitute = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
    private_path = tmp_path / "vault" / (handle.key_id + ".pem")
    original_load = SSL.Context.use_certificate_chain_file

    def replace_after_validation(context, filename):
        original_load(context, filename)
        private_path.write_bytes(substitute.keys.private_key.read_bytes())

    monkeypatch.setattr(SSL.Context, "use_certificate_chain_file", replace_after_validation)
    context = SSL.Context(SSL.TLS_CLIENT_METHOD)
    # The validated snapshot protects provider loading, and the stricter file
    # adapter additionally rejects concurrent source mutation before publication.
    with pytest.raises(ConfigurationError, match="changed during loading"):
        handle.tls_credentials(client.keys.certificate_chain).configure(context)


def test_managed_tls_rejects_expiry_during_provider_key_loading(pq_pki, tmp_path, monkeypatch):
    from OpenSSL import SSL

    now = [100]
    _, handle, client = _managed_transport(pq_pki, tmp_path, clock=lambda: now[0], lifetime=2)
    original_load = SSL.Context.use_certificate_chain_file

    def expire_after_validation(context, filename):
        original_load(context, filename)
        now[0] = 102

    monkeypatch.setattr(SSL.Context, "use_certificate_chain_file", expire_after_validation)
    with pytest.raises(AuthenticationError, match="inactive, expired or invalidated"):
        handle.tls_credentials(client.keys.certificate_chain).configure(
            SSL.Context(SSL.TLS_CLIENT_METHOD)
        )
