import asyncio

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from quantumx import (
    MLDSA65,
    AuthenticationMode,
    CryptoPolicy,
    EncryptedKeyVault,
    KeyPurpose,
    KeyState,
    PinnedPeer,
    Revocations,
    Role,
    Server,
    SignatureContext,
    State,
    TLSProvider,
    connect,
    signature_provider,
)
from quantumx.errors import AuthenticationError, ConfigurationError, ResourceLimitError, StateError

from .conftest import PASSWORD, handshake, run
from .test_engine import echo_handler


def test_qx005_real_mutual_mldsa_tls_network_and_qx018_binding(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        queue = asyncio.Queue()

        async def handler(session):
            await queue.put(session.channel_binding())
            await echo_handler(session)

        server = await Server(sp, handler).start()
        try:
            first = await connect("127.0.0.1", server.port, cp)
            assert first.security.authentication == "pq-mldsa65"
            assert first.channel_binding() == await queue.get()
            previous = first.channel_binding()
            await first.send(b"post-quantum authenticated")
            assert await first.receive() == b"post-quantum authenticated"
            await asyncio.gather(first.close(), first.close(), first.close())
            assert first.state is State.CLOSED
            with pytest.raises(StateError):
                first.channel_binding()
            second = await connect("127.0.0.1", server.port, cp)
            assert second.channel_binding() == await queue.get()
            assert second.channel_binding() != previous
            await second.close()
        finally:
            await server.close()

    run(scenario())


def test_qx005_classical_identity_cannot_satisfy_default_pq_policy(pki):
    client = pki.issue("client.test")
    with pytest.raises(ConfigurationError):
        TLSProvider(
            revocations=pki.revocations,
            role=Role.CLIENT,
            keys=client.keys,
            trust_roots=pki.ca,
            peer=PinnedPeer("server.test", frozenset(["0" * 64])),
        )


def test_qx005_classical_ca_chain_is_not_called_full_pq_authentication(pki):
    client = pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
    server = pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
    with pytest.raises(AuthenticationError):
        handshake(
            pki.provider(Role.CLIENT, client, server, policy=CryptoPolicy()),
            pki.provider(Role.SERVER, server, client, policy=CryptoPolicy()),
        )


@pytest.mark.parametrize(
    "algorithm", ["Kyber768", "SLH-DSA-SHA2-128s", "ML-DSA-44", "Ed25519", "mldsa65"]
)
def test_qx005_unavailable_or_ambiguous_signature_provider_rejected(algorithm):
    with pytest.raises(ConfigurationError):
        signature_provider(algorithm)


def test_qx023_required_hybrid_authentication_cannot_fallback():
    with pytest.raises(ConfigurationError):
        CryptoPolicy(authentication=AuthenticationMode.HYBRID)
    with pytest.raises(ConfigurationError):
        CryptoPolicy(authentication="classical-compatibility")
    with pytest.raises(ConfigurationError):
        CryptoPolicy(version=True)


def test_qx005_signature_context_audience_identity_purpose_and_algorithm(tmp_path):
    vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD)
    handle = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION)
    vault.activate(handle.key_id)
    context = SignatureContext("alice", "orders", "application-signing")
    signature = handle.sign(b"message", context)
    pub = serialization.load_der_public_key(bytes.fromhex(handle.metadata.public_spki))
    verifier = MLDSA65()
    args = (pub.public_bytes_raw(), verifier.public_pin(pub), signature, b"message")
    assert verifier.verify(*args, context, algorithm="ML-DSA-65") is None
    for bad in (
        SignatureContext("mallory", "orders", "application-signing"),
        SignatureContext("alice", "other", "application-signing"),
        SignatureContext("alice", "orders", "release-signing"),
    ):
        with pytest.raises(AuthenticationError):
            verifier.verify(*args, bad, algorithm="ML-DSA-65")
    with pytest.raises(AuthenticationError):
        verifier.verify(*args, context, algorithm="Ed25519")
    with pytest.raises(AuthenticationError):
        verifier.verify(
            pub.public_bytes_raw(), "0" * 64, signature, b"message", context, algorithm="ML-DSA-65"
        )
    for invalid in (signature[:-1], signature + b"x", bytes(3309)):
        with pytest.raises(AuthenticationError):
            verifier.verify(
                pub.public_bytes_raw(),
                verifier.public_pin(pub),
                invalid,
                b"message",
                context,
                algorithm="ML-DSA-65",
            )


def test_qx006_key_rotation_revocation_destroy_and_encrypted_persistence(tmp_path):
    clock = [100]
    vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD, clock=lambda: clock[0])
    first = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION, lifetime=100)
    second = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION, lifetime=100)
    context = SignatureContext("alice", "orders", "application-signing")
    with pytest.raises(AuthenticationError):
        first.sign(b"before activation", context)
    vault.activate(first.key_id)
    first.sign(b"active", context)
    key_file = tmp_path / "vault" / (first.key_id + ".pem")
    assert key_file.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert key_file.stat().st_mode & 0o777 == 0o600
    with pytest.raises(AuthenticationError):
        vault.export_private(first.key_id)
    with pytest.raises(AuthenticationError):
        vault.backup_encrypted(first.key_id, tmp_path / "backup")
    vault.rotate(first.key_id, second.key_id)
    assert first.metadata.state == KeyState.RETIRED
    with pytest.raises(AuthenticationError):
        first.sign(b"retired", context)
    second.sign(b"rotated", context)
    vault.revoke(second.key_id)
    with pytest.raises(AuthenticationError):
        second.sign(b"revoked", context)
    vault.destroy(second.key_id)
    vault.destroy(second.key_id)
    assert second.metadata.state == KeyState.DESTROYED
    assert not (tmp_path / "vault" / (second.key_id + ".pem")).exists()
    with pytest.raises(AuthenticationError):
        vault.activate(second.key_id)


def test_qx006_corrupted_key_cannot_activate_and_expiry_is_enforced(tmp_path):
    clock = [100]
    vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD, clock=lambda: clock[0])
    bad = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION)
    (tmp_path / "vault" / (bad.key_id + ".pem")).write_bytes(b"corrupt")
    with pytest.raises(ConfigurationError):
        vault.activate(bad.key_id)
    good = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION, lifetime=2)
    vault.activate(good.key_id)
    clock[0] = 102
    with pytest.raises(AuthenticationError):
        vault.check_active(good.key_id)


def test_qx006_transport_signing_key_purpose_separation(tmp_path):
    vault = EncryptedKeyVault(tmp_path / "vault", lambda _: PASSWORD)
    identity = vault.generate("ML-DSA-65", KeyPurpose.TRANSPORT)
    signing = vault.generate("ML-DSA-65", KeyPurpose.APPLICATION)
    vault.activate(identity.key_id)
    with pytest.raises(AuthenticationError):
        identity.sign(b"misuse", SignatureContext("alice", "bob", "application-signing"))
    with pytest.raises(AuthenticationError):
        signing.tls_credentials(tmp_path / "unused-cert")


def test_qx006_live_identity_revocation_terminates_network_session(pq_endpoints):
    async def scenario():
        cp, sp = pq_endpoints
        server = await Server(sp, echo_handler).start()
        try:
            session = await connect("127.0.0.1", server.port, cp)
            cp.revocations.revoke(session.peer.spki_sha256)
            await asyncio.sleep(0)
            assert session.state is State.FAILED and session.peer is None
            with pytest.raises(StateError):
                await session.send(b"after revoke")
        finally:
            await server.close()

    run(scenario())


def test_qx006_revocation_capacity_never_forgets_invalidated_keys():
    revoked = Revocations(capacity=1)
    revoked.revoke("1" * 64)
    with pytest.raises(ResourceLimitError):
        revoked.revoke("2" * 64)
    with pytest.raises(AuthenticationError):
        revoked.check("1" * 64)


def test_secret_resolver_errors_are_sanitized(tmp_path):
    def broken(_key_id):
        raise ValueError("sensitive-secret-manager-internal-value")

    vault = EncryptedKeyVault(tmp_path / "vault", broken)
    with pytest.raises(ConfigurationError) as caught:
        vault.generate("ML-DSA-65", KeyPurpose.APPLICATION)
    assert "sensitive" not in str(caught.value)
    assert caught.value.__suppress_context__
