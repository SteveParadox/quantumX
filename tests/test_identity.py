from dataclasses import replace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from OpenSSL import SSL

from quantumx import PinnedPeer, Role, TLSProvider, spki_pin
from quantumx.errors import AuthenticationError, ConfigurationError
from quantumx.policy import CryptoPolicy

from .conftest import PKI, handshake


def test_qx004_trusted_mutual_identity(endpoints):
    cp, sp = endpoints
    c, s, _ = handshake(cp, sp)
    assert cp.verify(c).name == "server.test"
    assert sp.verify(s).name == "client.test"


@pytest.mark.parametrize("defect", ["expired", "wrong_usage", "bad_signature"])
@pytest.mark.parametrize("bad_role", [Role.CLIENT, Role.SERVER])
def test_invalid_certificates_cannot_complete_authenticated_handshake(pki, defect, bad_role):
    client = pki.issue("client.test", **({defect: True} if bad_role is Role.CLIENT else {}))
    server = pki.issue("server.test", **({defect: True} if bad_role is Role.SERVER else {}))
    with pytest.raises((SSL.Error, AuthenticationError)):
        handshake(
            pki.provider(Role.CLIENT, client, server), pki.provider(Role.SERVER, server, client)
        )


def test_qx004_identity_key_substitution_rejected_even_with_valid_chain(pki):
    client = pki.issue("client.test")
    original, impostor = pki.issue("server.test"), pki.issue("server.test")
    with pytest.raises(AuthenticationError):
        handshake(
            pki.provider(Role.CLIENT, client, original), pki.provider(Role.SERVER, impostor, client)
        )


def test_qx004_self_asserted_name_does_not_override_expected_name(pki):
    client, server = pki.issue("client.test"), pki.issue("attacker.test")
    cp = TLSProvider(
        revocations=pki.revocations,
        policy=CryptoPolicy.classical_compatibility(),
        role=Role.CLIENT,
        keys=client.keys,
        trust_roots=pki.ca,
        peer=PinnedPeer("server.test", frozenset([spki_pin(server.cert)])),
    )
    with pytest.raises(AuthenticationError):
        handshake(cp, pki.provider(Role.SERVER, server, client))


def test_unknown_root_rejected(pki, tmp_path):
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other = PKI(other_dir)
    client, server = pki.issue("client.test"), other.issue("server.test")
    with pytest.raises(SSL.Error):
        handshake(
            pki.provider(Role.CLIENT, client, server), pki.provider(Role.SERVER, server, client)
        )


def test_revoked_pin_is_rejected(pki):
    client, server = pki.issue("client.test"), pki.issue("server.test")
    pin = spki_pin(server.cert)
    cp = TLSProvider(
        revocations=pki.revocations,
        policy=CryptoPolicy.classical_compatibility(),
        role=Role.CLIENT,
        keys=client.keys,
        trust_roots=pki.ca,
        peer=PinnedPeer("server.test", frozenset([pin]), frozenset([pin])),
    )
    with pytest.raises(AuthenticationError):
        handshake(cp, pki.provider(Role.SERVER, server, client))


def test_revoked_certificate_crl_rejected(pki):
    from datetime import UTC, datetime, timedelta

    client, server = pki.issue("client.test"), pki.issue("server.test")
    now = datetime.now(UTC)
    revoked = (
        x509.RevokedCertificateBuilder()
        .serial_number(server.cert.serial_number)
        .revocation_date(now - timedelta(hours=1))
        .build()
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(pki.root.subject)
        .last_update(now - timedelta(hours=1))
        .next_update(now + timedelta(days=1))
        .add_revoked_certificate(revoked)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.root_key.public_key()), False
        )
        .sign(pki.root_key, None)
    )
    path = pki.path / "revocations.pem"
    path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    cp = pki.provider(Role.CLIENT, client, server, crl_bundle=path)
    with pytest.raises(SSL.Error):
        handshake(cp, pki.provider(Role.SERVER, server, client))


@pytest.mark.parametrize("pin", ["", "not-a-pin", "A" * 64, "1" * 63])
def test_malformed_pins_rejected(pin):
    with pytest.raises(ConfigurationError):
        PinnedPeer("server.test", frozenset([pin]))


def test_no_unencrypted_or_mismatched_private_key(pki):
    client, server = pki.issue("client.test"), pki.issue("server.test")
    with pytest.raises(ConfigurationError):
        TLSProvider(
            revocations=pki.revocations,
            policy=CryptoPolicy.classical_compatibility(),
            role=Role.CLIENT,
            keys=replace(client.keys, private_key=server.keys.private_key),
            trust_roots=pki.ca,
            peer=PinnedPeer("server.test", frozenset([spki_pin(server.cert)])),
        )
    client.keys.private_key.chmod(0o644)
    with pytest.raises(ConfigurationError):
        pki.provider(Role.CLIENT, client, server)


def test_wrong_key_password_fails_closed(pki):
    client, server = pki.issue("client.test"), pki.issue("server.test")
    with pytest.raises(ConfigurationError):
        TLSProvider(
            revocations=pki.revocations,
            policy=CryptoPolicy.classical_compatibility(),
            role=Role.CLIENT,
            keys=replace(client.keys, password=b"wrong-password-long"),
            trust_roots=pki.ca,
            peer=PinnedPeer("server.test", frozenset([spki_pin(server.cert)])),
        )


def test_mutual_authentication_rejects_missing_client_certificate(endpoints, pki):
    cp, sp = endpoints
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_verify(SSL.VERIFY_PEER)
    ctx.load_verify_locations(str(pki.ca))
    ctx.set_alpn_protos([b"quantumx/3"])
    # A real TLS client that omits its certificate, not a mocked verification result.
    cp._context = ctx
    with pytest.raises(SSL.Error):
        handshake(cp, sp)


def test_tls12_cannot_downgrade_required_tls13(endpoints):
    cp, sp = endpoints
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_2_VERSION)
    cp._context = ctx
    with pytest.raises(SSL.Error):
        handshake(cp, sp)


@pytest.mark.parametrize(
    "name", ["a..b", "-invalid.test", "bad-.test", "Upper.test", "*.test", "a" * 64]
)
def test_invalid_dns_identity_configuration_is_rejected(name):
    with pytest.raises(ConfigurationError):
        PinnedPeer(name, frozenset(["0" * 64]))


@pytest.mark.parametrize("algorithm", ["ecdsa", "rsa"])
def test_supported_classical_certificate_algorithms_interoperate(pki, algorithm):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    def generate():
        if algorithm == "ecdsa":
            return ec.generate_private_key(ec.SECP256R1())
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)

    client = pki.issue("client.test", key=generate())
    server = pki.issue("server.test", key=generate())
    handshake(pki.provider(Role.CLIENT, client, server), pki.provider(Role.SERVER, server, client))


def test_weak_rsa_authentication_key_is_rejected(pki):
    from cryptography.hazmat.primitives.asymmetric import rsa

    client = pki.issue(
        "client.test", key=rsa.generate_private_key(public_exponent=65537, key_size=2048)
    )
    server = pki.issue("server.test")
    with pytest.raises((AuthenticationError, ConfigurationError)):
        handshake(
            pki.provider(Role.CLIENT, client, server), pki.provider(Role.SERVER, server, client)
        )


def test_unencrypted_private_key_file_is_rejected(pki):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    client, server = pki.issue("client.test"), pki.issue("server.test")
    client.keys.private_key.write_bytes(
        ed25519.Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(ConfigurationError):
        pki.provider(Role.CLIENT, client, server)
