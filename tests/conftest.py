import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from OpenSSL import SSL

from quantumx import (
    FileCheckpoint,
    PEMKeyStore,
    PersistentRevocations,
    PinnedPeer,
    Role,
    TLSProvider,
    spki_pin,
)
from quantumx.policy import CryptoPolicy

PASSWORD = b"test-only-secret-passphrase"


@dataclass
class Material:
    cert: x509.Certificate
    keys: PEMKeyStore


class PKI:
    def __init__(self, path, root_key=None):
        self.path = path
        (path / "security-state").mkdir(mode=0o700)
        (path / "security-checkpoints").mkdir(mode=0o700)
        self.revocations = PersistentRevocations.create(
            path / "security-state" / "peer.db",
            FileCheckpoint(path / "security-checkpoints" / "peer.checkpoint"),
        )
        self.root_key = root_key if root_key is not None else ed25519.Ed25519PrivateKey.generate()
        now = datetime.now(UTC)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "quantumX test root")])
        self.root = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), True)
            .add_extension(
                x509.KeyUsage(False, False, False, False, False, True, True, False, False), True
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.root_key.public_key()), False
            )
            .sign(self.root_key, None)
        )
        self.ca = path / "ca.pem"
        self.ca.write_bytes(self.root.public_bytes(serialization.Encoding.PEM))
        self.count = 0

    def issue(self, name, *, expired=False, wrong_usage=False, bad_signature=False, key=None):
        self.count += 1
        key = key if key is not None else ed25519.Ed25519PrivateKey.generate()
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(self.root.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=-1 if expired else 2))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.root_key.public_key()),
                False,
            )
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, False, False, False, False), True
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.CODE_SIGNING]
                    if wrong_usage
                    else [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                False,
            )
            .sign(ed25519.Ed25519PrivateKey.generate() if bad_signature else self.root_key, None)
        )
        certfile = self.path / f"cert-{self.count}.pem"
        keyfile = self.path / f"key-{self.count}.pem"
        certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        keyfile.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(PASSWORD),
            )
        )
        keyfile.chmod(0o600)
        return Material(cert, PEMKeyStore(certfile, keyfile, PASSWORD))

    def provider(self, role, own, peer, **kwargs):
        kwargs.setdefault("policy", CryptoPolicy.classical_compatibility())
        kwargs.setdefault("revocations", self.revocations)
        return TLSProvider(
            role=role,
            keys=own.keys,
            trust_roots=self.ca,
            peer=PinnedPeer(
                peer.cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value.get_values_for_type(x509.DNSName)[0],
                frozenset([spki_pin(peer.cert)]),
            ),
            **kwargs,
        )


@pytest.fixture
def pki(tmp_path):
    return PKI(tmp_path)


@pytest.fixture
def endpoints(pki):
    client, server = pki.issue("client.test"), pki.issue("server.test")
    return (pki.provider(Role.CLIENT, client, server), pki.provider(Role.SERVER, server, client))


def drain_bio(connection):
    result = bytearray()
    while True:
        try:
            result.extend(connection.bio_read(16384))
        except SSL.WantReadError:
            return bytes(result)


def handshake(client_provider, server_provider, *, mutate=None, check_policy=True):
    """Independent real OpenSSL endpoints connected by captured TLS records; no crypto mocks."""
    client, server = client_provider.new_connection(), server_provider.new_connection()
    done = [False, False]
    wire = []
    for _ in range(30):
        for i, (source, dest) in enumerate(((client, server), (server, client))):
            if not done[i]:
                try:
                    source.do_handshake()
                    done[i] = True
                except SSL.WantReadError:
                    pass
            data = drain_bio(source)
            if data:
                wire.append(data)
                dest.bio_write(mutate(i, data) if mutate else data)
        if all(done):
            if check_policy:
                client_provider.verify(client)
                server_provider.verify(server)
            return client, server, b"".join(wire)
    raise AssertionError("TLS handshake failed to make progress")


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def pq_pki(tmp_path):
    return PKI(tmp_path, root_key=mldsa.MLDSA65PrivateKey.generate())


@pytest.fixture
def pq_endpoints(pq_pki):
    client = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
    server = pq_pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
    return (
        pq_pki.provider(Role.CLIENT, client, server, policy=CryptoPolicy()),
        pq_pki.provider(Role.SERVER, server, client, policy=CryptoPolicy()),
    )
