"""Explicit, disposable Linux lab PKI provisioning. Never a production CA service."""

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from quantumx.core import spki_pin
from quantumx.infrastructure import FileCheckpoint, PersistentRevocations


def write_new(path: Path, data: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)


def provision(directory: Path, password: bytes) -> None:
    # Explicit initialization only. Refuse any existing directory, even if empty.
    directory.mkdir(mode=0o700)
    root_key = mldsa.MLDSA65PrivateKey.generate()
    now = datetime.now(UTC)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "quantumX disposable lab")])
    root = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), True
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), False)
        .sign(root_key, None)
    )
    material = {}
    for endpoint in ("server", "client", "rotated"):
        name = "server.example" if endpoint == "server" else "client.example"
        key = mldsa.MLDSA65PrivateKey.generate()
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(root_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, False, False, False, False), True
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                False,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), False
            )
            .sign(root_key, None)
        )
        material[endpoint] = (key, cert)
    # The CA private key is never persisted. All trust is provisioned out of band here.
    for endpoint, (key, cert) in material.items():
        own = directory / endpoint
        own.mkdir(mode=0o700)
        (own / "state").mkdir(mode=0o700)
        (own / "checkpoints").mkdir(mode=0o700)
        write_new(own / "chain.pem", cert.public_bytes(serialization.Encoding.PEM))
        write_new(own / "roots.pem", root.public_bytes(serialization.Encoding.PEM))
        write_new(
            own / "identity.key",
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password),
            ),
        )
        PersistentRevocations.create(
            own / "state" / "peers.db", FileCheckpoint(own / "checkpoints" / "peers.checkpoint")
        )
        peers = ("client", "rotated") if endpoint == "server" else ("server",)
        config = {
            "peer_name": "client.example" if endpoint == "server" else "server.example",
            "pins": [spki_pin(material[p][1]) for p in peers],
            "own_pin": spki_pin(cert),
        }
        write_new(own / "config.json", (json.dumps(config, sort_keys=True) + "\n").encode())
