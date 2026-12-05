import asyncio
import os
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from quantumx import Limits, Role, Server, connect, spki_pin
from quantumx.errors import AuthenticationError, TransportError

from .conftest import PASSWORD, run
from .test_engine import echo_handler


@pytest.fixture(scope="session")
def go_peer(tmp_path_factory):
    # Mandatory: absence is a failed requirement, never a skipped security test.
    go = os.environ.get("QUANTUMX_GO") or shutil.which("go")
    assert go, "Install Go >=1.25 or set QUANTUMX_GO for mandatory independent interoperability"
    binary = tmp_path_factory.mktemp("interop") / "peer"
    subprocess.run(
        [go, "build", "-o", str(binary), "tests/interop_peer.go"],
        check=True,
        timeout=120,
        capture_output=True,
    )
    return binary


def arguments(mode, address, own, peer, ca, group="hybrid"):
    # This private-key conversion is restricted to the independent test harness.
    key = serialization.load_pem_private_key(own.keys.private_key.read_bytes(), PASSWORD)
    path = own.keys.private_key.with_suffix(".go-test-key")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    name = peer.cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName)[0]
    return [
        mode,
        address,
        str(own.keys.certificate_chain),
        str(path),
        str(ca),
        name,
        spki_pin(peer.cert),
        group,
    ]


@pytest.mark.parametrize("go_role", ["client", "server"])
def test_qx002_independent_go_crypto_tls_interoperability(pki, go_peer, go_role):
    async def scenario():
        client, server = pki.issue("client.test"), pki.issue("server.test")
        cp, sp = (
            pki.provider(Role.CLIENT, client, server),
            pki.provider(Role.SERVER, server, client),
        )
        python_server = None
        process = None
        try:
            if go_role == "client":
                python_server = await Server(sp, echo_handler).start()
                args = arguments(
                    "client", f"127.0.0.1:{python_server.port}", client, server, pki.ca
                )
            else:
                args = arguments("server", "127.0.0.1:0", server, client, pki.ca)
            process = await asyncio.create_subprocess_exec(
                str(go_peer), *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            if go_role == "server":
                address = (await asyncio.wait_for(process.stdout.readline(), 5)).decode().strip()
                host, port = address.rsplit(":", 1)
                session = await connect(host, int(port), cp)
                await session.send(b"independent-Python-client")
                assert await session.receive() == b"independent-Python-client"
                await session.close()
            out, err = await asyncio.wait_for(process.communicate(), 10)
            assert process.returncode == 0, err.decode()
            assert b"PASS TLSv1.3 X25519MLKEM768" in out
        finally:
            if process and process.returncode is None:
                process.kill()
                await process.wait()
            if python_server:
                await python_server.close()

    run(scenario())


def test_required_hybrid_rejects_independent_classical_server(pki, go_peer):
    async def scenario():
        client, server = pki.issue("client.test"), pki.issue("server.test")
        args = arguments("server", "127.0.0.1:0", server, client, pki.ca, "classical")
        process = await asyncio.create_subprocess_exec(
            str(go_peer), *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            address = (await asyncio.wait_for(process.stdout.readline(), 5)).decode().strip()
            host, port = address.rsplit(":", 1)
            with pytest.raises((AuthenticationError, TransportError)):
                await connect(
                    host,
                    int(port),
                    pki.provider(Role.CLIENT, client, server),
                    Limits(handshake_timeout=2),
                )
            await asyncio.wait_for(process.communicate(), 5)
            assert process.returncode != 0
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()

    run(scenario())
