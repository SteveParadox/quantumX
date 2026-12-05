import asyncio
import os
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from quantumx import CryptoPolicy, Limits, Role, Server, connect, spki_pin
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
@pytest.mark.parametrize("authentication", ["classical", "pq"])
def test_qx002_independent_go_crypto_tls_interoperability(
    request, go_peer, go_role, authentication
):
    pki = request.getfixturevalue("pq_pki" if authentication == "pq" else "pki")

    async def scenario():
        def kwargs():
            return {"key": mldsa.MLDSA65PrivateKey.generate()} if authentication == "pq" else {}

        client, server = pki.issue("client.test", **kwargs()), pki.issue("server.test", **kwargs())
        policy = (
            CryptoPolicy() if authentication == "pq" else CryptoPolicy.classical_compatibility()
        )
        cp, sp = (
            pki.provider(Role.CLIENT, client, server, policy=policy),
            pki.provider(Role.SERVER, server, client, policy=policy),
        )
        bindings = asyncio.Queue()
        calls = []

        async def bound_echo(session):
            calls.append(True)
            assert authentication == "classical", "incompatible PQ chain must not dispatch"
            await bindings.put(session.channel_binding())
            await echo_handler(session)

        python_server = None
        process = None
        try:
            if go_role == "client":
                python_server = await Server(sp, bound_echo).start()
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
                if authentication == "pq":
                    # Go 1.27 deliberately omits ML-DSA from signature_algorithms_cert.
                    # The strict PQ policy MUST reject this incompatibility, never downgrade.
                    with pytest.raises((AuthenticationError, TransportError)):
                        await connect(host, int(port), cp)
                    await asyncio.wait_for(process.communicate(), 10)
                    assert process.returncode != 0
                    return
                session = await connect(host, int(port), cp)
                await bindings.put(session.channel_binding())
                await session.send(b"independent-Python-client")
                assert await session.receive() == b"independent-Python-client"
                await session.close()
            out, err = await asyncio.wait_for(process.communicate(), 10)
            if authentication == "pq":
                assert process.returncode != 0
                assert bindings.empty()
                assert not calls
                return
            assert process.returncode == 0, err.decode()
            assert b"PASS TLSv1.3 X25519MLKEM768" in out
            assert b"reciprocal-close-notify" in out
            assert b"BINDING " + (await bindings.get()).hex().encode() in out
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
