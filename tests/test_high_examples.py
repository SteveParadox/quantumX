import asyncio
import base64
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa

from quantumx import SignatureContext, spki_pin

from .conftest import PASSWORD, run


def test_mldsa65_independent_go_signature_interoperability_both_directions(tmp_path):
    go = os.environ.get("QUANTUMX_GO") or shutil.which("go")
    assert go
    binary = tmp_path / "signature-peer"
    subprocess.run(
        [go, "build", "-o", str(binary), "tests/signature_peer.go"], check=True, timeout=120
    )
    key = mldsa.MLDSA65PrivateKey.generate()
    context = SignatureContext("alice", "orders", "application-signing").encode()
    data = b"independent ML-DSA conformance"
    signature = key.sign(data, context)
    message = {
        "Public": base64.b64encode(key.public_key().public_bytes_raw()).decode(),
        "Message": base64.b64encode(data).decode(),
        "Context": context.decode(),
        "Signature": base64.b64encode(signature).decode(),
    }
    result = subprocess.run(
        [str(binary)],
        input=json.dumps(message).encode(),
        capture_output=True,
        check=True,
        timeout=10,
    )
    response = json.loads(result.stdout)
    peer_public = mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(response["Public"]))
    peer_public.verify(base64.b64decode(response["Signature"]), data, context)
    message["Signature"] = base64.b64encode(bytes(3309)).decode()
    rejected = subprocess.run(
        [str(binary)], input=json.dumps(message).encode(), capture_output=True, timeout=10
    )
    assert rejected.returncode != 0 and not rejected.stdout


def test_installed_wheel_secure_cli_client_and_server(pq_pki, tmp_path):
    root = Path(__file__).resolve().parents[1]
    wheels = tmp_path / "wheels"
    subprocess.run(
        ["uv", "build", "--out-dir", str(wheels)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    with zipfile.ZipFile(next(wheels.glob("*.whl"))) as artifact:
        names = artifact.namelist()
        metadata_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
        prefix = metadata_name.rsplit("/", 1)[0]
        metadata = BytesParser().parsebytes(artifact.read(metadata_name))
        assert metadata["License-Expression"] == "Apache-2.0"
        assert set(metadata.get_all("License-File", [])) == {"LICENSE", "NOTICE"}
        for name in ("LICENSE", "NOTICE"):
            assert artifact.read(f"{prefix}/licenses/{name}") == (root / name).read_bytes()
        assert "quantumx/py.typed" in names
        assert "quantumx/core.py" in names and "quantumx/infrastructure.py" in names
        assert not any(n.startswith(("tests/", "research/")) for n in names)
    with tarfile.open(next(wheels.glob("*.tar.gz"))) as artifact:
        for name in ("LICENSE", "NOTICE"):
            member = next(n for n in artifact.getnames() if n.endswith(f"/{name}"))
            assert artifact.extractfile(member).read() == (root / name).read_bytes()
        metadata_name = next(
            n for n in artifact.getnames() if n.count("/") == 1 and n.endswith("/PKG-INFO")
        )
        metadata = BytesParser().parsebytes(artifact.extractfile(metadata_name).read())
        assert metadata["License-Expression"] == "Apache-2.0"
        assert set(metadata.get_all("License-File", [])) == {"LICENSE", "NOTICE"}
    installed = tmp_path / "installed"
    subprocess.run(
        [
            "uv",
            "pip",
            "install",
            "--no-deps",
            "--offline",
            "--target",
            str(installed),
            str(next(wheels.glob("*.whl"))),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    example = tmp_path / "demo.py"
    shutil.copy(root / "demo.py", example)
    client = pq_pki.issue("client.test", key=mldsa.MLDSA65PrivateKey.generate())
    server = pq_pki.issue("server.test", key=mldsa.MLDSA65PrivateKey.generate())
    environment = {**os.environ, "PYTHONPATH": str(installed), "PYTHONNOUSERSITE": "1"}

    def arguments(role, own, peer, fd, port):
        return [
            sys.executable,
            str(example),
            role,
            "--cert",
            str(own.keys.certificate_chain),
            "--key",
            str(own.keys.private_key),
            "--ca",
            str(pq_pki.ca),
            "--revocation-state",
            str(pq_pki.path / "security-state" / "peer.db"),
            "--checkpoint",
            str(pq_pki.path / "security-checkpoints" / "peer.checkpoint"),
            "--peer-name",
            "client.test" if role == "server" else "server.test",
            "--peer-spki",
            spki_pin(peer.cert),
            "--password-fd",
            str(fd),
            "--port",
            str(port),
        ]

    def secret_pipe():
        read, write = os.pipe()
        os.write(write, PASSWORD)
        os.close(write)
        return read

    async def scenario():
        fd = secret_pipe()
        process = await asyncio.create_subprocess_exec(
            *arguments("server", server, client, fd, 0),
            cwd=tmp_path,
            env=environment,
            pass_fds=(fd,),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        os.close(fd)
        try:
            line = await asyncio.wait_for(process.stdout.readline(), 5)
            assert b"Listening on configured interface" in line
            port = int(line.decode().rsplit(" ", 1)[1].strip(".\n"))
            fd = secret_pipe()
            peer = await asyncio.create_subprocess_exec(
                *arguments("client", client, server, fd, port),
                cwd=tmp_path,
                env=environment,
                pass_fds=(fd,),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            os.close(fd)
            out, err = await asyncio.wait_for(peer.communicate(), 10)
            assert peer.returncode == 0, err.decode()
            assert b"Authenticated encrypted echo succeeded." in out
        finally:
            if process.returncode is None:
                process.terminate()
            await asyncio.wait_for(process.communicate(), 5)

    run(scenario())
