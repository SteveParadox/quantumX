"""Installed-wheel reference services, independent OS processes, actual PQ TLS."""

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from examples.receipt_service import parse_job, percentile
from quantumx.core import ProtocolError

from .conftest import PASSWORD, run


@pytest.mark.parametrize(
    "data",
    [
        b"{}",
        ('{"v":1,"id":"' + "a" * 32 + '","text":"a"}').encode("utf-16"),
        b"[]",
        b"{",
        b"x" * 4097,
        b'{"v":1,"v":1,"id":"' + b"a" * 32 + b'","text":"a"}',
        b'{"v":true,"id":"' + b"a" * 32 + b'","text":"a"}',
        b'{"v":1,"id":"' + b"a" * 32 + b'","text":"\\ud800"}',
        b"[" * 1100 + b"]" * 1100,
    ],
)
def test_reference_schema_rejects_malformed_and_ambiguous_messages(data):
    with pytest.raises(ProtocolError):
        parse_job(data)


def test_reference_percentiles_use_documented_nearest_rank():
    assert percentile([4, 1, 2, 3], 0.5) == 2
    assert percentile([4, 1, 2, 3], 0.99) == 4


def test_installed_reference_rotation_revocation_reconnect_benchmark_and_shutdown(tmp_path):
    root = Path(__file__).resolve().parents[1]
    wheels = tmp_path / "wheels"
    subprocess.run(
        ["uv", "build", "--wheel", "--out-dir", str(wheels)],
        check=True,
        capture_output=True,
        timeout=120,
    )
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
    shutil.copytree(
        root / "examples", tmp_path / "examples", ignore=shutil.ignore_patterns("__pycache__")
    )
    shutil.copy(root / "demo.py", tmp_path / "demo.py")
    environment = {**os.environ, "PYTHONPATH": str(installed), "PYTHONNOUSERSITE": "1"}
    lab = tmp_path / "lab"

    async def start(command, *options, secret=True):
        descriptor = None
        if secret:
            descriptor, write = os.pipe()
            os.write(write, PASSWORD)
            os.close(write)
        try:
            return await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "examples.receipt_service",
                command,
                *map(str, options),
                *(["--password-fd", str(descriptor)] if secret else []),
                cwd=tmp_path,
                env=environment,
                pass_fds=(descriptor,) if secret else (),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        finally:
            if descriptor is not None:
                os.close(descriptor)

    async def command(name, *options, success=True, secret=True):
        process = await start(name, *options, secret=secret)
        try:
            out, error = await asyncio.wait_for(process.communicate(), 15)
            if success:
                assert process.returncode == 0, error.decode()
            else:
                assert process.returncode != 0
            assert PASSWORD not in out + error
            return [json.loads(line) for line in out.splitlines()]
        finally:
            if process.returncode is None:
                process.kill()
                await process.communicate()

    async def scenario():
        await command("init", "--directory", lab)
        await command("init", "--directory", lab, success=False)  # Never reset existing history.
        old = lab / "client" / "config.json"
        rotated = lab / "rotated" / "config.json"
        server_config = lab / "server" / "config.json"
        old_pin = json.loads(old.read_text())["own_pin"]
        new_pin = json.loads(rotated.read_text())["own_pin"]
        server = holder = None
        try:
            server = await start("server", "--config", server_config, "--port", 0)
            ready = json.loads(await asyncio.wait_for(server.stdout.readline(), 5))
            assert ready["event"] == "listening"
            port = ready["port"]
            common = ("--config", old, "--port", port)
            receipt = await command("request", *common)
            assert receipt[0]["accepted_identity"] == old_pin
            rotation = await command("rotate", *common, "--replacement", rotated)
            assert [r["accepted_identity"] for r in rotation] == [old_pin, new_pin, old_pin]
            benchmark = (
                await command(
                    "benchmark",
                    *common,
                    "--connections",
                    4,
                    "--concurrency",
                    2,
                    "--messages",
                    3,
                    "--payload-bytes",
                    64,
                )
            )[0]
            assert benchmark["messages"] == 12 and benchmark["round_trips_per_second"] > 0
            assert benchmark["security"]["group"] == "X25519MLKEM768"
            assert benchmark["security"]["authentication"] == "pq-mldsa65"
            assert set(benchmark["round_trip_ms"]) == {"0.5", "0.95", "0.99"}
            holder = await start("hold", *common)
            holding = json.loads(await asyncio.wait_for(holder.stdout.readline(), 5))
            assert holding["event"] == "holding"
            assert holding["authenticated_receipt"]["accepted_identity"] == old_pin
            await command("revoke", "--config", server_config, "--pin", old_pin, secret=False)
            await asyncio.wait_for(holder.communicate(), 5)
            assert holder.returncode != 0
            await command("request", *common, success=False)
            await command("request", "--config", rotated, "--port", port)
            server.terminate()
            out, error = await asyncio.wait_for(server.communicate(), 5)
            stopped = json.loads(out)
            assert server.returncode == 0, error.decode()
            assert stopped["event"] == "stopped" and stopped["shutdown"]["pending_handlers"] == 0
            assert stopped["health"]["owned_transports"] == 0
            # Restart preserves history; reconnect succeeds only for the unrevoked key.
            server = await start("server", "--config", server_config, "--port", port)
            await asyncio.wait_for(server.stdout.readline(), 5)
            await command("request", "--config", rotated, "--port", port)
            await command("request", *common, success=False)
        finally:
            for process in (holder, server):
                if process is not None:
                    if process.returncode is None:
                        process.terminate()
                    await asyncio.wait_for(process.communicate(), 5)

    run(scenario())


def test_reference_parser_property_bounds():
    from hypothesis import given, settings
    from hypothesis import strategies as st

    @given(st.binary(max_size=4200))
    @settings(max_examples=300, deadline=None)
    def check(data):
        try:
            value = parse_job(data)
        except ProtocolError:
            return
        assert value["v"] == 1 and type(value["v"]) is int
        assert len(value["id"]) == 32 and len(value["text"].encode()) <= 2048

    check()


def test_reference_local_config_rejects_symlink_fifo_size_and_permissions(tmp_path):
    from examples.receipt_service import configuration
    from quantumx.core import ConfigurationError

    path = tmp_path / "config.json"
    path.write_text(
        json.dumps({"peer_name": "server.example", "pins": ["b" * 64], "own_pin": "a" * 64})
    )
    path.chmod(0o600)
    assert configuration(path)["peer_name"] == "server.example"
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(OSError):
        configuration(link)
    path.chmod(0o644)
    with pytest.raises(ConfigurationError):
        configuration(path)
    path.chmod(0o600)
    path.write_bytes(b"x" * 4097)
    with pytest.raises(ConfigurationError):
        configuration(path)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from examples.receipt_service import configuration; "
            "from pathlib import Path; import sys; configuration(Path(sys.argv[1]))",
            str(fifo),
        ],
        cwd=root,
        capture_output=True,
        timeout=3,
    )
    assert result.returncode != 0 and b"private owned regular file" in result.stderr


def test_reference_rejects_boolean_receipt_version_on_authenticated_channel(pq_pki, pq_endpoints):
    import hashlib

    from examples.receipt_service import exchange
    from quantumx.core import Client, ClientConfig, ServerConfig, serve

    from .test_sdk import configurations

    async def scenario():
        ct, st = configurations(pq_pki, pq_endpoints)
        own_pin = next(iter(st.peer.pins))

        async def confused_peer(session):
            request = parse_job(await session.receive())
            await session.send(
                json.dumps(
                    {
                        "v": True,
                        "id": request["id"],
                        "sha256": hashlib.sha256(b"a").hexdigest(),
                        "bytes": 1,
                        "accepted_identity": own_pin,
                    }
                ).encode()
            )
            try:
                await session.receive()
            finally:
                session.abort()

        async with serve(ServerConfig(st), confused_peer) as listener:
            client = Client(ClientConfig("127.0.0.1", listener.port, ct))
            with pytest.raises(ProtocolError, match="Unexpected authenticated receipt"):
                async with client.session() as session:
                    await exchange(session, "a", own_pin)

    run(scenario())
