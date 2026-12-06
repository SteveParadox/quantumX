import logging
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from types import SimpleNamespace

import pytest
from OpenSSL import SSL

from quantumx.errors import ConfigurationError
from quantumx.files import credential_file
from quantumx.telemetry import Event, SecurityTelemetry


@pytest.mark.parametrize(
    "defect",
    [
        "symlink",
        "directory",
        "oversized",
        "trailing",
        "invalid",
        "permissions",
        "ownership",
        "changed",
        "metadata_size",
    ],
)
def test_r007_credential_boundaries_fail_closed(pki, monkeypatch, defect):
    import quantumx.files as files
    from quantumx.identity import serialization

    own = pki.issue("client.test")
    keypath = own.keys.private_key
    keys = own.keys
    if defect == "symlink":
        link = keypath.with_suffix(".link")
        link.symlink_to(keypath)
        keys = replace(keys, private_key=link)
    elif defect == "directory":
        keys = replace(keys, private_key=keypath.parent)
    elif defect == "oversized":
        keypath.write_bytes(bytes(65537))
    elif defect == "trailing":
        keypath.write_bytes(keypath.read_bytes() + b"not a key")
    elif defect == "invalid":
        keypath.write_bytes(b"invalid encrypted PKCS8")
    elif defect == "permissions":
        keypath.chmod(0o644)
    elif defect in ("ownership", "metadata_size"):
        actual = files.os.fstat
        if defect == "metadata_size":
            keypath.write_bytes(bytes(65537))

        def stat_override(fd):
            info = actual(fd)
            values = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
            values["st_uid" if defect == "ownership" else "st_size"] = (
                os.geteuid() + 1 if defect == "ownership" else 0
            )
            return SimpleNamespace(**values)

        monkeypatch.setattr(files.os, "fstat", stat_override)
    elif defect == "changed":
        load = serialization.load_pem_private_key

        def changed(raw, password):
            key = load(raw, password)
            keypath.write_bytes(raw + b"\n")
            return key

        monkeypatch.setattr(serialization, "load_pem_private_key", changed)
    with pytest.raises(ConfigurationError) as caught:
        keys.configure(SSL.Context(SSL.TLS_METHOD))
    assert "test-only-secret-passphrase" not in str(caught.value)


def test_r007_unsupported_platform_cannot_bypass_file_policy(pki, monkeypatch):
    import quantumx.files as files

    own = pki.issue("client.test")
    monkeypatch.setattr(files, "sys", SimpleNamespace(platform="win32"))
    with pytest.raises(ConfigurationError, match="requires Linux"):
        own.keys.configure(SSL.Context(SSL.TLS_METHOD))


@pytest.mark.parametrize("kind", ["fifo", "symlink", "oversized"])
def test_r007_public_trust_inputs_are_bounded_regular_files(tmp_path, kind):
    path = tmp_path / "public-input"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "symlink":
        path.symlink_to(tmp_path / "absent")
    else:
        path.write_bytes(bytes(1025))
    with pytest.raises(ConfigurationError):
        with credential_file(path, limit=1024):
            raise AssertionError("Invalid public input reached native parser")


def test_r006_fixed_cardinality_aggregation_concurrent_counts_and_logging_failure(caplog):
    now = [0]

    class BrokenLogger:
        def info(self, *args, **kwargs):
            raise RuntimeError("sensitive logger backend details")

    logger = logging.getLogger("quantumx.telemetry-test")
    telemetry = SecurityTelemetry(interval=1, clock=lambda: now[0], logger=logger)
    with caplog.at_level(logging.INFO, logger=logger.name):

        def record(_):
            for _ in range(2000):
                telemetry.record(Event.REJECTED)

        with ThreadPoolExecutor(max_workers=8) as workers:
            list(workers.map(record, range(8)))
        assert telemetry.counters["rejected"] == 16000
        assert not caplog.records
        now[0] = 2
        telemetry.flush()
        telemetry.flush()
        assert telemetry._idle.wait(1)
        records = [record for record in caplog.records if record.name == logger.name]
        assert len(records) == 1
        assert records[0].qx_counts["rejected"] == 16000
        assert len(telemetry.counters) == len(Event)
    broken = SecurityTelemetry(clock=lambda: now[0], logger=BrokenLogger())
    now[0] += 2
    broken.record(Event.REJECTED)
    assert broken._idle.wait(1)
    assert broken.counters["rejected"] == broken.counters["logging_failed"] == 1
    with pytest.raises(ConfigurationError):
        broken.record("attacker-controlled-label")
