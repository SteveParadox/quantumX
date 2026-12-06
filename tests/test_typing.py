"""Public typing claims must be enforced by actual checker behavior."""

import subprocess
import sys
from pathlib import Path


def test_entire_runtime_and_strict_sdk_consumer_typecheck():
    root = Path(__file__).resolve().parents[1]
    runtime = subprocess.run(
        [sys.executable, "-m", "mypy"], cwd=root, capture_output=True, text=True, timeout=60
    )
    assert runtime.returncode == 0, runtime.stdout + runtime.stderr
    assert not runtime.stderr, runtime.stderr
    positive = subprocess.run(
        [sys.executable, "-m", "mypy", "tests/typing/sdk_usage.py"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert positive.returncode == 0, positive.stdout + positive.stderr
    assert not positive.stderr, positive.stderr
    negative = subprocess.run(
        [sys.executable, "-m", "mypy", "tests/typing/sdk_invalid.py"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert negative.returncode == 1, negative.stdout + negative.stderr
    assert not negative.stderr, negative.stderr
    assert negative.stdout.count("[arg-type]") == 3, negative.stdout
    assert "Found 3 errors" in negative.stdout
