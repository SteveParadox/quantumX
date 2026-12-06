"""Run pinned TLC positive models and require named counterexamples for mutations."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess  # nosec B404
import tempfile
from pathlib import Path

DIGEST = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("model-results"))
    args = parser.parse_args()
    java = shutil.which("java")
    if java is None:
        raise SystemExit("Java 21 is required")
    jar = args.jar.resolve()
    if hashlib.sha256(jar.read_bytes()).hexdigest() != DIGEST:
        raise SystemExit("TLC artifact checksum mismatch")
    args.output.mkdir(parents=True, exist_ok=True)
    cases = [
        ("Session", None, None),
        ("Workers", None, None),
        ("Session", "UnsafeAuth", "Authentication"),
        ("Session", "UnsafeReplay", "Replay"),
        ("Session", "UnsafeRevive", "TerminalSticky"),
        ("Workers", "UnsafeRelease", "Accounting"),
    ]
    reports = []
    for model, mutation, expected in cases:
        label = model + ("-" + mutation if mutation else "")
        config = (ROOT / "formal" / f"{model}.cfg").read_text()
        if mutation:
            config = config.replace(f"{mutation} = FALSE", f"{mutation} = TRUE")
        with tempfile.TemporaryDirectory(prefix="qx-tlc-", dir=ROOT) as directory:
            cfg = Path(directory) / "check.cfg"
            cfg.write_text(config)
            (Path(directory) / f"{model}.tla").write_text(
                (ROOT / "formal" / f"{model}.tla").read_text()
            )
            completed = subprocess.run(  # nosec B603
                [
                    java,
                    "-XX:+UseParallelGC",
                    "-Xmx512m",
                    "-cp",
                    str(jar),
                    "tlc2.TLC",
                    "-workers",
                    "1",
                    "-metadir",
                    str(Path(directory) / "states"),
                    "-config",
                    "check.cfg",
                    f"{model}.tla",
                ],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        log = completed.stdout + completed.stderr
        (args.output / f"{label}.log").write_text(log)
        success = (
            completed.returncode == 0
            and "Model checking completed. No error has been found." in log
            if expected is None
            else completed.returncode == 12 and f"Invariant {expected} is violated." in log
        )
        counts = re.findall(r"(\d+) states generated, (\d+) distinct states found", log)
        reports.append(
            {
                "case": label,
                "passed": success,
                "expected_counterexample": expected,
                "state_counts": counts[-1] if counts else None,
            }
        )
        (args.output / "results.json").write_text(json.dumps(reports, indent=2) + "\n")
        if not success:
            raise SystemExit(f"Model check failed: {label}; see retained log")
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    main()
