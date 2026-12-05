"""Generate an unsigned integrity manifest after a clean, reproducible release build.

Signing is a separate authorized custody operation using quantumx.release.sign_manifest.
This tool never generates or substitutes a production release signing key.
"""

import json
import shutil

# Fixed git arguments, shell disabled, trusted build environment.
import subprocess  # nosec B404
from pathlib import Path

from OpenSSL import SSL

from quantumx.release import create_manifest


def main():
    git = shutil.which("git")
    if git is None:
        raise SystemExit("A trusted git installation is required")
    # Absolute executable, fixed literal arguments, no shell.
    changes = subprocess.check_output(  # nosec B603
        [git, "status", "--porcelain"], text=True, timeout=10
    )
    if changes:
        raise SystemExit("Release packaging requires a clean reviewed source checkout")
    # Absolute executable, fixed literal arguments, no shell.
    args = [git, "rev-parse", "HEAD"]
    commit = subprocess.check_output(args, text=True, timeout=10)  # nosec B603
    commit = commit.strip()
    root = Path("dist")
    sbom = root / "sbom.cdx.json"
    if not sbom.is_file():
        raise SystemExit("Generate the runtime CycloneDX SBOM before packaging")
    document = json.loads(sbom.read_text())
    if document.get("bomFormat") != "CycloneDX":
        raise SystemExit("Expected a CycloneDX SBOM")
    metadata = document.setdefault("metadata", {})
    provider_property = "quantumx:observed-openssl-provider"
    properties = [p for p in metadata.get("properties", []) if p.get("name") != provider_property]
    properties.append(
        {"name": provider_property, "value": SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode("ascii")}
    )
    metadata["properties"] = sorted(properties, key=lambda p: (p["name"], p["value"]))
    sbom.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
    paths = sorted(root.glob("*.whl")) + sorted(root.glob("*.tar.gz")) + [sbom]
    manifest = create_manifest(paths, commit)
    (root / "manifest.json").write_bytes(manifest)
    entries = json.loads(manifest)["artifacts"]
    (root / "SHA256SUMS").write_text("".join(f"{a['sha256']}  {a['name']}\n" for a in entries))
    print("Created traceable artifact hashes and unsigned manifest; release signing is separate.")


if __name__ == "__main__":
    main()
