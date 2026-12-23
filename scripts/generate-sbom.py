#!/usr/bin/env python3
"""Generates a CycloneDX 1.5 JSON SBOM from Cargo metadata and Cargo.lock."""

from __future__ import annotations

import argparse
import datetime
import json
import subprocess
import sys
import tomllib
from pathlib import Path


def main() -> int:
    default_root = str(Path(__file__).resolve().parent.parent)
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM")
    parser.add_argument("--root", default=default_root, help="Workspace root")
    parser.add_argument("--version", default="0.1.0-rc1", help="Release version string")
    parser.add_argument(
        "--out",
        default=str(Path(default_root) / "dist" / "tmail-sbom.cdx.json"),
        help="Output SBOM file path",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    lock_data = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
    checksums: dict[tuple[str, str], str] = {}
    for pkg in lock_data.get("package", []):
        c = pkg.get("checksum")
        if c:
            checksums[(pkg["name"], pkg["version"])] = c

    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1"],
        cwd=str(root),
        check=True,
        capture_output=True,
        text=True,
    )
    meta = json.loads(proc.stdout)
    workspace_members = set(meta.get("workspace_members", []))

    components = []
    for pkg in sorted(meta["packages"], key=lambda p: (p["name"], p["version"])):
        name = pkg["name"]
        ver = pkg["version"]
        comp: dict[str, object] = {
            "type": "library" if pkg.get("source") else "application",
            "bom-ref": f"pkg:cargo/{name}@{ver}",
            "name": name,
            "version": ver,
            "purl": f"pkg:cargo/{name}@{ver}",
        }
        lic = (pkg.get("license") or "").strip()
        if not lic and pkg.get("id") in workspace_members and pkg.get("license_file"):
            lic = "LicenseRef-MITNC-1.0"
        if lic:
            comp["licenses"] = [{"expression": lic}]
        sha = checksums.get((name, ver))
        if sha:
            comp["hashes"] = [{"alg": "SHA-256", "content": sha}]
        components.append(comp)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "name": "tmail",
                "version": args.version,
                "licenses": [{"expression": "LicenseRef-MITNC-1.0"}],
            },
        },
        "components": components,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(components)} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
