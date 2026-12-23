#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "${SCRIPT_DIR}/env.sh"

: "${TMAIL_ROOT:?TMAIL_ROOT must be set by scripts/env.sh}"
export TMAIL_ROOT

echo "==> Running tmail CI checks (root: ${TMAIL_ROOT})"

echo "==> [1/4] Environment isolation"
python3 - <<'PY'
import os
import sys

root = os.environ["TMAIL_ROOT"]
prefix = root if root.endswith("/") else root + "/"

failures = []
for var in ("CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_INSTALL_ROOT", "WINEPREFIX", "TMPDIR"):
    value = os.environ.get(var)
    if value is None:
        failures.append(f"{var} is not set")
    elif not value.startswith(prefix):
        failures.append(f"{var}={value!r} does not start with {prefix!r}")

rustup_home = os.environ.get("RUSTUP_HOME")
if rustup_home != "/opt/rust/rustup":
    failures.append(f"RUSTUP_HOME={rustup_home!r} != '/opt/rust/rustup'")

if failures:
    print("Environment isolation check FAILED:")
    for failure in failures:
        print(f"  - {failure}")
    sys.exit(1)

print("Environment isolation OK.")
PY

echo "==> [2/4] Cargo dependency boundaries"
python3 - <<'PY'
import json
import os
import subprocess
import sys

root = os.environ["TMAIL_ROOT"]

proc = subprocess.run(
    ["cargo", "metadata", "--no-deps", "--format-version", "1"],
    cwd=root,
    check=True,
    capture_output=True,
    text=True,
)
packages = json.loads(proc.stdout)["packages"]
by_name = {pkg["name"]: pkg for pkg in packages}

failures = []


def dep_names(pkg):
    return [dep["name"] for dep in pkg.get("dependencies", [])]


def rel_manifest(pkg):
    return os.path.relpath(pkg["manifest_path"], root).replace(os.sep, "/")


# 1) No crates/* package depends on tmail-desktop, tmail-desktop-iced, tmail-content-worker, gpui, or iced.
for pkg in packages:
    rel = rel_manifest(pkg)
    if not rel.startswith("crates/"):
        continue
    deps = dep_names(pkg)
    for forbidden in ("tmail-desktop", "tmail-desktop-iced", "tmail-content-worker", "gpui", "gpui-component", "iced"):
        if forbidden in deps:
            failures.append(
                f"{rel}: package '{pkg['name']}' must not depend on '{forbidden}'"
            )

# 2) tmail-content-worker must not depend on heavy/UI crates.
worker = by_name.get("tmail-content-worker")
if worker is None:
    failures.append("package 'tmail-content-worker' not found in workspace")
else:
    deps = dep_names(worker)
    for forbidden in ("mail-protocol", "mail-storage", "gpui", "gpui-component", "iced"):
        if forbidden in deps:
            failures.append(f"tmail-content-worker must not depend on '{forbidden}'")

# 3) tmail-desktop and tmail-desktop-iced must not depend on mail-renderer (or each other's UI toolkit).
desktop = by_name.get("tmail-desktop")
if desktop is None:
    failures.append("package 'tmail-desktop' not found in workspace")
elif "mail-renderer" in dep_names(desktop):
    failures.append("tmail-desktop must not depend on 'mail-renderer'")

desktop_iced = by_name.get("tmail-desktop-iced")
if desktop_iced is None:
    failures.append("package 'tmail-desktop-iced' not found in workspace")
else:
    for forbidden in ("mail-renderer", "gpui", "gpui-component"):
        if forbidden in dep_names(desktop_iced):
            failures.append(f"tmail-desktop-iced must not depend on '{forbidden}'")

app_host = by_name.get("mail-app-host")
if app_host is None:
    failures.append("package 'mail-app-host' not found in workspace")
elif "mail-renderer" in dep_names(app_host):
    failures.append("mail-app-host must not depend on 'mail-renderer'")

if failures:
    print("Cargo dependency boundary check FAILED:")
    for failure in failures:
        print(f"  - {failure}")
    sys.exit(1)

print("Cargo dependency boundaries OK.")
PY

echo "==> [3/4] Design tokens (design/tokens.toml)"
python3 - <<'PY'
import os
import sys
import tomllib

root = os.environ["TMAIL_ROOT"]
path = os.path.join(root, "design", "tokens.toml")

try:
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
except FileNotFoundError:
    print(f"FAILED: design/tokens.toml not found at {path}")
    sys.exit(1)
except tomllib.TOMLDecodeError as exc:
    print(f"FAILED: design/tokens.toml is not valid TOML: {exc}")
    sys.exit(1)

failures = []
if "base" not in data.get("radius", {}):
    failures.append("missing 'radius.base'")
for key in ("light", "dark", "high_contrast", "palette"):
    if key not in data:
        failures.append(f"missing top-level '{key}'")

if failures:
    print("Design tokens check FAILED:")
    for failure in failures:
        print(f"  - {failure}")
    sys.exit(1)

print("Design tokens OK.")
PY

echo "==> [4/4] No raw #RRGGBB hex colors in Rust sources"
python3 - <<'PY'
import os
import re
import sys
from pathlib import Path

root = Path(os.environ["TMAIL_ROOT"])
pattern = re.compile(r"(?<![0-9A-Za-z_])#(?:[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})(?![0-9A-Za-z_])")

violations = []
for base in ("apps", "crates"):
    for path in sorted((root / base).rglob("*.rs")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for match in pattern.finditer(line):
                violations.append(
                    f"{path.relative_to(root).as_posix()}:{lineno}: {match.group(0)}"
                )

if violations:
    print(
        f"FAILED: found {len(violations)} raw hex color literal(s) "
        "(use design tokens instead):"
    )
    for violation in violations:
        print(f"  - {violation}")
    sys.exit(1)

print("No raw hex color literals in apps/**/*.rs or crates/**/*.rs.")
PY

echo "==> [5/5] No hardcoded numeric corner radii in desktop view code"
python3 - <<'PY'
import os
import re
import sys
from pathlib import Path

root = Path(os.environ["TMAIL_ROOT"])
desktop_src = root / "apps" / "desktop" / "src"
bad_rounded_px = re.compile(r"\.rounded\(\s*px\(\s*[0-9]+(?:\.[0-9]+)?\s*\)\s*\)")
bad_shorthand = re.compile(r"\.rounded_(?:sm|md|lg|xl)\(")

bad_iced_radius = re.compile(r"\bradius:\s*(?:[0-9]+(?:\.[0-9]+)?|Radius::from\(\s*[0-9]+(?:\.[0-9]+)?\s*\))")

violations = []
for path in sorted(desktop_src.rglob("*.rs")):
    rel = path.relative_to(root).as_posix()
    if rel == "apps/desktop/src/theme.rs":
        continue
    text = path.read_text(encoding="utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pat in (bad_rounded_px, bad_shorthand):
            for match in pat.finditer(line):
                violations.append(f"{rel}:{lineno}: {match.group(0)}")

iced_src = root / "apps" / "desktop-iced" / "src"
if iced_src.exists():
    for path in sorted(iced_src.rglob("*.rs")):
        rel = path.relative_to(root).as_posix()
        if rel == "apps/desktop-iced/src/theme.rs":
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for match in bad_iced_radius.finditer(line):
                violations.append(f"{rel}:{lineno}: {match.group(0)}")

if violations:
    print(
        f"FAILED: found {len(violations)} hardcoded corner radius call(s) "
        "(use RadiusScale or PILL_RADIUS_PX):"
    )
    for violation in violations:
        print(f"  - {violation}")
    sys.exit(1)

print("No hardcoded numeric corner radii in apps/desktop/src/**/*.rs or apps/desktop-iced/src/**/*.rs.")
PY

echo "==> [6/6] License & supply-chain policy (no AGPL / GPL-only / aws-lc)"
python3 - <<'PY'
import json
import os
import re
import subprocess
import sys
from pathlib import Path

root = Path(os.environ["TMAIL_ROOT"])
lock_text = (root / "Cargo.lock").read_text(encoding="utf-8", errors="replace")
aws_hits = [ln for ln in lock_text.splitlines() if "aws-lc" in ln]
if aws_hits:
    print(f"FAILED: Cargo.lock contains forbidden aws-lc crate(s): {aws_hits}")
    sys.exit(1)

proc = subprocess.run(
    ["cargo", "metadata", "--format-version", "1"],
    cwd=str(root),
    check=True,
    capture_output=True,
    text=True,
)
packages = json.loads(proc.stdout)["packages"]
permissive = re.compile(r"\b(MIT|Apache-2\.0|BSD-|ISC|MPL-2\.0|Zlib|Unicode-3\.0|CC0-1\.0)\b")
violations = []
for pkg in packages:
    lic = (pkg.get("license") or "").strip()
    name = pkg["name"]
    if not lic:
        continue
    if "AGPL" in lic:
        violations.append(f"{name}@{pkg['version']}: forbidden AGPL license ({lic})")
    elif "GPL" in lic and not permissive.search(lic):
        violations.append(f"{name}@{pkg['version']}: GPL without permissive OR alternative ({lic})")

if violations:
    print("License policy check FAILED:")
    for v in violations:
        print(f"  - {v}")
    sys.exit(1)

print(f"Supply-chain license check OK ({len(packages)} workspace/transitive packages, 0 AGPL/GPL-only, 0 aws-lc).")
PY

echo "==> [7/7] Installer previous-directory detection checks"
python3 - <<'PY'
import os
import sys
from pathlib import Path

root = Path(os.environ["TMAIL_ROOT"])
nsi = (root / "packaging" / "windows" / "tmail-installer.nsi").read_text(encoding="utf-8")
for required in ("InstallDirRegKey", "InstallLocation", "UninstallString", "Function .onInit"):
    if required not in nsi:
        print(f"FAILED: packaging/windows/tmail-installer.nsi missing required token: {required}")
        sys.exit(1)

build_deb = (root / "packaging" / "linux" / "build-deb.sh").read_text(encoding="utf-8")
for required in ("install.sh", "install-prefix", "--print-detected-prefix"):
    if required not in build_deb:
        print(f"FAILED: packaging/linux/build-deb.sh missing required token: {required}")
        sys.exit(1)

print("Installer previous-directory detection check OK.")
PY

echo "==> All CI checks passed."
