#!/usr/bin/env bash
set -euo pipefail
umask 0002

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-}"
VERSION="${VERSION#v}"
RELEASE_SEQ="${2:-}"
if [[ -z "${VERSION}" || -z "${RELEASE_SEQ}" ]]; then
  echo "Usage: $0 <version> <release_seq>" >&2
  exit 1
fi
EXPECTED_VER="$(sed -nE 's/^pub const CURRENT_APP_VERSION: &str = "([^"]+)";/\1/p' "${ROOT_DIR}/crates/mail-protocol/src/updater.rs" | head -n1)"
EXPECTED_SEQ="$(sed -nE 's/^pub const CURRENT_RELEASE_SEQ: u64 = ([0-9]+);/\1/p' "${ROOT_DIR}/crates/mail-protocol/src/updater.rs" | head -n1)"
if [[ "${VERSION}" != "${EXPECTED_VER}" ]]; then
  echo "ERROR: VERSION=${VERSION} does not match updater.rs CURRENT_APP_VERSION=${EXPECTED_VER}" >&2
  exit 1
fi
if [[ "${RELEASE_SEQ}" != "${EXPECTED_SEQ}" ]]; then
  echo "ERROR: RELEASE_SEQ=${RELEASE_SEQ} does not match updater.rs CURRENT_RELEASE_SEQ=${EXPECTED_SEQ}" >&2
  exit 1
fi
MANIFEST_BASE_URL="${TMAIL_MANIFEST_BASE_URL:-https://releases.tmail.invalid/v${VERSION}}"
PACKAGE_ICED="${TMAIL_PACKAGE_ICED:-0}"
DIST_DIR="${ROOT_DIR}/dist/v${VERSION}"
PRIV_KEY="${ROOT_DIR}/.cache/release-keys/tmail-release.key"
PUB_KEY="${ROOT_DIR}/packaging/keys/tmail-release.pub"

mkdir -p "${DIST_DIR}"

echo "==> [0/6] Verify locked Cargo dependency metadata"
source "${ROOT_DIR}/scripts/env.sh"
cargo metadata --locked --format-version 1 > /dev/null

echo "==> [1/6] Linux Docker release binaries"
LINUX_BIN_ARGS=(--bin tmail-desktop --bin tmail-content-worker)
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  LINUX_BIN_ARGS+=(--bin tmail-desktop-iced)
fi
"${ROOT_DIR}/scripts/build-linux-docker.sh" -- cargo build --release --locked "${LINUX_BIN_ARGS[@]}"

echo "==> [2/6] Package Linux .deb & .tar.gz + copy executables"
TMAIL_PACKAGE_ICED="${PACKAGE_ICED}" bash "${ROOT_DIR}/packaging/linux/build-deb.sh" "${VERSION}"
cp "${ROOT_DIR}/target/linux-docker/release/tmail-desktop" "${DIST_DIR}/tmail-desktop-v${VERSION}-linux-amd64"
cp "${ROOT_DIR}/target/linux-docker/release/tmail-content-worker" "${DIST_DIR}/tmail-content-worker-v${VERSION}-linux-amd64"
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  cp "${ROOT_DIR}/target/linux-docker/release/tmail-desktop-iced" "${DIST_DIR}/tmail-desktop-iced-v${VERSION}-linux-amd64"
fi

echo "==> [3/6] Windows MSVC Docker release binaries (--release) & NSIS/ZIP packaging"
WIN_BIN_ARGS=(--bin tmail-desktop --bin tmail-content-worker)
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  WIN_BIN_ARGS+=(--bin tmail-desktop-iced)
fi
"${ROOT_DIR}/scripts/build-win-docker.sh" build --release --locked "${WIN_BIN_ARGS[@]}" --target x86_64-pc-windows-msvc
TMAIL_PACKAGE_ICED="${PACKAGE_ICED}" bash "${ROOT_DIR}/packaging/windows/build-win-pkg.sh" "${VERSION}"
cp "${ROOT_DIR}/target/win-msvc/x86_64-pc-windows-msvc/release/tmail-desktop.exe" "${DIST_DIR}/tmail-desktop-v${VERSION}-amd64.exe"
cp "${ROOT_DIR}/target/win-msvc/x86_64-pc-windows-msvc/release/tmail-content-worker.exe" "${DIST_DIR}/tmail-content-worker-v${VERSION}-amd64.exe"
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  cp "${ROOT_DIR}/target/win-msvc/x86_64-pc-windows-msvc/release/tmail-desktop-iced.exe" "${DIST_DIR}/tmail-desktop-iced-v${VERSION}-amd64.exe"
fi

echo "==> [4/6] Generate CycloneDX 1.5 SBOM, signed Update Manifest & SHA256SUMS.txt"
source "${ROOT_DIR}/scripts/env.sh"
SBOM_OUT="${DIST_DIR}/tmail-v${VERSION}-sbom.cdx.json"
MANIFEST_NAME="tmail-v${VERSION}-manifest.json"
MANIFEST_OUT="${DIST_DIR}/${MANIFEST_NAME}"
python3 "${ROOT_DIR}/scripts/generate-sbom.py" --root "${ROOT_DIR}" --version "${VERSION}" --out "${SBOM_OUT}"

python3 - "${DIST_DIR}" "${VERSION}" "${RELEASE_SEQ}" "${MANIFEST_BASE_URL}" "${MANIFEST_OUT}" <<'PY'
import hashlib, json, sys, time
from pathlib import Path

dist_dir = Path(sys.argv[1])
version = sys.argv[2]
release_seq = int(sys.argv[3])
base_url = sys.argv[4].rstrip("/")
out_path = Path(sys.argv[5])

targets = [
    ("linux-amd64", f"tmail-v{version}-linux-amd64.tar.gz"),
    ("linux-amd64", f"tmail-v{version}-linux-amd64.deb"),
    ("windows-amd64", f"tmail-v{version}-windows-amd64-setup.exe"),
    ("windows-amd64", f"tmail-v{version}-windows-amd64-portable.zip"),
]

artifacts = []
for platform, fname in targets:
    fpath = dist_dir / fname
    data = fpath.read_bytes()
    artifacts.append({
        "platform": platform,
        "filename": fname,
        "download_url": f"{base_url}/{fname}",
        "signature_url": f"{base_url}/{fname}.minisig",
        "sha256_hex": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
    })

manifest = {
    "schema_version": 1,
    "version": version,
    "release_seq": release_seq,
    "published_at_ms": int(time.time() * 1000),
    "notes_summary": f"Tmail v{version} signed release",
    "artifacts": artifacts,
}
out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
PY

(
  cd "${DIST_DIR}"
  rm -f SHA256SUMS.txt SHA256SUMS.txt.minisig "tmail-v${VERSION}"*.minisig
  SUM_FILES=(
    "tmail-desktop-v${VERSION}-linux-amd64"
    "tmail-content-worker-v${VERSION}-linux-amd64"
    "tmail-v${VERSION}-linux-amd64.deb"
    "tmail-v${VERSION}-linux-amd64.tar.gz"
    "tmail-desktop-v${VERSION}-amd64.exe"
    "tmail-content-worker-v${VERSION}-amd64.exe"
    "tmail-v${VERSION}-windows-amd64-setup.exe"
    "tmail-v${VERSION}-windows-amd64-portable.zip"
    "tmail-v${VERSION}-sbom.cdx.json"
    "${MANIFEST_NAME}"
  )
  if [[ "${PACKAGE_ICED}" == "1" ]]; then
    SUM_FILES+=(
      "tmail-desktop-iced-v${VERSION}-linux-amd64"
      "tmail-desktop-iced-v${VERSION}-amd64.exe"
    )
  fi
  sha256sum "${SUM_FILES[@]}" > SHA256SUMS.txt
  sha256sum -c SHA256SUMS.txt
)

echo "==> [5/6] Sign artifacts with pure-Rust ring Ed25519 minisign"
cargo build --release -p mail-protocol --example minisign_release
MINISIGN_BIN="${CARGO_TARGET_DIR}/release/examples/minisign_release"

if [[ ! -f "${PRIV_KEY}" || ! -f "${PUB_KEY}" ]]; then
  echo "ERROR: Missing release signing key pair (refusing to overwrite committed public key):" >&2
  echo "  PRIV_KEY=${PRIV_KEY}" >&2
  echo "  PUB_KEY=${PUB_KEY}" >&2
  exit 1
fi

SIGN_TARGETS=(
  "SHA256SUMS.txt"
  "tmail-v${VERSION}-linux-amd64.deb"
  "tmail-v${VERSION}-linux-amd64.tar.gz"
  "tmail-v${VERSION}-windows-amd64-setup.exe"
  "tmail-v${VERSION}-windows-amd64-portable.zip"
  "tmail-v${VERSION}-sbom.cdx.json"
  "${MANIFEST_NAME}"
)
for fname in "${SIGN_TARGETS[@]}"; do
  "${MINISIGN_BIN}" sign --priv "${PRIV_KEY}" --file "${DIST_DIR}/${fname}" --sig "${DIST_DIR}/${fname}.minisig"
  "${MINISIGN_BIN}" verify --pub "${PUB_KEY}" --file "${DIST_DIR}/${fname}" --sig "${DIST_DIR}/${fname}.minisig"
done

echo "==> [6/6] Apply shared sudo group & permissions (0775 exec / 0664 archives & sigs)"
chgrp sudo "${DIST_DIR}" 2>/dev/null || true
chmod 2775 "${DIST_DIR}" 2>/dev/null || true
EXEC_FILES=(
  "${DIST_DIR}/tmail-desktop-v${VERSION}-linux-amd64"
  "${DIST_DIR}/tmail-content-worker-v${VERSION}-linux-amd64"
  "${DIST_DIR}/tmail-desktop-v${VERSION}-amd64.exe"
  "${DIST_DIR}/tmail-content-worker-v${VERSION}-amd64.exe"
  "${DIST_DIR}/tmail-v${VERSION}-windows-amd64-setup.exe"
)
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  EXEC_FILES+=(
    "${DIST_DIR}/tmail-desktop-iced-v${VERSION}-linux-amd64"
    "${DIST_DIR}/tmail-desktop-iced-v${VERSION}-amd64.exe"
  )
fi
chgrp sudo \
  "${EXEC_FILES[@]}" \
  "${DIST_DIR}/tmail-v${VERSION}-linux-amd64.deb" \
  "${DIST_DIR}/tmail-v${VERSION}-linux-amd64.tar.gz" \
  "${DIST_DIR}/tmail-v${VERSION}-windows-amd64-portable.zip" \
  "${DIST_DIR}/tmail-v${VERSION}-sbom.cdx.json" \
  "${MANIFEST_OUT}" \
  "${DIST_DIR}/SHA256SUMS.txt" \
  "${DIST_DIR}/SHA256SUMS.txt.minisig" \
  "${DIST_DIR}/tmail-v${VERSION}"*.minisig 2>/dev/null || true
chmod 0775 "${EXEC_FILES[@]}"
chmod 0664 \
  "${DIST_DIR}/tmail-v${VERSION}-linux-amd64.deb" \
  "${DIST_DIR}/tmail-v${VERSION}-linux-amd64.tar.gz" \
  "${DIST_DIR}/tmail-v${VERSION}-windows-amd64-portable.zip" \
  "${DIST_DIR}/tmail-v${VERSION}-sbom.cdx.json" \
  "${MANIFEST_OUT}" \
  "${DIST_DIR}/SHA256SUMS.txt" \
  "${DIST_DIR}/SHA256SUMS.txt.minisig" \
  "${DIST_DIR}/tmail-v${VERSION}"*.minisig

ls -lh "${DIST_DIR}"
