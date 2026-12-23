#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0-rc1}"
VERSION="${VERSION#v}"
BIN_DIR="${ROOT_DIR}/target/win-msvc/x86_64-pc-windows-msvc/release"
OUT_DIR="${ROOT_DIR}/dist/v${VERSION}"
STAGE="${ROOT_DIR}/.cache/pkg-stage/win-nsis"

PACKAGE_ICED="${TMAIL_PACKAGE_ICED:-0}"
REQUIRED_BINS=(tmail-desktop.exe tmail-content-worker.exe)
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  REQUIRED_BINS+=(tmail-desktop-iced.exe)
fi
for b in "${REQUIRED_BINS[@]}"; do
  if [[ ! -f "${BIN_DIR}/${b}" ]]; then
    echo "error: missing Windows release binary ${BIN_DIR}/${b}" >&2
    exit 1
  fi
done

rm -rf "${STAGE}"
mkdir -p "${STAGE}" "${OUT_DIR}"

cp "${BIN_DIR}/tmail-desktop.exe" "${STAGE}/tmail-desktop.exe"
cp "${BIN_DIR}/tmail-content-worker.exe" "${STAGE}/tmail-content-worker.exe"
cp "${ROOT_DIR}/LICENSE" "${STAGE}/LICENSE"
cp "${ROOT_DIR}/THIRD_PARTY_NOTICES.md" "${STAGE}/THIRD_PARTY_NOTICES.md"
NOTES_FILE="${TMAIL_RELEASE_NOTES_FILE:-${ROOT_DIR}/docs/release/v${VERSION}-release-notes.md}"
if [[ -f "${NOTES_FILE}" ]]; then
  cp "${NOTES_FILE}" "${STAGE}/RELEASE-NOTES.md"
else
  printf '# Tmail v%s\n\nSee https://github.com/madlaxcb/Tmail/releases for release notes.\n' "${VERSION}" > "${STAGE}/RELEASE-NOTES.md"
fi

SIGN_BINS=("${STAGE}/tmail-desktop.exe" "${STAGE}/tmail-content-worker.exe")
NSIS_FLAGS=()
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  cp "${BIN_DIR}/tmail-desktop-iced.exe" "${STAGE}/tmail-desktop-iced.exe"
  SIGN_BINS+=("${STAGE}/tmail-desktop-iced.exe")
  NSIS_FLAGS+=(-DPACKAGE_ICED=1)
fi

bash "${ROOT_DIR}/packaging/windows/sign-authenticode.sh" "${SIGN_BINS[@]}"

SETUP_OUT="${OUT_DIR}/tmail-v${VERSION}-windows-amd64-setup.exe"
makensis \
  -DVERSION="${VERSION}" \
  -DSTAGE_DIR="${STAGE}" \
  -DOUT_FILE="${SETUP_OUT}" \
  -DICON_FILE="${ROOT_DIR}/packaging/windows/tmail.ico" \
  "${NSIS_FLAGS[@]}" \
  "${ROOT_DIR}/packaging/windows/tmail-installer.nsi"

bash "${ROOT_DIR}/packaging/windows/sign-authenticode.sh" "${SETUP_OUT}"

ZIP_OUT="${OUT_DIR}/tmail-v${VERSION}-windows-amd64-portable.zip"
python3 - "${STAGE}" "${ZIP_OUT}" "tmail-v${VERSION}-windows-amd64" <<'PY'
import sys, zipfile
from pathlib import Path

stage = Path(sys.argv[1])
out_zip = Path(sys.argv[2])
prefix = sys.argv[3]

with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for p in sorted(stage.iterdir()):
        if p.is_file():
            zf.write(p, arcname=f"{prefix}/{p.name}")
PY

echo "Built ${SETUP_OUT} and ${ZIP_OUT}"
