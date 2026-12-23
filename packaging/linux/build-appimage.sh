#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0-rc3}"
STAGE_ONLY=0
if [[ "${2:-}" == "--stage-only" || "${1:-}" == "--stage-only" ]]; then
  STAGE_ONLY=1
  if [[ "${1:-}" == "--stage-only" ]]; then
    VERSION="0.1.0-rc3"
  fi
fi

BIN_DIR="${ROOT_DIR}/target/linux-docker/release"
OUT_DIR="${ROOT_DIR}/dist/v${VERSION#v}"
APPDIR="${ROOT_DIR}/.cache/pkg-stage/Tmail.AppDir"

PACKAGE_ICED="${TMAIL_PACKAGE_ICED:-0}"
REQUIRED_BINS=(tmail-desktop tmail-content-worker)
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  REQUIRED_BINS+=(tmail-desktop-iced)
fi
for b in "${REQUIRED_BINS[@]}"; do
  if [[ ! -x "${BIN_DIR}/${b}" ]]; then
    echo "error: missing release binary ${BIN_DIR}/${b}" >&2
    exit 1
  fi
done

rm -rf "${APPDIR}"
mkdir -p "${APPDIR}/usr/bin" "${APPDIR}/usr/share/applications" "${APPDIR}/usr/share/icons/hicolor/scalable/apps" "${OUT_DIR}"

cp "${BIN_DIR}/tmail-desktop" "${APPDIR}/usr/bin/tmail-desktop"
cp "${BIN_DIR}/tmail-content-worker" "${APPDIR}/usr/bin/tmail-content-worker"
chmod 0755 "${APPDIR}/usr/bin/tmail-desktop" "${APPDIR}/usr/bin/tmail-content-worker"
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  cp "${BIN_DIR}/tmail-desktop-iced" "${APPDIR}/usr/bin/tmail-desktop-iced"
  chmod 0755 "${APPDIR}/usr/bin/tmail-desktop-iced"
fi

sed 's|^Exec=.*|Exec=tmail-desktop|' "${ROOT_DIR}/packaging/linux/tmail.desktop" > "${APPDIR}/tmail.desktop"
cp "${APPDIR}/tmail.desktop" "${APPDIR}/usr/share/applications/tmail.desktop"

cat > "${APPDIR}/tmail.svg" <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <rect width="64" height="64" rx="12" fill="#1F5EFF"/>
  <path d="M12 20h40v24H12z" fill="none" stroke="#FFFFFF" stroke-width="4"/>
  <path d="M12 20l20 15 20-15" fill="none" stroke="#FFFFFF" stroke-width="4"/>
</svg>
SVG
cp "${APPDIR}/tmail.svg" "${APPDIR}/usr/share/icons/hicolor/scalable/apps/tmail.svg"

cat > "${APPDIR}/AppRun" <<'APPRUN'
#!/usr/bin/env bash
HERE="$(cd "$(dirname "$0")" && pwd)"
export TMAIL_WORKER_BIN="${HERE}/usr/bin/tmail-content-worker"
if [[ "${1:-}" == "--software" && -x "${HERE}/usr/bin/tmail-desktop-iced" ]]; then
  shift
  exec "${HERE}/usr/bin/tmail-desktop-iced" "$@"
fi
exec "${HERE}/usr/bin/tmail-desktop" "$@"
APPRUN
chmod 0755 "${APPDIR}/AppRun"

echo "Staged AppDir cleanly at ${APPDIR}"
if [[ "${STAGE_ONLY}" -eq 1 ]]; then
  exit 0
fi

if ! command -v appimagetool >/dev/null 2>&1; then
  echo "error: appimagetool not found in PATH (AppDir staged cleanly; run with --stage-only or install appimagetool to emit .AppImage)." >&2
  exit 2
fi

APPIMAGE_OUT="${OUT_DIR}/tmail-v${VERSION}-linux-amd64.AppImage"
ARCH=x86_64 appimagetool "${APPDIR}" "${APPIMAGE_OUT}"
chmod 0775 "${APPIMAGE_OUT}"
echo "Built ${APPIMAGE_OUT}"
