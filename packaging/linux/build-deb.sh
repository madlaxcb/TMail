#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0-rc1}"
VERSION="${VERSION#v}"
DEB_VERSION="${VERSION//-/\~}-1"
BIN_DIR="${ROOT_DIR}/target/linux-docker/release"
OUT_DIR="${ROOT_DIR}/dist/v${VERSION}"
STAGE="${ROOT_DIR}/.cache/pkg-stage/linux-deb"
TAR_STAGE="${ROOT_DIR}/.cache/pkg-stage/linux-tar"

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

rm -rf "${STAGE}" "${TAR_STAGE}"
mkdir -p \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/lib/tmail" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/share/applications" \
  "${STAGE}/usr/share/doc/tmail" \
  "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64" \
  "${OUT_DIR}"

cp "${BIN_DIR}/tmail-desktop" "${STAGE}/usr/lib/tmail/tmail-desktop"
cp "${BIN_DIR}/tmail-content-worker" "${STAGE}/usr/lib/tmail/tmail-content-worker"
chmod 0755 "${STAGE}/usr/lib/tmail/tmail-desktop" "${STAGE}/usr/lib/tmail/tmail-content-worker"

cat > "${STAGE}/usr/bin/tmail" <<'WRAPPER'
#!/usr/bin/env bash
exec /usr/lib/tmail/tmail-desktop "$@"
WRAPPER
chmod 0755 "${STAGE}/usr/bin/tmail"

if [[ "${PACKAGE_ICED}" == "1" ]]; then
  cp "${BIN_DIR}/tmail-desktop-iced" "${STAGE}/usr/lib/tmail/tmail-desktop-iced"
  chmod 0755 "${STAGE}/usr/lib/tmail/tmail-desktop-iced"
  cat > "${STAGE}/usr/bin/tmail-iced" <<'WRAPPER'
#!/usr/bin/env bash
exec /usr/lib/tmail/tmail-desktop-iced "$@"
WRAPPER
  chmod 0755 "${STAGE}/usr/bin/tmail-iced"
fi

cp "${ROOT_DIR}/packaging/linux/tmail.desktop" "${STAGE}/usr/share/applications/tmail.desktop"
chmod 0644 "${STAGE}/usr/share/applications/tmail.desktop"

for sz in 16 32 48 64 128 256; do
  icon_src="${ROOT_DIR}/packaging/linux/icons/tmail-${sz}.png"
  if [[ -f "${icon_src}" ]]; then
    install -D -m 0644 "${icon_src}" "${STAGE}/usr/share/icons/hicolor/${sz}x${sz}/apps/tmail.png"
  fi
done

cat > "${STAGE}/usr/share/doc/tmail/copyright" <<'COPY'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: tmail
License: LicenseRef-MITNC-1.0
Comment: See /usr/share/doc/tmail/LICENSE and /usr/share/doc/tmail/THIRD_PARTY_NOTICES.md
COPY
chmod 0644 "${STAGE}/usr/share/doc/tmail/copyright"
if [[ -f "${ROOT_DIR}/LICENSE" ]]; then
  install -D -m 0644 "${ROOT_DIR}/LICENSE" "${STAGE}/usr/share/doc/tmail/LICENSE"
fi
if [[ -f "${ROOT_DIR}/THIRD_PARTY_NOTICES.md" ]]; then
  install -D -m 0644 "${ROOT_DIR}/THIRD_PARTY_NOTICES.md" "${STAGE}/usr/share/doc/tmail/THIRD_PARTY_NOTICES.md"
fi

cat > "${STAGE}/DEBIAN/control" <<CTRL
Package: tmail
Version: ${DEB_VERSION}
Section: mail
Priority: optional
Architecture: amd64
Depends: libc6 (>= 2.34), libvulkan1, libwayland-client0, libxcb1, libx11-6, libxcursor1, libxi6, libxrandr2, libxkbcommon0, libxkbcommon-x11-0, libfontconfig1, libfreetype6, libdbus-1-3, libasound2, libzstd1
Maintainer: Tmail Project <noreply@users.noreply.github.com>
Description: Zero-egress encrypted desktop email client with sandboxed renderer
 Tmail isolates untrusted MIME/HTML rendering inside a zero-network,
 zero-write worker subprocess while storing local mail in encrypted SQLCipher.
CTRL
chmod 0644 "${STAGE}/DEBIAN/control"
find "${STAGE}" -type d -exec chmod g-s,u=rwx,go=rx {} +

DEB_OUT="${OUT_DIR}/tmail-v${VERSION}-linux-amd64.deb"
dpkg-deb --build --root-owner-group "${STAGE}" "${DEB_OUT}"

cp "${BIN_DIR}/tmail-desktop" "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/tmail-desktop"
cp "${BIN_DIR}/tmail-content-worker" "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/tmail-content-worker"
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  cp "${BIN_DIR}/tmail-desktop-iced" "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/tmail-desktop-iced"
fi
cp "${ROOT_DIR}/packaging/linux/tmail.desktop" "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/tmail.desktop"
mkdir -p "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/icons"
cp "${ROOT_DIR}/packaging/linux/icons"/tmail-*.png "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/icons/"
cp "${ROOT_DIR}/LICENSE" "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/LICENSE"
cp "${ROOT_DIR}/THIRD_PARTY_NOTICES.md" "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/THIRD_PARTY_NOTICES.md"
NOTES_FILE="${TMAIL_RELEASE_NOTES_FILE:-${ROOT_DIR}/docs/release/v${VERSION}-release-notes.md}"
if [[ -f "${NOTES_FILE}" ]]; then
  cp "${NOTES_FILE}" "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/RELEASE-NOTES.md"
else
  printf '# Tmail v%s\n\nSee https://github.com/madlaxcb/Tmail/releases for release notes.\n' "${VERSION}" > "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/RELEASE-NOTES.md"
fi
cat > "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/install.sh" <<'INSTALLSH'
#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/tmail"
PREFIX_STATE="${CFG_DIR}/install-prefix"
DESKTOP_FILE="${XDG_DATA_HOME:-$HOME/.local/share}/applications/tmail.desktop"
BIN_DIR="${HOME}/.local/bin"

PREFIX_ARG=""
PRINT_ONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      shift
      PREFIX_ARG="${1:-}"
      ;;
    --prefix=*)
      PREFIX_ARG="${1#--prefix=}"
      ;;
    --print-detected-prefix)
      PRINT_ONLY=1
      ;;
    *)
      echo "Usage: $0 [--prefix DIR] [--print-detected-prefix]" >&2
      exit 2
      ;;
  esac
  shift || true
done

detect_prefix() {
  if [[ -n "${PREFIX_ARG}" ]]; then
    printf '%s\n' "${PREFIX_ARG}"
    return 0
  fi
  if [[ -n "${TMAIL_INSTALL_DIR:-}" ]]; then
    printf '%s\n' "${TMAIL_INSTALL_DIR}"
    return 0
  fi
  if [[ -f "${PREFIX_STATE}" ]]; then
    local recorded
    recorded="$(head -n1 "${PREFIX_STATE}" | tr -d '\r\n')"
    if [[ -n "${recorded}" ]]; then
      printf '%s\n' "${recorded}"
      return 0
    fi
  fi
  if [[ -f "${DESKTOP_FILE}" ]]; then
    local exec_line exec_bin exec_dir
    exec_line="$(grep -m1 '^Exec=' "${DESKTOP_FILE}" || true)"
    exec_bin="${exec_line#Exec=}"
    exec_bin="${exec_bin%% *}"
    exec_bin="${exec_bin#\"}"
    exec_bin="${exec_bin%\"}"
    if [[ -n "${exec_bin}" && "${exec_bin}" == */* ]]; then
      exec_dir="$(dirname "${exec_bin}")"
      if [[ -n "${exec_dir}" && "${exec_dir}" != "/usr/bin" && "${exec_dir}" != "/usr/lib/tmail" ]]; then
        printf '%s\n' "${exec_dir}"
        return 0
      fi
    fi
  fi
  printf '%s\n' "${HOME}/.local/opt/tmail"
}

TARGET_PREFIX="$(detect_prefix)"
if [[ "${PRINT_ONLY}" -eq 1 ]]; then
  printf '%s\n' "${TARGET_PREFIX}"
  exit 0
fi

mkdir -p "${TARGET_PREFIX}" "${CFG_DIR}" "${BIN_DIR}" "$(dirname "${DESKTOP_FILE}")"
install -m 0755 "${HERE}/tmail-desktop" "${TARGET_PREFIX}/tmail-desktop"
install -m 0755 "${HERE}/tmail-content-worker" "${TARGET_PREFIX}/tmail-content-worker"
install -m 0644 "${HERE}/LICENSE" "${TARGET_PREFIX}/LICENSE"
install -m 0644 "${HERE}/THIRD_PARTY_NOTICES.md" "${TARGET_PREFIX}/THIRD_PARTY_NOTICES.md"
install -m 0644 "${HERE}/RELEASE-NOTES.md" "${TARGET_PREFIX}/RELEASE-NOTES.md"

ln -sfn "${TARGET_PREFIX}/tmail-desktop" "${BIN_DIR}/tmail"
if [[ -x "${HERE}/tmail-desktop-iced" ]]; then
  install -m 0755 "${HERE}/tmail-desktop-iced" "${TARGET_PREFIX}/tmail-desktop-iced"
  ln -sfn "${TARGET_PREFIX}/tmail-desktop-iced" "${BIN_DIR}/tmail-iced"
fi
for sz in 16 32 48 64 128 256; do
  if [[ -f "${HERE}/icons/tmail-${sz}.png" ]]; then
    icon_dest="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/${sz}x${sz}/apps/tmail.png"
    mkdir -p "$(dirname "${icon_dest}")"
    install -m 0644 "${HERE}/icons/tmail-${sz}.png" "${icon_dest}"
  fi
done
sed "s|^Exec=.*|Exec=${TARGET_PREFIX}/tmail-desktop|" "${HERE}/tmail.desktop" > "${DESKTOP_FILE}"
chmod 0644 "${DESKTOP_FILE}"
printf '%s\n' "${TARGET_PREFIX}" > "${PREFIX_STATE}"
echo "Installed Tmail into ${TARGET_PREFIX} (saved to ${PREFIX_STATE})"
INSTALLSH
chmod 0755 \
  "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/tmail-desktop" \
  "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/tmail-content-worker" \
  "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/install.sh"
if [[ "${PACKAGE_ICED}" == "1" ]]; then
  chmod 0755 "${TAR_STAGE}/tmail-v${VERSION}-linux-amd64/tmail-desktop-iced"
fi

TAR_OUT="${OUT_DIR}/tmail-v${VERSION}-linux-amd64.tar.gz"
tar -C "${TAR_STAGE}" -czf "${TAR_OUT}" "tmail-v${VERSION}-linux-amd64"

echo "Built ${DEB_OUT} and ${TAR_OUT}"
