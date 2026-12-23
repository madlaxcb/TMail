#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0-rc3}"
VERSION="${VERSION#v}"
RPM_VER="${VERSION//-/\~}"
BIN_DIR="${ROOT_DIR}/target/linux-docker/release"
OUT_DIR="${ROOT_DIR}/dist/v${VERSION}"
TOPDIR="${ROOT_DIR}/.cache/pkg-stage/rpmbuild"

if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "error: rpmbuild is required to build .rpm packages (install 'rpm' / 'rpm-build' on Fedora/RHEL/openSUSE or CI runner)." >&2
  exit 2
fi

for b in tmail-desktop tmail-desktop-iced tmail-content-worker; do
  if [[ ! -x "${BIN_DIR}/${b}" ]]; then
    echo "error: missing release binary ${BIN_DIR}/${b} (run scripts/build-linux-docker.sh -- cargo build --release --bins first)" >&2
    exit 1
  fi
done

rm -rf "${TOPDIR}"
mkdir -p "${TOPDIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "${OUT_DIR}"
cp "${BIN_DIR}/tmail-desktop" "${TOPDIR}/SOURCES/tmail-desktop"
cp "${BIN_DIR}/tmail-desktop-iced" "${TOPDIR}/SOURCES/tmail-desktop-iced"
cp "${BIN_DIR}/tmail-content-worker" "${TOPDIR}/SOURCES/tmail-content-worker"
cp "${ROOT_DIR}/packaging/linux/tmail.desktop" "${TOPDIR}/SOURCES/tmail.desktop"
cp "${ROOT_DIR}/packaging/linux/tmail.spec" "${TOPDIR}/SPECS/tmail.spec"

rpmbuild -bb \
  --define "_topdir ${TOPDIR}" \
  --define "_version ${RPM_VER}" \
  "${TOPDIR}/SPECS/tmail.spec"

RPM_FOUND="$(find "${TOPDIR}/RPMS" -name '*.rpm' | head -n1)"
if [[ -z "${RPM_FOUND}" ]]; then
  echo "error: rpmbuild produced no .rpm artifact" >&2
  exit 1
fi
cp "${RPM_FOUND}" "${OUT_DIR}/tmail-v${VERSION}-linux-amd64.rpm"
echo "Built ${OUT_DIR}/tmail-v${VERSION}-linux-amd64.rpm"
