#!/usr/bin/env bash
set -euo pipefail

IMAGE="tmail-linux-gpui:bookworm"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKERFILE="${ROOT_DIR}/packaging/docker/linux-gpui.Dockerfile"

HOST_RUSTUP_HOME="/opt/rust/rustup"
HOST_CARGO_BIN="/root/.cargo/bin"

usage() {
  cat <<EOF
Usage: $(basename "$0") [options] [command...]

Build (if needed) the Linux GPUI toolchain image and run a command inside it.

Options:
  --rebuild-image  Force rebuild of '${IMAGE}'.
                   Exits after the rebuild when no command is given,
                   otherwise continues with the command.
  --check-env      Print rustc/cargo/pkg-config versions inside the
                   container and exit.
  -h, --help       Show this help.

Without a command, runs: cargo check --workspace
EOF
}

REBUILD_IMAGE=0
CHECK_ENV=0
CMD=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rebuild-image)
      REBUILD_IMAGE=1
      shift
      ;;
    --check-env)
      CHECK_ENV=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        CMD+=("$1")
        shift
      done
      ;;
    *)
      CMD+=("$1")
      shift
      ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker is required but was not found in PATH" >&2
  exit 1
fi

image_exists() {
  docker image inspect "${IMAGE}" >/dev/null 2>&1
}

build_image() {
  echo "==> Building image ${IMAGE} from ${DOCKERFILE}"
  docker build \
    --tag "${IMAGE}" \
    --file "${DOCKERFILE}" \
    "${ROOT_DIR}"
}

if [[ "${REBUILD_IMAGE}" -eq 1 ]]; then
  build_image
  if [[ ${#CMD[@]} -eq 0 && "${CHECK_ENV}" -eq 0 ]]; then
    echo "==> Image rebuilt; no command given, exiting."
    exit 0
  fi
elif ! image_exists; then
  echo "==> Image ${IMAGE} not found; building it."
  build_image
fi

mkdir -p "${ROOT_DIR}/.cache/cargo" \
         "${ROOT_DIR}/.cache/xdg" \
         "${ROOT_DIR}/.cache/test-tmp"

TTY_FLAGS=()
if [[ -t 0 && -t 1 ]]; then
  TTY_FLAGS=(-it)
fi

run_in_container() {
  local net_flags=()
  if [[ -n "${TMAIL_DOCKER_NETWORK:-}" ]]; then
    net_flags=(--network "${TMAIL_DOCKER_NETWORK}")
  fi
  docker run --rm ${TTY_FLAGS[@]+"${TTY_FLAGS[@]}"} \
    ${net_flags[@]+"${net_flags[@]}"} \
    --workdir /work \
    --volume "${ROOT_DIR}:/work" \
    --volume "${HOST_RUSTUP_HOME}:/opt/rust/rustup:ro" \
    --volume "${HOST_CARGO_BIN}:/opt/rust/bin:ro" \
    --env RUSTUP_HOME=/opt/rust/rustup \
    --env CARGO_HOME=/work/.cache/cargo \
    --env CARGO_TARGET_DIR=/work/target/linux-docker \
    --env XDG_CACHE_HOME=/work/.cache/xdg \
    --env TMPDIR=/work/.cache/test-tmp \
    --env LIBSQLITE3_FLAGS="-DSQLCIPHER_CRYPTO_LIBTOMCRYPT -DSQLCIPHER_CRYPTO_CUSTOM=sqlcipher_ltc_setup -DLTC_NO_ASM -DLTC_NO_TEST" \
    --env PATH=/opt/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    "${IMAGE}" bash -c '
      umask 0002
      ltc_inc="$(find /work/.cache/cargo/registry/src -maxdepth 6 -type d -path "*/sqlcipher-src-*/sqlcipher/libtomcrypt/headers" 2>/dev/null | head -n1 || true)"
      if [[ -n "$ltc_inc" ]]; then
        export CFLAGS="${CFLAGS:+$CFLAGS }-I${ltc_inc}"
      fi
      exec "$@"
    ' _ "$@"
}

if [[ "${CHECK_ENV}" -eq 1 ]]; then
  echo "==> Checking build environment inside ${IMAGE}"
  run_in_container bash -c '
    set -euo pipefail
    rustc --version
    cargo --version
    for pkg in vulkan wayland-client xcb xcb-xkb xkbcommon xkbcommon-x11 fontconfig freetype2 dbus-1 alsa libzstd; do
      printf "%s: " "${pkg}"
      pkg-config --modversion "${pkg}"
    done
  '
  exit 0
fi

if [[ ${#CMD[@]} -eq 0 ]]; then
  CMD=(cargo check --workspace)
fi

run_in_container "${CMD[@]}"
