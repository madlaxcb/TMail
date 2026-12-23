#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

XWIN_DIR="/root/.cache/cargo-xwin/xwin"
SYSROOT_DIR="/root/.cache/cargo-xwin/windows-msvc-sysroot"

if [ "$(id -u)" -eq 0 ]; then
  if [ ! -d "$XWIN_DIR" ]; then
    echo "error: xwin cache not found at $XWIN_DIR" >&2
    exit 1
  fi
  if [ ! -d "$SYSROOT_DIR" ]; then
    echo "error: windows-msvc sysroot not found at $SYSROOT_DIR" >&2
    exit 1
  fi
fi

umask 0002
mkdir -p \
  "$ROOT_DIR/.cache/cargo" \
  "$ROOT_DIR/.cache/xdg-xwin/cargo-xwin" \
  "$ROOT_DIR/target/win-msvc"

if [ "$#" -eq 0 ]; then
  set -- check --workspace --target x86_64-pc-windows-msvc
fi

exec docker run --rm \
  -v "$ROOT_DIR:/work" \
  -v "$XWIN_DIR:/xwin-ro/xwin:ro" \
  -v "$SYSROOT_DIR:/xwin-ro/windows-msvc-sysroot:ro" \
  -w /work \
  -e CARGO_HOME=/work/.cache/cargo \
  -e CARGO_TARGET_DIR=/work/target/win-msvc \
  -e XDG_CACHE_HOME=/work/.cache/xdg-xwin \
  -e XWIN_CACHE_DIR=/work/.cache/xdg-xwin/cargo-xwin \
  -e LIBSQLITE3_FLAGS="-DSQLCIPHER_CRYPTO_LIBTOMCRYPT -DSQLCIPHER_CRYPTO_CUSTOM=sqlcipher_ltc_setup -DLTC_NO_ASM -DLTC_NO_TEST" \
  cargo-xwin:rust198 \
  bash -c '
    set -euo pipefail
    umask 0002
    if [ ! -d /xwin-ro/xwin ] || [ ! -d /xwin-ro/windows-msvc-sysroot ]; then
      echo "error: mounted xwin sysroot unavailable inside container" >&2
      exit 1
    fi
    ln -sfnT /xwin-ro/xwin /work/.cache/xdg-xwin/cargo-xwin/xwin
    ln -sfnT /xwin-ro/windows-msvc-sysroot /work/.cache/xdg-xwin/cargo-xwin/windows-msvc-sysroot
    ltc_inc="$(find /work/.cache/cargo/registry/src -maxdepth 6 -type d -path "*/sqlcipher-src-*/sqlcipher/libtomcrypt/headers" 2>/dev/null | head -n1 || true)"
    if [ -n "$ltc_inc" ]; then
      export CFLAGS="${CFLAGS:+$CFLAGS }-I${ltc_inc}"
    fi
    exec cargo xwin "$@"
  ' _ "$@"
