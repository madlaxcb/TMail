# Sourceable environment setup for the Tmail workspace.
# Usage: source scripts/env.sh
# NOTE: intentionally no `set -e` / `exit` so it is safe to source.

TMAIL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export TMAIL_ROOT
umask 0002

mkdir -p \
  "$TMAIL_ROOT/.cache/cargo" \
  "$TMAIL_ROOT/.cache/xwin" \
  "$TMAIL_ROOT/.cache/wine" \
  "$TMAIL_ROOT/.cache/chromium" \
  "$TMAIL_ROOT/.cache/node" \
  "$TMAIL_ROOT/.cache/xdg" \
  "$TMAIL_ROOT/.cache/test-tmp" \
  "$TMAIL_ROOT/.tools/bin"

export RUSTUP_HOME="/opt/rust/rustup"
export CARGO_HOME="$TMAIL_ROOT/.cache/cargo"
export CARGO_INSTALL_ROOT="$TMAIL_ROOT/.tools"
export CARGO_TARGET_DIR="$TMAIL_ROOT/target"
export WINEPREFIX="$TMAIL_ROOT/.cache/wine"
export NPM_CONFIG_CACHE="$TMAIL_ROOT/.cache/node/npm-cache"
export XDG_CACHE_HOME="$TMAIL_ROOT/.cache/xdg"
export TMPDIR="$TMAIL_ROOT/.cache/test-tmp"
export TMAIL_CHROMIUM_USER_DATA_DIR="$TMAIL_ROOT/.cache/chromium"
export LIBSQLITE3_FLAGS="-DSQLCIPHER_CRYPTO_LIBTOMCRYPT -DSQLCIPHER_CRYPTO_CUSTOM=sqlcipher_ltc_setup -DLTC_NO_ASM -DLTC_NO_TEST"

_tmail_ltc_inc="$(find "$TMAIL_ROOT/.cache/cargo/registry/src" -maxdepth 6 -type d -path '*/sqlcipher-src-*/sqlcipher/libtomcrypt/headers' 2>/dev/null | head -n1 || true)"
if [ -n "$_tmail_ltc_inc" ]; then
  export CFLAGS="${CFLAGS:+$CFLAGS }-I${_tmail_ltc_inc}"
fi
unset _tmail_ltc_inc

_tmail_prepend_path() {
  local dir="$1"
  [ -d "$dir" ] || return 0
  case ":$PATH:" in
    *":$dir:"*) return 0 ;;
  esac
  PATH="$dir:$PATH"
}

_tmail_prepend_path "$TMAIL_ROOT/.tools/bin"
if [ -x "/root/.cargo/bin/cargo" ]; then
  _tmail_prepend_path "/root/.cargo/bin"
elif [ -x "/opt/rust/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo" ]; then
  _tmail_prepend_path "/opt/rust/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
fi
export PATH

unset -f _tmail_prepend_path
