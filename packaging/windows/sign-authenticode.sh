#!/usr/bin/env bash
set -euo pipefail

# Pluggable Windows Authenticode signing hook for Tmail release artifacts.
# Leaves unsigned RC/local builds untouched unless TMAIL_WIN_SIGN_TOOL is set.
#
# Supported modes:
#   TMAIL_WIN_SIGN_TOOL=signtool     (Windows native signtool.exe + PFX or Azure Trusted Signing)
#   TMAIL_WIN_SIGN_TOOL=osslsigncode (Linux cross-signing via PKCS#12 + RFC 3161 TSA)

if [[ $# -eq 0 ]]; then
  echo "Usage: $(basename "$0") <file1.exe> [file2.exe ...]" >&2
  exit 2
fi

SIGN_TOOL="${TMAIL_WIN_SIGN_TOOL:-}"
if [[ -z "${SIGN_TOOL}" ]]; then
  echo "==> Authenticode signing skipped (TMAIL_WIN_SIGN_TOOL unset; minisign Ed25519 still protects integrity)."
  exit 0
fi

TSA_URL="${TMAIL_WIN_TSA_URL:-http://timestamp.digicert.com}"
APP_NAME="${TMAIL_WIN_APP_NAME:-Tmail}"

for target in "$@"; do
  if [[ ! -f "${target}" ]]; then
    echo "error: signing target not found: ${target}" >&2
    exit 1
  fi

  case "${SIGN_TOOL}" in
    signtool)
      SIGNTOOL_BIN="${TMAIL_WIN_SIGNTOOL_BIN:-signtool.exe}"
      if ! command -v "${SIGNTOOL_BIN}" >/dev/null 2>&1; then
        echo "error: '${SIGNTOOL_BIN}' not found in PATH" >&2
        exit 1
      fi
      if [[ -n "${TMAIL_WIN_PFX_PATH:-}" ]]; then
        PASS_ARGS=()
        if [[ -n "${TMAIL_WIN_PFX_PASS:-}" ]]; then
          PASS_ARGS=(/p "${TMAIL_WIN_PFX_PASS}")
        fi
        "${SIGNTOOL_BIN}" sign /fd SHA256 /tr "${TSA_URL}" /td SHA256 /d "${APP_NAME}" \
          /f "${TMAIL_WIN_PFX_PATH}" "${PASS_ARGS[@]}" "${target}"
      elif [[ -n "${TMAIL_WIN_AZURE_METADATA:-}" ]]; then
        # Azure Trusted Signing (requires TrustedSigning dlib configured via TMAIL_WIN_AZURE_DLIB)
        DLIB_PATH="${TMAIL_WIN_AZURE_DLIB:?set TMAIL_WIN_AZURE_DLIB for Azure Trusted Signing}"
        "${SIGNTOOL_BIN}" sign /v /fd SHA256 /tr "${TSA_URL}" /td SHA256 \
          /dlib "${DLIB_PATH}" /dmdf "${TMAIL_WIN_AZURE_METADATA}" "${target}"
      else
        echo "error: set TMAIL_WIN_PFX_PATH or TMAIL_WIN_AZURE_METADATA when TMAIL_WIN_SIGN_TOOL=signtool" >&2
        exit 1
      fi
      "${SIGNTOOL_BIN}" verify /pa "${target}"
      ;;
    osslsigncode)
      if ! command -v osslsigncode >/dev/null 2>&1; then
        echo "error: osslsigncode not found in PATH" >&2
        exit 1
      fi
      PFX_PATH="${TMAIL_WIN_PFX_PATH:?set TMAIL_WIN_PFX_PATH for osslsigncode}"
      TMP_OUT="${target}.authenticode.tmp"
      rm -f "${TMP_OUT}"
      PASS_ARGS=()
      if [[ -n "${TMAIL_WIN_PFX_PASS:-}" ]]; then
        PASS_ARGS=(-pass "${TMAIL_WIN_PFX_PASS}")
      fi
      osslsigncode sign -pkcs12 "${PFX_PATH}" "${PASS_ARGS[@]}" \
        -n "${APP_NAME}" -h sha256 -t "${TSA_URL}" \
        -in "${target}" -out "${TMP_OUT}"
      mv -f "${TMP_OUT}" "${target}"
      osslsigncode verify -in "${target}"
      ;;
    *)
      echo "error: unsupported TMAIL_WIN_SIGN_TOOL='${SIGN_TOOL}' (expected signtool or osslsigncode)" >&2
      exit 1
      ;;
  esac
  echo "==> Authenticode signed: ${target}"
done
