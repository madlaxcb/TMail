#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/env.sh"

ITERS="${TMAIL_FUZZ_ITERS:-10000}"
echo "==> Running 17-surface deterministic mutation fuzz (${ITERS} iterations/surface, total $((ITERS * 17)) executions)"
TMAIL_FUZZ_ITERS="${ITERS}" cargo test --release -p mail-protocol -p mail-renderer -p mail-security --test deterministic_fuzz -- --nocapture
