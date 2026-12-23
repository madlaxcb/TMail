#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_PATH="${ROOT_DIR}/docs/reports/v0_1_0_rc1_release_gates.md"
mkdir -p "$(dirname "${REPORT_PATH}")"

echo "==> [1/2] Network-isolated (--network=none) runtime smoke & memory sampling"
DOCKER_NET_OUT="$(TMAIL_DOCKER_NETWORK=none "${ROOT_DIR}/scripts/build-linux-docker.sh" -- bash -c '
  set -euo pipefail
  cargo build --release --bins
  echo "net_interfaces=$(ls /sys/class/net | tr "\n" ",")"
  Xvfb :98 -screen 0 1280x820x24 -nolisten tcp >/tmp/xvfb-bench.log 2>&1 &
  XVFB_PID=$!
  trap "kill $XVFB_PID 2>/dev/null || true" EXIT
  sleep 1
  export DISPLAY=:98 VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.x86_64.json
  ./target/linux-docker/release/tmail-desktop --smoke-exit-ms=3800 &
  APP_PID=$!
  sleep 1.2
  if [[ -r "/proc/${APP_PID}/smaps_rollup" ]]; then
    echo "--- Active Render Sample (~1.2s) ---"
    grep -E "^(Rss|Pss|Private_Clean|Private_Dirty):" "/proc/${APP_PID}/smaps_rollup" || true
  fi
  sleep 2.2
  if [[ -r "/proc/${APP_PID}/smaps_rollup" ]]; then
    echo "--- Post-3s Idle Reclaim Sample (~3.4s) ---"
    grep -E "^(Rss|Pss|Private_Clean|Private_Dirty):" "/proc/${APP_PID}/smaps_rollup" || true
  fi
  wait "${APP_PID}"
  echo "network_none_smoke_exit=$?"
  ./target/linux-docker/release/tmail-desktop --window-size=720x520 --smoke-exit-ms=600
  echo "min_window_720x520_exit=$?"
  ./target/linux-docker/release/tmail-desktop --window-size=1500x900 --smoke-exit-ms=600
  echo "xl_window_1500x900_exit=$?"
  ./target/linux-docker/release/tmail-desktop --window-size=1024x720 --smoke-exit-ms=600
  echo "m_window_1024x720_exit=$?"
  ./target/linux-docker/release/tmail-desktop --high-contrast --smoke-exit-ms=600
  echo "high_contrast_exit=$?"
  ./target/linux-docker/release/tmail-desktop --gallery --smoke-exit-ms=600
  echo "gallery_exit=$?"
  ./target/linux-docker/release/tmail-desktop --diag-live | grep -E "egress_ledger_count|vault_mode|sandbox_audit_status" || true

  echo "--- Iced Pure-CPU (tiny-skia) --network=none Sampling ---"
  ./target/linux-docker/release/tmail-desktop-iced --smoke-exit-ms=3200 &
  ICED_PID=$!
  sleep 1.2
  if [[ -r "/proc/${ICED_PID}/smaps_rollup" ]]; then
    echo "--- Iced Active Render Sample (~1.2s) ---"
    grep -E "^(Rss|Pss|Private_Clean|Private_Dirty):" "/proc/${ICED_PID}/smaps_rollup" || true
  fi
  sleep 1.2
  if [[ -r "/proc/${ICED_PID}/smaps_rollup" ]]; then
    echo "--- Iced Settled Sample (~2.4s) ---"
    grep -E "^(Rss|Pss|Private_Clean|Private_Dirty):" "/proc/${ICED_PID}/smaps_rollup" || true
  fi
  wait "${ICED_PID}"
  echo "iced_network_none_smoke_exit=$?"
  ./target/linux-docker/release/tmail-desktop-iced --window-size=720x520 --smoke-exit-ms=600
  echo "iced_min_window_720x520_exit=$?"
  ./target/linux-docker/release/tmail-desktop-iced --high-contrast --smoke-exit-ms=600
  echo "iced_high_contrast_exit=$?"
  ./target/linux-docker/release/tmail-desktop-iced --gallery --smoke-exit-ms=600
  echo "iced_gallery_exit=$?"
')"

echo "${DOCKER_NET_OUT}"

echo "==> [2/2] Host release latency benchmarks (20k SQLCipher+FTS5 & 80-row CJK HTML render)"
source "${ROOT_DIR}/scripts/env.sh"
PERF_DB_OUT="$(cargo run --release -p mail-storage --example perf_20k)"
PERF_RENDER_OUT="$(cargo run --release -p mail-renderer --example perf_render)"
echo "${PERF_DB_OUT}"
echo "${PERF_RENDER_OUT}"
