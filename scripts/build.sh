#!/usr/bin/env bash
set -euo pipefail

UNAME_S="$(uname -s)"
if [[ -n "${1:-}" ]]; then
    PRESET="$1"
elif [[ "${UNAME_S}" == "Darwin" ]]; then
    PRESET="macos-arm64-release"
else
    PRESET="ubuntu-gcc-release"
fi

if [[ -n "${2:-}" ]]; then
    JOBS="$2"
elif [[ "${UNAME_S}" == "Darwin" ]]; then
    JOBS="$(sysctl -n hw.ncpu)"
else
    JOBS="$(nproc)"
fi

echo "[INFO] Building preset '${PRESET}' using ${JOBS} parallel jobs..."
cmake --build --preset "${PRESET}" --parallel "${JOBS}"
