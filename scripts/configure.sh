#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNAME_S="$(uname -s)"

if [[ -n "${1:-}" ]]; then
    PRESET="$1"
elif [[ "${UNAME_S}" == "Darwin" ]]; then
    PRESET="macos-arm64-release"
else
    PRESET="ubuntu-gcc-release"
fi

PREFIX_ARG=""
if [[ -n "${CMAKE_PREFIX_PATH:-}" ]]; then
    PREFIX_ARG="-DCMAKE_PREFIX_PATH=${CMAKE_PREFIX_PATH}"
elif [[ "${UNAME_S}" == "Darwin" ]] && command -v brew >/dev/null 2>&1; then
    QT_PREFIX="$(brew --prefix qt@6 2>/dev/null || true)"
    OSSL_PREFIX="$(brew --prefix openssl@3 2>/dev/null || true)"
    BREW_PREFIX="$(brew --prefix)"
    PREFIX_ARG="-DCMAKE_PREFIX_PATH=${QT_PREFIX};${OSSL_PREFIX};${BREW_PREFIX}"
fi

if [[ -n "${PREFIX_ARG}" ]]; then
    cmake --preset "${PRESET}" -S "${ROOT_DIR}" "${PREFIX_ARG}"
else
    cmake --preset "${PRESET}" -S "${ROOT_DIR}"
fi
