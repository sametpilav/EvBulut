#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"${SCRIPT_DIR}/configure.sh" "${1:-}"
"${SCRIPT_DIR}/build.sh" "${1:-}" "${2:-}"
"${SCRIPT_DIR}/test.sh" "${1:-}" "${2:-}"
