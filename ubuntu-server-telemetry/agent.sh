#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
export UBUNTU_SERVER_ROLE="${UBUNTU_SERVER_ROLE:-generic_server}"
exec python3 main.py "$@"
