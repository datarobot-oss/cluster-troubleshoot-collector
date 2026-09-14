#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  echo "Missing Python: ${PYTHON_BIN} was not found on PATH." >&2
  echo "Why it is needed: the collector is a Python script using only the standard library." >&2
  exit 1
fi

if ! "${PYTHON_BIN}" - <<'PY' >/dev/null 2>&1
import sys
raise SystemExit(0 if sys.version_info >= (3, 10) else 1)
PY
then
  echo "Python 3.10 or newer is required." >&2
  echo "Why it is needed: the collector uses modern Python typing and asyncio behavior." >&2
  exit 1
fi

export ENV_FILE="${ENV_FILE:-${SCRIPT_DIR}/.env}"
exec "${PYTHON_BIN}" -B "${SCRIPT_DIR}/dr_troubleshoot_collect.py" "$@"
