#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Python 3 is required. Set PYTHON_BIN to a supported interpreter." >&2
  exit 1
fi
if [[ ! -x .venv/bin/python ]]; then
  "$PYTHON_BIN" -m venv .venv
fi
source .venv/bin/activate
python -c 'import sys; assert sys.version_info >= (3, 10), "Python 3.10 or newer is required"'
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
exec python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-server-header
