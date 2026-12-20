#!/usr/bin/env bash
# Khởi động nhanh ACV · LOGO! 8 SCADA Dashboard. Dùng: ./start.sh hoặc ./start.sh --sim
set -e
cd "$(dirname "$0")"

PY="python3"
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import sys" >/dev/null 2>&1; then
  PY="python"
fi

VENV_PY=".venv/bin/python"
[[ -f ".venv/Scripts/python.exe" ]] && VENV_PY=".venv/Scripts/python.exe"

if [[ ! -x "$VENV_PY" && ! -f "$VENV_PY" ]]; then
  "$PY" -m venv .venv
  [[ -f ".venv/Scripts/python.exe" ]] && VENV_PY=".venv/Scripts/python.exe"
  "$VENV_PY" -m pip install -q -r requirements.txt
fi

exec "$VENV_PY" app.py "$@"
