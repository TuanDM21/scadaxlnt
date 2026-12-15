#!/bin/zsh
# Khởi động LOGO! Dashboard.  Dùng:  ./start.sh   hoặc  ./start.sh --sim
cd "$(dirname "$0")"
if [ ! -d .venv ]; then
  python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt
fi
exec .venv/bin/python app.py "$@"
