#!/usr/bin/env bash
set -euo pipefail

# Start local Moto AWS emulator on loopback only (never expose publicly)
moto_server -H 127.0.0.1 -p 5000 &
MOTO_PID=$!
trap 'kill "$MOTO_PID" 2>/dev/null || true' EXIT

# Wait until Moto responds on 127.0.0.1:5000
python -c '
import socket, sys, time
deadline = time.time() + 30.0
while time.time() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", 5000), timeout=0.5):
            sys.exit(0)
    except OSError:
        time.sleep(0.25)
print("Timed out waiting for moto_server on 127.0.0.1:5000", file=sys.stderr)
sys.exit(1)
'

export HOST="${HOST:-0.0.0.0}"
export PORT="${PORT:-8000}"
export CG_AUDIT_DB_PATH="${CG_AUDIT_DB_PATH:-/tmp/cg_audit.db}"

# Single-worker Flask server preserves in-memory SOCStore, SessionStore, and Scenario state
exec python app.py
