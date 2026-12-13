#!/usr/bin/env bash
set -euo pipefail

# Single-worker / single-instance guard: ThreatGuard holds SOCStore, SessionStore,
# and ScenarioSessionManager in-process, so multi-worker startup is refused.
if [ "${WEB_CONCURRENCY:-1}" -gt 1 ] || [ "${WORKERS:-1}" -gt 1 ]; then
    echo "ERROR: ThreatGuard requires single-worker mode (WEB_CONCURRENCY=1, WORKERS=1)." >&2
    exit 1
fi
export WEB_CONCURRENCY=1
export WORKERS=1

LOCK_FILE="${CG_INSTANCE_LOCK_FILE:-/tmp/threatguard.lock}"
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        echo "ERROR: Another ThreatGuard instance already holds $LOCK_FILE." >&2
        exit 1
    fi
fi

# Start scoped local Moto AWS emulator on loopback only (never expose publicly)
python scripts/start_moto.py -H 127.0.0.1 -p 5000 &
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
print("Timed out waiting for scoped Moto on 127.0.0.1:5000", file=sys.stderr)
sys.exit(1)
'

export HOST="${HOST:-0.0.0.0}"
export PORT="${PORT:-8000}"
export CG_AUDIT_DB_PATH="${CG_AUDIT_DB_PATH:-/tmp/cg_audit.db}"
export THREATGUARD_MODEL_PATH="${THREATGUARD_MODEL_PATH:-/app/models/runtime_v2.joblib}"

# Single-worker Flask server preserves in-memory SOCStore, SessionStore, and Scenario state
exec python app.py
