#!/bin/bash
# Live Demo gate: the three demo attacks, a pausing attacker and false addresses, on the real switches.
# Run as root:  sudo bash scripts/gate_demo.sh      (fresh database runtime/gate_demo.db)
set -u
cd "$(dirname "$0")/.."
mkdir -p documentation/evidence
exec > >(tee "documentation/evidence/gate_demo_$(date -u +%Y%m%dT%H%M%SZ).txt") 2>&1
OWNER=${SUDO_USER:-ahsan}
export SENTRY_DB_PATH=$(pwd)/runtime/gate_demo.db
rm -f "$SENTRY_DB_PATH" "$SENTRY_DB_PATH"-wal "$SENTRY_DB_PATH"-shm

# throwaway administrator for this gate database only
PW=$(python3 -c "import secrets; print(secrets.token_urlsafe(18))")
echo "$PW" | runuser -u "$OWNER" -- env SENTRY_DB_PATH="$SENTRY_DB_PATH" .venv/bin/flask --app backend.app create-admin gateadmin --password-stdin || exit 1

for c in controller lab engine web; do
  bash scripts/sentry.sh start $c || { bash scripts/sentry.sh stop all; exit 1; }
done
cleanup() { pkill -f "network/traffic.py" 2>/dev/null; bash scripts/sentry.sh stop all; }
trap cleanup EXIT

echo "$PW" | python3 scripts/demo_gate.py gateadmin
RC=$?
echo
echo "== log scan"
grep -hE "ERROR|Traceback" runtime/logs/web.log runtime/logs/engine.log runtime/logs/controller.log 2>/dev/null | tail -8 || true
echo "RESULT: exit $RC"
exit $RC
