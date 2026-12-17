#!/bin/bash
# Browser UI check against a live attack scenario, then with the controller offline.
# Run as root:  sudo bash scripts/ui_scenario.sh      (fresh database runtime/ui.db)
# Screenshots: documentation/screenshots/
set -u
cd "$(dirname "$0")/.."
OWNER=${SUDO_USER:-ahsan}
export SENTRY_DB_PATH=$(pwd)/runtime/ui.db
rm -f "$SENTRY_DB_PATH" "$SENTRY_DB_PATH"-wal "$SENTRY_DB_PATH"-shm
SHOTS=documentation/screenshots
mkdir -p "$SHOTS"; chown "$OWNER" "$SHOTS"
ADMIN="runuser -u $OWNER -- env SENTRY_DB_PATH=$SENTRY_DB_PATH .venv/bin/python scripts/admin_tool.py"
LAB="python3 network/labctl.py run"
UI="runuser -u $OWNER -- .venv-ui/bin/python scripts/ui_check.py uiadmin $SHOTS"
PW=$(python3 -c "import secrets; print(secrets.token_urlsafe(18))")
echo "$PW" | runuser -u "$OWNER" -- env SENTRY_DB_PATH="$SENTRY_DB_PATH" .venv/bin/flask --app backend.app create-admin uiadmin --password-stdin || exit 1

$ADMIN add-intent "Protect the university web server. If any host sends more than 50 HTTP requests per second for 3 seconds, block it for 40 seconds." > /dev/null
$ADMIN add-intent "Protect the web server: if a host sends more than 2000 packets per second for 3 seconds, rate-limit it to 500 kbps for 40 seconds." > /dev/null
$ADMIN safe-mode off > /dev/null
for c in controller lab engine web; do bash scripts/sentry.sh start $c || { bash scripts/sentry.sh stop all; exit 1; }; done
trap 'pkill -f network/traffic.py 2>/dev/null; bash scripts/sentry.sh stop all' EXIT
RC=0

echo "== background traffic + attacks"
$LAB client_3 -- python3 network/traffic.py http --dst 10.0.0.10 --rps 8 --seconds 70 > /dev/null &
$LAB client_2 -- python3 network/traffic.py udp --dst 10.0.0.10 --pps 300 --size 300 --seconds 70 > /dev/null &
sleep 12
$LAB tester -- python3 network/traffic.py http --dst 10.0.0.10 --rps 200 --seconds 12 > /dev/null &
$LAB client_4 -- python3 network/traffic.py udp --dst 10.0.0.10 --pps 3000 --size 400 --seconds 16 > /dev/null &
sleep 18
echo "== UI with an active block and rate limit"
echo "$PW" | $UI || RC=1

echo "== UI with the controller offline"
bash scripts/sentry.sh stop controller
sleep 6
echo "$PW" | $UI --tag offline- || RC=1

echo "== inactivity sign-out (web app restarted with a 1 minute idle timeout)"
bash scripts/sentry.sh stop web
SENTRY_IDLE_MINUTES=1 bash scripts/sentry.sh start web || RC=1
echo "$PW" | $UI --tag idle- --idle-test || RC=1
for f in "$SHOTS"/idle-*.png; do  # keep only the two idle screenshots from that run
  case "$(basename "$f")" in idle-idle-warning.png|idle-idle-signed-out.png) ;; *) rm -f "$f" ;; esac
done
chown -R "$OWNER" "$SHOTS"
ls "$SHOTS"
echo "RESULT: exit $RC"
exit $RC
