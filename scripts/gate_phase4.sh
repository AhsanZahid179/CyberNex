#!/bin/bash
# Phase 4 verification gate (live network). Run as root:  sudo bash scripts/gate_phase4.sh
# Uses a fresh database (runtime/gate4.db) so the demo database is not touched.
set -u
cd "$(dirname "$0")/.."
mkdir -p documentation/evidence
exec > >(tee "documentation/evidence/gate_phase4_$(date -u +%Y%m%dT%H%M%SZ).txt") 2>&1
OWNER=${SUDO_USER:-ahsan}
export SENTRY_DB_PATH=$(pwd)/runtime/gate4.db
rm -f "$SENTRY_DB_PATH" "$SENTRY_DB_PATH"-wal "$SENTRY_DB_PATH"-shm
ADMIN="runuser -u $OWNER -- env SENTRY_DB_PATH=$SENTRY_DB_PATH .venv/bin/python scripts/admin_tool.py"
LAB="python3 network/labctl.py run"
pass=0; fail=0
check() { if eval "$2"; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1"; fail=$((fail+1)); fi; }
ts() { date +%s.%N; }
mitigation_status() { $ADMIN show mitigations | head -1 | python3 -c "import sys,json; l=sys.stdin.read().strip(); print(json.loads(l)['status'] if l else 'none')"; }

bash scripts/sentry.sh start controller || exit 1
bash scripts/sentry.sh start lab || { bash scripts/sentry.sh stop all; exit 1; }
cleanup() { pkill -f "network/traffic.py" 2>/dev/null; bash scripts/sentry.sh stop engine; bash scripts/sentry.sh stop lab; bash scripts/sentry.sh stop controller; }
trap cleanup EXIT

$ADMIN add-policy '{"name":"Protect web server (pps)","target":"web_server","metric":"packets_per_second","threshold":1000,"duration_seconds":3,"response":"temporary_block","block_duration_seconds":20}' > /dev/null
check "policy stored" "$ADMIN show policies | grep -q 'Protect web server'"

echo "== A. safe mode ON (default): detect only"
bash scripts/sentry.sh start engine || exit 1
sleep 3
$LAB tester -- python3 network/traffic.py udp --dst 10.0.0.10 --pps 3000 --seconds 8
sleep 2
check "incident raised while in safe mode" "$ADMIN show incidents | grep -q '\"level\": \"critical\"'"
check "incident suppressed by safe_mode guard" "$ADMIN show incidents | head -1 | grep -q '\"guard\": \"safe_mode\"'"
check "no rule installed in safe mode" "! ovs-ofctl -O OpenFlow13 dump-flows s1 table=0 | grep -q 'priority=2000'"
check "tester still reaches srv in safe mode" "$LAB tester -- ping -c1 -W1 10.0.0.10 > /dev/null"
sleep 7  # let that incident close

echo "== B. enforcement ON: flood from tester while client_3 browses"
$ADMIN safe-mode off
$LAB client_3 -- python3 network/traffic.py http --dst 10.0.0.10 --rps 5 --seconds 70 > /tmp/legit.json &
LEGIT=$!
sleep 2
T0=$(ts)
$LAB tester -- python3 network/traffic.py udp --dst 10.0.0.10 --pps 3000 --seconds 15 > /tmp/flood.json &
FLOOD=$!
T_INSTALL=""
for i in $(seq 1 60); do
  if ovs-ofctl -O OpenFlow13 dump-flows s1 table=0 | grep -q 'priority=2000,ip,nw_src=10.0.0.66 actions=drop'; then T_INSTALL=$(ts); break; fi
  sleep 0.25
done
if [ -n "$T_INSTALL" ]; then echo "  rule on s1 after $(python3 -c "print(round($T_INSTALL-$T0,2))") s (flood start -> verified drop rule visible)"; fi
check "drop rule for 10.0.0.66 installed on s1" "[ -n '$T_INSTALL' ]"
check "rule carries a SENTRY-NG cookie" "ovs-ofctl -O OpenFlow13 dump-flows s1 table=0 | grep 'nw_src=10.0.0.66' | grep -q 'cookie=0x53e7'"
check "no rule for the legitimate client" "! ovs-ofctl -O OpenFlow13 dump-flows s2 table=0 | grep -q 'nw_src=10.0.0.3'"
check "tester -> srv blocked while mitigated" "! $LAB tester -- ping -c2 -W1 10.0.0.10 > /dev/null 2>&1"
check "client_3 -> srv still served while tester blocked" "$LAB client_3 -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://10.0.0.10/ | grep -qx 200"
check "client_2 (same switch as tester) unaffected" "$LAB client_2 -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://10.0.0.10/ | grep -qx 200"
check "mitigation recorded as installed" "[ \"\$(mitigation_status)\" = installed ]"
wait $FLOOD
echo "  flood: $(cat /tmp/flood.json)"

echo "== C. expiry and recovery"
T_REMOVED=""
for i in $(seq 1 120); do
  if ! ovs-ofctl -O OpenFlow13 dump-flows s1 table=0 | grep -q 'nw_src=10.0.0.66'; then T_REMOVED=$(ts); break; fi
  sleep 0.5
done
[ -n "$T_REMOVED" ] && [ -n "$T_INSTALL" ] && echo "  rule removed $(python3 -c "print(round($T_REMOVED-$T_INSTALL,1))") s after install (policy: 20 s)"
check "rule removed after the restriction period" "[ -n '$T_REMOVED' ]"
check "mitigation released with reason expired" "$ADMIN show mitigations | head -1 | grep -q '\"reason\": \"expired\"'"
check "tester reaches srv again" "$LAB tester -- ping -c2 -W1 10.0.0.10 > /dev/null 2>&1"
sleep 8
check "incident recovered (closed after sustained normal traffic)" "$ADMIN show incidents | head -1 | grep -q '\"status\": \"recovered\"'"
wait $LEGIT
echo "  legitimate client: $(cat /tmp/legit.json)"
check "legitimate client had no failed requests" "python3 -c \"import json;d=json.load(open('/tmp/legit.json'));exit(0 if d['errors']==0 else 1)\""

echo "== D. protected source is never blocked"
$LAB admin_ws -- python3 network/traffic.py udp --dst 10.0.0.10 --pps 3000 --seconds 7 > /dev/null
sleep 2
check "no rule for admin workstation" "! ovs-ofctl -O OpenFlow13 dump-flows s1 table=0 | grep -q 'nw_src=10.0.0.1 '"
check "incident for admin_ws suppressed (protected_source)" "$ADMIN show incidents | grep '10.0.0.1\"' | head -1 | grep -q protected_source"

echo
$ADMIN show incidents | head -3
$ADMIN show mitigations | head -2
echo "engine: $($ADMIN show engine)"
echo "RESULT: $pass passed, $fail failed"
grep -E "ERROR|Traceback" runtime/logs/engine.log | tail -5
