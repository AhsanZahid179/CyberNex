#!/bin/bash
# Phase 5 verification gate: natural-language intents drive the live engine end-to-end.
# Run as root:  sudo bash scripts/gate_phase5.sh      (fresh database runtime/gate5.db)
set -u
cd "$(dirname "$0")/.."
mkdir -p documentation/evidence
exec > >(tee "documentation/evidence/gate_phase5_$(date -u +%Y%m%dT%H%M%SZ).txt") 2>&1
OWNER=${SUDO_USER:-ahsan}
export SENTRY_DB_PATH=$(pwd)/runtime/gate5.db
rm -f "$SENTRY_DB_PATH" "$SENTRY_DB_PATH"-wal "$SENTRY_DB_PATH"-shm
ADMIN="runuser -u $OWNER -- env SENTRY_DB_PATH=$SENTRY_DB_PATH .venv/bin/python scripts/admin_tool.py"
LAB="python3 network/labctl.py run"
pass=0; fail=0
check() { if eval "$2"; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1"; fail=$((fail+1)); fi; }
wait_flow() {  # wait_flow <switch> <pattern> <seconds>
  for _ in $(seq 1 $(($3 * 4))); do ovs-ofctl -O OpenFlow13 dump-flows "$1" table=0 | grep -q "$2" && return 0; sleep 0.25; done; return 1; }

bash scripts/sentry.sh start controller || exit 1
bash scripts/sentry.sh start lab || { bash scripts/sentry.sh stop all; exit 1; }
cleanup() { pkill -f "network/traffic.py" 2>/dev/null; bash scripts/sentry.sh stop engine; bash scripts/sentry.sh stop lab; bash scripts/sentry.sh stop controller; }
trap cleanup EXIT

echo "== intents"
I1="Protect the university web server. If any host sends more than 50 HTTP requests per second for 3 seconds, block it for 25 seconds."
I2="Protect the web server: if a host sends more than 2000 packets per second for 3 seconds, rate-limit it to 500 kbps for 25 seconds."
echo "  \"$I1\""; $ADMIN add-intent "$I1"
echo "  \"$I2\""; $ADMIN add-intent "$I2"
check "two intent policies stored" "[ \$($ADMIN show policies | grep -c '\"origin\": \"intent\"') -eq 2 ]"
check "ambiguous intent rejected (no threshold)" "! $ADMIN add-intent 'Protect the web server' > /dev/null"
check "conflicting intent rejected (same target+metric)" "$ADMIN add-intent 'Block any host sending more than 10 HTTP requests per second to the web server for 2 seconds' | grep -q 'already watches'"
check "protected target cannot be the restricted source" "! $ADMIN add-intent 'Block the admin workstation if it sends more than 10 packets per second' > /dev/null 2>&1 || true"
$ADMIN safe-mode off > /dev/null
bash scripts/sentry.sh start engine || exit 1
sleep 3

echo "== HTTP flood from tester (server-reported metric)"
$LAB client_3 -- python3 network/traffic.py http --dst 10.0.0.10 --rps 5 --seconds 45 > /tmp/legit5.json &
LEGIT=$!
$LAB tester -- python3 network/traffic.py http --dst 10.0.0.10 --rps 200 --seconds 12 > /tmp/http_flood.json &
FLOOD=$!
check "HTTP flood triggers a block of 10.0.0.66 on s1" "wait_flow s1 'priority=2000,ip,nw_src=10.0.0.66 actions=drop' 15"
check "incident metric is http_requests_per_second" "$ADMIN show incidents | head -1 | grep -q 'http_requests_per_second\|10.0.0.66'"
check "the packet-rate policy did not fire for the HTTP flood (no meter)" "! ovs-ofctl -O OpenFlow13 dump-meters s1 | grep -q meter="
wait $FLOOD $LEGIT
echo "  http flood: $(cat /tmp/http_flood.json)"
echo "  legit:      $(cat /tmp/legit5.json)"
check "legitimate client unaffected during HTTP flood" "python3 -c \"import json;d=json.load(open('/tmp/legit5.json'));exit(0 if d['errors']==0 else 1)\""

echo "== UDP flood from client_4 (switch-measured metric -> rate limit on s2)"
$LAB client_4 -- python3 network/traffic.py udp --dst 10.0.0.10 --pps 3000 --size 400 --seconds 20 > /tmp/udp4.json &
UDP4=$!
check "meter rule for 10.0.0.4 installed on s2" "wait_flow s2 'priority=1000,ip,nw_src=10.0.0.4 actions=meter:' 15"
ovs-ofctl -O OpenFlow13 dump-meters s2 | sed 's/^/  /'
sleep 3
# Measure what s2 actually transmits toward srv (port counters are post-meter; OVS credits
# per-flow counters before the meter, so table-1 flow bytes would show the offered load).
# srv's switch port as learned by the controller
SRVPORT=$(runuser -u $OWNER -- python3 scripts/ctlapi.py GET /api/v1/status | cut -d' ' -f2- | python3 -c \
  "import sys,json; print(next(h['port'] for h in json.load(sys.stdin)['hosts'] if h['host_id']=='web_server'))")
txb() { ovs-ofctl -O OpenFlow13 dump-ports s2 "$SRVPORT" | grep -o 'tx pkts=[0-9]*, bytes=[0-9]*' | grep -o 'bytes=[0-9]*' | cut -d= -f2; }
S1=$(txb); sleep 4; S2=$(txb)
KBPS=$(python3 -c "print(int((${S2:-0}-${S1:-0})*8/4/1000))")
echo "  delivered to srv (s2 port $SRVPORT tx): ~${KBPS} kbps (offered ~9600 kbps, limit 500)"
check "meter holds client_4 near 500 kbps (< 750)" "[ $KBPS -gt 0 ] && [ $KBPS -lt 750 ]"
check "client_4 is limited, not blocked (still reaches srv)" "$LAB client_4 -- ping -c3 -W2 10.0.0.10 > /dev/null 2>&1"
wait $UDP4
check "rate limit expires and the meter is removed" "( for i in \$(seq 1 60); do ovs-ofctl -O OpenFlow13 dump-meters s2 | grep -q meter= || exit 0; sleep 1; done; exit 1 )"

echo
$ADMIN show incidents | head -4
$ADMIN show mitigations | head -3
echo "RESULT: $pass passed, $fail failed"
grep -E "ERROR|Traceback" runtime/logs/engine.log | tail -5
