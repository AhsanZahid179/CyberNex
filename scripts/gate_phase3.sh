#!/bin/bash
# Phase 3 verification gate. Run as root:  sudo bash scripts/gate_phase3.sh
# Starts the controller (as the invoking user) and the lab, runs the checks, tears both down.
set -u
cd "$(dirname "$0")/.."
mkdir -p documentation/evidence
exec > >(tee "documentation/evidence/gate_phase3_$(date -u +%Y%m%dT%H%M%SZ).txt") 2>&1
ROOT=$(pwd)
OWNER=${SUDO_USER:-ahsan}
LOGDIR=$ROOT/runtime/logs; mkdir -p $LOGDIR; chown $OWNER: $ROOT/runtime $LOGDIR
API="sudo -u $OWNER python3 scripts/ctlapi.py"
LAB="python3 network/labctl.py run"
pass=0; fail=0
check() { if eval "$2"; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1"; fail=$((fail+1)); fi; }

bash scripts/sentry.sh start controller || exit 1
bash scripts/sentry.sh start lab || { bash scripts/sentry.sh stop all; exit 1; }
cleanup() { bash scripts/sentry.sh stop lab; bash scripts/sentry.sh stop controller; pkill -x iperf3 2>/dev/null; }
trap cleanup EXIT

echo "== status"
$API GET /api/v1/status > /tmp/st.json; cut -c1-600 /tmp/st.json; echo
check "both switches connected" "grep -o '\"connected\": true' /tmp/st.json | wc -l | grep -qx 2"
check "unauthenticated request rejected" "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/api/v1/status | grep -qx 401"
check "wrong token rejected" "curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer nope' http://127.0.0.1:8081/api/v1/status | grep -qx 401"
check "API not reachable on non-loopback" "! ss -ltn | grep ':8081' | grep -vq '127.0.0.1'"
check "OpenFlow port bound to loopback only" "ss -ltn | grep ':6653' | grep -q '127.0.0.1' && ! ss -ltn | grep ':6653' | grep -vq '127.0.0.1'"

echo "== pingall through controller (every host to every other)"
loss=0
for src in admin_ws client_2 tester client_3 client_4 web_server; do
  for dst in 10.0.0.1 10.0.0.2 10.0.0.66 10.0.0.3 10.0.0.4 10.0.0.10; do
    $LAB $src -- ping -c1 -W2 $dst > /dev/null 2>&1 || { loss=$((loss+1)); echo "  no reply $src -> $dst"; }
  done
done
check "pingall 0 lost" "[ $loss -eq 0 ]"
check "curl h1 -> srv HTTP 200" "$LAB admin_ws -- curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://10.0.0.10/ | grep -qx 200"

echo "== flows in table 1 (forwarding) on s1"
ovs-ofctl -O OpenFlow13 dump-flows s1 | head -8
sleep 2
$API GET /api/v1/stats > /tmp/stats.json
check "flow stats received with per-source IPv4 flows" "grep -q '\"ipv4_src\": \"10.0.0.66\"' /tmp/stats.json"
check "meter support reported" "grep -q 'max_meter' /tmp/st.json || $API GET /api/v1/status | grep -q max_meter"
$API GET /api/v1/status | grep -o '"meter_features": {[^}]*}' | head -1

echo "== validation"
check "refuse protected source" "$API POST /api/v1/rules/block '{\"rule_id\":9,\"source_ip\":\"10.0.0.1\",\"dpid\":\"1\",\"hard_timeout\":60}' | grep -q protected"
check "refuse outside lab" "$API POST /api/v1/rules/block '{\"rule_id\":9,\"source_ip\":\"8.8.8.8\",\"dpid\":\"1\",\"hard_timeout\":60}' | grep -q 'lab subnet'"
check "refuse wrong ingress switch" "$API POST /api/v1/rules/block '{\"rule_id\":9,\"source_ip\":\"10.0.0.66\",\"dpid\":\"2\",\"hard_timeout\":60}' | grep -q ingress"
check "refuse unknown field" "$API POST /api/v1/rules/block '{\"rule_id\":9,\"source_ip\":\"10.0.0.66\",\"dpid\":\"1\",\"hard_timeout\":60,\"actions\":\"output:1\"}' | grep -q 'unknown field'"

echo "== block tester (10.0.0.66) on s1"
check "tester -> srv works BEFORE the block (so the block test is meaningful)" "$LAB tester -- ping -c2 -W1 10.0.0.10 > /dev/null 2>&1"
$API POST /api/v1/rules/block '{"rule_id":101,"source_ip":"10.0.0.66","dpid":"0000000000000001","hard_timeout":120}'
ovs-ofctl -O OpenFlow13 dump-flows s1 table=0 | grep -v "n_packets=.*priority=0 "
check "drop rule visible in dump-flows by cookie" "ovs-ofctl -O OpenFlow13 dump-flows s1 'table=0,cookie=0x53e7000000000065/-1' | grep -q 'priority=2000,ip,nw_src=10.0.0.66 actions=drop'"
check "duplicate rule for same source refused (409)" "$API POST /api/v1/rules/block '{\"rule_id\":102,\"source_ip\":\"10.0.0.66\",\"dpid\":\"1\",\"hard_timeout\":60}' | grep -q '^409'"
check "tester -> srv blocked" "! $LAB tester -- ping -c2 -W1 10.0.0.10 > /dev/null 2>&1"
check "tester -> srv HTTP blocked" "! $LAB tester -- curl -s --max-time 3 -o /dev/null http://10.0.0.10/"
check "h3 -> srv still works" "$LAB client_3 -- ping -c2 -W1 10.0.0.10 > /dev/null 2>&1"
check "h2 (same switch as tester) -> srv still works" "$LAB client_2 -- curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://10.0.0.10/ | grep -qx 200"
check "GET /rules shows the live rule" "$API GET /api/v1/rules | grep -q '0x53e7000000000065\|53e7000000000065'"

echo "== remove rule"
$API DELETE /api/v1/rules/101
check "rule gone from switch" "! ovs-ofctl -O OpenFlow13 dump-flows s1 'cookie=0x53e7000000000065/-1' | grep -q priority=2000"
check "tester -> srv recovered" "$LAB tester -- ping -c2 -W1 10.0.0.10 > /dev/null 2>&1"
check "forwarding flows untouched by the delete" "ovs-ofctl -O OpenFlow13 dump-flows s1 table=1 | grep -q 'priority=10'"

echo "== rate limit tester to 1000 kbps (meter)"
$API POST /api/v1/rules/ratelimit '{"rule_id":102,"source_ip":"10.0.0.66","dpid":"1","hard_timeout":120,"kbps":1000}'
ovs-ofctl -O OpenFlow13 dump-meters s1
$LAB web_server -- iperf3 -s -1 -D > /dev/null 2>&1; sleep 1
$LAB tester -- iperf3 -c 10.0.0.10 -u -b 10M -t 5 -J > /tmp/iperf_rl.json 2>/dev/null
RL=$(python3 -c "import json;d=json.load(open('/tmp/iperf_rl.json'));print(int(d['end']['sum']['bits_per_second']*(1-d['end']['sum']['lost_percent']/100)/1000))" 2>/dev/null || echo -1)
echo "  delivered ~${RL} kbps with a 10 Mbit/s offered load"
check "meter limits delivered rate (< 1500 kbps)" "[ $RL -ge 0 ] && [ $RL -lt 1500 ]"
$API DELETE /api/v1/rules/102 > /dev/null
check "meter removed with the rule" "! ovs-ofctl -O OpenFlow13 dump-meters s1 | grep -q 'meter='"
$LAB web_server -- iperf3 -s -1 -D > /dev/null 2>&1; sleep 1
$LAB tester -- iperf3 -c 10.0.0.10 -u -b 10M -t 3 -J > /tmp/iperf_free.json 2>/dev/null
FREE=$(python3 -c "import json;d=json.load(open('/tmp/iperf_free.json'));print(int(d['end']['sum']['bits_per_second']*(1-d['end']['sum']['lost_percent']/100)/1000))" 2>/dev/null || echo -1)
echo "  after removal: ~${FREE} kbps"
check "rate recovers after removal (> 5000 kbps)" "[ $FREE -gt 5000 ]"

echo "== hard_timeout backstop (rule with 10 s timeout expires by itself)"
$API POST /api/v1/rules/block '{"rule_id":103,"source_ip":"10.0.0.4","dpid":"2","hard_timeout":10}' > /dev/null
check "short rule installed" "ovs-ofctl -O OpenFlow13 dump-flows s2 | grep -q 'nw_src=10.0.0.4 actions=drop'"
sleep 12
check "short rule expired on the switch" "! ovs-ofctl -O OpenFlow13 dump-flows s2 | grep -q 'nw_src=10.0.0.4 actions=drop'"
check "controller saw the removal (hard_timeout)" "$API GET /api/v1/rules | grep -q hard_timeout"

echo
echo "RESULT: $pass passed, $fail failed"
grep -E "ERROR|Traceback" $LOGDIR/controller.log | head -5
