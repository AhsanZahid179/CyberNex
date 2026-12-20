#!/bin/bash
# Every full system test, one after the other, with the normal project setup (about 30 minutes).
#   sudo bash scripts/full_check.sh
# Each test uses its own database, so your accounts, policies and incidents are not touched.
# CYBERNEX is stopped first and started again at the end.
set -u
cd "$(dirname "$0")/.."
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 2; }
OWNER=${SUDO_USER:-$(stat -c %U .)}
DIR=documentation/evidence; mkdir -p "$DIR" runtime/logs
OUT=$DIR/full_check_$(date +%Y%m%d_%H%M%S).txt
LOG=${OUT%.txt}_log.txt
say() { echo "$*" | tee -a "$OUT"; }
run() {  # run <name> <command...>
  local name=$1; shift
  local from; from=$(wc -l < "$LOG")
  echo "... $name"
  "$@" >> "$LOG" 2>&1 < /dev/null
  local rc=$?
  tail -n +$((from + 1)) "$LOG" > /tmp/full_check_part.txt
  say ""; say "## $name   ($(date '+%d %B %Y, %H:%M'))   exit code $rc"
  grep -E "RESULT:|^Ran [0-9]+ tests|^OK|^FAILED" /tmp/full_check_part.txt | grep -v "RESULT: exit" | tee -a "$OUT"
  grep -E "FAIL  |  problem:|^ERROR:|^FAIL:" /tmp/full_check_part.txt | tee -a "$OUT"
}
: > "$LOG"
say "CYBERNEX full check, started $(date '+%d %B %Y, %H:%M')"
say "Version: $(runuser -u "$OWNER" -- git rev-parse --short HEAD), changed files: $(runuser -u "$OWNER" -- git status --short --untracked-files=no | wc -l)"
bash scripts/sentry.sh stop all
run "Automated tests" runuser -u "$OWNER" -- .venv/bin/python -B -m unittest discover -s tests
run "Controller (gate 3)" bash scripts/gate_phase3.sh
run "Engine (gate 4)" bash scripts/gate_phase4.sh
run "Policies (gate 5)" bash scripts/gate_phase5.sh
run "Web app (gate 6)" bash scripts/gate_phase6.sh
run "Live Demo and false addresses" bash scripts/gate_demo.sh
run "Restarting parts during an attack" python3 experiments/resilience.py
run "Every page in a real browser" bash scripts/ui_scenario.sh
say ""; say "Finished $(date '+%d %B %Y, %H:%M')"
rm -f /tmp/full_check_part.txt
chown -R "$OWNER": "$DIR" runtime/logs
bash scripts/sentry.sh start all
echo; echo "Results: $OUT"
