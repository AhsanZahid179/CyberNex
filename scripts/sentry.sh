#!/bin/bash
# SENTRY-NG service manager.  Run with sudo (the lab needs root; everything else runs as the owner).
#
#   sudo bash scripts/sentry.sh start   [controller|lab|engine|web|all]   (default all)
#   sudo bash scripts/sentry.sh stop    [controller|lab|engine|web|all]
#   sudo bash scripts/sentry.sh status
#
# Logs: runtime/logs/<component>.log     PIDs: runtime/<component>.pid
set -u
umask 077  # databases, logs, pid files and lab state are owner-only
cd "$(dirname "$0")/.."
ROOT=$(pwd)
OWNER=${SENTRY_OWNER:-${SUDO_USER:-$(stat -c %U "$ROOT")}}
RUN=$ROOT/runtime
LOGS=$RUN/logs
mkdir -p "$LOGS"; chown "$OWNER": "$RUN" "$LOGS"; chmod 700 "$RUN" "$LOGS"

if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 2; fi

as_owner() { runuser -u "$OWNER" -- "$@"; }
# Optional overrides passed through to the Python services (used by gate/experiment runs).
PASSENV=(env)
for v in SENTRY_DB_PATH SENTRY_LOG_LEVEL SENTRY_IDLE_MINUTES SENTRY_SESSION_MAX_HOURS; do [ -n "${!v:-}" ] && PASSENV+=("$v=${!v}"); done
pidfile() { echo "$RUN/$1.pid"; }
marker() {  # text that must appear in the component's command line
  case $1 in controller) echo "controller/run_controller.py" ;; lab) echo "network/topology.py" ;;
             engine) echo "security.engine_service" ;; web) echo "backend.serve" ;; esac; }
# A pid file alone is not proof: after a WSL restart pids are reused by unrelated processes,
# so the pid's command line must match the component before we trust (or signal) it.
running() {
  local f pid; f=$(pidfile "$1"); [ -f "$f" ] || return 1
  pid=$(cat "$f"); [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -qF "$(marker "$1")"
}

wait_for() {  # wait_for <seconds> <command...>
  local t=$1; shift
  for _ in $(seq 1 $((t * 2))); do "$@" > /dev/null 2>&1 && return 0; sleep 0.5; done
  return 1
}

api_up() { curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/api/v1/status | grep -qx 401; }
switches_connected() {
  as_owner python3 scripts/ctlapi.py GET /api/v1/status | grep -o '"connected": true' | wc -l | grep -qx 2
}
web_up() { curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5000/login | grep -qx 200; }

start_one() {
  local c=$1
  if running "$c"; then echo "$c: already running (pid $(cat "$(pidfile "$c")"))"; return 0; fi
  case $c in
    controller)
      setsid runuser -u "$OWNER" -- "$ROOT/.venv-controller/bin/python" controller/run_controller.py \
        >> "$LOGS/controller.log" 2>&1 < /dev/null &
      echo $! > "$(pidfile controller)"
      wait_for 15 api_up && echo "controller: up (REST 127.0.0.1:8081, OpenFlow 127.0.0.1:6653)" \
        || { echo "controller: FAILED to start, see $LOGS/controller.log"; return 1; } ;;
    lab)
      # The s1-s2 trunk is shaped to 10 Mbit/s, like a small hosting plan, so a flood visibly
      # slows the website down. SENTRY_LAB_BOTTLENECK_MBPS overrides it (0 = unshaped).
      SUDO_UID=$(id -u "$OWNER") SUDO_GID=$(id -g "$OWNER") setsid python3 network/topology.py \
        --bottleneck "${SENTRY_LAB_BOTTLENECK_MBPS:-10}" >> "$LOGS/lab.log" 2>&1 < /dev/null &
      echo $! > "$(pidfile lab)"
      wait_for 40 test -f "$RUN/lab.json" || { echo "lab: FAILED to start, see $LOGS/lab.log"; return 1; }
      if running controller; then
        wait_for 30 switches_connected && echo "lab: up, both switches connected to the controller" \
          || { echo "lab: up, but switches did NOT connect within 30 s"; return 1; }
      else
        echo "lab: up (controller not running: switches are in secure fail mode, no new flows)"
      fi ;;
    engine)
      setsid runuser -u "$OWNER" -- "${PASSENV[@]}" "$ROOT/.venv/bin/python" -m security.engine_service \
        >> "$LOGS/engine.log" 2>&1 < /dev/null &
      echo $! > "$(pidfile engine)"
      sleep 2; running engine && echo "engine: up" || { echo "engine: FAILED, see $LOGS/engine.log"; return 1; } ;;
    web)
      setsid runuser -u "$OWNER" -- "${PASSENV[@]}" "$ROOT/.venv/bin/python" -m backend.serve \
        >> "$LOGS/web.log" 2>&1 < /dev/null &
      echo $! > "$(pidfile web)"
      wait_for 20 web_up && echo "web: up on http://127.0.0.1:5000" \
        || { echo "web: FAILED, see $LOGS/web.log"; return 1; } ;;
    *) echo "unknown component $c"; return 2 ;;
  esac
}

stop_one() {
  local c=$1 f pid
  f=$(pidfile "$c")
  if ! running "$c"; then rm -f "$f"; echo "$c: not running"; return 0; fi
  pid=$(cat "$f")
  # setsid made each component its own process group: signal the whole group
  kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid"
  for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  if kill -0 "$pid" 2>/dev/null; then kill -KILL -- "-$pid" 2>/dev/null; echo "$c: killed"; else echo "$c: stopped"; fi
  rm -f "$f"
  [ "$c" = lab ] && { mn -c > /dev/null 2>&1; rm -f "$RUN/lab.json" "$RUN/web_metrics.sock" "$RUN/demo.sock"; }
  return 0
}

ORDER_START="controller lab engine web"
ORDER_STOP="web engine lab controller"
cmd=${1:-status}; target=${2:-all}
case $cmd in
  start)
    if [ "$target" = all ]; then for c in $ORDER_START; do start_one "$c" || exit 1; done; else start_one "$target"; fi ;;
  stop)
    if [ "$target" = all ]; then for c in $ORDER_STOP; do stop_one "$c"; done; else stop_one "$target"; fi ;;
  restart)
    "$0" stop "$target"; "$0" start "$target" ;;
  status)
    for c in $ORDER_START; do
      if running "$c"; then echo "$c: running (pid $(cat "$(pidfile "$c")"))"; else echo "$c: stopped"; fi
    done ;;
  *) echo "usage: sudo bash scripts/sentry.sh {start|stop|restart|status} [controller|lab|engine|web|all]"; exit 2 ;;
esac
