#!/usr/bin/env python3
"""SENTRY-NG resilience checks (Phase 8). Run as root:  sudo python3 experiments/resilience.py

Restarts each component while a real block is active and checks, on the switches and with
real traffic, what happens:
  1. controller restart  - installed block and forwarding survive (switches fail-secure),
                           the engine sees the controller again and keeps tracking the rule
  2. engine restart      - the active mitigation is picked up from the database and still
                           expires and is removed on time
  3. switch/lab restart  - flows are lost with the switches; the engine notices the missing
                           rule, records it, and a continuing attack is detected and blocked again
Evidence: documentation/evidence/resilience_<time>.txt
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R  # noqa: E402

R.DB = os.path.join(R.ROOT, "runtime", "resilience.db")
R.BOTTLENECK_MBPS = 0
POLICY = dict(R.POLICY, name="resilience flood guard", block_duration_seconds=45)
RESULTS = []
LOG_LINES = []


def log(msg):
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    LOG_LINES.append(line)


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def q(sql, *args):
    con = sqlite3.connect(R.DB)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute(sql, args)]
    finally:
        con.close()


def tester_mitigations():
    return q("SELECT id, status, release_reason, installed_at, released_at FROM mitigation_actions "
             "WHERE source_ip=? ORDER BY id", R.TESTER)


def block_on_switch():
    out = R.sh("ovs-ofctl -O OpenFlow13 dump-flows s1 table=0").stdout
    return f"nw_src={R.TESTER}" in out and "priority=2000" in out


def ping(host, n=3):
    r = R.sh(["python3", "network/labctl.py", "run", host, "--", "ping", "-c", str(n), "-i", "0.3", "-W", "1", R.SERVER],
             cwd=R.ROOT)
    return R.parse_ping(r.stdout)["received"] or 0


def http_ok(host):
    r = R.sh(["python3", "network/labctl.py", "run", host, "--", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
              "--max-time", "3", f"http://{R.SERVER}/"], cwd=R.ROOT)
    return r.stdout.strip() == "200"


def wait_for(pred, timeout, step=1.0):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(step)
    return None


def start_attack(seconds):
    return R.lab_popen("tester", ["python3", "network/traffic.py", "udp", "--dst", R.SERVER, "--size", "500",
                                  "--pps", "4000", "--seconds", str(seconds)], os.devnull)


def stop(p):
    proc, f = p
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    f.close()
    # labctl runs the generator inside the host namespace; make sure it is gone too
    R.sh(["pkill", "-f", f"traffic.py udp --dst {R.SERVER}"])


def installed_now():
    return [m for m in tester_mitigations() if m["status"] == "installed"]


def main():
    if os.geteuid() != 0:
        sys.exit("run as root (sudo)")
    R.sentry("stop", "all")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(R.DB + suffix):
            os.unlink(R.DB + suffix)
    R.admin("add-policy", json.dumps(POLICY))
    R.admin("safe-mode", "off")
    for comp in ("controller", "lab", "engine"):
        log(R.sentry("start", comp))
    time.sleep(3)
    check("baseline: client_2 reaches web server", ping("client_2") == 3 and http_ok("client_2"))

    # ---------------------------------------------------------------- 1. controller restart
    log("--- 1. controller restart during an active block")
    atk = start_attack(150)
    m = wait_for(installed_now, 20)
    check("attack blocked before restart", m and block_on_switch(), f"mitigation {m and m[0]['id']}")
    R.sentry("stop", "controller")
    time.sleep(2)
    check("controller down: block still on switch (fail-secure)", block_on_switch())
    check("controller down: legit forwarding continues", ping("client_2") == 3 and http_ok("client_2"))
    check("controller down: tester still blocked", ping("tester") == 0)
    time.sleep(3)
    R.sentry("start", "controller")
    seen = wait_for(lambda: len([s for s in R.ctl_status().get("switches", []) if s.get("connected")]) == 2, 20)
    check("controller back: switches reconnected", seen, json.dumps(R.ctl_status().get("switches"))[:200])
    time.sleep(12)  # > one reconciliation interval
    ms = tester_mitigations()
    active = [x for x in ms if x["status"] == "installed"]
    on_switch = block_on_switch()
    if active:
        check("controller back: mitigation still tracked and on switch", on_switch, f"mitigations={ms}")
    else:
        # if the rule was lost, the engine must have recorded why and blocked again
        reblock = wait_for(installed_now, 20)
        check("controller back: rule loss recorded and attack re-blocked", reblock and block_on_switch(), f"mitigations={ms}")
    check("controller back: legit forwarding", ping("client_2") == 3 and http_ok("client_2"))
    stop(atk)

    # ---------------------------------------------------------------- 2. engine restart
    log("--- 2. engine restart during an active block")
    before = installed_now() or wait_for(installed_now, 5)
    if not before:
        atk = start_attack(30)
        before = wait_for(installed_now, 20)
        stop(atk)
    check("block active before engine restart", before, f"{before}")
    R.sentry("stop", "engine")
    time.sleep(2)
    check("engine down: block still enforced on switch", block_on_switch() and ping("tester") == 0)
    R.sentry("start", "engine")
    time.sleep(5)
    mid = before[0]["id"] if before else None
    row = [x for x in tester_mitigations() if x["id"] == mid]
    check("engine back: same mitigation still active", row and row[0]["status"] == "installed", f"{row}")
    released = wait_for(lambda: [x for x in tester_mitigations() if x["id"] == mid and x["status"] != "installed"], 90)
    check("engine back: mitigation expired and removed on schedule",
          released and not block_on_switch(), f"{released}")
    check("after expiry: tester reachable again", ping("tester") >= 2)

    # ---------------------------------------------------------------- 3. switch/lab restart
    log("--- 3. switch (lab) restart during an active block")
    atk = start_attack(30)
    m = wait_for(installed_now, 20)
    check("block active before lab restart", m and block_on_switch())
    stop(atk)
    mid = m[0]["id"] if m else None
    R.sentry("stop", "lab")
    log(R.sentry("start", "lab"))
    time.sleep(3)
    check("lab back: block gone with the switch state", not block_on_switch())
    check("lab back: legit forwarding restored", ping("client_2") == 3 and http_ok("client_2"))
    gone = wait_for(lambda: [x for x in tester_mitigations() if x["id"] == mid and x["status"] != "installed"], 30)
    check("engine recorded the lost rule", gone and gone[0]["release_reason"], f"{gone}")
    atk = start_attack(30)
    again = wait_for(lambda: [x for x in installed_now() if x["id"] != mid], 25)
    check("continuing attack detected and blocked again after lab restart", again and block_on_switch(), f"{again}")
    stop(atk)

    R.sentry("stop", "all")
    errors = R.sh(f"grep -hE 'Traceback|ERROR' {R.ROOT}/runtime/logs/engine.log {R.ROOT}/runtime/logs/controller.log | tail -5").stdout
    passed = sum(ok for _, ok in RESULTS)
    log(f"RESULT: {passed}/{len(RESULTS)} passed")
    if errors.strip():
        log("log lines with ERROR/Traceback (review):\n" + errors)
    os.makedirs(os.path.join(R.ROOT, "documentation", "evidence"), exist_ok=True)
    path = os.path.join(R.ROOT, "documentation", "evidence",
                        f"resilience_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.txt")
    with open(path, "w") as f:
        f.write("\n".join(LOG_LINES) + "\n")
    R.sh(["chown", f"{R.OWNER}:", path])
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
