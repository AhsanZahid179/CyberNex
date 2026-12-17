#!/usr/bin/env python3
"""SENTRY-NG experiment runner (Phase 8). Run as root with the system Python:

    sudo python3 experiments/runner.py --runs 5                  # all scenarios
    sudo python3 experiments/runner.py --runs 1 --scenarios B_fixed_flood

The lab is started with a 10 Mbit/s trunk between s1 and s2 (tc shaping), so an undefended
flood from the tester (on s1) congests the path that a legitimate client (client_2, also on
s1) uses to reach the web server (on s2).

Every run starts from a fresh database and a freshly started engine, so repeat-offender
escalation or learned baselines from one run cannot influence the next. All timings come
from real timestamps: traffic-generator segment start times (inside the lab hosts) and the
engine's database rows (same kernel clock).

Results: experiments/results/runs.jsonl (one JSON object per run, appended),
         experiments/results/summary.json and summary.md (recomputed from all runs),
         experiments/results/raw/<run_id>.json (generator/ping outputs; not committed).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "experiments", "results")
RAW = os.path.join(RESULTS, "raw")
DB = os.path.join(ROOT, "runtime", "experiment.db")
OWNER = os.environ.get("SUDO_USER") or "ahsan"
BOTTLENECK_MBPS = 10
TESTER, LEGIT, NOISY, SERVER = "10.0.0.66", "10.0.0.2", "10.0.0.3", "10.0.0.10"

POLICY = {"name": "web_server UDP flood guard", "target": "web_server", "metric": "packets_per_second",
          "threshold": 2000, "duration_seconds": 3, "response": "temporary_block", "block_duration_seconds": 20,
          "warning_ratio": 0.8, "enabled": True}

# attack: None | ("flood", pps, seconds) | ("profile", "rate:secs,...", index of the attack segment)
SCENARIOS = {
    "A0_no_attack":            dict(safe_mode=True,  detection="fixed_threshold",   attack=None),
    "A_flood_no_enforcement":  dict(safe_mode=True,  detection="fixed_threshold",   attack=("flood", 4000, 20)),
    "B_fixed_flood":           dict(safe_mode=False, detection="fixed_threshold",   attack=("flood", 4000, 20)),
    "B_fixed_subthreshold":    dict(safe_mode=False, detection="fixed_threshold",   attack=("profile", "100:30,1500:20", 1)),
    "B_adaptive_subthreshold": dict(safe_mode=False, detection="adaptive_baseline", attack=("profile", "100:30,1500:20", 1)),
}
ATTACK_SECONDS = 20
PACKET_SIZE = 500  # bytes on the wire: 4000 pkt/s = 16 Mbit/s offered, 1500 pkt/s = 6 Mbit/s
NOISY_PROFILE = "150:8,350:8,100:8,300:8,200:8,250:15"  # legitimate, variable sender (false-positive probe)
RECOVERY_WAIT = 45  # seconds after the attack ends to wait for the incident to close


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)


def as_owner(args, env=None):
    base = ["runuser", "-u", OWNER, "--", "env", f"SENTRY_DB_PATH={DB}"] + (env or [])
    return sh(base + args, cwd=ROOT)


def admin(*args):
    r = as_owner([".venv/bin/python", "scripts/admin_tool.py", *args])
    if r.returncode != 0:
        raise RuntimeError(f"admin_tool {args}: {r.stdout} {r.stderr}")
    return r.stdout


def sentry(cmd, comp):
    env = dict(os.environ, SENTRY_DB_PATH=DB, SENTRY_LAB_BOTTLENECK_MBPS=str(BOTTLENECK_MBPS))
    r = subprocess.run(["bash", "scripts/sentry.sh", cmd, comp], cwd=ROOT, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"sentry.sh {cmd} {comp}: {r.stdout} {r.stderr}")
    return r.stdout.strip()


def lab_popen(host, argv, out_path):
    f = open(out_path, "w")
    return subprocess.Popen(["python3", "network/labctl.py", "run", host, "--", *argv], cwd=ROOT,
                            stdout=f, stderr=subprocess.STDOUT), f


def ctl_status():
    r = as_owner(["python3", "scripts/ctlapi.py", "GET", "/api/v1/status"])
    return json.loads(r.stdout.split(" ", 1)[1]) if r.returncode == 0 else {}


def managed_rules():
    r = as_owner(["python3", "scripts/ctlapi.py", "GET", "/api/v1/rules"])
    try:
        data = json.loads(r.stdout.split(" ", 1)[1])
        return sum(len(v) for v in (data.get("switches") or {}).values())
    except (ValueError, IndexError, AttributeError):
        return -1


def port_tx_bytes(switch, port):
    out = sh(f"ovs-ofctl -O OpenFlow13 dump-ports {switch} {port}").stdout
    m = re.search(r"tx pkts=\d+, bytes=(\d+)", out)
    return int(m.group(1)) if m else None


def parse_ping(text):
    loss = re.search(r"([\d.]+)% packet loss", text)
    rtt = re.search(r"= [\d.]+/([\d.]+)/([\d.]+)/", text)
    tx = re.search(r"(\d+) packets transmitted, (\d+) received", text)
    return {"loss_pct": float(loss.group(1)) if loss else None,
            "rtt_avg_ms": float(rtt.group(1)) if rtt else None, "rtt_max_ms": float(rtt.group(2)) if rtt else None,
            "sent": int(tx.group(1)) if tx else None, "received": int(tx.group(2)) if tx else None}


def last_json(path):
    with open(path) as f:
        for line in reversed(f.read().strip().splitlines()):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


def ts(value):
    if value is None:
        return None
    dt = datetime.fromisoformat(str(value))
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def fresh_engine(cfg):
    sentry("stop", "engine")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(DB + suffix):
            os.unlink(DB + suffix)
    admin("add-policy", json.dumps(POLICY))  # creates and initialises the database
    admin("safe-mode", "on" if cfg["safe_mode"] else "off")
    admin("detection-mode", cfg["detection"])
    sentry("start", "engine")


def collect(attack_start, attack_end, run_end):
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    inc = [dict(r) for r in con.execute("SELECT id, source_ip, threat_level, status, opened_at, closed_at, "
                                         "detection_method, observed_value, threshold FROM security_incidents")]
    mit = [dict(r) for r in con.execute("SELECT id, source_ip, kind, status, origin, requested_at, installed_at, "
                                         "released_at, release_reason FROM mitigation_actions")]
    con.close()
    return inc, mit


def run_once(name, cfg, run_no, srv_port):
    run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{name}_{run_no}"
    raw = os.path.join(RAW, run_id)
    os.makedirs(raw, exist_ok=True)
    fresh_engine(cfg)
    assert managed_rules() == 0, "managed rules left on the switches from a previous run"
    time.sleep(3)

    procs = []
    noisy = lab_popen("client_3", ["python3", "network/traffic.py", "udp", "--dst", SERVER, "--size", "300",
                                   "--profile", NOISY_PROFILE], os.path.join(raw, "noisy.json"))
    procs.append(noisy)
    attack = cfg["attack"]
    t_launch = time.time()
    tester = None
    if attack and attack[0] == "flood":
        tester = lab_popen("tester", ["python3", "network/traffic.py", "udp", "--dst", SERVER, "--size", str(PACKET_SIZE),
                                      "--pps", str(attack[1]), "--seconds", str(attack[2])], os.path.join(raw, "attack.json"))
        planned_start = t_launch
    elif attack and attack[0] == "profile":
        tester = lab_popen("tester", ["python3", "network/traffic.py", "udp", "--dst", SERVER, "--size", str(PACKET_SIZE),
                                      "--profile", attack[1]], os.path.join(raw, "attack.json"))
        warm = sum(float(seg.split(":")[1]) for seg in attack[1].split(",")[:attack[2]])
        planned_start = t_launch + warm
        time.sleep(warm)
    else:
        planned_start = t_launch
    if tester:
        procs.append(tester)

    # legitimate client during the attack window: HTTP 10 req/s + ping 5/s (both cross the trunk)
    b0 = port_tx_bytes("s2", srv_port)
    t_b0 = time.time()
    legit = lab_popen("client_2", ["python3", "network/traffic.py", "http", "--dst", SERVER, "--rps", "10",
                                   "--seconds", str(ATTACK_SECONDS)], os.path.join(raw, "legit_http.json"))
    ping = lab_popen("client_2", ["ping", "-i", "0.2", "-w", str(ATTACK_SECONDS), "-W", "1", SERVER],
                     os.path.join(raw, "legit_ping.txt"))
    for p, f in (legit, ping):
        p.wait()
        f.close()
    b1 = port_tx_bytes("s2", srv_port)
    delivered_kbps = round((b1 - b0) * 8 / 1000 / (time.time() - t_b0), 1) if None not in (b0, b1) else None
    if tester:
        tester[0].wait()
        tester[1].close()

    attack_json = last_json(os.path.join(raw, "attack.json")) if tester else None
    if attack_json and attack and attack[0] == "profile":
        attack_start = attack_json["segments"][attack[2]]["started"]
    elif attack_json:
        attack_start = t_launch + 0.0
    else:
        attack_start = planned_start
    attack_end = attack_start + ATTACK_SECONDS

    # wait for recovery (incident closed) or timeout
    deadline = time.time() + RECOVERY_WAIT
    while time.time() < deadline:
        inc, _ = collect(attack_start, attack_end, None)
        tester_inc = [i for i in inc if i["source_ip"] == TESTER]
        if (not attack) or (tester_inc and all(i["closed_at"] for i in tester_inc)) or \
                (attack and not tester_inc and time.time() > attack_end + 10):
            break
        time.sleep(1)
    noisy[0].wait()
    noisy[1].close()
    inc, mit = collect(attack_start, attack_end, time.time())

    t_inc = sorted((i for i in inc if i["source_ip"] == TESTER), key=lambda i: i["opened_at"])
    t_mit = sorted((m for m in mit if m["source_ip"] == TESTER and m["installed_at"]), key=lambda m: m["installed_at"])
    fp_inc = [i for i in inc if i["source_ip"] != TESTER and i["threat_level"] == "critical"]
    fp_mit = [m for m in mit if m["source_ip"] != TESTER]
    first_inc, first_mit = (t_inc[0] if t_inc else None), (t_mit[0] if t_mit else None)
    critical = [i for i in t_inc if i["threat_level"] == "critical"]
    # detection time = first flag (incident opened) of an attack that reached CRITICAL; a
    # WARNING-only incident is not a detection (it is reported as warning_only instead)
    detection_s = round(ts(first_inc["opened_at"]) - attack_start, 2) if critical else None
    mitigation_s = round(ts(first_mit["installed_at"]) - attack_start, 2) if first_mit else None
    recovery_s = None
    if critical and critical[-1]["closed_at"]:
        recovery_s = round(ts(critical[-1]["closed_at"]) - attack_end, 2)
    http = last_json(os.path.join(raw, "legit_http.json")) or {}
    with open(os.path.join(raw, "legit_ping.txt")) as f:
        png = parse_ping(f.read())
    rec = {
        "run_id": run_id, "scenario": name, "run": run_no, "started_at": datetime.fromtimestamp(t_launch, timezone.utc).isoformat(),
        "detector": cfg["detection"], "enforcement": not cfg["safe_mode"], "attack": attack and list(attack),
        "bottleneck_mbps": BOTTLENECK_MBPS,
        "attack_offered_pps": attack_json and (attack_json["segments"][attack[2]]["rate"] if attack[0] == "profile" else attack_json["rate"]),
        "detected": bool(critical), "detection_s": detection_s, "detection_method": first_inc and first_inc["detection_method"],
        "mitigation_s": mitigation_s, "recovery_s": recovery_s,
        "legit_http_success_pct": round(100 * (http.get("sent", 0) - http.get("errors", 0)) / http["sent"], 1) if http.get("sent") else None,
        "legit_http_p95_ms": (http.get("latency_ms") or {}).get("p95"), "legit_http_mean_ms": (http.get("latency_ms") or {}).get("mean"),
        "legit_ping_loss_pct": png["loss_pct"], "legit_ping_rtt_ms": png["rtt_avg_ms"],
        "server_rx_kbps": delivered_kbps,
        "false_positive_incidents": len(fp_inc), "false_positive_mitigations": len(fp_mit),
        "false_negative": bool(attack) and not critical,
        "warning_only": bool(t_inc) and not critical,
    }
    with open(os.path.join(raw, "db.json"), "w") as f:
        json.dump({"incidents": inc, "mitigations": mit}, f, indent=1, default=str)
    sentry("stop", "engine")
    # make sure the switch is clean before the next run (automatic rules expire after 20 s)
    for _ in range(40):
        if managed_rules() == 0:
            break
        time.sleep(1)
    return rec


def summarize():
    path = os.path.join(RESULTS, "runs.jsonl")
    if not os.path.exists(path):
        return
    runs = [json.loads(line) for line in open(path) if line.strip()]
    for r in runs:  # older records: a WARNING-only incident is not a detection
        if not r["detected"]:
            r["detection_s"] = None
    keys = ["detection_s", "mitigation_s", "recovery_s", "legit_http_success_pct", "legit_http_p95_ms",
            "legit_ping_loss_pct", "legit_ping_rtt_ms", "server_rx_kbps"]
    out = {}
    for name in SCENARIOS:
        rs = [r for r in runs if r["scenario"] == name]
        if not rs:
            continue
        s = {"runs": len(rs), "detected": sum(r["detected"] for r in rs),
             "false_negatives": sum(r["false_negative"] for r in rs),
             "false_positive_mitigations": sum(r["false_positive_mitigations"] for r in rs)}
        for k in keys:
            vals = [r[k] for r in rs if r.get(k) is not None]
            s[k] = {"n": len(vals), "mean": round(statistics.mean(vals), 2) if vals else None,
                    "sd": round(statistics.stdev(vals), 2) if len(vals) > 1 else (0.0 if vals else None),
                    "min": min(vals) if vals else None, "max": max(vals) if vals else None}
        out[name] = s
    with open(os.path.join(RESULTS, "summary.json"), "w") as f:
        json.dump({"generated_at": datetime.now(timezone.utc).isoformat(), "bottleneck_mbps": BOTTLENECK_MBPS,
                   "scenarios": out}, f, indent=2)
    fmt = lambda d: "—" if not d or d["mean"] is None else f"{d['mean']} ± {d['sd']}"  # noqa: E731
    lines = ["| Scenario | Runs | Detected | FN | FP mitig. | Detection (s) | Mitigation (s) | Recovery (s) | "
             "Legit HTTP ok % | Legit HTTP p95 (ms) | Legit ping loss % | Ping RTT (ms) | Server rx (kbit/s) |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, s in out.items():
        lines.append(f"| {name} | {s['runs']} | {s['detected']} | {s['false_negatives']} | {s['false_positive_mitigations']} | "
                     f"{fmt(s['detection_s'])} | {fmt(s['mitigation_s'])} | {fmt(s['recovery_s'])} | "
                     f"{fmt(s['legit_http_success_pct'])} | {fmt(s['legit_http_p95_ms'])} | {fmt(s['legit_ping_loss_pct'])} | "
                     f"{fmt(s['legit_ping_rtt_ms'])} | {fmt(s['server_rx_kbps'])} |")
    with open(os.path.join(RESULTS, "summary.md"), "w") as f:
        f.write("# SENTRY-NG experiment summary (mean ± sd)\n\n" + "\n".join(lines) + "\n")
    print("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--start-run", type=int, default=1, help="number of the first run (to run a batch in chunks)")
    ap.add_argument("--scenarios", nargs="*", default=list(SCENARIOS))
    ap.add_argument("--summarize-only", action="store_true")
    a = ap.parse_args()
    if a.summarize_only:
        summarize()
        return 0
    if os.geteuid() != 0:
        sys.exit("run as root (sudo)")
    unknown = set(a.scenarios) - set(SCENARIOS)
    if unknown or not 1 <= a.runs <= 20:
        sys.exit(f"unknown scenarios {unknown} or runs out of range 1-20")
    os.makedirs(RAW, exist_ok=True)
    sh(["chown", "-R", f"{OWNER}:", RESULTS])
    sentry("stop", "all")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(DB + suffix):
            os.unlink(DB + suffix)
    admin("add-policy", json.dumps(POLICY))
    print(sentry("start", "controller"), flush=True)
    print(sentry("start", "lab"), flush=True)
    sh(["python3", "network/labctl.py", "run", "client_2", "--", "ping", "-c", "2", SERVER], cwd=ROOT)
    srv_port = next(h["port"] for h in ctl_status().get("hosts", []) if h.get("host_id") == "web_server")
    print(f"web server is on s2 port {srv_port}; trunk shaped to {BOTTLENECK_MBPS} Mbit/s", flush=True)
    try:
        for r in range(a.start_run, a.start_run + a.runs):
            for name in a.scenarios:
                rec = run_once(name, SCENARIOS[name], r, srv_port)
                with open(os.path.join(RESULTS, "runs.jsonl"), "a") as f:
                    f.write(json.dumps(rec) + "\n")
                print(f"{rec['run_id']}: detected={rec['detected']} det={rec['detection_s']} mit={rec['mitigation_s']} "
                      f"rec={rec['recovery_s']} http_ok={rec['legit_http_success_pct']}% p95={rec['legit_http_p95_ms']}ms "
                      f"ping_loss={rec['legit_ping_loss_pct']}% rx={rec['server_rx_kbps']}kbps "
                      f"FP={rec['false_positive_mitigations']}", flush=True)
    finally:
        sentry("stop", "all")
        sh(["chown", "-R", f"{OWNER}:", RESULTS])
    summarize()
    return 0


if __name__ == "__main__":
    sys.exit(main())
