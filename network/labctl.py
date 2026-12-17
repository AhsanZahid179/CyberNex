#!/usr/bin/env python3
"""Run a command inside a running lab host (needs root, like Mininet itself).

    sudo python3 network/labctl.py run tester -- ping -c 3 10.0.0.10
    sudo python3 network/labctl.py status

Hosts are named by their logical id (tester, web_server, admin_ws, ...) or Mininet name
(tst, srv, h1, ...). Commands run in the host's network namespace via `mnexec -a <pid>`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB_STATE = os.path.join(ROOT, "runtime", "lab.json")


def load_state() -> dict:
    try:
        with open(LAB_STATE) as f:
            return json.load(f)
    except FileNotFoundError:
        raise SystemExit("lab is not running (runtime/lab.json missing)")


def resolve(state: dict, name: str) -> dict:
    hosts = state["hosts"]
    if name in hosts:
        return hosts[name]
    for h in hosts.values():
        if h["mn_name"] == name:
            return h
    raise SystemExit(f"unknown lab host '{name}'; known: {', '.join(sorted(hosts))}")


def main(argv) -> int:
    if len(argv) < 2 or argv[1] not in ("run", "status"):
        print(__doc__)
        return 2
    state = load_state()
    if argv[1] == "status":
        print(json.dumps(state, indent=2))
        return 0
    if len(argv) < 5 or argv[3] != "--":
        print("usage: labctl.py run <host> -- <command...>")
        return 2
    host = resolve(state, argv[2])
    if not os.path.exists(f"/proc/{host['pid']}"):
        raise SystemExit("host process is gone; is the lab still running?")
    return subprocess.call(["mnexec", "-a", str(host["pid"])] + argv[4:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
