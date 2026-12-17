#!/usr/bin/env python3
"""Lab traffic generator. Runs INSIDE a lab host (via labctl) and refuses any target outside
the lab subnet, so it cannot be pointed at a real network.

    labctl.py run tester -- python3 network/traffic.py udp  --dst 10.0.0.10 --pps 3000 --seconds 20
    labctl.py run tester -- python3 network/traffic.py http --dst 10.0.0.10 --rps 200  --seconds 20
    labctl.py run client_3 -- python3 network/traffic.py http --dst 10.0.0.10 --rps 2 --seconds 60

Prints one JSON summary line at the end (sent, seconds, achieved rate, errors).
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import socket
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from network.network_config import LAB_SUBNET  # noqa: E402

MAX_PPS = 50_000
MAX_SECONDS = 600


def lab_target(value: str) -> str:
    ip = ipaddress.ip_address(value)
    if ip not in LAB_SUBNET or ip in (LAB_SUBNET.network_address, LAB_SUBNET.broadcast_address):
        raise argparse.ArgumentTypeError(f"{value} is not a lab host address ({LAB_SUBNET})")
    return str(ip)


def paced(rate: float, seconds: float, action) -> dict:
    """Call action() `rate` times per second for `seconds`, in small batches to stay accurate."""
    start = time.perf_counter()
    end = start + seconds
    sent = errors = skipped = 0
    while True:
        now = time.perf_counter()
        if now >= end:
            break
        due = int((now - start) * rate) - sent - skipped
        if due <= 0:
            time.sleep(min(0.002, end - now))
            continue
        if due > max(1.0, rate * 0.5):
            # More than half a second behind (e.g. requests were timing out while blocked):
            # skip the missed slots instead of bursting to catch up, like a real client would.
            skipped += due - 1
            due = 1
        for _ in range(min(due, 1000)):
            try:
                action()
                sent += 1
            except OSError:
                errors += 1
                sent += 1
    elapsed = time.perf_counter() - start
    return {"sent": sent, "errors": errors, "skipped": skipped, "seconds": round(elapsed, 2),
            "rate": round(sent / elapsed, 1)}


def run_udp(a) -> dict:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"\x00" * max(1, a.size - 28)
    s.setblocking(False)
    addr = (a.dst, a.port)

    def send():
        try:
            s.sendto(payload, addr)
        except BlockingIOError:
            raise OSError("send buffer full")
    return paced(a.pps, a.seconds, send)


def run_http(a) -> dict:
    state = {"conn": None}

    def request():
        if state["conn"] is None:
            state["conn"] = http.client.HTTPConnection(a.dst, a.port, timeout=2)
        try:
            state["conn"].request("GET", "/")
            resp = state["conn"].getresponse()
            resp.read()
            if resp.status != 200:
                raise OSError(f"HTTP {resp.status}")
        except (OSError, http.client.HTTPException) as exc:
            state["conn"].close()
            state["conn"] = None
            raise OSError(str(exc))
    return paced(a.rps, a.seconds, request)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="mode", required=True)
    u = sub.add_parser("udp")
    u.add_argument("--dst", type=lab_target, required=True)
    u.add_argument("--port", type=int, default=9)
    u.add_argument("--pps", type=float, required=True)
    u.add_argument("--size", type=int, default=200)
    u.add_argument("--seconds", type=float, required=True)
    h = sub.add_parser("http")
    h.add_argument("--dst", type=lab_target, required=True)
    h.add_argument("--port", type=int, default=80)
    h.add_argument("--rps", type=float, required=True)
    h.add_argument("--seconds", type=float, required=True)
    a = p.parse_args()
    rate = a.pps if a.mode == "udp" else a.rps
    if not 0 < rate <= MAX_PPS or not 0 < a.seconds <= MAX_SECONDS:
        p.error(f"rate must be 0-{MAX_PPS}/s and duration 0-{MAX_SECONDS} s")
    result = run_udp(a) if a.mode == "udp" else run_http(a)
    result.update(mode=a.mode, dst=a.dst, target_rate=rate)
    print(json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
