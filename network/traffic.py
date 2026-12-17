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


def parse_profile(text: str) -> list:
    """"100:30,1500:15" -> [(100.0, 30.0), (1500.0, 15.0)]  (rate per second : seconds)."""
    segs = []
    for part in text.split(","):
        rate, _, secs = part.partition(":")
        segs.append((float(rate), float(secs)))
    if not segs or len(segs) > 20:
        raise argparse.ArgumentTypeError("profile needs 1-20 rate:seconds segments")
    return segs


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
    if not a.profile:
        return paced(a.pps, a.seconds, send)
    total = {"sent": 0, "errors": 0, "skipped": 0, "seconds": 0.0, "segments": []}
    for rate, secs in a.profile:
        r = paced(rate, secs, send)
        r["started"] = round(time.time() - r["seconds"], 3)  # wall clock: experiments align segments
        total["segments"].append(r)
        for k in ("sent", "errors", "skipped"):
            total[k] += r[k]
        total["seconds"] = round(total["seconds"] + r["seconds"], 2)
    total["rate"] = round(total["sent"] / max(total["seconds"], 1e-9), 1)
    return total


def run_http(a) -> dict:
    state = {"conn": None}
    latencies = []

    def request():
        if state["conn"] is None:
            state["conn"] = http.client.HTTPConnection(a.dst, a.port, timeout=2)
        t0 = time.perf_counter()
        try:
            state["conn"].request("GET", "/")
            resp = state["conn"].getresponse()
            resp.read()
            if resp.status != 200:
                raise OSError(f"HTTP {resp.status}")
            latencies.append((time.perf_counter() - t0) * 1000.0)
        except (OSError, http.client.HTTPException) as exc:
            state["conn"].close()
            state["conn"] = None
            raise OSError(str(exc))
    result = paced(a.rps, a.seconds, request)
    if latencies:
        lat = sorted(latencies)
        result["latency_ms"] = {"mean": round(sum(lat) / len(lat), 2), "p50": round(lat[len(lat) // 2], 2),
                                "p95": round(lat[min(len(lat) - 1, int(len(lat) * 0.95))], 2),
                                "max": round(lat[-1], 2), "n": len(lat)}
    return result


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="mode", required=True)
    u = sub.add_parser("udp")
    u.add_argument("--dst", type=lab_target, required=True)
    u.add_argument("--port", type=int, default=9)
    u.add_argument("--pps", type=float)
    u.add_argument("--size", type=int, default=200)
    u.add_argument("--seconds", type=float)
    u.add_argument("--profile", type=parse_profile, help='rate:seconds segments, e.g. "100:30,1500:15"')
    h = sub.add_parser("http")
    h.add_argument("--dst", type=lab_target, required=True)
    h.add_argument("--port", type=int, default=80)
    h.add_argument("--rps", type=float, required=True)
    h.add_argument("--seconds", type=float, required=True)
    a = p.parse_args()
    if a.mode == "udp" and a.profile:
        segs = a.profile
        if a.pps is not None or a.seconds is not None:
            p.error("use either --profile or --pps/--seconds")
        a.pps, a.seconds = max(r for r, _ in segs), sum(s for _, s in segs)
    elif a.mode == "udp" and (a.pps is None or a.seconds is None):
        p.error("udp needs --pps and --seconds (or --profile)")
    else:
        segs = [(a.pps if a.mode == "udp" else a.rps, a.seconds)]
    for rate, secs in segs:
        if not 0 < rate <= MAX_PPS or not 0 < secs <= MAX_SECONDS:
            p.error(f"rate must be 0-{MAX_PPS}/s and duration 0-{MAX_SECONDS} s")
    if a.seconds > MAX_SECONDS:
        p.error(f"total duration over {MAX_SECONDS} s")
    rate = a.pps if a.mode == "udp" else a.rps
    result = run_udp(a) if a.mode == "udp" else run_http(a)
    result.update(mode=a.mode, dst=a.dst, target_rate=rate)
    print(json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
