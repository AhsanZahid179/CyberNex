#!/usr/bin/env python3
"""Website traffic for the Live Demo page: page visitors and an HTTP flood.

Runs INSIDE a lab host (started by network/demo_control.py) and, like network/traffic.py,
refuses any target outside the lab subnet. Prints one JSON line per second with what really
happened, so the dashboard shows measurements and never invented numbers.

    visitor --dst 10.0.0.10 --rps 2
    flood   --dst 10.0.0.10 --profile 200:25 --workers 16
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import signal
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from network.traffic import lab_target, parse_profile  # noqa: E402

FLOOD_PATHS = ("/", "/index.php", "/img/logo.png")
MAX_RPS, MAX_SECONDS, MAX_WORKERS = 500, 120, 32


class Tally:
    """Per-second totals shared by the workers."""

    def __init__(self):
        self.lock = threading.Lock()
        self._reset()

    def _reset(self):
        self.sent = self.ok = self.failed = 0
        self.ms = []

    def add(self, ok: bool, ms: float):
        with self.lock:
            self.sent += 1
            if ok:
                self.ok += 1
                self.ms.append(ms)
            else:
                self.failed += 1

    def take(self) -> dict:
        with self.lock:
            doc = {"t": round(time.time(), 3), "sent": self.sent, "ok": self.ok, "failed": self.failed,
                   "ms": round(sum(self.ms) / len(self.ms), 1) if self.ms else None}
            self._reset()
        return doc


def fetch(conn: http.client.HTTPConnection, path: str) -> None:
    conn.request("GET", path)
    resp = conn.getresponse()
    resp.read()
    if resp.status != 200:
        raise OSError(f"HTTP {resp.status}")


def visitor(a, stop: threading.Event, tally: Tally) -> None:
    """One person opening the home page again and again, on a new connection each time."""
    while not stop.is_set():
        t0 = time.perf_counter()
        conn = http.client.HTTPConnection(a.dst, a.port, timeout=4)
        try:
            fetch(conn, "/")
            tally.add(True, (time.perf_counter() - t0) * 1000)
        except (OSError, http.client.HTTPException):
            tally.add(False, 0)
        finally:
            conn.close()
        stop.wait(max(0.0, 1 / a.rps - (time.perf_counter() - t0)))


def flood_worker(a, n: int, stop: threading.Event, tally: Tally) -> None:
    conn, i = None, n
    for rate, seconds in a.profile:
        gap = a.workers / rate
        begin = time.perf_counter() + gap * n / a.workers
        end = time.perf_counter() + seconds
        due = begin
        while not stop.is_set():
            now = time.perf_counter()
            if now >= end:
                break
            if now < due:
                stop.wait(min(due - now, end - now))
                continue
            due = max(due + gap, now)  # a slow answer never causes a catch-up burst
            if conn is None:
                conn = http.client.HTTPConnection(a.dst, a.port, timeout=2)
            try:
                fetch(conn, FLOOD_PATHS[i % len(FLOOD_PATHS)])
                tally.add(True, (time.perf_counter() - now) * 1000)
            except (OSError, http.client.HTTPException):
                tally.add(False, 0)
                conn.close()
                conn = None
            i += 1
    if conn is not None:
        conn.close()


def drop_privileges(uid, gid) -> None:
    if uid is not None and os.getuid() == 0:
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mode", choices=("visitor", "flood"))
    p.add_argument("--dst", type=lab_target, required=True)
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--rps", type=float, default=2)
    p.add_argument("--profile", type=parse_profile, help="rate:seconds[,rate:seconds...]")
    p.add_argument("--workers", type=int, default=16)
    p.add_argument("--uid", type=int)
    p.add_argument("--gid", type=int)
    a = p.parse_args()
    if not 0 < a.rps <= 20 or not 1 <= a.workers <= MAX_WORKERS:
        p.error("rate or workers out of range")
    if a.mode == "flood":
        if not a.profile:
            p.error("flood needs --profile")
        if any(not 0 < r <= MAX_RPS or s <= 0 for r, s in a.profile) or sum(s for _, s in a.profile) > MAX_SECONDS:
            p.error(f"profile limits: {MAX_RPS} requests/s, {MAX_SECONDS} s in total")
    drop_privileges(a.uid, a.gid)

    stop, tally = threading.Event(), Tally()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if a.mode == "visitor":
        workers = [threading.Thread(target=visitor, args=(a, stop, tally), daemon=True)]
    else:
        workers = [threading.Thread(target=flood_worker, args=(a, n, stop, tally), daemon=True)
                   for n in range(a.workers)]
    for w in workers:
        w.start()
    try:
        while any(w.is_alive() for w in workers) and not stop.is_set():
            stop.wait(1.0)
            print(json.dumps(tally.take()), flush=True)
    except BrokenPipeError:  # the lab went away
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
