#!/usr/bin/env python3
"""Website traffic for the Live Demo page: page visitors and an HTTP flood.

Runs INSIDE a lab host (started by network/demo_control.py) and, like network/traffic.py,
refuses any target outside the lab subnet. Prints one JSON line per second with what really
happened, so the dashboard shows measurements and never invented numbers.

    visitor --dst 10.0.0.10 --rps 2
    flood   --dst 10.0.0.10 --profile 200:25 --workers 16
    guess   --dst 10.0.0.10 --profile 6:25      (wrong passwords sent to the sign-in page)
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import signal
import socket
import struct
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from network.traffic import lab_target, parse_profile  # noqa: E402

FLOOD_PATHS = ("/", "/index.php", "/img/logo.png")
# Truthful names: the flood says what it is. Real attackers can fake this, so it is evidence
# shown to the administrator and never the reason for a block.
AGENTS = {"visitor": "Mozilla/5.0 (X11; Linux x86_64) SentryLabVisitor/1.0", "flood": "http-flood-tool/1.0 (python)",
          "guess": "password-guesser/1.0 (python)"}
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


def fetch(conn: http.client.HTTPConnection, path: str, agent: str) -> None:
    conn.request("GET", path, headers={"User-Agent": agent})
    resp = conn.getresponse()
    resp.read()
    if resp.status != 200:
        raise OSError(f"HTTP {resp.status}")


def guess(conn: http.client.HTTPConnection, n: int) -> None:
    """One wrong password. The lab copy has no accounts, so "refused" is the normal answer."""
    conn.request("POST", "/login.php", body=f"username=admin&password=guess{n}", headers={
        "User-Agent": AGENTS["guess"], "Content-Type": "application/x-www-form-urlencoded"})
    resp = conn.getresponse()
    resp.read()
    if resp.status != 401:
        raise OSError(f"HTTP {resp.status}")


def visitor(a, stop: threading.Event, tally: Tally) -> None:
    """One person opening the home page again and again, on a new connection each time."""
    while not stop.is_set():
        t0 = time.perf_counter()
        conn = http.client.HTTPConnection(a.dst, a.port, timeout=4)
        try:
            fetch(conn, "/", AGENTS["visitor"])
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
                if a.mode == "guess":
                    guess(conn, i)
                else:
                    fetch(conn, FLOOD_PATHS[i % len(FLOOD_PATHS)], AGENTS["flood"])
                tally.add(True, (time.perf_counter() - now) * 1000)
            except (OSError, http.client.HTTPException):
                tally.add(False, 0)
                if conn.sock is not None:
                    # drop what is still queued: the kernel would keep resending it, and after an unblock
                    # those old requests would arrive together and look like a new attack
                    conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                conn = None
            i += 1
    if conn is not None:
        conn.close()


def probe(a) -> dict:
    """One page request, to prove whether this device can reach the website."""
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection(a.dst, a.port, timeout=3)
    try:
        fetch(conn, "/", AGENTS["flood"])
        return {"reached": True, "ms": round((time.perf_counter() - t0) * 1000, 1)}
    except (OSError, http.client.HTTPException):
        return {"reached": False, "ms": None}
    finally:
        conn.close()


def drop_privileges(uid, gid) -> None:
    if uid is not None and os.getuid() == 0:
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mode", choices=("visitor", "flood", "guess", "probe"))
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
    if a.mode in ("flood", "guess"):
        if not a.profile:
            p.error(f"{a.mode} needs --profile")
        if any(not 0 < r <= MAX_RPS or s <= 0 for r, s in a.profile) or sum(s for _, s in a.profile) > MAX_SECONDS:
            p.error(f"profile limits: {MAX_RPS} requests/s, {MAX_SECONDS} s in total")
    drop_privileges(a.uid, a.gid)
    if a.mode == "probe":
        print(json.dumps(probe(a)), flush=True)
        return 0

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
