"""Starts and stops the Live Demo traffic. Runs inside the (root) lab process.

The web app is not root and cannot enter a lab host, so it asks through runtime/demo.sock, a
Unix socket readable only by the project owner. A request names one of the fixed SCENARIOS;
no command, address or rate is ever accepted from outside.

One JSON line in, one JSON document out:
    {"cmd": "status"} | {"cmd": "start", "scenario": "flood", "protection": true}
    {"cmd": "stop"}   | {"cmd": "visitors", "on": true} | {"cmd": "probe"}
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections import deque

from network import network_config as net

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRAFFIC = os.path.join(ROOT, "network", "demo_traffic.py")
GATEWAY = os.path.join(ROOT, "network", "site_gateway.py")
SITE_PORT = 8080

ATTACKER = "tester"
VISITOR = "client_2"  # shares the s1-s2 link with the attacker, so it feels the flood
OTHER_VISITORS = ("client_3", "client_4")
LEAD_SECONDS = 6  # normal visits measured before an attack, for the "before" figure

SCENARIOS = {
    "flood": {"label": "Website flood", "profile": "200:25", "attack_offset": 0},
    # 30 s of polite traffic teaches the adaptive detector; then a rate below the fixed limit
    "sneaky": {"label": "Sneaky attack", "profile": "3:30,35:25", "attack_offset": 30},
    # each machine stays under the limit of 50; together they send about 105
    "group": {"label": "Attack from 3 machines", "profile": "35:25", "attack_offset": 0,
              "hosts": ("tester", "client_3", "client_4")},
    "password": {"label": "Password guessing", "profile": "6:25", "attack_offset": 0, "mode": "guess"},
}


class DemoError(Exception):
    pass


class DemoControl:
    def __init__(self, launch, read_metrics, server_ip: str, owner=(None, None), lead: float = LEAD_SECONDS):
        self._launch = launch  # launch(host_id, argv, **popen kwargs) -> Popen inside that lab host
        self._read_metrics = read_metrics
        self.server_ip, self.owner, self.lead = server_ip, owner, lead
        self.lock = threading.RLock()
        self.visitor_procs: dict = {}
        self.visitor_points: deque = deque(maxlen=240)
        self.runs: deque = deque(maxlen=8)
        self.attack_procs: list = []
        self._cancel = threading.Event()
        self._next_id = int(time.time())
        self.gateway = None

    # ------------------------------------------------------------------ processes
    def _ids(self) -> list:
        uid, gid = self.owner
        return ["--uid", str(uid), "--gid", str(gid)] if uid is not None else []

    def _start(self, host: str, args: list, on_line):
        proc = self._launch(host, [sys.executable, TRAFFIC] + args + ["--dst", self.server_ip] + self._ids(),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

        def read():
            for line in proc.stdout:
                try:
                    on_line(json.loads(line))
                except ValueError:
                    continue
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        return proc, reader

    @staticmethod
    def _terminate(proc) -> None:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()

    def open_gateway(self, port: int = SITE_PORT) -> bool:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))
            listener.listen(64)
            self.gateway = self._launch(VISITOR, [sys.executable, GATEWAY, "--fd", str(listener.fileno()),
                                                  "--dst", self.server_ip] + self._ids(),
                                        pass_fds=(listener.fileno(),))
            return True
        except OSError as exc:
            print(f"website preview unavailable on 127.0.0.1:{port}: {exc}", file=sys.stderr, flush=True)
            return False
        finally:
            listener.close()

    # ------------------------------------------------------------------ commands
    def set_visitors(self, on: bool, without: tuple = ()) -> None:
        with self.lock:
            if not on:
                for proc in self.visitor_procs.values():
                    self._terminate(proc)
                self.visitor_procs = {}
                return
            for host in (VISITOR,) + OTHER_VISITORS:
                old = self.visitor_procs.get(host)
                if host in without:
                    self._terminate(old)
                    continue
                if old is not None and old.poll() is None:
                    continue
                sink = self._visitor_point if host == VISITOR else (lambda _doc: None)
                self.visitor_procs[host], _ = self._start(host, ["visitor", "--rps", "2"], sink)

    def _visitor_point(self, doc: dict) -> None:
        with self.lock:
            self.visitor_points.append(doc)

    def start(self, scenario: str, protection: bool) -> dict:
        if scenario not in SCENARIOS:
            raise DemoError("unknown scenario")
        with self.lock:
            if self.runs and self.runs[-1]["status"] in ("preparing", "running"):
                raise DemoError("an attack is already running")
            spec, host = SCENARIOS[scenario], net.host_by_id(ATTACKER)
            hosts = spec.get("hosts", (ATTACKER,))
            # visits slowed by the previous attack must not count as this run's "before"
            previous = self.runs[-1]["ended_at"] + 3 if self.runs else 0
            visits_from = max(time.time() - 10, previous)
            self._next_id += 1
            run = {"id": self._next_id, "scenario": scenario, "label": spec["label"], "protection": bool(protection),
                   "source_host": host.host_id, "source_ip": host.ip,
                   "sources": [{"host": h, "ip": net.host_by_id(h).ip} for h in hosts], "requested_at": time.time(), "visits_from": visits_from,
                   "started_at": None, "attack_at": None, "ended_at": None, "status": "preparing",
                   "points": [], "visitor_points": [], "paths": {}}
            self.runs.append(run)
            self._cancel = threading.Event()
            self.set_visitors(True, without=hosts)  # an infected machine is not also a visitor
            threading.Thread(target=self._run, args=(run, spec, self._cancel), daemon=True).start()
            return run

    def _paths(self, run: dict) -> dict:
        try:
            paths = (self._read_metrics() or {}).get("paths") or {}
        except (OSError, ValueError):
            return {}
        total: dict = {}
        for source in run["sources"]:
            for page, n in (paths.get(source["ip"]) or {}).items():
                total[page] = total.get(page, 0) + n
        return total

    def _run(self, run: dict, spec: dict, cancel: threading.Event) -> None:
        with self.lock:
            fresh = sum(1 for p in self.visitor_points if p["t"] > run["visits_from"] and p["ms"] is not None)
        if fresh < 5:
            cancel.wait(self.lead)
        before, procs, readers = self._paths(run), [], []

        def sink():
            seen = iter(range(10 ** 9))

            def on_line(doc):  # the same second of every machine adds up to one point
                with self.lock:
                    i = next(seen)
                    if i < len(run["points"]):
                        for k in ("sent", "ok", "failed"):
                            run["points"][i][k] += doc[k]
                    else:
                        run["points"].append(doc)
            return on_line
        try:
            with self.lock:
                if not cancel.is_set():
                    self.attack_procs = procs
                    for source in run["sources"]:
                        proc, reader = self._start(source["host"], [spec.get("mode", "flood"), "--profile", spec["profile"]], sink())
                        procs.append(proc)
                        readers.append(reader)
                    run["started_at"] = time.time()
                    run["attack_at"] = run["started_at"] + spec["attack_offset"]
                    run["status"] = "running"
            while any(p.poll() is None for p in procs):
                self._update_paths(run, before)
                cancel.wait(1.0) if not cancel.is_set() else time.sleep(0.2)
            for reader in readers:
                reader.join(2)
        finally:
            self._update_paths(run, before)
            with self.lock:
                run["ended_at"] = time.time()
                run["status"] = "stopped" if cancel.is_set() else "finished"
                self.attack_procs = []
                if self.visitor_procs:
                    self.set_visitors(True)

    def _update_paths(self, run: dict, before: dict) -> None:
        delta = {p: n - before.get(p, 0) for p, n in self._paths(run).items() if n > before.get(p, 0)}
        with self.lock:
            run["paths"] = delta

    def stop(self) -> None:
        self._cancel.set()
        with self.lock:
            procs = list(self.attack_procs)
        for proc in procs:
            self._terminate(proc)

    def probe(self) -> dict:
        """Ask the attacking device to open the website once. Answers within about 4 s."""
        found = []
        proc, reader = self._start(ATTACKER, ["probe"], found.append)
        reader.join(6)
        self._terminate(proc)
        if not found:
            raise DemoError("the access check gave no answer")
        return found[0]

    def status(self) -> dict:
        with self.lock:
            visitors = list(self.visitor_points)
            runs = []
            for r in self.runs:
                if r["ended_at"] is None or not r["visitor_points"]:
                    lo, hi = r["visits_from"], (r["ended_at"] or time.time()) + 1
                    window = [p for p in visitors if lo <= p["t"] <= hi]
                    if r["ended_at"] is not None:
                        r["visitor_points"] = window
                else:
                    window = r["visitor_points"]
                runs.append({**r, "points": list(r["points"]), "visitor_points": window, "paths": dict(r["paths"])})
            return {"visitors_on": any(p.poll() is None for p in self.visitor_procs.values()),
                    "visitor_points": visitors[-120:], "runs": runs,
                    "site_port": SITE_PORT if self.gateway is not None and self.gateway.poll() is None else None,
                    "now": time.time()}

    def close(self) -> None:
        self.stop()
        self.set_visitors(False)
        self._terminate(self.gateway)

    # ------------------------------------------------------------------ socket
    def handle(self, request: dict) -> dict:
        cmd = request.get("cmd")
        try:
            if cmd == "start":
                self.start(request.get("scenario"), request.get("protection") is True)
            elif cmd == "probe":
                return {"ok": True, **self.probe()}
            elif cmd == "stop":
                self.stop()
            elif cmd == "visitors":
                self.set_visitors(request.get("on") is True)
            elif cmd != "status":
                raise DemoError("unknown command")
        except DemoError as exc:
            return {"ok": False, "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "error": f"could not start the traffic: {exc}"}
        return {"ok": True, **self.status()}

    def serve(self, path: str) -> None:
        if os.path.exists(path):
            os.unlink(path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            sock.bind(path)
        finally:
            os.umask(old)
        if self.owner[0] is not None:
            os.chown(path, *self.owner)
        sock.listen(8)
        threading.Thread(target=self._accept, args=(sock,), daemon=True).start()

    def _accept(self, sock) -> None:
        while True:
            conn, _ = sock.accept()
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn) -> None:
        with conn:
            try:
                conn.settimeout(10)
                with conn.makefile("rb") as f:
                    request = json.loads(f.readline(4096) or b"{}")
                if not isinstance(request, dict):
                    request = {}
                conn.sendall(json.dumps(self.handle(request)).encode())
            except (OSError, ValueError):
                pass


def namespace_launcher(pids: dict):
    """Run a command in a lab host's network namespace, like network/labctl.py."""
    def launch(host_id, argv, **kw):
        return subprocess.Popen(["mnexec", "-a", str(pids[host_id])] + argv, stdin=subprocess.DEVNULL, cwd=ROOT, **kw)
    return launch
