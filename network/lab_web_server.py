#!/usr/bin/env python3
"""The lab's "university web server", run inside the Mininet host `srv`.

It serves the website in network/site/rydex (a copy of the Rydex car-rental site, loaded into
memory at start) and counts HTTP requests per client IP and per page. POST /login.php answers
like a sign-in page: the lab copy has no accounts, so every attempt fails and is counted per
client. Submitted names and passwords are never stored. The cumulative
counters are exposed on a Unix domain socket (filesystem path, so it is reachable from the
root network namespace where the backend runs, but never over the network). A client
connects and receives one JSON document:

    {"timestamp": <unix seconds>, "started_at": ..., "counters": {"10.0.0.66": 1234, ...},
     "paths": {"10.0.0.66": {"/": 1200, ...}, ...}, "other": <requests from addresses outside the lab subnet>}

Counters only grow while the process lives; a restart resets them, which the rate tracker
detects as a counter reset.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import mimetypes
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from network.network_config import LAB_SUBNET  # noqa: E402

LOGIN_PATH = "/login.php"
MAX_FORM = 2000  # bytes
SITE_DIR = os.path.join(ROOT, "network", "site", "rydex")
MAX_PATHS = 40  # distinct paths remembered per client; the rest are counted as "(other)"
FALLBACK = (b"<!DOCTYPE html><html><head><meta charset='utf-8'><title>University Web Server (lab)</title></head>"
        b"<body><h1>University Web Server</h1><p>SENTRY-NG lab service.</p></body></html>")

_lock = threading.Lock()
_counters: dict = {}
_paths: dict = {}
_failed_logins: dict = {}
_clients: dict = {}  # ip -> first/last request, last User-Agent, bytes sent
_other = 0
_started = time.time()


def load_site(site_dir: str = SITE_DIR) -> dict:
    """{url path: (content type, body)}. Only these exact paths can ever be served."""
    site = {"/": ("text/html; charset=utf-8", FALLBACK)}
    for folder, _dirs, files in os.walk(site_dir):
        for name in files:
            full = os.path.join(folder, name)
            with open(full, "rb") as f:
                body = f.read()
            kind = mimetypes.guess_type(name)[0] or "application/octet-stream"
            if kind.startswith("text/"):
                kind += "; charset=utf-8"
            site["/" + os.path.relpath(full, site_dir).replace(os.sep, "/")] = (kind, body)
    if "/index.html" in site:
        site["/"] = site["/index.php"] = site["/index.html"]
    return site


SITE = load_site()


def _count(ip: str, path: str = "/", agent: str = "", size: int = 0) -> None:
    global _other
    try:
        in_lab = ipaddress.ip_address(ip) in LAB_SUBNET
    except ValueError:
        in_lab = False
    with _lock:
        if in_lab:
            _counters[ip] = _counters.get(ip, 0) + 1
            now = time.time()
            c = _clients.setdefault(ip, {"first": now, "bytes": 0})
            c.update(last=now, user_agent="".join(ch for ch in agent[:120] if ch.isprintable()), bytes=c["bytes"] + size)
            seen = _paths.setdefault(ip, {})
            key = path[:80] if path in seen or len(seen) < MAX_PATHS else "(other)"
            seen[key] = seen.get(key, 0) + 1
        else:
            _other += 1


class Handler(BaseHTTPRequestHandler):
    server_version = "LabWeb/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30  # drop connections whose client was blocked and went silent

    def setup(self):
        super().setup()
        # Headers and body are written separately; without NODELAY, Nagle + delayed ACK stall
        # every keep-alive response by ~40 ms (capping a client at ~23 requests/s).
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def do_GET(self):  # noqa: N802
        self._respond(True)

    def do_HEAD(self):  # noqa: N802
        self._respond(False)

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        body, status = b"Wrong username or password", 401
        if not 0 <= size <= MAX_FORM:
            body, status, self.close_connection = b"Form too large", 413, True
        else:
            self.rfile.read(size)
            if path != LOGIN_PATH:
                body, status = b"Not found", 404
        ip = self.client_address[0]
        _count(ip, path, self.headers.get("User-Agent") or "", len(body))
        if status == 401:
            with _lock:
                if ip in _counters:  # lab addresses only
                    _failed_logins[ip] = _failed_logins.get(ip, 0) + 1
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _respond(self, with_body: bool) -> None:
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        found = SITE.get(path)
        kind, body = found or ("text/plain; charset=utf-8", b"Not found")
        _count(self.client_address[0], path, self.headers.get("User-Agent") or "", len(body) if with_body else 0)
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache" if kind.startswith("text/html") else "max-age=300")
        self.end_headers()
        if with_body:
            self.wfile.write(body)

    def log_message(self, *_args):  # per-request logging would dominate CPU under load
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    def handle_error(self, request, client_address):
        pass  # clients vanish mid-request when they are blocked: expected, not worth a traceback


def _metrics_snapshot() -> bytes:
    with _lock:
        doc = {"timestamp": time.time(), "mono": time.monotonic(), "started_at": _started,
               "counters": dict(_counters), "failed_logins": dict(_failed_logins), "paths": {ip: dict(p) for ip, p in _paths.items()},
               "clients": {ip: dict(c) for ip, c in _clients.items()}, "other": _other}
    return json.dumps(doc).encode()


def serve_metrics(path: str, uid: int, gid: int) -> None:
    if os.path.exists(path):
        os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        sock.bind(path)
    finally:
        os.umask(old)
    os.chown(path, uid, gid)
    os.chmod(path, 0o600)
    sock.listen(8)
    while True:
        conn, _ = sock.accept()
        with conn:
            try:
                conn.settimeout(1.0)
                conn.sendall(_metrics_snapshot())
            except OSError:
                pass


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--bind", required=True)
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--metrics-socket", required=True)
    p.add_argument("--owner-uid", type=int, default=os.getuid())
    p.add_argument("--owner-gid", type=int, default=os.getgid())
    a = p.parse_args()
    if ipaddress.ip_address(a.bind) not in LAB_SUBNET:
        print("refusing to bind outside the lab subnet", file=sys.stderr)
        return 2
    httpd = Server((a.bind, a.port), Handler)
    threading.Thread(target=serve_metrics, args=(a.metrics_socket, a.owner_uid, a.owner_gid),
                     daemon=True).start()
    print(f"lab web server on {a.bind}:{a.port}, metrics on {a.metrics_socket}", flush=True)
    httpd.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
