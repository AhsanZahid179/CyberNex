#!/usr/bin/env python3
"""The lab's "university web server", run inside the Mininet host `srv`.

It serves a small static page and counts HTTP requests per client IP. The cumulative
counters are exposed on a Unix domain socket (filesystem path, so it is reachable from the
root network namespace where the backend runs, but never over the network). A client
connects and receives one JSON document:

    {"timestamp": <unix seconds>, "started_at": ..., "counters": {"10.0.0.66": 1234, ...},
     "other": <requests from addresses outside the lab subnet>}

Counters only grow while the process lives; a restart resets them, which the rate tracker
detects as a counter reset.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from network.network_config import LAB_SUBNET  # noqa: E402

PAGE = (b"<!DOCTYPE html><html><head><meta charset='utf-8'><title>University Web Server (lab)</title></head>"
        b"<body><h1>University Web Server</h1><p>SENTRY-NG lab service.</p></body></html>")

_lock = threading.Lock()
_counters: dict = {}
_other = 0
_started = time.time()


def _count(ip: str) -> None:
    global _other
    try:
        in_lab = ipaddress.ip_address(ip) in LAB_SUBNET
    except ValueError:
        in_lab = False
    with _lock:
        if in_lab:
            _counters[ip] = _counters.get(ip, 0) + 1
        else:
            _other += 1


class Handler(BaseHTTPRequestHandler):
    server_version = "LabWeb/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        # Headers and body are written separately; without NODELAY, Nagle + delayed ACK stall
        # every keep-alive response by ~40 ms (capping a client at ~23 requests/s).
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def do_GET(self):  # noqa: N802
        _count(self.client_address[0])
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def do_HEAD(self):  # noqa: N802
        _count(self.client_address[0])
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()

    def log_message(self, *_args):  # per-request logging would dominate CPU under load
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256


def _metrics_snapshot() -> bytes:
    with _lock:
        doc = {"timestamp": time.time(), "mono": time.monotonic(), "started_at": _started,
               "counters": dict(_counters), "other": _other}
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
