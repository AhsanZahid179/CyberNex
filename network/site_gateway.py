#!/usr/bin/env python3
"""Lets the presenter's browser visit the lab website as if it were a lab client.

The lab has no route to the laptop. network/demo_control.py opens a listening socket on
127.0.0.1 and hands it to this process, which runs inside a lab client's network namespace.
A socket stays in the namespace it was created in, so browsers connect on the laptop side
while every onward connection leaves from the lab client and crosses the OpenFlow switches.
The destination is fixed: this is not a general proxy.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from network.demo_traffic import drop_privileges  # noqa: E402
from network.traffic import lab_target  # noqa: E402

MAX_CONNECTIONS = 64
IDLE_SECONDS = 30
# The preview loads several MB of pictures over the same 10 Mbit/s link the measured visitor uses.
# At full speed that alone made the visitor's page slow, with no attack running.
PREVIEW_BYTES_PER_SECOND = 400_000
RECEIVE_BUFFER = 16_384  # small, so the server cannot send far ahead of the pace


class Pace:
    """Shares one speed limit between all connections."""

    def __init__(self, rate: float):
        self.rate, self.lock, self.free_at = rate, threading.Lock(), 0.0

    def wait(self, size: int) -> None:
        with self.lock:
            start = max(self.free_at, time.monotonic())
            self.free_at = start + size / self.rate
        time.sleep(max(0.0, start - time.monotonic()))


PACE = Pace(PREVIEW_BYTES_PER_SECOND)


def pump(src: socket.socket, dst: socket.socket, pace: Pace | None = None) -> None:
    try:
        while True:
            data = src.recv(8192 if pace else 65536)
            if not data:
                break
            if pace:
                pace.wait(len(data))
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client: socket.socket, target: tuple, slots: threading.Semaphore) -> None:
    try:
        with client:
            client.settimeout(IDLE_SECONDS)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
                server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER)
                server.settimeout(8)
                server.connect(target)
                server.settimeout(IDLE_SECONDS)
                up = threading.Thread(target=pump, args=(client, server), daemon=True)
                up.start()
                pump(server, client, PACE)
                up.join(2)
    except OSError:
        pass  # blocked or unreachable: the browser sees a closed connection, as it should
    finally:
        slots.release()


def serve(listener: socket.socket, target: tuple) -> None:
    slots = threading.Semaphore(MAX_CONNECTIONS)
    while True:
        client, _ = listener.accept()
        if not slots.acquire(blocking=False):
            client.close()
            continue
        threading.Thread(target=handle, args=(client, target, slots), daemon=True).start()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--fd", type=int, required=True)
    p.add_argument("--dst", type=lab_target, required=True)
    p.add_argument("--uid", type=int)
    p.add_argument("--gid", type=int)
    a = p.parse_args()
    drop_privileges(a.uid, a.gid)
    serve(socket.socket(fileno=a.fd), (a.dst, 80))
    return 0


if __name__ == "__main__":
    sys.exit(main())
