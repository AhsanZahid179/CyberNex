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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from network.demo_traffic import drop_privileges  # noqa: E402
from network.traffic import lab_target  # noqa: E402

MAX_CONNECTIONS = 64
IDLE_SECONDS = 30


def pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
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
            with socket.create_connection(target, timeout=8) as server:
                server.settimeout(IDLE_SECONDS)
                up = threading.Thread(target=pump, args=(client, server), daemon=True)
                up.start()
                pump(server, client)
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
