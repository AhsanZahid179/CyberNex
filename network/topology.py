#!/usr/bin/env python3
"""Run the CYBERNEX lab network (Mininet + Open vSwitch).

Must run as root with the system Python (Mininet is installed from apt):

    sudo python3 network/topology.py              # lab with the CYBERNEX controller (127.0.0.1:6653)
    sudo python3 network/topology.py --standalone # switches act as plain learning switches (no controller)
    sudo python3 network/topology.py --selftest   # build, check reachability, tear down, exit

The lab is isolated: no NAT, no link to the host's interfaces. While it runs, host process
ids are written to runtime/lab.json so `network/labctl.py` can run commands inside hosts.
The lab web server's request counters are exposed on runtime/web_metrics.sock (a Unix
socket owned by the invoking user, mode 0600), never on a network port.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from mininet.clean import cleanup  # noqa: E402
from mininet.link import TCLink  # noqa: E402
from mininet.log import info, setLogLevel  # noqa: E402
from mininet.net import Mininet  # noqa: E402
from mininet.node import OVSSwitch, RemoteController  # noqa: E402
from mininet.topo import Topo  # noqa: E402

from network import network_config as net  # noqa: E402
from network.demo_control import DemoControl, namespace_launcher  # noqa: E402

RUNTIME_DIR = os.path.join(ROOT, "runtime")
LAB_STATE = os.path.join(RUNTIME_DIR, "lab.json")
METRICS_SOCKET = os.path.join(RUNTIME_DIR, "web_metrics.sock")
DEMO_SOCKET = os.path.join(RUNTIME_DIR, "demo.sock")
WEB_SERVER = os.path.join(ROOT, "network", "lab_web_server.py")
BOTTLENECK_MBPS = 0.0  # set from --bottleneck


class SentryTopo(Topo):
    def build(self, standalone: bool = False, bottleneck_mbps: float = 0.0):
        fail_mode = "standalone" if standalone else "secure"
        for s in net.SWITCHES:
            self.addSwitch(s.name, dpid=f"{s.dpid:016x}", protocols="OpenFlow13", failMode=fail_mode)
        for a, b in net.SWITCH_LINKS:
            if bottleneck_mbps > 0:
                # experiments: a constrained uplink between the switches (tc HTB shaping), so an
                # undefended flood measurably harms legitimate traffic that crosses it
                self.addLink(a, b, cls=TCLink, bw=bottleneck_mbps, max_queue_size=200)
            else:
                self.addLink(a, b)
        ports = {h.host_id: port for (_switch, port), h in net.edge_ports().items()}
        for h in net.HOSTS:
            self.addHost(h.mn_name, ip=f"{h.ip}/{net.LAB_SUBNET.prefixlen}", mac=h.mac)
            self.addLink(h.mn_name, h.switch, port2=ports[h.host_id])  # the controller checks senders by port


def _owner_ids():
    """uid/gid of the user who ran sudo, so the backend (not root) can read runtime files."""
    try:
        return int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    except (KeyError, ValueError):
        return os.getuid(), os.getgid()


def build(standalone: bool, controller_ip: str, controller_port: int, bottleneck_mbps: float = 0.0) -> Mininet:
    problems = net.validate_topology()
    if problems:
        raise SystemExit("topology invalid: " + "; ".join(problems))
    mn = Mininet(topo=SentryTopo(standalone=standalone, bottleneck_mbps=bottleneck_mbps), switch=OVSSwitch, controller=None,
                 autoSetMacs=False, autoStaticArp=False, build=False, waitConnected=False)
    if not standalone:
        mn.addController("c0", controller=RemoteController, ip=controller_ip, port=controller_port)
    mn.build()
    return mn


def start_web_server(mn: Mininet):
    srv_spec = next(h for h in net.HOSTS if h.role is net.HostRole.SERVER)
    srv = mn.get(srv_spec.mn_name)
    uid, gid = _owner_ids()
    if os.path.exists(METRICS_SOCKET):
        os.unlink(METRICS_SOCKET)
    log = open(os.path.join(RUNTIME_DIR, "web_server.log"), "ab")
    proc = srv.popen(["python3", WEB_SERVER, "--bind", srv_spec.ip, "--port", "80",
                      "--metrics-socket", METRICS_SOCKET, "--owner-uid", str(uid), "--owner-gid", str(gid)],
                     stdout=log, stderr=log)
    for _ in range(50):  # wait up to 5 s for the socket
        if os.path.exists(METRICS_SOCKET):
            break
        if proc.poll() is not None:
            raise SystemExit("lab web server exited during start; see runtime/web_server.log")
        time.sleep(0.1)
    return proc


def write_state(mn: Mininet, standalone: bool, web_proc) -> None:
    uid, gid = _owner_ids()
    state = {
        "started_at": time.time(),
        "mode": "standalone" if standalone else "controller",
        "bottleneck_mbps": BOTTLENECK_MBPS,
        "hosts": {h.host_id: {"mn_name": h.mn_name, "pid": mn.get(h.mn_name).pid, "ip": h.ip}
                  for h in net.HOSTS},
        "switches": {s.name: {"dpid": f"{s.dpid:016x}"} for s in net.SWITCHES},
        "web_server_pid": web_proc.pid,
        "metrics_socket": METRICS_SOCKET,
    }
    tmp = LAB_STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.chown(tmp, uid, gid)
    os.replace(tmp, LAB_STATE)


def read_metrics():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        s.connect(METRICS_SOCKET)
        with s.makefile("rb") as f:
            return json.loads(f.read())


def start_demo(mn: Mininet):
    """Live Demo traffic control. Optional: the lab keeps working if it cannot start."""
    server = next(h for h in net.HOSTS if h.role is net.HostRole.SERVER)
    demo = DemoControl(namespace_launcher({h.host_id: mn.get(h.mn_name).pid for h in net.HOSTS}),
                       read_metrics, server.ip, owner=_owner_ids())
    try:
        demo.open_gateway()
        demo.serve(DEMO_SOCKET)
    except OSError as exc:
        print(f"live demo control unavailable: {exc}", file=sys.stderr, flush=True)
    return demo


def selftest(mn: Mininet) -> bool:
    """Reachability checks used by the Phase 2/3 verification gates."""
    ok = True
    loss = mn.pingAll(timeout=2)
    print(f"SELFTEST pingall loss={loss}%")
    ok &= loss == 0
    srv_spec = next(h for h in net.HOSTS if h.role is net.HostRole.SERVER)
    client = mn.get(net.HOSTS[0].mn_name)
    out = client.cmd(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 5 http://{srv_spec.ip}/")
    print(f"SELFTEST curl {client.name} -> {srv_spec.ip}: HTTP {out.strip()}")
    ok &= out.strip() == "200"
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--standalone", action="store_true", help="no controller; switches learn on their own")
    parser.add_argument("--controller-ip", default="127.0.0.1")
    parser.add_argument("--controller-port", type=int, default=6653)
    parser.add_argument("--selftest", action="store_true", help="run reachability checks and exit")
    parser.add_argument("--wait-connected", type=float, default=15.0,
                        help="seconds to wait for switches to connect to the controller")
    parser.add_argument("--bottleneck", type=float, default=0.0, metavar="MBPS",
                        help="shape the switch-to-switch link to MBPS (experiments); 0 = unshaped")
    args = parser.parse_args()
    if not 0 <= args.bottleneck <= 1000:
        parser.error("--bottleneck must be between 0 and 1000 Mbit/s")

    if os.geteuid() != 0:
        print("must run as root (sudo)", file=sys.stderr)
        return 2
    setLogLevel("warning")
    os.makedirs(RUNTIME_DIR, exist_ok=True)
    uid, gid = _owner_ids()
    os.chown(RUNTIME_DIR, uid, gid)
    cleanup()  # remove leftovers of a previous crashed run

    global BOTTLENECK_MBPS
    BOTTLENECK_MBPS = args.bottleneck
    mn = build(args.standalone, args.controller_ip, args.controller_port, args.bottleneck)
    stop = threading.Event()
    web_proc = demo = None
    try:
        mn.start()
        if not args.standalone:
            if not mn.waitConnected(timeout=args.wait_connected):
                print("WARNING: not all switches connected to the controller", file=sys.stderr)
        web_proc = start_web_server(mn)
        write_state(mn, args.standalone, web_proc)
        print(f"LAB UP mode={'standalone' if args.standalone else 'controller'} "
              f"hosts={len(net.HOSTS)} switches={len(net.SWITCHES)}", flush=True)
        if args.selftest:
            return 0 if selftest(mn) else 1
        demo = start_demo(mn)
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        while not stop.wait(1.0):
            if web_proc.poll() is not None:
                print("lab web server exited; restarting it", file=sys.stderr, flush=True)
                web_proc = start_web_server(mn)
                write_state(mn, args.standalone, web_proc)
        return 0
    finally:
        info("*** stopping lab\n")
        if demo is not None:
            demo.close()
        if web_proc and web_proc.poll() is None:
            web_proc.terminate()
        for path in (LAB_STATE, METRICS_SOCKET, DEMO_SOCKET):
            if os.path.exists(path):
                os.unlink(path)
        mn.stop()
        print("LAB DOWN", flush=True)


if __name__ == "__main__":
    sys.exit(main())
