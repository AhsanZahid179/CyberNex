"""Lab topology definition for CYBERNEX.

This module is the single source of truth for the emulated network. The Mininet topology,
the controller's input validation and the security engine all read from here, so the lab is
changed in one place only.

Only pure data and validation live here: no Mininet import, so this module can be imported
and tested on any machine.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Optional

# Every lab address must be inside this subnet. Traffic tools and the controller refuse
# anything outside it.
LAB_SUBNET = ipaddress.ip_network("10.0.0.0/24")

# Linux interface names are limited to 15 characters; Mininet names them "<node>-eth<N>".
MAX_MN_NAME_LEN = 8

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")


class HostRole(str, Enum):
    ADMIN = "admin"
    CLIENT = "client"
    SERVER = "server"
    TESTER = "tester"


@dataclass(frozen=True)
class SwitchSpec:
    name: str  # Mininet node name, e.g. "s1"
    dpid: int  # OpenFlow datapath id


@dataclass(frozen=True)
class HostSpec:
    host_id: str  # logical id used by policies, the database and the UI
    mn_name: str  # Mininet node name (kept short for interface names)
    ip: str
    mac: str
    switch: str  # name of the switch this host is attached to
    role: HostRole
    protected: bool  # protected hosts are never restricted automatically
    aliases: tuple = ()  # human phrases the intent parser may use for this host


SWITCHES: tuple = (
    SwitchSpec("s1", 1),
    SwitchSpec("s2", 2),
)

SWITCH_LINKS: tuple = (("s1", "s2"),)

HOSTS: tuple = (
    HostSpec("admin_ws", "h1", "10.0.0.1", "00:00:00:00:00:01", "s1", HostRole.ADMIN, True,
             ("admin workstation", "administrator workstation")),
    HostSpec("client_2", "h2", "10.0.0.2", "00:00:00:00:00:02", "s1", HostRole.CLIENT, False),
    HostSpec("tester", "tst", "10.0.0.66", "00:00:00:00:00:66", "s1", HostRole.TESTER, False,
             ("test host", "testing host", "traffic testing host")),
    HostSpec("client_3", "h3", "10.0.0.3", "00:00:00:00:00:03", "s2", HostRole.CLIENT, False),
    HostSpec("client_4", "h4", "10.0.0.4", "00:00:00:00:00:04", "s2", HostRole.CLIENT, False),
    HostSpec("web_server", "srv", "10.0.0.10", "00:00:00:00:00:10", "s2", HostRole.SERVER, True,
             ("university web server", "web server", "webserver", "server")),
)


class TopologyError(ValueError):
    """Raised when the lab definition is inconsistent."""


def validate_topology(
    switches: Iterable[SwitchSpec] = SWITCHES,
    hosts: Iterable[HostSpec] = HOSTS,
    links: Iterable[tuple] = SWITCH_LINKS,
) -> list:
    """Return a list of human-readable problems; an empty list means the topology is valid."""
    switches, hosts, links = list(switches), list(hosts), list(links)
    errors: list = []

    sw_names = [s.name for s in switches]
    dpids = [s.dpid for s in switches]
    if len(set(sw_names)) != len(sw_names):
        errors.append("duplicate switch names")
    if len(set(dpids)) != len(dpids):
        errors.append("duplicate switch DPIDs")
    for s in switches:
        if not (0 < s.dpid < 2 ** 64):
            errors.append(f"switch {s.name}: DPID out of range")
        if len(s.name) > MAX_MN_NAME_LEN:
            errors.append(f"switch {s.name}: name too long")

    for a, b in links:
        if a not in sw_names or b not in sw_names:
            errors.append(f"link {a}-{b}: unknown switch")
        if a == b:
            errors.append(f"link {a}-{b}: self loop")

    seen_ids, seen_names, seen_ips, seen_macs = set(), set(), set(), set()
    for h in hosts:
        where = f"host {h.host_id}"
        if not _ID_RE.match(h.host_id):
            errors.append(f"{where}: invalid host_id")
        if len(h.mn_name) > MAX_MN_NAME_LEN:
            errors.append(f"{where}: Mininet name too long")
        if h.switch not in sw_names:
            errors.append(f"{where}: unknown switch {h.switch}")
        if not _MAC_RE.match(h.mac):
            errors.append(f"{where}: invalid MAC {h.mac}")
        try:
            ip = ipaddress.ip_address(h.ip)
            if ip not in LAB_SUBNET:
                errors.append(f"{where}: {h.ip} outside lab subnet {LAB_SUBNET}")
            if ip in (LAB_SUBNET.network_address, LAB_SUBNET.broadcast_address):
                errors.append(f"{where}: {h.ip} is a network/broadcast address")
        except ValueError:
            errors.append(f"{where}: invalid IP {h.ip}")
        for value, seen, label in ((h.host_id, seen_ids, "host_id"), (h.mn_name, seen_names, "Mininet name"),
                                   (h.ip, seen_ips, "IP"), (h.mac, seen_macs, "MAC")):
            if value in seen:
                errors.append(f"{where}: duplicate {label} {value}")
            seen.add(value)

    if not any(h.role is HostRole.SERVER for h in hosts):
        errors.append("topology has no server")
    for h in hosts:
        if h.role in (HostRole.ADMIN, HostRole.SERVER) and not h.protected:
            errors.append(f"host {h.host_id}: admin/server hosts must be protected")
        if h.role is HostRole.TESTER and h.protected:
            errors.append(f"host {h.host_id}: the test host must not be protected")
    return errors


def edge_ports(hosts: Iterable[HostSpec] = HOSTS, links: Iterable[tuple] = SWITCH_LINKS) -> dict:
    """{(switch name, port number): host}. Ports count up from 1: switch links first, then hosts in order."""
    used: dict = {}
    for link in links:
        for name in link:
            used[name] = used.get(name, 0) + 1
    out = {}
    for h in hosts:
        used[h.switch] = used.get(h.switch, 0) + 1
        out[(h.switch, used[h.switch])] = h
    return out


def host_by_id(host_id: str) -> Optional[HostSpec]:
    return next((h for h in HOSTS if h.host_id == host_id), None)


def host_by_ip(ip: str) -> Optional[HostSpec]:
    try:
        normalized = str(ipaddress.ip_address(ip))
    except ValueError:
        return None
    return next((h for h in HOSTS if h.ip == normalized), None)


def switch_by_name(name: str) -> Optional[SwitchSpec]:
    return next((s for s in SWITCHES if s.name == name), None)


def is_lab_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in LAB_SUBNET
    except ValueError:
        return False


def is_protected_ip(ip: str) -> bool:
    """True for protected lab hosts. Unknown addresses are not protected, but callers must
    still refuse to act on addresses that are not lab hosts at all."""
    host = host_by_ip(ip)
    return bool(host and host.protected)
