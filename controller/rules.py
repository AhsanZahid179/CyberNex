"""Pure logic for the controller's managed-rule API (no OS-Ken import, unit-testable).

Cookie layout (64 bits):
    high 16 bits  namespace: MANAGED (CYBERNEX security rules) or FORWARDING (learned flows)
    low 48 bits   rule id (managed) / 0 (forwarding)

Deletes of managed rules always match the full cookie with an all-ones mask, so a request can
only ever remove the single rule it names, never forwarding flows or anything else.
"""
from __future__ import annotations

import ipaddress
import os
import sys
from dataclasses import dataclass
from typing import Any, Mapping, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from network import network_config as net  # noqa: E402

NAMESPACE_SHIFT = 48
MANAGED_NAMESPACE = 0x53E7
FORWARDING_NAMESPACE = 0x53E6
NAMESPACE_MASK = 0xFFFF << NAMESPACE_SHIFT
FULL_MASK = (1 << 64) - 1
MAX_RULE_ID = (1 << NAMESPACE_SHIFT) - 1

# Table layout
TABLE_SECURITY = 0  # managed rules + default "goto forwarding"
TABLE_FORWARDING = 1  # learned forwarding + table-miss to controller

# Priorities (see documentation/SYSTEM_ARCHITECTURE.md §5)
PRIO_TABLE_MISS = 0
PRIO_FALSE_SENDER = 5  # below learned flows, above table-miss
PRIO_FORWARDING = 10
PRIO_QOS = 100
PRIO_RATE_LIMIT = 1000
PRIO_BLOCK = 2000

HARD_TIMEOUT_RANGE = (10, 7200)
NO_TIMEOUT = 0  # OpenFlow: the rule stays until it is deleted (blocks only)
RATE_LIMIT_KBPS_RANGE = (8, 1_000_000)
MAX_METERS = 1000


def true_sender(switch: Optional[str], port: int, mac: str, ip: Optional[str]) -> bool:
    """False when a host port sends with a MAC or IP address that is not its own. Packets from
    another switch were already checked on the switch where they entered."""
    host = _EDGE_PORTS.get((switch, port))
    return host is None or (mac == host.mac and ip in (None, host.ip))


_EDGE_PORTS = net.edge_ports()


def managed_cookie(rule_id: int) -> int:
    if not isinstance(rule_id, int) or isinstance(rule_id, bool) or not 1 <= rule_id <= MAX_RULE_ID:
        raise ValueError("rule_id out of range")
    return (MANAGED_NAMESPACE << NAMESPACE_SHIFT) | rule_id


FORWARDING_COOKIE = FORWARDING_NAMESPACE << NAMESPACE_SHIFT


def is_managed_cookie(cookie: int) -> bool:
    return (cookie >> NAMESPACE_SHIFT) == MANAGED_NAMESPACE


def rule_id_from_cookie(cookie: int) -> Optional[int]:
    return cookie & MAX_RULE_ID if is_managed_cookie(cookie) else None


def cookie_hex(cookie: int) -> str:
    return f"{cookie:016x}"


def parse_dpid(value: Any) -> Optional[int]:
    """Accept an int or a hex string (with or without 0x / leading zeros)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        dpid = value
    elif isinstance(value, str) and 1 <= len(value) <= 18:
        try:
            dpid = int(value, 16)
        except ValueError:
            return None
    else:
        return None
    return dpid if 0 < dpid < (1 << 64) else None


@dataclass(frozen=True)
class RuleRequest:
    kind: str  # "block" | "ratelimit"
    rule_id: int
    source_ip: str
    dpid: int
    hard_timeout: int
    kbps: Optional[int] = None


class RuleRequestError(ValueError):
    def __init__(self, errors: list):
        super().__init__("; ".join(errors))
        self.errors = errors


def _int_in(value: Any, lo: int, hi: int) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if lo <= value <= hi else None


def validate_rule_request(kind: str, body: Any, known_dpids: set) -> RuleRequest:
    """Re-validate everything the backend sends. The controller trusts nothing it receives."""
    errors = []
    if kind not in ("block", "ratelimit"):
        raise RuleRequestError(["unknown rule kind"])
    if not isinstance(body, Mapping):
        raise RuleRequestError(["body must be a JSON object"])
    allowed = {"rule_id", "source_ip", "dpid", "hard_timeout"} | ({"kbps"} if kind == "ratelimit" else set())
    for key in sorted(set(body) - allowed, key=str):
        errors.append(f"unknown field '{key}'")

    rule_id = _int_in(body.get("rule_id"), 1, MAX_RULE_ID)
    if rule_id is None:
        errors.append("rule_id must be an integer between 1 and 2^48-1")

    source_ip = body.get("source_ip")
    host = None
    if not isinstance(source_ip, str):
        errors.append("source_ip is required")
    else:
        try:
            ip = ipaddress.ip_address(source_ip)
            source_ip = str(ip)
            if ip.version != 4 or ip not in net.LAB_SUBNET:
                errors.append("source_ip must be inside the lab subnet")
            else:
                host = net.host_by_ip(source_ip)
                if host is None:
                    errors.append("source_ip is not a known lab host")
                elif host.protected:
                    errors.append("source_ip is a protected host and cannot be restricted")
        except ValueError:
            errors.append("source_ip is not a valid IP address")

    dpid = parse_dpid(body.get("dpid"))
    if dpid is None:
        errors.append("dpid is required (integer or hex string)")
    elif dpid not in known_dpids:
        errors.append("dpid is not a configured lab switch")
    elif host is not None:
        ingress = net.switch_by_name(host.switch)
        if ingress is None or ingress.dpid != dpid:
            errors.append("rules must be installed on the source host's ingress switch")

    hard_timeout = _int_in(body.get("hard_timeout"), *HARD_TIMEOUT_RANGE)
    if kind == "block" and _int_in(body.get("hard_timeout"), NO_TIMEOUT, NO_TIMEOUT) is not None:
        hard_timeout = NO_TIMEOUT
    if hard_timeout is None:
        errors.append(f"hard_timeout must be an integer between {HARD_TIMEOUT_RANGE[0]} and {HARD_TIMEOUT_RANGE[1]}")

    kbps = None
    if kind == "ratelimit":
        kbps = _int_in(body.get("kbps"), *RATE_LIMIT_KBPS_RANGE)
        if kbps is None:
            errors.append(f"kbps must be an integer between {RATE_LIMIT_KBPS_RANGE[0]} and {RATE_LIMIT_KBPS_RANGE[1]}")

    if errors:
        raise RuleRequestError(errors)
    return RuleRequest(kind, rule_id, source_ip, dpid, hard_timeout, kbps)
