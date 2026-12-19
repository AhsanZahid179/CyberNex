"""Install / release mitigations through the controller and record every step in the database.

Used by the security engine (automatic mitigations) and the web API (manual mitigations), so
both paths share the same validation, cookie allocation, verification and audit trail.

Sequence for an install:
  1. insert MitigationAction + FlowRule rows as `pending` and commit (reserves the rule id that
     becomes the OpenFlow cookie);
  2. ask the controller (which re-validates, installs, barriers and reads the rule back);
  3. mark both rows `installed` (with verified_at) or `failed` (with the controller's error).
"""
from __future__ import annotations

import json
import secrets
from datetime import timedelta
from typing import Optional

from sqlalchemy import select

from backend.services import audit
from controller import rules as R
from database.models import FlowRule, MitigationAction, utcnow
from network import network_config as net

BACKSTOP_SECONDS = 30  # hard_timeout = planned duration + this, in case the engine is down at expiry
DURATION_RANGE = (10, 3600)


class MitigationError(ValueError):
    pass


def active_for_source(session, source_ip: str) -> Optional[MitigationAction]:
    return session.scalars(select(MitigationAction).where(MitigationAction.source_ip == source_ip,
                                                          MitigationAction.status.in_(("pending", "installed")))
                           .limit(1)).first()


def check_request(kind: str, source_ip: str, duration: Optional[int], kbps: Optional[int]) -> tuple:
    """Validate a mitigation request against the lab topology. Returns (host, switch).
    duration None = hold until an administrator releases it (blocks only)."""
    if kind not in ("temporary_block", "rate_limit"):
        raise MitigationError("kind must be temporary_block or rate_limit")
    host = net.host_by_ip(source_ip) if isinstance(source_ip, str) else None
    if host is None:
        raise MitigationError("source must be a known lab host")
    if host.protected:
        raise MitigationError(f"{host.host_id} is a protected host and cannot be restricted")
    if duration is None:
        if kind != "temporary_block":
            raise MitigationError("only a block can be held until it is released")
    elif isinstance(duration, bool) or not isinstance(duration, int) or not DURATION_RANGE[0] <= duration <= DURATION_RANGE[1]:
        raise MitigationError(f"duration must be {DURATION_RANGE[0]}-{DURATION_RANGE[1]} seconds")
    if kind == "rate_limit":
        lo, hi = R.RATE_LIMIT_KBPS_RANGE
        if isinstance(kbps, bool) or not isinstance(kbps, int) or not lo <= kbps <= hi:
            raise MitigationError(f"rate limit must be {lo}-{hi} kbps")
    return host, net.switch_by_name(host.switch)


def install(db, client, *, kind: str, source_ip: str, duration: Optional[int], kbps: Optional[int] = None,
            origin: str = "automatic", incident_id: Optional[int] = None, admin=None,
            clock=utcnow) -> MitigationAction:
    host, switch = check_request(kind, source_ip, duration, kbps)
    dpid_hex = f"{switch.dpid:016x}"
    with db.session() as s:
        if active_for_source(s, host.ip) is not None:
            raise MitigationError(f"{host.ip} already has an active mitigation")
        m = MitigationAction(incident_id=incident_id, origin=origin, kind=kind, source_ip=host.ip,
                             switch_name=switch.name, dpid=dpid_hex, duration_seconds=duration,
                             rate_limit_kbps=kbps if kind == "rate_limit" else None,
                             requested_by=getattr(admin, "id", None), status="pending")
        s.add(m)
        s.flush()
        rule = FlowRule(mitigation_id=m.id, dpid=dpid_hex, cookie="p" + secrets.token_hex(7),
                        priority=R.PRIO_BLOCK if kind == "temporary_block" else R.PRIO_RATE_LIMIT,
                        table_id=R.TABLE_SECURITY,
                        match_json=json.dumps({"eth_type": "0x0800", "ipv4_src": host.ip}),
                        actions_json=json.dumps(["drop"] if kind == "temporary_block"
                                                else [f"meter:{kbps}kbps", "goto_table:1"]),
                        status="pending")
        s.add(rule)
        s.flush()
        rule.cookie = R.cookie_hex(R.managed_cookie(rule.id))
        mitigation_id, rule_id = m.id, rule.id

    # Automatic mitigations are removed by the engine at expiry; the switch hard_timeout is only a
    # backstop. Manual mitigations are never removed by the engine (recovery rules), so the switch
    # enforces the administrator's duration exactly and reconciliation records the removal.
    if duration is None:
        hard_timeout = R.NO_TIMEOUT
    else:
        hard_timeout = duration + (BACKSTOP_SECONDS if origin == "automatic" else 0)
    if kind == "temporary_block":
        result = client.install_block(rule_id, host.ip, dpid_hex, hard_timeout)
    else:
        result = client.install_ratelimit(rule_id, host.ip, dpid_hex, hard_timeout, kbps)

    with db.session() as s:
        m = s.get(MitigationAction, mitigation_id)
        rule = s.get(FlowRule, rule_id)
        now = clock()
        if result.get("ok") and result.get("data", {}).get("verified"):
            m.status, m.installed_at = "installed", now
            m.expires_at = None if duration is None else now + timedelta(seconds=duration)
            rule.status, rule.installed_at, rule.verified_at = "installed", now, now
            audit.record(s, "mitigation", "mitigation_installed", target=f"mitigation:{m.id}",
                         details={"kind": kind, "source_ip": host.ip, "switch": switch.name, "cookie": rule.cookie,
                                  "duration_seconds": duration, "rate_limit_kbps": m.rate_limit_kbps,
                                  "origin": origin, "incident_id": incident_id}, actor=admin)
        else:
            m.status, m.error = "failed", result.get("error") or "controller did not confirm the rule"
            rule.status = "failed"
            audit.record(s, "mitigation", "mitigation_failed", target=f"mitigation:{m.id}",
                         details={"kind": kind, "source_ip": host.ip, "error": m.error, "origin": origin}, actor=admin)
        return m


def release(db, client, mitigation_id: int, reason: str, admin=None, clock=utcnow) -> tuple:
    """Remove the mitigation's rules from the switch, then mark it released. Returns (ok, error)."""
    with db.session() as s:
        m = s.get(MitigationAction, mitigation_id)
        if m is None or m.status not in ("installed", "pending"):
            return False, "mitigation is not active"
        rules = [(r.id, r.dpid) for r in m.flow_rules if r.status in ("installed", "pending")]
    for rule_id, dpid in rules:
        result = client.remove_rule(rule_id, dpid)
        if not result.get("ok"):
            return False, result.get("error") or "controller did not confirm removal"
    with db.session() as s:
        m = s.get(MitigationAction, mitigation_id)
        now = clock()
        m.status, m.released_at, m.release_reason = "released", now, reason
        for r in m.flow_rules:
            if r.status in ("installed", "pending"):
                r.status, r.removed_at = "removed", now
        audit.record(s, "mitigation", "mitigation_released", target=f"mitigation:{m.id}",
                     details={"source_ip": m.source_ip, "reason": reason}, actor=admin)
    return True, None


def restore_held(db, client, mitigation_id: int) -> bool:
    """Put a held block back on its switch after a switch or lab restart wiped it."""
    def active_rules():
        with db.session() as s:
            m = s.get(MitigationAction, mitigation_id)
            if m is None or m.status != "installed" or m.duration_seconds is not None:
                return None, []
            return m.source_ip, [(r.id, r.dpid) for r in m.flow_rules if r.status == "installed"]
    source_ip, rules = active_rules()
    ok = bool(rules)
    for rule_id, dpid in rules:
        result = client.install_block(rule_id, source_ip, dpid, R.NO_TIMEOUT)
        ok = ok and bool(result.get("ok") and (result.get("data") or {}).get("verified"))
    if ok and not active_rules()[1]:  # an administrator released it meanwhile: their decision wins
        for rule_id, dpid in rules:
            client.remove_rule(rule_id, dpid)
        return False
    with db.session() as s:
        audit.record(s, "mitigation", "held_block_restored" if ok else "held_block_restore_failed",
                     target=f"mitigation:{mitigation_id}", details={"source_ip": source_ip})
    return ok


def mark_removed_by_switch(session, mitigation: MitigationAction, reason: str) -> None:
    """The rule is gone from the switch (hard_timeout backstop, switch restart, manual ovs-ofctl)."""
    now = utcnow()
    mitigation.status, mitigation.released_at, mitigation.release_reason = "released", now, reason
    for r in mitigation.flow_rules:
        if r.status in ("installed", "pending"):
            r.status, r.removed_at = "removed", now
    audit.record(session, "mitigation", "mitigation_gone_from_switch", target=f"mitigation:{mitigation.id}",
                 details={"source_ip": mitigation.source_ip, "reason": reason})
