"""Everything CYBERNEX knows about one lab device: identity, location, traffic, evidence, history.

Sources: lab configuration (name, MAC, switch), the controller (port, last packet, rule and flow
counters), the lab web server (pages, client software) and the incident database. A source that
is unavailable leaves its fields None.
"""
from __future__ import annotations

import os
from datetime import timedelta, timezone

from sqlalchemy import func, select

from database.models import MitigationAction, SecurityIncident, TrafficStatistic
from network import network_config as net
from security.engine_service import DEFAULT_SOCKET, make_metrics_reader

HTTP = "http_requests_per_second"
UNITS = {HTTP: "requests/s", "packets_per_second": "packets/s", "bits_per_second": "bit/s",
         "failed_logins_per_second": "failed logins/s"}


def _epoch(dt):
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def _web(ip: str) -> dict:
    try:
        doc = make_metrics_reader(os.environ.get("SENTRY_METRICS_SOCKET", DEFAULT_SOCKET))() or {}
    except (OSError, ValueError):
        doc = {}
    client = (doc.get("clients") or {}).get(ip) or {}
    pages = (doc.get("paths") or {}).get(ip) or {}
    return {"requests": (doc.get("counters") or {}).get(ip), "first": client.get("first"), "last": client.get("last"),
            "user_agent": client.get("user_agent") or None, "bytes": client.get("bytes"),
            "pages": [{"path": p, "hits": n} for p, n in sorted(pages.items(), key=lambda x: -x[1])[:5]]}


def _normal_rate(session, incident) -> float | None:
    """Average request rate of the other devices around the time of the incident."""
    lo, hi = incident.opened_at - timedelta(seconds=30), incident.opened_at + timedelta(seconds=30)
    value = session.scalar(select(func.avg(TrafficStatistic.value)).where(
        TrafficStatistic.metric == HTTP, TrafficStatistic.src_ip.is_not(None),
        TrafficStatistic.src_ip != incident.source_ip, TrafficStatistic.recorded_at.between(lo, hi)))
    return round(value, 1) if value else None


def _signs(session, incident, web: dict) -> list:
    """Plain-language reasons why this traffic does not look like a person."""
    if incident is None:
        return []
    unit = UNITS.get(incident.metric, "")
    if incident.detection_method == "group_total":
        return [f"Sent {incident.observed_value:,.0f} {unit}, under the limit on its own.",
                "Other machines did the same at the same moment. Together they went over the limit.",
                f"This lasted {incident.sustained_seconds:.0f} s, so it was not a short burst."]
    out = [f"Sent up to {incident.observed_value:,.0f} {unit}; the limit is {incident.threshold:,.0f}."]
    if incident.metric == HTTP:
        normal = _normal_rate(session, incident)
        if normal and incident.observed_value > 3 * normal:
            out.append(f"That is about {incident.observed_value / normal:,.0f} times a normal visitor ({normal:g} requests/s).")
    if incident.detection_method == "repeated_bursts":
        out.append(f"Kept stopping and starting: {incident.sustained_seconds:.0f} s over the limit in total.")
    elif incident.sustained_seconds and incident.sustained_seconds >= 1:
        out.append(f"Stayed over the limit for {incident.sustained_seconds:.0f} s, so it was not a short burst.")
    agent = web.get("user_agent")
    if agent and "mozilla" not in agent.lower():
        out.append(f"Calls itself “{agent}”, which is not a web browser.")
    return out


def describe(session, controller, ip: str) -> dict | None:
    host = net.host_by_ip(ip)
    if host is None:
        return None
    switch = net.switch_by_name(host.switch)
    dpid = f"{switch.dpid:016x}"
    status = controller.status()
    live = next((h for h in (status.get("data") or {}).get("hosts", []) if h.get("ip") == host.ip), {}) \
        if status.get("ok") else {}
    stats = controller.stats()
    entry = ((stats.get("data") or {}).get("switches") or {}).get(dpid, {}) if stats.get("ok") else {}
    port = next((p for p in entry.get("ports") or [] if p.get("port_no") == live.get("port")), {})

    block = session.scalars(select(MitigationAction).where(
        MitigationAction.source_ip == host.ip, MitigationAction.status == "installed")
        .order_by(MitigationAction.id.desc()).limit(1)).first()
    cookie = block.flow_rules[0].cookie if block and block.flow_rules else None
    rule = next((r for r in entry.get("managed") or [] if r.get("cookie") == cookie), {}) if cookie else {}

    incidents = session.scalars(select(SecurityIncident).where(SecurityIncident.source_ip == host.ip)
                                .order_by(SecurityIncident.id.desc()).limit(5)).all()
    total = session.scalar(select(func.count()).select_from(SecurityIncident)
                           .where(SecurityIncident.source_ip == host.ip))
    blocks = session.scalar(select(func.count()).select_from(MitigationAction).where(
        MitigationAction.source_ip == host.ip, MitigationAction.installed_at.is_not(None)))
    web = _web(host.ip)
    return {
        "name": host.host_id, "short_name": host.mn_name, "ip": host.ip, "mac": host.mac, "role": host.role.value,
        "protected": host.protected, "switch": host.switch, "port": live.get("port"), "last_packet": live.get("last_seen"),
        "sent_packets": port.get("rx_packets"), "sent_bytes": port.get("rx_bytes"), "web": web,
        "block": {"id": block.id, "kind": block.kind, "origin": block.origin, "since": _epoch(block.installed_at),
                  "until": _epoch(block.expires_at), "cookie": cookie,
                  "dropped_packets": rule.get("packets") if block.kind == "temporary_block" else None,
                  "dropped_bytes": rule.get("bytes") if block.kind == "temporary_block" else None} if block else None,
        "signs": _signs(session, incidents[0] if incidents else None, web),
        "incident_count": total, "block_count": blocks,
        "incidents": [{"id": i.id, "opened": _epoch(i.opened_at), "observed": i.observed_value, "limit": i.threshold,
                       "unit": UNITS.get(i.metric, ""), "status": i.status} for i in incidents],
    }
