"""Live Demo: talks to the lab's demo control socket and turns a run into an attack report.

Everything in a report is measured: attack and visitor figures by the traffic processes, page
counts by the web server, detection and blocking times by the security engine. A value that was
not measured is None and the page shows a dash.
"""
from __future__ import annotations

import json
import os
import socket
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from backend.config import PROJECT_ROOT
from database.models import MitigationAction, SecurityIncident

SOCKET_PATH = os.path.join(PROJECT_ROOT, "runtime", "demo.sock")


class DemoUnavailable(Exception):
    pass


def ask(request: dict, path: str | None = None) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(8)
            s.connect(path or os.environ.get("SENTRY_DEMO_SOCKET", SOCKET_PATH))
            s.sendall(json.dumps(request).encode() + b"\n")
            with s.makefile("rb") as f:
                doc = json.loads(f.read(5_000_000))
    except (OSError, ValueError) as exc:
        raise DemoUnavailable("The lab is not running, or was started before the Live Demo was added.") from exc
    if not isinstance(doc, dict):
        raise DemoUnavailable("The lab sent an invalid answer.")
    return doc


def _epoch(dt) -> float | None:
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def incident_for(session, run: dict, source_ip: str | None = None) -> SecurityIncident | None:
    """The first incident the engine opened for the attacker (or another source) during this run."""
    if run.get("started_at") is None:
        return None
    lo = datetime.fromtimestamp(run["started_at"], tz=timezone.utc) - timedelta(seconds=1)
    q = select(SecurityIncident).where(SecurityIncident.source_ip == (source_ip or run["source_ip"]),
                                       SecurityIncident.opened_at >= lo)
    if run.get("ended_at"):
        q = q.where(SecurityIncident.opened_at <= datetime.fromtimestamp(run["ended_at"], tz=timezone.utc)
                    + timedelta(seconds=3))
    return session.scalars(q.order_by(SecurityIncident.opened_at).limit(1)).first()


def busy_reason(session, source_ip: str, name: str = "The attacker") -> str | None:
    """Why a new run would give a misleading report, or None when the attacker is fully recovered."""
    if session.scalars(select(MitigationAction.id).where(MitigationAction.source_ip == source_ip,
                                                         MitigationAction.status.in_(("pending", "installed")))
                       .limit(1)).first():
        return f"{name} is still blocked. Unblock it to run another attack."
    if session.scalars(select(SecurityIncident.id).where(SecurityIncident.source_ip == source_ip,
                                                         SecurityIncident.closed_at.is_(None)).limit(1)).first():
        return "The last incident is still closing. Try again in a few seconds."
    return None


def _mitigation(incident):
    return next((m for m in sorted(incident.mitigations, key=lambda m: m.id) if m.installed_at), None) if incident else None


def add_sources(report: dict, run: dict, incidents: list) -> None:
    """Every machine of the run with its block. A shared attack is stopped only when all of them are
    blocked, so the report's block time becomes the last one; it is released when all are."""
    report["sources"] = []
    for source, incident in zip(run.get("sources") or [], incidents):
        m = _mitigation(incident)
        report["sources"].append({**source, "blocked_at": _epoch(m.installed_at) if m else None,
                                  "released_at": _epoch(m.released_at) if m else None, "mitigation_id": m.id if m else None})


def _mean_ms(points: list, lo: float | None, hi: float | None) -> float | None:
    if lo is None or hi is None or hi <= lo:
        return None
    # weight each second by its page visits
    used = [(p["ms"], p["ok"]) for p in points if lo <= p["t"] <= hi and p.get("ms") is not None and p.get("ok")]
    visits = sum(n for _, n in used)
    return round(sum(ms * n for ms, n in used) / visits, 1) if visits else None


def _recovery(visits: list, before: float | None, blocked: float, closed: float | None) -> tuple:
    """When the website was back to normal for visitors: (time, page load in ms).

    Normal means two measured seconds in a row, after the block, with no failed visit and a page
    load close to what it was before the attack. Without visitors there is nothing to measure, so
    the engine closing the incident (traffic normal again) counts instead.
    """
    limit = max(3 * before, before + 20) if before is not None else 60
    after = [p for p in sorted(visits, key=lambda p: p["t"]) if p["t"] > blocked]
    for first, second in zip(after, after[1:]):
        if all(p.get("ms") is not None and not p.get("failed") and p["ms"] <= limit for p in (first, second)):
            return second["t"], second["ms"]
    return closed, None


def report(run: dict, incident: SecurityIncident | None, now: float, others: tuple = ()) -> dict:
    """Timeline and figures for one run. `points` carry the time at the END of their second."""
    start, end = run.get("started_at"), run.get("ended_at")
    attack_at = run.get("attack_at")
    mitigation = _mitigation(incident)
    blocked = _epoch(mitigation.installed_at) if mitigation else None
    released = _epoch(mitigation.released_at) if mitigation else None
    if others:
        blocks = [mitigation] + [_mitigation(i) for i in others]
        whole = all(blocks)
        blocked = max(_epoch(m.installed_at) for m in blocks) if whole else None
        released = max(_epoch(m.released_at) for m in blocks) if whole and all(m.released_at for m in blocks) else None
    until = end or now
    visits = run.get("visitor_points") or []
    attack = [p for p in run.get("points") or [] if attack_at is not None and p["t"] > attack_at]
    rates = [p["ok"] for p in attack if blocked is None or p["t"] <= blocked]
    reaching_until = min(blocked or until, until)
    before = _mean_ms(visits, run["visits_from"], attack_at)
    recovered, recovered_ms = _recovery(visits, before, blocked, _epoch(incident.closed_at)) if blocked else (None, None)
    return {
        "id": run["id"], "scenario": run["scenario"], "label": run["label"], "protection": run["protection"],
        "status": run["status"], "source_ip": run["source_ip"], "source_host": run["source_host"],
        "started_at": start, "attack_at": attack_at, "ended_at": end,
        "detected_at": _epoch(incident.opened_at) if incident else None,
        "decided_at": _epoch(mitigation.requested_at) if mitigation else None,
        "blocked_at": blocked, "recovered_at": recovered, "recovered_ms": recovered_ms, "released_at": released,
        "visits": visits,
        "closed_at": _epoch(incident.closed_at) if incident else None,
        "incident_id": incident.id if incident else None,
        "metric": incident.metric if incident else None,
        "incident_status": incident.status if incident else None,
        "method": incident.detection_method if incident else None,
        "explanation": incident.explanation if incident else None,
        "guard": incident.guard if incident else None,
        "observed": incident.observed_value if incident else None,
        "limit": incident.threshold if incident else None,
        "switch": mitigation.switch_name if mitigation else None,
        "mitigation_id": mitigation.id if mitigation else None,
        "held": bool(mitigation and mitigation.duration_seconds is None),
        "kind": mitigation.kind if mitigation else None,
        "block_seconds": mitigation.duration_seconds if mitigation else None,
        "rule": next(({"cookie": r.cookie, "priority": r.priority} for r in mitigation.flow_rules), None)
        if mitigation else None,
        # the engine's own measurement (also in the chart and the device card); the attack tool counts its
        # seconds from another starting point, so its peak differs by a few requests
        "peak_rps": round(incident.observed_value) if incident and not others and incident.observed_value
        else max(rates) if rates else None,
        "requests_sent": sum(p["sent"] for p in run.get("points") or []),
        "requests_failed": sum(p["failed"] for p in run.get("points") or []),
        "requests_reached": sum((run.get("paths") or {}).values()),
        "pages": sorted(({"path": k, "hits": v} for k, v in (run.get("paths") or {}).items()),
                        key=lambda x: -x["hits"])[:6],
        "exposed_seconds": round(max(0.0, reaching_until - attack_at), 1) if attack_at and until > attack_at else None,
        "visit_ms_before": before,
        "visit_ms_attack": _mean_ms(visits, attack_at + 1.5, reaching_until) if attack_at else None,
        # requests already queued on the link drain for a moment after the block
        "visit_ms_after": _mean_ms(visits, blocked + 2, until) if blocked else None,
    }
