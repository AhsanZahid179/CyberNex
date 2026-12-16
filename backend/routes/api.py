"""JSON API used by the dashboard. Every route requires an authenticated administrator and
every state-changing route is CSRF-protected (X-CSRFToken header) by the app-level CSRFProtect.

All figures come from the database or the controller. When a source has no data the API
returns empty lists / nulls and the UI shows an empty state; nothing is synthesised.
"""
from __future__ import annotations

from datetime import timedelta, timezone
from statistics import mean, pstdev

from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user, login_required
from sqlalchemy import func, or_, select

from backend.services import audit, policy_service, settings_service
from database.models import (AuditLog, MitigationAction, PolicyHistory, SecurityIncident, SecurityPolicy,
                             TrafficStatistic, utcnow)
from network import network_config as net

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.before_request
@login_required
def _require_login():
    return None


def _db():
    return current_app.extensions["sentry_db"]


def _iso(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _json_body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _int_arg(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(request.args.get(name, default))))
    except (TypeError, ValueError):
        return default


def _controller():
    return current_app.extensions["sentry_controller"].status()


# --- overview ------------------------------------------------------------------------
@bp.get("/overview")
def overview():
    ctrl = _controller()
    live = ctrl.get("data") if ctrl.get("connected") and "data" in ctrl else None
    since = utcnow() - timedelta(hours=24)
    with _db().session() as s:
        active_policies = s.scalar(select(func.count()).select_from(SecurityPolicy).where(
            SecurityPolicy.deleted_at.is_(None), SecurityPolicy.enabled.is_(True)))
        incidents_24h = s.scalar(select(func.count()).select_from(SecurityIncident)
                                 .where(SecurityIncident.opened_at >= since))
        open_incidents = s.scalar(select(func.count()).select_from(SecurityIncident)
                                  .where(SecurityIncident.status.in_(("open", "mitigated"))))
        active_mitigations = list(s.scalars(select(MitigationAction).where(MitigationAction.status == "installed")))
        by_level = dict(s.execute(select(SecurityIncident.threat_level, func.count())
                                  .where(SecurityIncident.opened_at >= since)
                                  .group_by(SecurityIncident.threat_level)).all())
        recent = list(s.scalars(select(SecurityIncident).order_by(SecurityIncident.opened_at.desc()).limit(8)))
        safe_mode = settings_service.get_setting(s, "safe_mode", True)
        return jsonify({
            "generated_at": _iso(utcnow()),
            "controller": {"connected": bool(ctrl.get("connected") and live is not None),
                           "error": ctrl.get("error")},
            "switches": len(live.get("switches", [])) if live else None,
            "hosts": len(live.get("hosts", [])) if live else None,
            "active_policies": active_policies,
            "incidents_24h": incidents_24h,
            "open_incidents": open_incidents,
            "blocked_sources": sum(1 for m in active_mitigations if m.kind == "temporary_block"),
            "rate_limited_sources": sum(1 for m in active_mitigations if m.kind == "rate_limit"),
            "threat_distribution": {"warning": by_level.get("warning", 0), "critical": by_level.get("critical", 0)},
            "recent_events": [_incident_summary(i) for i in recent],
            "safe_mode": safe_mode,
        })


@bp.get("/traffic")
def traffic():
    """Time series of stored measurements, bucketed. Empty until the monitor records data."""
    minutes = _int_arg("minutes", 10, 1, 240)
    bucket = _int_arg("bucket", 5, 1, 300)
    since = utcnow() - timedelta(minutes=minutes)
    with _db().session() as s:
        rows = s.execute(select(TrafficStatistic.recorded_at, TrafficStatistic.measurement_source,
                                TrafficStatistic.metric, TrafficStatistic.value)
                         .where(TrafficStatistic.recorded_at >= since)
                         .order_by(TrafficStatistic.recorded_at)).all()
    series: dict = {}
    for recorded_at, source, metric, value in rows:
        if recorded_at.tzinfo is None:
            recorded_at = recorded_at.replace(tzinfo=timezone.utc)
        epoch = int(recorded_at.timestamp()) // bucket * bucket
        key = f"{source}:{metric}"
        series.setdefault(key, {}).setdefault(epoch, 0.0)
        series[key][epoch] += value
    return jsonify({
        "bucket_seconds": bucket,
        "series": [{"key": k, "measurement_source": k.split(":")[0], "metric": k.split(":")[1],
                    "points": [{"t": t, "v": v} for t, v in sorted(pts.items())]}
                   for k, pts in sorted(series.items())],
    })


# --- topology --------------------------------------------------------------------------
@bp.get("/topology")
def topology():
    ctrl = _controller()
    configured = {
        "switches": [{"name": s.name, "dpid": s.dpid} for s in net.SWITCHES],
        "links": [{"a": a, "b": b} for a, b in net.SWITCH_LINKS],
        "hosts": [{"host_id": h.host_id, "mn_name": h.mn_name, "ip": h.ip, "mac": h.mac, "switch": h.switch,
                   "role": h.role.value, "protected": h.protected} for h in net.HOSTS],
    }
    return jsonify({
        "controller": {"connected": bool(ctrl.get("connected") and "data" in ctrl), "error": ctrl.get("error")},
        "configured": configured,
        "live": ctrl.get("data") if ctrl.get("connected") else None,
    })


# --- policies --------------------------------------------------------------------------
@bp.get("/policies")
def list_policies():
    with _db().session() as s:
        return jsonify([policy_service.serialize(p) for p in policy_service.live_policies(s)])


@bp.get("/policies/meta")
def policy_meta():
    from intent.policy_validator import (DURATION_RANGE, METRICS, RATE_LIMIT_KBPS_RANGE, RESTRICTION_RANGE,
                                         ResponseAction)
    return jsonify({
        "targets": [{"host_id": h.host_id, "ip": h.ip, "role": h.role.value} for h in net.HOSTS],
        "metrics": [{"value": m.value, "unit": i.unit, "source": i.source, "max": i.max_threshold}
                    for m, i in METRICS.items()],
        "responses": [r.value for r in ResponseAction],
        "ranges": {"duration_seconds": DURATION_RANGE, "block_duration_seconds": RESTRICTION_RANGE,
                   "rate_limit_kbps": RATE_LIMIT_KBPS_RANGE},
    })


@bp.post("/policies")
def create_policy():
    body = _json_body()
    intent_text = body.pop("intent_text", None)
    origin = "intent" if intent_text else "builder"
    if intent_text is not None and (not isinstance(intent_text, str) or len(intent_text) > 500):
        return jsonify({"errors": [{"field": "intent_text", "message": "invalid intent text"}]}), 400
    with _db().session() as s:
        result = policy_service.create_policy(s, body, current_user, origin=origin, intent_text=intent_text)
        if not result.ok:
            return jsonify({"errors": result.errors}), 400
        return jsonify(policy_service.serialize(result.policy)), 201


@bp.put("/policies/<int:policy_id>")
def update_policy(policy_id):
    with _db().session() as s:
        result = policy_service.update_policy(s, policy_id, _json_body(), current_user)
        if not result.ok:
            status = 404 if result.errors and result.errors[0]["message"] == "not found" else 400
            return jsonify({"errors": result.errors}), status
        return jsonify(policy_service.serialize(result.policy))


@bp.post("/policies/<int:policy_id>/enabled")
def toggle_policy(policy_id):
    enabled = _json_body().get("enabled")
    if not isinstance(enabled, bool):
        return jsonify({"errors": [{"field": "enabled", "message": "must be true or false"}]}), 400
    with _db().session() as s:
        result = policy_service.set_enabled(s, policy_id, enabled, current_user)
        if not result.ok:
            return jsonify({"errors": result.errors}), 400
        return jsonify(policy_service.serialize(result.policy))


@bp.delete("/policies/<int:policy_id>")
def delete_policy(policy_id):
    if _json_body().get("confirm") is not True:
        return jsonify({"errors": [{"field": "confirm", "message": "deletion must be confirmed"}]}), 400
    with _db().session() as s:
        result = policy_service.delete_policy(s, policy_id, current_user)
        if not result.ok:
            return jsonify({"errors": result.errors}), 404
        return jsonify({"deleted": policy_id})


@bp.get("/policies/<int:policy_id>/history")
def policy_history(policy_id):
    with _db().session() as s:
        rows = s.scalars(select(PolicyHistory).where(PolicyHistory.policy_id == policy_id)
                         .order_by(PolicyHistory.version.desc())).all()
        return jsonify([{"version": r.version, "change_type": r.change_type, "changed_at": _iso(r.changed_at),
                         "snapshot": r.snapshot} for r in rows])


@bp.post("/intent/preview")
def intent_preview():
    text = _json_body().get("text")
    if not isinstance(text, str):
        return jsonify({"ok": False, "errors": [{"field": "intent", "message": "text is required"}]}), 400
    return jsonify(policy_service.preview_intent(text))


# --- incidents / threats ------------------------------------------------------------------
def _incident_summary(i: SecurityIncident) -> dict:
    return {
        "id": i.id, "opened_at": _iso(i.opened_at), "closed_at": _iso(i.closed_at),
        "source_ip": i.source_ip, "destination_ip": i.destination_ip, "policy_id": i.policy_id,
        "threat_level": i.threat_level, "detection_method": i.detection_method, "metric": i.metric,
        "observed_value": i.observed_value, "threshold": i.threshold, "decision": i.decision,
        "guard": i.guard, "status": i.status, "explanation": i.explanation,
        "recovery_result": i.recovery_result,
    }


@bp.get("/incidents")
def incidents():
    limit = _int_arg("limit", 100, 1, 500)
    q = select(SecurityIncident).order_by(SecurityIncident.opened_at.desc()).limit(limit)
    level = request.args.get("level")
    if level in ("warning", "critical"):
        q = q.where(SecurityIncident.threat_level == level)
    status = request.args.get("status")
    if status in ("open", "mitigated", "suppressed", "recovered", "closed"):
        q = q.where(SecurityIncident.status == status)
    if request.args.get("active") == "1":
        q = q.where(SecurityIncident.status.in_(("open", "mitigated")))
    text = (request.args.get("q") or "").strip()[:64]
    if text:
        q = q.where(or_(SecurityIncident.source_ip.contains(text, autoescape=True),
                        SecurityIncident.destination_ip.contains(text, autoescape=True),
                        SecurityIncident.explanation.contains(text, autoescape=True)))
    with _db().session() as s:
        return jsonify([_incident_summary(i) for i in s.scalars(q)])


@bp.get("/incidents/<int:incident_id>")
def incident_detail(incident_id):
    with _db().session() as s:
        i = s.get(SecurityIncident, incident_id)
        if i is None:
            return jsonify({"error": "not found"}), 404
        data = _incident_summary(i)
        data["sustained_seconds"] = i.sustained_seconds
        data["mitigations"] = [_mitigation_summary(m) for m in i.mitigations]
        if i.policy_id:
            p = s.get(SecurityPolicy, i.policy_id)
            data["policy"] = {"id": p.id, "name": p.name, "deleted": p.deleted_at is not None} if p else None
        return jsonify(data)


# --- mitigations -----------------------------------------------------------------------
def _mitigation_summary(m: MitigationAction) -> dict:
    return {
        "id": m.id, "incident_id": m.incident_id, "origin": m.origin, "kind": m.kind, "source_ip": m.source_ip,
        "switch": m.switch_name, "dpid": m.dpid, "duration_seconds": m.duration_seconds,
        "rate_limit_kbps": m.rate_limit_kbps, "requested_at": _iso(m.requested_at),
        "installed_at": _iso(m.installed_at), "expires_at": _iso(m.expires_at), "released_at": _iso(m.released_at),
        "release_reason": m.release_reason, "status": m.status, "error": m.error,
        "rules": [{"cookie": r.cookie, "priority": r.priority, "status": r.status,
                   "verified_at": _iso(r.verified_at)} for r in m.flow_rules],
    }


@bp.get("/mitigations")
def mitigations():
    with _db().session() as s:
        active = s.scalars(select(MitigationAction).where(MitigationAction.status.in_(("pending", "installed")))
                           .order_by(MitigationAction.requested_at.desc())).all()
        recent = s.scalars(select(MitigationAction).where(MitigationAction.status.in_(("released", "failed")))
                           .order_by(MitigationAction.requested_at.desc()).limit(50)).all()
        return jsonify({"active": [_mitigation_summary(m) for m in active],
                        "recent": [_mitigation_summary(m) for m in recent],
                        "controller_connected": bool(_controller().get("connected"))})


@bp.post("/mitigations")
@bp.post("/mitigations/<int:mitigation_id>/release")
def manual_mitigation(mitigation_id=None):
    # Manual enforcement goes through the controller's typed rule API, which is built and
    # verified against real switches in Phases 3-4. Until then, refuse honestly.
    with _db().session() as s:
        audit.record(s, "mitigation", "manual_action_refused", target=str(mitigation_id or "new"),
                     details={"reason": "controller integration not available yet"})
    return jsonify({"error": "Manual mitigation is not available yet: the controller rule API is "
                             "implemented and verified in Phases 3-4."}), 503


# --- analytics -------------------------------------------------------------------------
def _stats(values):
    values = [v for v in values if v is not None]
    if not values:
        return {"n": 0, "mean": None, "stdev": None, "min": None, "max": None}
    return {"n": len(values), "mean": mean(values), "stdev": pstdev(values) if len(values) > 1 else 0.0,
            "min": min(values), "max": max(values)}


def _seconds(a, b):
    if a is None or b is None:
        return None
    a = a if a.tzinfo else a.replace(tzinfo=timezone.utc)
    b = b if b.tzinfo else b.replace(tzinfo=timezone.utc)
    return (b - a).total_seconds()


@bp.get("/analytics")
def analytics():
    """Latency figures derived from real incident/mitigation timestamps. Detection latency
    and false-positive rates need ground truth from controlled experiments (Phase 8)."""
    with _db().session() as s:
        mitigations = s.scalars(select(MitigationAction).where(MitigationAction.incident_id.is_not(None))).all()
        mitigation_latency = [_seconds(m.incident.opened_at, m.installed_at) for m in mitigations if m.incident]
        restriction_time = [_seconds(m.installed_at, m.released_at) for m in mitigations]
        outcomes = dict(s.execute(select(MitigationAction.status, func.count())
                                  .group_by(MitigationAction.status)).all())
    return jsonify({
        "mitigation_latency_seconds": _stats(mitigation_latency),
        "restriction_duration_seconds": _stats(restriction_time),
        "mitigation_outcomes": outcomes,
        "experiments": [],  # populated by the Phase 8 experiment runner
        "notes": "Detection latency, false-positive and false-negative rates require labelled experiment "
                 "runs and are reported only from recorded experiments.",
    })


# --- audit & settings ------------------------------------------------------------------
@bp.get("/audit")
def audit_log():
    limit = _int_arg("limit", 100, 1, 500)
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    category = request.args.get("category")
    if category in ("auth", "policy", "mitigation", "settings", "controller", "system"):
        q = q.where(AuditLog.category == category)
    before = request.args.get("before", type=int)
    if before:
        q = q.where(AuditLog.id < before)
    with _db().session() as s:
        return jsonify([{"id": a.id, "created_at": _iso(a.created_at), "actor": a.actor_name,
                         "category": a.category, "action": a.action, "target": a.target,
                         "details": a.details, "client_ip": a.client_ip} for a in s.scalars(q)])


@bp.get("/settings")
def get_settings():
    with _db().session() as s:
        values = settings_service.all_settings(s)
    return jsonify({k: values.get(k) for k in settings_service.EDITABLE})


@bp.put("/settings")
def put_settings():
    body = _json_body()
    confirm = body.pop("confirm", False)
    if not body:
        return jsonify({"errors": [{"field": "settings", "message": "no settings given"}]}), 400
    if body.get("safe_mode") is False and confirm is not True:
        return jsonify({"errors": [{"field": "safe_mode",
                                    "message": "enabling automated enforcement must be confirmed"}]}), 400
    with _db().session() as s:
        before = settings_service.all_settings(s)
        try:
            for key, value in body.items():
                settings_service.set_setting(s, key, value, admin_id=current_user.id)
        except (KeyError, ValueError) as exc:
            s.rollback()
            return jsonify({"errors": [{"field": "settings", "message": str(exc).strip("'\"")}]}), 400
        audit.record(s, "settings", "settings_changed",
                     details={k: {"before": before.get(k), "after": v} for k, v in body.items()})
        values = settings_service.all_settings(s)
    return jsonify({k: values.get(k) for k in settings_service.EDITABLE})
