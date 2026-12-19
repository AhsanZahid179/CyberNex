"""API of the Live Demo page. Same rules as the rest of /api: administrator login and CSRF token."""
from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user, login_required
from sqlalchemy import select

from backend.routes.api import _controller, _engine_status
from backend.services import audit, demo_service, settings_service
from database.models import SecurityPolicy
from network import network_config as net

bp = Blueprint("demo", __name__, url_prefix="/api/demo")

# Detection method each attack is meant to show.
SCENARIOS = {"flood": "fixed_threshold", "sneaky": "adaptive_baseline"}
ATTACKER = next(h for h in net.HOSTS if h.role is net.HostRole.TESTER)
SERVER = next(h for h in net.HOSTS if h.role is net.HostRole.SERVER)


@bp.before_request
@login_required
def _require_login():
    return None


def _db():
    return current_app.extensions["sentry_db"]


def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _web_policy(session):
    return session.scalars(select(SecurityPolicy).where(
        SecurityPolicy.deleted_at.is_(None), SecurityPolicy.enabled.is_(True),
        SecurityPolicy.target == SERVER.host_id, SecurityPolicy.metric == "http_requests_per_second")
        .order_by(SecurityPolicy.threshold)).first()


def _state(lab: dict | None, error: str | None = None) -> dict:
    ctrl = _controller()
    with _db().session() as s:
        policy = _web_policy(s)
        engine = _engine_status(s)
        out = {
            "lab": lab is not None, "lab_error": error,
            "controller": bool(ctrl.get("connected") and "data" in ctrl),
            "engine": bool(engine["running"]),
            "protection": not settings_service.get_setting(s, "safe_mode", True),
            "hold_blocks": bool(settings_service.get_setting(s, "hold_blocks", False)),
            "detection_mode": settings_service.get_setting(s, "detection_mode", "fixed_threshold"),
            "policy": {"id": policy.id, "name": policy.name, "limit": policy.threshold,
                       "seconds": policy.duration_seconds, "response": policy.response,
                       "block_seconds": policy.block_duration_seconds} if policy else None,
            "attacker": {"host": ATTACKER.host_id, "ip": ATTACKER.ip, "switch": ATTACKER.switch},
            "busy": demo_service.busy_reason(s, ATTACKER.ip),
            "visitors_on": False, "visitor_points": [], "site_port": None, "now": None, "runs": [],
        }
        if lab is not None:
            out.update({k: lab.get(k) for k in ("visitors_on", "visitor_points", "site_port", "now")})
            for run in lab.get("runs") or []:
                r = demo_service.report(run, demo_service.incident_for(s, run), lab["now"])
                r["points"] = run["points"]
                out["runs"].append(r)
        return out


@bp.get("")
def status():
    try:
        return jsonify(_state(demo_service.ask({"cmd": "status"})))
    except demo_service.DemoUnavailable as exc:
        return jsonify(_state(None, str(exc)))


def _command(doc: dict, action: str, details: dict | None = None):
    try:
        lab = demo_service.ask(doc)
    except demo_service.DemoUnavailable as exc:
        return jsonify({"error": str(exc)}), 503
    if not lab.get("ok"):
        return jsonify({"error": lab.get("error") or "the lab refused the request"}), 409
    with _db().session() as s:
        audit.record(s, "system", action, target=ATTACKER.host_id, details=details)
    return jsonify(_state(lab))


def _prepare(session, scenario: str) -> None:
    """Put the settings a run needs in place, so the page needs no options: the detection method of
    the scenario, and blocks that last until the administrator ends them."""
    wanted = {"detection_mode": SCENARIOS[scenario], "hold_blocks": True}
    before = {k: settings_service.get_setting(session, k) for k in wanted}
    changed = {k: {"before": before[k], "after": v} for k, v in wanted.items() if before[k] != v}
    for key in changed:
        settings_service.set_setting(session, key, wanted[key], admin_id=current_user.id)
    if changed:
        audit.record(session, "settings", "settings_changed", details=changed)


@bp.post("/start")
def start():
    scenario = _body().get("scenario")
    if not isinstance(scenario, str) or scenario not in SCENARIOS:
        return jsonify({"error": "unknown scenario"}), 400
    try:
        demo_service.ask({"cmd": "status"})  # change nothing when the lab cannot run the attack
    except demo_service.DemoUnavailable as exc:
        return jsonify({"error": str(exc)}), 503
    with _db().session() as s:
        reason = demo_service.busy_reason(s, ATTACKER.ip)
        if reason:
            return jsonify({"error": reason}), 409
        if _web_policy(s) is None:
            return jsonify({"error": "Create the website policy first."}), 409
        _prepare(s, scenario)
        protection = not settings_service.get_setting(s, "safe_mode", True)
    return _command({"cmd": "start", "scenario": scenario, "protection": protection}, "demo_attack_started",
                    {"scenario": scenario, "protection": protection})


@bp.post("/stop")
def stop():
    return _command({"cmd": "stop"}, "demo_attack_stopped")


@bp.post("/probe")
def probe():
    try:
        answer = demo_service.ask({"cmd": "probe"})
    except demo_service.DemoUnavailable as exc:
        return jsonify({"error": str(exc)}), 503
    if not answer.get("ok"):
        return jsonify({"error": answer.get("error")}), 409
    return jsonify({"reached": answer["reached"], "ms": answer["ms"]})


@bp.post("/visitors")
def visitors():
    on = _body().get("on")
    if not isinstance(on, bool):
        return jsonify({"error": "on must be true or false"}), 400
    return _command({"cmd": "visitors", "on": on}, "demo_visitors_on" if on else "demo_visitors_off")
