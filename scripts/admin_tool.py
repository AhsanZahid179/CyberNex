#!/usr/bin/env python3
"""Operator CLI for scripted demos and experiments (every change is audited as actor "cli").

    .venv/bin/python scripts/admin_tool.py safe-mode on|off
    .venv/bin/python scripts/admin_tool.py hold-blocks on|off      (on: blocks stay until released)
    .venv/bin/python scripts/admin_tool.py detection-mode fixed_threshold|adaptive_baseline
    .venv/bin/python scripts/admin_tool.py add-policy '{"name": "...", "target": "web_server", ...}'
    .venv/bin/python scripts/admin_tool.py add-intent "Protect the web server from any host sending more than 500 packets per second for 3 seconds; block for 30 seconds"
    .venv/bin/python scripts/admin_tool.py disable-all-policies
    .venv/bin/python scripts/admin_tool.py show [incidents|mitigations|policies|engine]
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sqlalchemy import select  # noqa: E402

from backend.config import load_config  # noqa: E402
from backend.services import audit, policy_service, settings_service  # noqa: E402
from database.database import Database, sqlite_url  # noqa: E402
from database.models import MitigationAction, SecurityIncident, SystemSetting  # noqa: E402
from intent.intent_parser import compile_intent  # noqa: E402


class CliActor:
    id = None
    username = "cli"


def main(argv) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    cfg = load_config()
    db = Database(cfg["SENTRY_DB_URL"] or sqlite_url(cfg["SENTRY_DB_PATH"]))
    db.init_schema()
    cmd = argv[1]
    with db.session() as s:
        if cmd == "safe-mode" and len(argv) == 3 and argv[2] in ("on", "off"):
            before = settings_service.get_setting(s, "safe_mode")
            settings_service.set_setting(s, "safe_mode", argv[2] == "on")
            audit.record(s, "settings", "settings_changed", actor=CliActor(),
                         details={"safe_mode": {"before": before, "after": argv[2] == "on"}})
            print(f"safe_mode = {argv[2]}")
        elif cmd == "hold-blocks" and len(argv) == 3 and argv[2] in ("on", "off"):
            before = settings_service.get_setting(s, "hold_blocks", False)
            settings_service.set_setting(s, "hold_blocks", argv[2] == "on")
            audit.record(s, "settings", "settings_changed", actor=CliActor(),
                         details={"hold_blocks": {"before": before, "after": argv[2] == "on"}})
            print(f"hold_blocks = {argv[2]}")
        elif cmd == "detection-mode" and len(argv) == 3 and argv[2] in ("fixed_threshold", "adaptive_baseline"):
            before = settings_service.get_setting(s, "detection_mode", "fixed_threshold")
            settings_service.set_setting(s, "detection_mode", argv[2])
            audit.record(s, "settings", "settings_changed", actor=CliActor(),
                         details={"detection_mode": {"before": before, "after": argv[2]}})
            print(f"detection_mode = {argv[2]}")
        elif cmd == "add-policy" and len(argv) == 3:
            r = policy_service.create_policy(s, json.loads(argv[2]), CliActor())
            print(json.dumps(policy_service.serialize(r.policy) if r.ok else {"errors": r.errors}))
            return 0 if r.ok else 1
        elif cmd == "add-intent" and len(argv) == 3:
            compiled = compile_intent(argv[2])
            if not compiled.ok:
                print(json.dumps({"errors": compiled.parse.errors +
                                  [e.message for e in (compiled.validation.errors if compiled.validation else [])]}))
                return 1
            r = policy_service.create_policy(s, compiled.validation.policy, CliActor(), origin="intent",
                                             intent_text=argv[2])
            print(json.dumps({"policy": policy_service.serialize(r.policy) if r.ok else None,
                              "errors": r.errors, "assumptions": compiled.parse.assumptions}))
            return 0 if r.ok else 1
        elif cmd == "disable-all-policies":
            for p in policy_service.live_policies(s):
                if p.enabled:
                    policy_service.set_enabled(s, p.id, False, CliActor())
            print("all policies disabled")
        elif cmd == "show":
            what = argv[2] if len(argv) > 2 else "engine"
            if what == "incidents":
                for i in s.scalars(select(SecurityIncident).order_by(SecurityIncident.id.desc()).limit(20)):
                    print(json.dumps({"id": i.id, "src": i.source_ip, "level": i.threat_level, "status": i.status,
                                      "decision": i.decision, "guard": i.guard, "observed": i.observed_value,
                                      "opened": str(i.opened_at), "closed": str(i.closed_at),
                                      "explanation": i.explanation, "recovery": i.recovery_result}))
            elif what == "mitigations":
                for m in s.scalars(select(MitigationAction).order_by(MitigationAction.id.desc()).limit(20)):
                    print(json.dumps({"id": m.id, "incident": m.incident_id, "kind": m.kind, "src": m.source_ip,
                                      "status": m.status, "duration": m.duration_seconds, "requested": str(m.requested_at),
                                      "installed": str(m.installed_at), "released": str(m.released_at),
                                      "reason": m.release_reason, "error": m.error}))
            elif what == "policies":
                for p in policy_service.live_policies(s):
                    print(json.dumps(policy_service.serialize(p)))
            else:
                row = s.get(SystemSetting, "engine_status")
                print(row.value if row else "engine has not run yet")
        else:
            print(__doc__)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
