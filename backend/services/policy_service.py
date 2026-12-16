"""Policy lifecycle: create, update, enable/disable, delete, with validation, conflict checks,
history snapshots and audit records. All writes go through here."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional

from sqlalchemy import select

from backend.services import audit
from database.models import PolicyHistory, SecurityPolicy, utcnow
from intent.intent_parser import compile_intent
from intent.policy_validator import find_conflicts, validate_policy


@dataclass
class ServiceResult:
    ok: bool
    policy: Optional[SecurityPolicy] = None
    errors: list = field(default_factory=list)  # [{"field":..., "message":...}]

    @classmethod
    def fail(cls, *errors):
        return cls(False, None, list(errors))


def _err(field_name, message):
    return {"field": field_name, "message": message}


def live_policies(session) -> list:
    return list(session.scalars(select(SecurityPolicy).where(SecurityPolicy.deleted_at.is_(None))
                                .order_by(SecurityPolicy.id)))


def get_policy(session, policy_id: int) -> Optional[SecurityPolicy]:
    p = session.get(SecurityPolicy, policy_id)
    return p if p is not None and p.deleted_at is None else None


def _snapshot(session, policy: SecurityPolicy, change_type: str, admin) -> None:
    session.flush()
    session.add(PolicyHistory(policy_id=policy.id, version=policy.version, change_type=change_type,
                              snapshot=json.dumps(policy.as_policy()), changed_by=getattr(admin, "id", None)))


def _check(session, data: dict, exclude_id=None):
    result = validate_policy(data)
    if not result.valid:
        return None, [_err(e.field, e.message) for e in result.errors]
    policy = result.policy
    others = [p.as_policy() for p in live_policies(session)]
    conflicts = find_conflicts(policy, others, candidate_id=exclude_id)
    if conflicts:
        return None, [_err("policy", c) for c in conflicts]
    if any(o["name"].lower() == policy["name"].lower() and o["id"] != exclude_id for o in others):
        return None, [_err("name", "a policy with this name already exists")]
    return policy, []


def create_policy(session, data: dict, admin, origin: str = "builder", intent_text: Optional[str] = None):
    policy, errors = _check(session, data)
    if errors:
        return ServiceResult.fail(*errors)
    row = SecurityPolicy(**policy, origin=origin, intent_text=intent_text, created_by=getattr(admin, "id", None))
    session.add(row)
    _snapshot(session, row, "created", admin)
    audit.record(session, "policy", "policy_created", target=f"policy:{row.id}",
                 details={"policy": row.as_policy(), "origin": origin, "intent_text": intent_text}, actor=admin)
    return ServiceResult(True, row)


def update_policy(session, policy_id: int, data: dict, admin):
    row = get_policy(session, policy_id)
    if row is None:
        return ServiceResult.fail(_err("policy", "not found"))
    policy, errors = _check(session, data, exclude_id=policy_id)
    if errors:
        return ServiceResult.fail(*errors)
    before = row.as_policy()
    for key, value in policy.items():
        setattr(row, key, value)
    row.version += 1
    row.updated_at = utcnow()
    _snapshot(session, row, "updated", admin)
    audit.record(session, "policy", "policy_updated", target=f"policy:{row.id}",
                 details={"before": before, "after": row.as_policy()}, actor=admin)
    return ServiceResult(True, row)


def set_enabled(session, policy_id: int, enabled: bool, admin):
    row = get_policy(session, policy_id)
    if row is None:
        return ServiceResult.fail(_err("policy", "not found"))
    if row.enabled == enabled:
        return ServiceResult(True, row)
    if enabled:
        conflicts = find_conflicts(dict(row.as_policy(), enabled=True),
                                   [p.as_policy() for p in live_policies(session)], candidate_id=row.id)
        if conflicts:
            return ServiceResult.fail(*[_err("policy", c) for c in conflicts])
    row.enabled = enabled
    row.version += 1
    row.updated_at = utcnow()
    change = "enabled" if enabled else "disabled"
    _snapshot(session, row, change, admin)
    audit.record(session, "policy", f"policy_{change}", target=f"policy:{row.id}", actor=admin)
    return ServiceResult(True, row)


def delete_policy(session, policy_id: int, admin):
    row = get_policy(session, policy_id)
    if row is None:
        return ServiceResult.fail(_err("policy", "not found"))
    row.enabled = False
    row.deleted_at = utcnow()
    row.version += 1
    _snapshot(session, row, "deleted", admin)
    audit.record(session, "policy", "policy_deleted", target=f"policy:{row.id}",
                 details={"name": row.name}, actor=admin)
    return ServiceResult(True, row)


def preview_intent(text: str) -> dict:
    """Parse + validate an intent without saving anything."""
    compiled = compile_intent(text)
    out = {
        "ok": compiled.ok,
        "candidate": compiled.parse.candidate,
        "assumptions": compiled.parse.assumptions,
        "errors": [_err("intent", e) for e in compiled.parse.errors],
    }
    if compiled.validation is not None:
        out["errors"] += [_err(e.field, e.message) for e in compiled.validation.errors]
        if compiled.validation.valid:
            out["candidate"] = compiled.validation.policy
    return out


def serialize(row: SecurityPolicy) -> dict:
    data = row.as_policy()
    data.update(origin=row.origin, intent_text=row.intent_text, version=row.version,
                created_at=row.created_at.isoformat() if row.created_at else None,
                updated_at=row.updated_at.isoformat() if row.updated_at else None)
    return data
