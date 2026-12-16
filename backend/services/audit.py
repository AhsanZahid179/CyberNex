"""Audit trail. The application only ever appends to audit_logs."""
from __future__ import annotations

import json
from typing import Any, Optional

from flask import has_request_context, request
from flask_login import current_user

from database.models import AuditLog

_SECRET_KEYS = {"password", "password_hash", "token", "secret", "csrf_token"}


def _scrub(details: Any) -> Any:
    if isinstance(details, dict):
        return {k: ("[redacted]" if k.lower() in _SECRET_KEYS else _scrub(v)) for k, v in details.items()}
    if isinstance(details, list):
        return [_scrub(v) for v in details]
    return details


def record(session, category: str, action: str, target: Optional[str] = None,
           details: Optional[dict] = None, actor=None, actor_name: Optional[str] = None) -> AuditLog:
    if actor is None and has_request_context() and getattr(current_user, "is_authenticated", False):
        actor = current_user
    entry = AuditLog(
        actor_id=getattr(actor, "id", None),
        actor_name=actor_name or getattr(actor, "username", None) or "system",
        category=category,
        action=action,
        target=target,
        details=json.dumps(_scrub(details), default=str) if details is not None else None,
        client_ip=request.remote_addr if has_request_context() else None,
    )
    session.add(entry)
    return entry
