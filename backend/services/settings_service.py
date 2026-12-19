"""Typed access to system_settings."""
from __future__ import annotations

import json
from typing import Any

from database.models import SystemSetting

# Settings an administrator may change through the UI, with validators.
EDITABLE = {
    "safe_mode": lambda v: isinstance(v, bool),
    "hold_blocks": lambda v: isinstance(v, bool),  # blocks stay until an administrator releases them
    "poll_interval_seconds": lambda v: isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 10,
    "alert_cooldown_seconds": lambda v: isinstance(v, int) and not isinstance(v, bool) and 5 <= v <= 600,
    "traffic_retention_hours": lambda v: isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 168,
    "detection_mode": lambda v: v in ("fixed_threshold", "adaptive_baseline"),
}


def get_setting(session, key: str, default: Any = None) -> Any:
    row = session.get(SystemSetting, key)
    return json.loads(row.value) if row else default


def all_settings(session) -> dict:
    return {row.key: json.loads(row.value) for row in session.query(SystemSetting).all()}


def set_setting(session, key: str, value: Any, admin_id=None) -> None:
    if key not in EDITABLE:
        raise KeyError(f"setting '{key}' is not editable")
    if not EDITABLE[key](value):
        raise ValueError(f"invalid value for '{key}'")
    row = session.get(SystemSetting, key)
    if row is None:
        session.add(SystemSetting(key=key, value=json.dumps(value), updated_by=admin_id))
    else:
        row.value = json.dumps(value)
        row.updated_by = admin_id
