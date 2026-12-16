"""Registry of active mitigations and expiry/recovery bookkeeping.

The registry is the backend's view of which SENTRY-NG rules should currently exist on the
switches. It decides *what* is due for removal; the controller performs the removal and the
result is written back.

Safety rules enforced here:
* only `automatic` temporary mitigations are ever expired automatically;
* administrator-created (`manual`) and permanent mitigations are never removed by recovery;
* every release is remembered so repeated block/release cycles can be detected (anti-flapping).
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from enum import Enum
from typing import Hashable, Optional


class Origin(str, Enum):
    AUTOMATIC = "automatic"
    MANUAL = "manual"


class MitigationKind(str, Enum):
    TEMPORARY_BLOCK = "temporary_block"
    RATE_LIMIT = "rate_limit"


@dataclass
class ActiveMitigation:
    mitigation_id: Hashable
    source_ip: str
    kind: MitigationKind
    switch: str
    installed_at: float
    expires_at: Optional[float]  # None = no automatic expiry
    origin: Origin
    policy_id: Optional[Hashable] = None
    incident_id: Optional[Hashable] = None

    @property
    def auto_expires(self) -> bool:
        return self.origin is Origin.AUTOMATIC and self.expires_at is not None


@dataclass(frozen=True)
class Release:
    mitigation_id: Hashable
    source_ip: str
    released_at: float
    reason: str  # "expired", "manual_release", "rollback", ...


class RegistryError(ValueError):
    pass


class MitigationRegistry:
    def __init__(self, release_history: int = 1000):
        self._active: dict = {}
        self._releases = defaultdict(lambda: deque(maxlen=50))
        self._all_releases = deque(maxlen=release_history)

    # --- state -----------------------------------------------------------------------
    def add(self, mitigation: ActiveMitigation) -> None:
        if mitigation.mitigation_id in self._active:
            raise RegistryError(f"mitigation {mitigation.mitigation_id} already registered")
        if self.for_source(mitigation.source_ip):
            raise RegistryError(f"source {mitigation.source_ip} already has an active mitigation")
        if mitigation.origin is Origin.AUTOMATIC and mitigation.expires_at is None:
            raise RegistryError("automatic mitigations must have an expiry")
        if mitigation.expires_at is not None and mitigation.expires_at <= mitigation.installed_at:
            raise RegistryError("expiry must be after installation")
        self._active[mitigation.mitigation_id] = mitigation

    def get(self, mitigation_id: Hashable) -> Optional[ActiveMitigation]:
        return self._active.get(mitigation_id)

    def for_source(self, source_ip: str) -> Optional[ActiveMitigation]:
        return next((m for m in self._active.values() if m.source_ip == source_ip), None)

    def active(self) -> list:
        return sorted(self._active.values(), key=lambda m: m.installed_at)

    # --- recovery ----------------------------------------------------------------------
    def due_for_expiry(self, now: float) -> list:
        """Automatic temporary mitigations whose expiry has passed, oldest first."""
        return sorted((m for m in self._active.values() if m.auto_expires and m.expires_at <= now),
                      key=lambda m: m.expires_at)

    def release(self, mitigation_id: Hashable, now: float, reason: str) -> ActiveMitigation:
        """Record that a mitigation was removed from the switch. Call only after the
        controller confirmed removal (or for rollback of a failed install)."""
        mitigation = self._active.pop(mitigation_id, None)
        if mitigation is None:
            raise RegistryError(f"mitigation {mitigation_id} is not active")
        record = Release(mitigation_id, mitigation.source_ip, now, reason)
        self._releases[mitigation.source_ip].append(record)
        self._all_releases.append(record)
        return mitigation

    def releases_since(self, source_ip: str, since: float, reason: Optional[str] = None) -> int:
        return sum(1 for r in self._releases.get(source_ip, ())
                   if r.released_at >= since and (reason is None or r.reason == reason))

    def last_release(self, source_ip: str) -> Optional[Release]:
        history = self._releases.get(source_ip)
        return history[-1] if history else None
