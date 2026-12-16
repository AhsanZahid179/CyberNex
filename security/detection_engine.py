"""Fixed-threshold detection with NORMAL / WARNING / CRITICAL states.

The detector keeps a short window of observations per (policy, source). Each observation is
a rate measured over an interval ending at `timestamp`.

CRITICAL needs *sustained, complete, contiguous* evidence: the most recent observations must
all be above the threshold, all be complete measurements, and together cover at least
`duration_seconds` without time gaps. Incomplete data can raise WARNING but never CRITICAL,
which protects against acting on missing or delayed statistics.

The detector only classifies. Whether to act (safe mode, allowlists, duplicates, cooldowns)
is decided later by the decision engine.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Hashable, Optional


class ThreatState(str, Enum):
    NORMAL = "normal"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Observation:
    timestamp: float  # end of the measurement interval
    value: float  # rate in the policy's metric unit
    interval: float  # length of the measurement interval in seconds
    complete: bool = True


@dataclass(frozen=True)
class PolicyThreshold:
    policy_id: Hashable
    threshold: float
    duration_seconds: float
    warning_ratio: float = 0.8


@dataclass(frozen=True)
class Assessment:
    state: ThreatState
    policy_id: Hashable
    source: str
    observed: float
    threshold: float
    sustained_seconds: float
    duration_seconds: float
    complete: bool
    reason: str
    method: str = "fixed_threshold"


class ThresholdDetector:
    def __init__(self, gap_tolerance: float = 0.5, history_margin: float = 10.0):
        self.gap_tolerance = gap_tolerance
        self.history_margin = history_margin
        self._windows: dict = {}

    def observe(self, policy: PolicyThreshold, source: str, obs: Observation) -> Assessment:
        if obs.interval <= 0:
            raise ValueError("observation interval must be positive")
        key = (policy.policy_id, source)
        window = self._windows.setdefault(key, deque())
        if not window or obs.timestamp > window[-1].timestamp:
            window.append(obs)
        # Older or repeated observations are ignored; we re-evaluate the current window.
        horizon = window[-1].timestamp - (policy.duration_seconds + self.history_margin)
        while window and window[0].timestamp < horizon:
            window.popleft()
        return self._evaluate(policy, source, window)

    def _sustained_seconds(self, policy: PolicyThreshold, window) -> float:
        covered = 0.0
        expected_end = window[-1].timestamp
        for o in reversed(window):
            if o.value <= policy.threshold or not o.complete:
                break
            if abs(o.timestamp - expected_end) > self.gap_tolerance:
                break  # time gap: evidence is not contiguous
            covered += o.interval
            expected_end = o.timestamp - o.interval
        return covered

    def _evaluate(self, policy: PolicyThreshold, source: str, window) -> Assessment:
        latest = window[-1]
        sustained = self._sustained_seconds(policy, window)
        unit_free = f"{latest.value:.1f} (threshold {policy.threshold:g})"

        if latest.value > policy.threshold and sustained + 1e-9 >= policy.duration_seconds:
            state = ThreatState.CRITICAL
            reason = (f"Source {source} stayed above the threshold for {sustained:.1f}s "
                      f"(required {policy.duration_seconds:g}s); latest rate {unit_free}.")
        elif latest.value > policy.threshold:
            state = ThreatState.WARNING
            if not latest.complete:
                reason = f"Source {source} is above the threshold but the measurement is incomplete; {unit_free}."
            else:
                reason = (f"Source {source} is above the threshold for {sustained:.1f}s of the "
                          f"required {policy.duration_seconds:g}s; {unit_free}.")
        elif latest.value >= policy.threshold * policy.warning_ratio:
            state = ThreatState.WARNING
            reason = (f"Source {source} is approaching the threshold "
                      f"({policy.warning_ratio:.0%} warning level); {unit_free}.")
        else:
            state = ThreatState.NORMAL
            reason = f"Source {source} is within limits; {unit_free}."

        return Assessment(state, policy.policy_id, source, latest.value, policy.threshold,
                          round(sustained, 3), policy.duration_seconds, latest.complete, reason)

    def forget(self, policy_id: Optional[Hashable] = None, source: Optional[str] = None) -> None:
        """Drop windows matching the given policy and/or source (both None drops everything)."""
        for key in list(self._windows):
            if (policy_id is None or key[0] == policy_id) and (source is None or key[1] == source):
                del self._windows[key]
