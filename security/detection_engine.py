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

import math
from collections import deque
from dataclasses import dataclass, replace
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


@dataclass
class Baseline:
    """Exponentially weighted mean and variance of one source's normal traffic for one policy."""
    n: int = 0
    mean: float = 0.0
    var: float = 0.0

    @property
    def std(self) -> float:
        return math.sqrt(max(self.var, 0.0))


class AdaptiveDetector(ThresholdDetector):
    """Per-source adaptive baseline on top of the fixed-threshold rules (research extension).

    For each (policy, source) an EWMA mean and variance are learned from *complete* measurements
    that the detector classified NORMAL, so attack traffic is not learned as normal. Once
    `warmup` samples are learned, the effective threshold becomes

        T_eff = min(T_policy, max(floor_ratio * T_policy, mean + k * std))

    It is never above the policy threshold (the policy remains the hard limit, so the worst case
    is the fixed detector) and never below `floor_ratio` of it (bounding false positives). The
    sustained / complete / contiguous rules for CRITICAL are unchanged. Before warm-up, and for
    sources never seen, the fixed policy threshold applies. Baselines live in memory: an engine
    restart re-learns them.
    """

    METHOD = "adaptive_baseline"

    def __init__(self, alpha: float = 0.1, k: float = 4.0, warmup: int = 20, floor_ratio: float = 0.5, **kw):
        super().__init__(**kw)
        if not (0 < alpha <= 1 and k > 0 and warmup >= 2 and 0 < floor_ratio <= 1):
            raise ValueError("invalid adaptive detector parameters")
        self.alpha, self.k, self.warmup, self.floor_ratio = alpha, k, warmup, floor_ratio
        self._baselines: dict = {}

    def baseline(self, policy_id: Hashable, source: str) -> Optional[Baseline]:
        return self._baselines.get((policy_id, source))

    def effective_threshold(self, policy: PolicyThreshold, source: str) -> float:
        b = self._baselines.get((policy.policy_id, source))
        if b is None or b.n < self.warmup:
            return policy.threshold
        return min(policy.threshold, max(self.floor_ratio * policy.threshold, b.mean + self.k * b.std))

    def _learn(self, key, value: float) -> None:
        b = self._baselines.setdefault(key, Baseline())
        b.n += 1
        a = max(self.alpha, 1.0 / b.n)  # plain average while young, EWMA afterwards
        diff = value - b.mean
        b.mean += a * diff
        b.var = (1 - a) * (b.var + a * diff * diff)

    def observe(self, policy: PolicyThreshold, source: str, obs: Observation) -> Assessment:
        key = (policy.policy_id, source)
        b = self._baselines.get(key)
        active = b is not None and b.n >= self.warmup
        t_eff = self.effective_threshold(policy, source)
        a = super().observe(replace(policy, threshold=t_eff), source, obs)
        if active:
            note = (f" Adaptive baseline {b.mean:.1f} ± {b.std:.1f} over {b.n} samples → effective threshold "
                    f"{t_eff:g} (policy {policy.threshold:g}, floor {self.floor_ratio * policy.threshold:g}).")
            a = replace(a, method=self.METHOD, reason=a.reason + note)
        else:
            n = b.n if b else 0
            a = replace(a, reason=a.reason + f" Adaptive baseline warming up ({n}/{self.warmup}); policy threshold applies.")
        if obs.complete and a.state is ThreatState.NORMAL:
            self._learn(key, obs.value)
        return a

    def forget(self, policy_id: Optional[Hashable] = None, source: Optional[str] = None) -> None:
        """Windows follow the base rules. Baselines are dropped only when their policy changes
        (policy_id given): after a mitigation the source's normal profile is still valid."""
        super().forget(policy_id, source)
        if policy_id is not None:
            for key in list(self._baselines):
                if key[0] == policy_id and (source is None or key[1] == source):
                    del self._baselines[key]
