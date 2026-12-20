"""Detects an attacker who pauses to avoid the "for N seconds without a gap" rule.

The fixed rule needs `duration_seconds` of evidence in a row, so a source that floods for 2 s and
rests for 2 s is never over the limit long enough. This detector adds up the time spent over the
limit instead: NEEDED x the policy's duration, inside the last WINDOW x the duration, is CRITICAL.
With a 3 s policy that is 6 s over the limit within 18 s. One or two short bursts stay allowed.

Limit of the method: a source over the limit for less than a third of the time stays below it.
"""
from __future__ import annotations

from collections import deque
from typing import Optional

from security.detection_engine import Assessment, Observation, PolicyThreshold, ThreatState

METHOD = "repeated_bursts"
WINDOW = 6.0
NEEDED = 2.0


class BurstDetector:
    def __init__(self):
        self._windows: dict = {}

    def observe(self, policy: PolicyThreshold, source: str, obs: Observation) -> Optional[Assessment]:
        """A CRITICAL assessment while the source is over the limit again, else None."""
        window = self._windows.setdefault((policy.policy_id, source), deque())
        if not window or obs.timestamp > window[-1].timestamp:
            window.append(obs)
        span, needed = WINDOW * policy.duration_seconds, NEEDED * policy.duration_seconds
        while window[0].timestamp <= window[-1].timestamp - span:
            window.popleft()
        latest = window[-1]
        over = sum(o.interval for o in window if o.complete and o.value > policy.threshold)
        if not latest.complete or latest.value <= policy.threshold or over + 0.05 < needed:
            return None
        reason = (f"Source {source} keeps sending bursts: over the threshold for {over:.1f}s in total during the last "
                  f"{span:g}s (allowed: less than {needed:g}s); latest rate {latest.value:.1f} (threshold {policy.threshold:g}).")
        return Assessment(ThreatState.CRITICAL, policy.policy_id, source, latest.value, policy.threshold,
                          round(over, 3), policy.duration_seconds, True, reason, METHOD)

    def forget(self, policy_id=None, source=None) -> None:
        for key in list(self._windows):
            if (policy_id is None or key[0] == policy_id) and (source is None or key[1] == source):
                del self._windows[key]
