"""Detects an attack shared by several machines, each staying under the policy limit.

A machine is a suspect when it sends more than SHARE of the limit without crossing the limit
itself (a machine over the limit is already handled on its own). Suspects are flagged only when
there are at least two of them and together they exceed RATIO times the limit. CRITICAL follows
the same rule as a single source: complete measurements without gaps for the policy's duration,
for the total and for every machine that is flagged, so a visitor with a short burst is left out.

Limit of the method: it judges rates, so several very busy but honest machines look the same.
"""
from __future__ import annotations

from dataclasses import replace

from security.detection_engine import Assessment, Observation, PolicyThreshold, ThreatState, ThresholdDetector

METHOD = "group_total"
SHARE = 0.25
RATIO = 1.5
_TOTAL = "(all suspects)"


class GroupDetector:
    def __init__(self):
        self._windows = ThresholdDetector()

    def observe(self, policy: PolicyThreshold, observations: dict) -> dict:
        """{source: Observation} for one cycle -> {source: Assessment} for the machines in a group."""
        if not observations:
            return {}
        share, limit = policy.threshold * SHARE, policy.threshold * RATIO
        single = replace(policy, threshold=share)
        # crossing the policy limit also ends the "shared attack" evidence of that machine
        each = {ip: self._windows.observe(single, ip, o if o.value <= policy.threshold else replace(o, value=0.0))
                for ip, o in observations.items()}
        suspects = [ip for ip, a in each.items() if a.observed > share]
        total = sum(observations[ip].value for ip in suspects) if len(suspects) > 1 else 0.0
        whole = self._windows.observe(replace(policy, threshold=limit), _TOTAL, Observation(
            max(o.timestamp for o in observations.values()), total, max(o.interval for o in observations.values()),
            all(observations[ip].complete for ip in suspects)))
        if total <= limit:
            return {}
        members = [ip for ip in suspects if each[ip].state is ThreatState.CRITICAL]
        sure = (whole.state is ThreatState.CRITICAL and len(members) > 1
                and sum(observations[ip].value for ip in members) > limit)
        out = {}
        for ip in members if sure else suspects:
            a = each[ip]
            reason = (f"{len(members if sure else suspects)} machines together send {total:.1f}, over the group limit of "
                      f"{limit:g} ({RATIO:g} x the policy's {policy.threshold:g}), for {whole.sustained_seconds:.1f}s of the "
                      f"required {policy.duration_seconds:g}s. {ip} sends {a.observed:.1f} of it, under the limit on its own.")
            out[ip] = Assessment(ThreatState.CRITICAL if sure else ThreatState.WARNING, policy.policy_id, ip, a.observed,
                                 share, whole.sustained_seconds, policy.duration_seconds, a.complete, reason, METHOD)
        return out

    def forget(self, policy_id=None, source=None) -> None:
        self._windows.forget(policy_id, source)
