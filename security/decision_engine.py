"""Decision engine: turn a detector assessment into a safe, explainable action.

The detector says *how bad* traffic looks. This module decides *what SENTRY-NG may do about
it*. Every guard that stops enforcement is reported, so the dashboard can show exactly why a
CRITICAL source was or was not restricted.

Order of guards for an enforcing policy (first failing guard wins):
    invalid source → not a lab address → source is the protected target itself →
    protected source → unknown host location → safe mode → controller disconnected →
    already mitigated → enforce (with anti-flapping escalation of the duration)
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Optional

from intent.policy_validator import ResponseAction
from network import network_config as net
from security.detection_engine import Assessment, ThreatState
from security.recovery import MitigationRegistry


class DecisionAction(str, Enum):
    NONE = "none"  # nothing to do
    ALERT = "alert"  # notify administrator, no enforcement
    RECORD = "record"  # log incident only (monitor_only policies)
    ENFORCE = "enforce"  # install a rule via the controller
    SUPPRESSED = "suppressed"  # enforcement wanted but blocked by a guard (still alerted)
    DUPLICATE = "duplicate"  # source already mitigated


class Guard(str, Enum):
    INVALID_SOURCE = "invalid_source"
    OUTSIDE_LAB = "outside_lab_subnet"
    SOURCE_IS_TARGET = "source_is_target"
    PROTECTED_SOURCE = "protected_source"
    UNKNOWN_LOCATION = "unknown_host_location"
    SAFE_MODE = "safe_mode"
    CONTROLLER_DOWN = "controller_disconnected"
    ALERT_COOLDOWN = "alert_cooldown"


@dataclass(frozen=True)
class EngineContext:
    now: float
    safe_mode: bool
    controller_connected: bool
    hold_blocks: bool = False  # a block stays until an administrator releases it


@dataclass(frozen=True)
class FlapSettings:
    window_seconds: float = 600.0  # look back this far for previous expiries
    multiplier: float = 2.0  # each recent expiry multiplies the restriction time
    max_duration_seconds: int = 3600


@dataclass
class Decision:
    action: DecisionAction
    source: str
    policy_id: object
    state: ThreatState
    explanation: str
    guard: Optional[Guard] = None
    response: Optional[str] = None  # "temporary_block" / "rate_limit" when enforcing
    switch: Optional[str] = None
    dpid: Optional[int] = None
    duration_seconds: Optional[int] = None
    rate_limit_kbps: Optional[int] = None
    escalation_level: int = 0
    notes: list = field(default_factory=list)


class DecisionEngine:
    def __init__(self, registry: MitigationRegistry, flap: FlapSettings = FlapSettings(),
                 alert_cooldown_seconds: float = 30.0):
        self.registry = registry
        self.flap = flap
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self._last_alert: dict = {}

    def decide(self, assessment: Assessment, policy: Mapping, ctx: EngineContext) -> Decision:
        source = assessment.source
        base = dict(source=source, policy_id=assessment.policy_id, state=assessment.state)

        if assessment.state is ThreatState.NORMAL:
            return Decision(DecisionAction.NONE, explanation=assessment.reason, **base)

        if assessment.state is ThreatState.WARNING:
            return self._alert(assessment, policy, ctx, base)

        response = ResponseAction(policy["response"])
        prefix = f"{assessment.reason} Policy '{policy['name']}' was triggered."

        if response is ResponseAction.MONITOR_ONLY:
            return Decision(DecisionAction.RECORD, explanation=f"{prefix} Policy is monitor-only; no action taken.",
                            **base)
        if response is ResponseAction.WARNING:
            return Decision(DecisionAction.ALERT, explanation=f"{prefix} Administrator notified.", **base)

        guard, why = self._check_guards(source, policy, ctx)
        if guard is not None:
            return Decision(DecisionAction.SUPPRESSED, guard=guard,
                            explanation=f"{prefix} Automatic {response.value} NOT applied: {why}", **base)

        existing = self.registry.for_source(source)
        if existing is not None:
            return Decision(DecisionAction.DUPLICATE,
                            explanation=f"{prefix} Source already has active mitigation "
                                        f"{existing.mitigation_id}; no new rule installed.", **base)

        host = net.host_by_ip(source)
        switch = net.switch_by_name(host.switch)
        duration, level = self._restriction_duration(source, policy["block_duration_seconds"], ctx.now)
        hold = ctx.hold_blocks and response is ResponseAction.TEMPORARY_BLOCK
        if hold:
            duration, level = None, 0
        verb = "temporarily blocked" if response is ResponseAction.TEMPORARY_BLOCK else \
            f"rate-limited to {policy['rate_limit_kbps']} kbps"
        explanation = (f"{prefix} The source will be blocked on switch {switch.name} until an administrator unblocks it."
                       if hold else
                       f"{prefix} The source will be {verb} for {duration} seconds on switch {switch.name}.")
        decision = Decision(DecisionAction.ENFORCE, explanation=explanation, response=response.value,
                            switch=switch.name, dpid=switch.dpid, duration_seconds=duration,
                            rate_limit_kbps=policy.get("rate_limit_kbps"), escalation_level=level, **base)
        if level:
            decision.notes.append(f"restriction time escalated x{self.flap.multiplier ** level:g} after "
                                  f"{level} recent expiry(ies) for this source (anti-flapping)")
        return decision

    # --- helpers ---------------------------------------------------------------------
    def _alert(self, assessment: Assessment, policy: Mapping, ctx: EngineContext, base: dict) -> Decision:
        key = (assessment.policy_id, assessment.source)
        last = self._last_alert.get(key)
        if last is not None and ctx.now - last < self.alert_cooldown_seconds:
            return Decision(DecisionAction.NONE, guard=Guard.ALERT_COOLDOWN,
                            explanation="Repeated warning suppressed (alert cooldown).", **base)
        self._last_alert[key] = ctx.now
        return Decision(DecisionAction.ALERT,
                        explanation=f"{assessment.reason} Policy '{policy['name']}': continuing to monitor.", **base)

    def _check_guards(self, source: str, policy: Mapping, ctx: EngineContext):
        try:
            ip = ipaddress.ip_address(source)
        except ValueError:
            return Guard.INVALID_SOURCE, f"'{source}' is not a valid IP address."
        if ip.version != 4 or ip not in net.LAB_SUBNET:
            return Guard.OUTSIDE_LAB, f"{source} is outside the lab subnet {net.LAB_SUBNET}."
        target = net.host_by_id(policy["target"])
        if target is not None and target.ip == str(ip):
            return Guard.SOURCE_IS_TARGET, "the source is the protected target itself."
        if net.is_protected_ip(str(ip)):
            return Guard.PROTECTED_SOURCE, f"{source} is a protected infrastructure/admin address."
        if net.host_by_ip(str(ip)) is None:
            return Guard.UNKNOWN_LOCATION, f"{source} is not a known lab host, so its ingress switch is unknown."
        if ctx.safe_mode:
            return Guard.SAFE_MODE, "safe mode is enabled (monitoring continues, enforcement is off)."
        if not ctx.controller_connected:
            return Guard.CONTROLLER_DOWN, "the SDN controller is not connected."
        return None, ""

    def _restriction_duration(self, source: str, base_seconds: int, now: float):
        level = self.registry.releases_since(source, now - self.flap.window_seconds, reason="expired")
        duration = base_seconds * (self.flap.multiplier ** level)
        return int(min(duration, self.flap.max_duration_seconds)), level

    def forget_alerts(self, source: Optional[str] = None) -> None:
        for key in [k for k in self._last_alert if source is None or k[1] == source]:
            del self._last_alert[key]
