"""Deterministic validation of SENTRY-NG security policies.

Every policy, whether built in the structured form, produced by the intent parser or edited
through the API, must pass `validate_policy` before it is stored or used. The validator is
strict: unknown fields, wrong types and out-of-range values are rejected, never coerced
silently.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Optional

from network import network_config as net


class Metric(str, Enum):
    HTTP_REQUESTS_PER_SECOND = "http_requests_per_second"
    PACKETS_PER_SECOND = "packets_per_second"
    BITS_PER_SECOND = "bits_per_second"
    FAILED_LOGINS_PER_SECOND = "failed_logins_per_second"


SERVER_METRICS = (Metric.HTTP_REQUESTS_PER_SECOND, Metric.FAILED_LOGINS_PER_SECOND)  # counted by the web server


class ResponseAction(str, Enum):
    MONITOR_ONLY = "monitor_only"
    WARNING = "warning"
    RATE_LIMIT = "rate_limit"
    TEMPORARY_BLOCK = "temporary_block"


@dataclass(frozen=True)
class MetricInfo:
    source: str  # "server_reported" or "switch_measured": never mixed up in the UI
    unit: str
    max_threshold: float


METRICS = {
    Metric.HTTP_REQUESTS_PER_SECOND: MetricInfo("server_reported", "req/s", 1_000_000),
    Metric.PACKETS_PER_SECOND: MetricInfo("switch_measured", "pkt/s", 10_000_000),
    Metric.BITS_PER_SECOND: MetricInfo("switch_measured", "bit/s", 10_000_000_000),
    Metric.FAILED_LOGINS_PER_SECOND: MetricInfo("server_reported", "failed logins/s", 10_000),
}

# Responses that install a temporary OpenFlow rule and therefore need an expiry.
ENFORCING_RESPONSES = (ResponseAction.RATE_LIMIT, ResponseAction.TEMPORARY_BLOCK)

DURATION_RANGE = (1, 300)  # seconds a violation must be sustained
RESTRICTION_RANGE = (10, 3600)  # seconds a temporary rule stays installed
RATE_LIMIT_KBPS_RANGE = (8, 1_000_000)
WARNING_RATIO_RANGE = (0.1, 0.99)
DEFAULT_WARNING_RATIO = 0.8

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _\-().,':>]{2,79}$")

ALLOWED_FIELDS = frozenset({
    "name", "target", "metric", "threshold", "duration_seconds", "response",
    "block_duration_seconds", "rate_limit_kbps", "warning_ratio", "enabled",
})
REQUIRED_FIELDS = ("name", "target", "metric", "threshold", "duration_seconds", "response")


@dataclass(frozen=True)
class FieldError:
    field: str
    message: str


@dataclass
class ValidationResult:
    errors: list = field(default_factory=list)
    policy: Optional[dict] = None  # normalized policy, only set when valid

    @property
    def valid(self) -> bool:
        return not self.errors

    def add(self, field_name: str, message: str) -> None:
        self.errors.append(FieldError(field_name, message))


def _is_number(value: Any) -> bool:
    # bool is a subclass of int; a JSON `true` must not be accepted as 1.
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_int(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value) and value.is_integer()


def _check_int_range(result: ValidationResult, name: str, value: Any, bounds: tuple) -> Optional[int]:
    lo, hi = bounds
    if not _is_int(value):
        result.add(name, "must be a whole number")
        return None
    value = int(value)
    if not lo <= value <= hi:
        result.add(name, f"must be between {lo} and {hi}")
        return None
    return value


def validate_policy(data: Any) -> ValidationResult:
    """Validate and normalize a policy mapping. Never raises for bad input."""
    result = ValidationResult()
    if not isinstance(data, Mapping):
        result.add("policy", "must be an object")
        return result

    for key in sorted(set(data) - ALLOWED_FIELDS, key=str):
        result.add(str(key), "unknown field")
    for key in REQUIRED_FIELDS:
        if data.get(key) is None:
            result.add(key, "is required")

    out: dict = {}

    name = data.get("name")
    if name is not None:
        if not isinstance(name, str) or not NAME_RE.match(name.strip()):
            result.add("name", "must be 3-80 characters: letters, digits, spaces and _-().,':>")
        else:
            out["name"] = " ".join(name.split())

    target_host = None
    target = data.get("target")
    if target is not None:
        target_host = net.host_by_id(target) if isinstance(target, str) else None
        if target_host is None:
            result.add("target", "must be the id of a host in the lab topology")
        else:
            out["target"] = target_host.host_id

    metric = None
    if data.get("metric") is not None:
        try:
            metric = Metric(data["metric"])
            out["metric"] = metric.value
        except ValueError:
            result.add("metric", "unsupported metric; allowed: " + ", ".join(m.value for m in Metric))

    if metric in SERVER_METRICS and target_host is not None \
            and target_host.role is not net.HostRole.SERVER:
        result.add("target", "HTTP request and login metrics are only available for web server targets")

    threshold = data.get("threshold")
    if threshold is not None:
        if not _is_number(threshold) or threshold <= 0:
            result.add("threshold", "must be a positive number")
        elif metric is not None and threshold > METRICS[metric].max_threshold:
            result.add("threshold", f"must not exceed {METRICS[metric].max_threshold:g} {METRICS[metric].unit}")
        else:
            out["threshold"] = threshold

    if data.get("duration_seconds") is not None:
        value = _check_int_range(result, "duration_seconds", data["duration_seconds"], DURATION_RANGE)
        if value is not None:
            out["duration_seconds"] = value

    response = None
    if data.get("response") is not None:
        try:
            response = ResponseAction(data["response"])
            out["response"] = response.value
        except ValueError:
            result.add("response", "unsupported response; allowed: " + ", ".join(r.value for r in ResponseAction))

    block_duration = data.get("block_duration_seconds")
    if response in ENFORCING_RESPONSES:
        if block_duration is None:
            result.add("block_duration_seconds", "is required for rate_limit and temporary_block")
        else:
            value = _check_int_range(result, "block_duration_seconds", block_duration, RESTRICTION_RANGE)
            if value is not None:
                out["block_duration_seconds"] = value
    elif response is not None and block_duration is not None:
        result.add("block_duration_seconds", f"does not apply to response '{response.value}'")

    rate_limit = data.get("rate_limit_kbps")
    if response is ResponseAction.RATE_LIMIT:
        if rate_limit is None:
            result.add("rate_limit_kbps", "is required for rate_limit")
        else:
            value = _check_int_range(result, "rate_limit_kbps", rate_limit, RATE_LIMIT_KBPS_RANGE)
            if value is not None:
                out["rate_limit_kbps"] = value
    elif response is not None and rate_limit is not None:
        result.add("rate_limit_kbps", "only applies to response 'rate_limit'")

    ratio = data.get("warning_ratio", DEFAULT_WARNING_RATIO)
    if ratio is None:
        ratio = DEFAULT_WARNING_RATIO
    lo, hi = WARNING_RATIO_RANGE
    if not _is_number(ratio) or not lo <= ratio <= hi:
        result.add("warning_ratio", f"must be a number between {lo} and {hi}")
    else:
        out["warning_ratio"] = float(ratio)

    enabled = data.get("enabled", True)
    if not isinstance(enabled, bool):
        result.add("enabled", "must be true or false")
    else:
        out["enabled"] = enabled

    if result.valid:
        out.setdefault("block_duration_seconds", None)
        out.setdefault("rate_limit_kbps", None)
        result.policy = out
    return result


def find_conflicts(candidate: Mapping, existing: Iterable[Mapping], candidate_id: Any = None) -> list:
    """Return messages for enabled policies that would watch the same target and metric.

    Allowing only one active policy per (target, metric) keeps every enforcement action
    traceable to exactly one policy.
    """
    if not candidate.get("enabled", True):
        return []
    conflicts = []
    for other in existing:
        if candidate_id is not None and other.get("id") == candidate_id:
            continue
        if other.get("enabled") and other.get("target") == candidate.get("target") \
                and other.get("metric") == candidate.get("metric"):
            conflicts.append(
                f"policy '{other.get('name')}' already watches {other.get('metric')} on {other.get('target')}"
            )
    return conflicts
