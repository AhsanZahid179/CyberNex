"""Restricted natural-language intent parser.

Turns a small, documented family of English sentences into a *candidate* policy. The parser
never touches the network: its output must still pass `policy_validator.validate_policy` and
be saved explicitly by an administrator before it has any effect.

Supported shape (word order is flexible):
    <target> ... more than <N> <unit> per second [for <D> seconds] ... <response> [for <T> seconds]

    target   : a lab host id, Mininet name, IP or alias (e.g. "web server")
    unit     : HTTP requests | requests | failed logins | packets | kbps | Mbps | Gbps
    response : block / restrict / drop / isolate  -> temporary_block
               rate-limit / throttle ... to <R> kbps|Mbps -> rate_limit
               warn / alert / notify               -> warning
               monitor / watch / observe / log     -> monitor_only

Anything the parser fills in by default is reported as an assumption so the administrator
sees it before saving.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from intent.policy_validator import Metric, ResponseAction, ValidationResult, validate_policy
from network import network_config as net

MAX_INTENT_LENGTH = 500
DEFAULT_DURATION_SECONDS = 5
DEFAULT_RESTRICTION_SECONDS = 60
# How far (in characters) a "for N seconds" phrase may follow the phrase it belongs to.
DURATION_ATTACH_WINDOW = 40

_NUMBER_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
    "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "fifteen": 15, "twenty": 20,
    "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "ninety": 90,
    "a hundred": 100, "one hundred": 100, "a thousand": 1000, "one thousand": 1000,
    "a minute": "1 minute", "an hour": "1 hour",
}

_THRESHOLD_RE = re.compile(
    r"(?:more than|greater than|over|above|exceeds?|exceeding|>)\s*"
    r"(?P<num>\d+(?:\.\d+)?)\s*(?P<mult>k|thousand)?\s*"
    r"(?P<unit>(?:failed|wrong) (?:logins?|log-ins?|passwords?)(?: attempts?)?|http requests?|http reqs?|requests?|reqs?|packets?|pkts?|gbps|mbps|kbps)"
    r"(?P<per>\s*(?:per second|per sec|a second|each second|/s|/sec))?"
)
_DURATION_RE = re.compile(
    r"for\s+(?P<num>\d+)\s+(?:consecutive\s+|straight\s+|continuous\s+)?"
    r"(?P<unit>seconds?|secs?|minutes?|mins?|hours?)\b"
)
_RATE_TO_RE = re.compile(r"to\s+(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>kbps|mbps)")
_NEGATED_ACTION_RE = re.compile(
    r"\b(?:without|but not|but do not|but don't|do not|don't|never|not)\s+(?:\w+\s+){0,2}?"
    r"(?:block|restrict|drop|isolate|rate[- ]?limit|throttl)\w*"
)

# Ordered strongest first: if several appear, the strongest wins and an assumption is noted.
_RESPONSE_PATTERNS = (
    (ResponseAction.RATE_LIMIT, re.compile(r"\b(?:rate[- ]?limit\w*|throttl\w*)")),
    (ResponseAction.TEMPORARY_BLOCK, re.compile(r"\b(?:block\w*|restrict\w*|drop\w*|isolat\w*|quarantin\w*|cut off)")),
    (ResponseAction.WARNING, re.compile(r"\b(?:warn\w*|alert\w*|notify\w*)")),
    (ResponseAction.MONITOR_ONLY, re.compile(r"\b(?:monitor\w*|watch\w*|observ\w*|log)\b")),
)

_UNSUPPORTED = (
    (re.compile(r"\b(?:permanent\w*|forever|indefinite\w*)"),
     "permanent restrictions cannot be created from an intent; use manual mitigation"),
    (re.compile(r"\b(?:prioriti[sz]\w*|qos|quality of service)"),
     "QoS / prioritisation intents are not supported yet (planned for Phase 7)"),
    (re.compile(r"\b(?:unblock\w*|whitelist\w*|allowlist\w*)"),
     "allow / unblock intents are not supported; use mitigation management"),
)

_METRIC_SHORT = {
    Metric.HTTP_REQUESTS_PER_SECOND: "HTTP flood guard",
    Metric.PACKETS_PER_SECOND: "packet rate guard",
    Metric.BITS_PER_SECOND: "bandwidth guard",
    Metric.FAILED_LOGINS_PER_SECOND: "password guessing guard",
}


@dataclass
class ParseResult:
    candidate: Optional[dict] = None
    assumptions: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors and self.candidate is not None


def _normalize(text: str) -> str:
    text = " ".join(text.lower().split())
    text = re.sub(r"(?<=\d),(?=\d{3}\b)", "", text)  # 1,000 -> 1000
    for word in sorted(_NUMBER_WORDS, key=len, reverse=True):
        text = re.sub(rf"\b{word}\b", str(_NUMBER_WORDS[word]), text)
    return text


def _to_seconds(num: str, unit: str) -> int:
    n = int(num)
    if unit.startswith("min"):
        return n * 60
    if unit.startswith("hour"):
        return n * 3600
    return n


def _find_target(text: str):
    """Return (set of matched hosts). Longest phrases are matched first and removed so that
    "web server" is not also counted as a separate "server"."""
    phrases = []
    for host in net.HOSTS:
        for phrase in (host.host_id, host.host_id.replace("_", " "), host.mn_name, host.ip) + tuple(host.aliases):
            phrases.append((phrase.lower(), host))
    phrases.sort(key=lambda item: len(item[0]), reverse=True)
    found, remaining = {}, text
    for phrase, host in phrases:
        # Not inside a longer word or IP, but a sentence-ending full stop is fine.
        pattern = rf"(?<![\w.]){re.escape(phrase)}(?!\w|\.\w)"
        if re.search(pattern, remaining):
            found[host.host_id] = host
            remaining = re.sub(pattern, " ", remaining)
    return list(found.values())


def _attached_duration(text: str, anchor_end: int, used: set):
    """Return the first unused 'for N seconds' starting within the window after anchor_end."""
    for m in _DURATION_RE.finditer(text):
        if m.start() in used:
            continue
        if anchor_end <= m.start() <= anchor_end + DURATION_ATTACH_WINDOW:
            used.add(m.start())
            return _to_seconds(m.group("num"), m.group("unit"))
    return None


def parse_intent(text: str, name: Optional[str] = None) -> ParseResult:
    result = ParseResult()
    if not isinstance(text, str) or not text.strip():
        result.errors.append("intent text is empty")
        return result
    if len(text) > MAX_INTENT_LENGTH:
        result.errors.append(f"intent text must be at most {MAX_INTENT_LENGTH} characters")
        return result

    norm = _normalize(text)
    for pattern, message in _UNSUPPORTED:
        if pattern.search(norm):
            result.errors.append(message)
    if result.errors:
        return result

    # Target
    hosts = _find_target(norm)
    if not hosts:
        result.errors.append("no protected target found (e.g. 'web server' or a lab host id)")
    elif len(hosts) > 1:
        result.errors.append("more than one host mentioned: " + ", ".join(h.host_id for h in hosts)
                             + "; an intent must protect exactly one target")
    target = hosts[0] if len(hosts) == 1 else None

    # Threshold and metric
    m = _THRESHOLD_RE.search(norm)
    metric = threshold = None
    threshold_end = 0
    if not m:
        result.errors.append("no threshold found (e.g. 'more than 500 HTTP requests per second')")
    else:
        threshold_end = m.end()
        value = float(m.group("num")) * (1000 if m.group("mult") else 1)
        unit = m.group("unit")
        if unit.endswith("bps"):
            metric = Metric.BITS_PER_SECOND
            value *= {"kbps": 1e3, "mbps": 1e6, "gbps": 1e9}[unit]
        else:
            if not m.group("per"):
                result.errors.append("rate unit missing: say 'per second' (e.g. '500 requests per second')")
            if unit.startswith(("failed", "wrong")):
                metric = Metric.FAILED_LOGINS_PER_SECOND
            elif unit.startswith(("packet", "pkt")):
                metric = Metric.PACKETS_PER_SECOND
            else:
                metric = Metric.HTTP_REQUESTS_PER_SECOND
                if not unit.startswith("http"):
                    result.assumptions.append("'requests' interpreted as HTTP requests measured by the web server")
        threshold = int(value) if float(value).is_integer() else value

    # Response (negated phrases such as "without blocking" are removed first)
    response_text = _NEGATED_ACTION_RE.sub(" ", norm)
    if response_text != norm:
        result.assumptions.append("negated action ignored (e.g. 'without blocking')")
    matches = []
    for action, pattern in _RESPONSE_PATTERNS:
        hit = pattern.search(response_text)
        if hit:
            matches.append((action, hit))
    response = None
    response_end = None
    if not matches:
        result.errors.append("no response found (block, rate-limit, warn or monitor)")
    else:
        response, hit = matches[0]
        response_end = hit.end()
        if len(matches) > 1:
            result.assumptions.append(f"several responses mentioned; the strongest ('{response.value}') is used")
        if response is ResponseAction.TEMPORARY_BLOCK and hit.group(0).startswith("restrict"):
            result.assumptions.append("'restrict' interpreted as a temporary block")

    # Durations: the detection window follows the threshold, the restriction follows the response.
    used: set = set()
    duration = _attached_duration(norm, threshold_end, used) if m else None
    if m and duration is None:
        duration = DEFAULT_DURATION_SECONDS
        result.assumptions.append(f"no sustain time given; using {DEFAULT_DURATION_SECONDS} seconds")

    candidate: dict = {}
    if response in (ResponseAction.TEMPORARY_BLOCK, ResponseAction.RATE_LIMIT):
        # The response match was found in response_text, whose length can differ from norm
        # when a negated phrase was removed; re-find it in norm for position-accurate lookup.
        anchor = re.search(re.escape(hit.group(0)), norm)
        restriction = _attached_duration(norm, anchor.end() if anchor else response_end, used)
        if restriction is None:
            # Accept "... for 2 minutes" anywhere if it is the only unused duration left.
            leftovers = [d for d in _DURATION_RE.finditer(norm) if d.start() not in used]
            if len(leftovers) == 1:
                restriction = _to_seconds(leftovers[0].group("num"), leftovers[0].group("unit"))
            else:
                restriction = DEFAULT_RESTRICTION_SECONDS
                result.assumptions.append(f"no restriction time given; using {DEFAULT_RESTRICTION_SECONDS} seconds")
        candidate["block_duration_seconds"] = restriction

    if response is ResponseAction.RATE_LIMIT:
        r = _RATE_TO_RE.search(norm)
        if not r:
            result.errors.append("rate-limit needs a rate, e.g. 'rate-limit it to 512 kbps'")
        else:
            kbps = float(r.group("num")) * (1000 if r.group("unit") == "mbps" else 1)
            candidate["rate_limit_kbps"] = int(kbps)

    if result.errors:
        return result

    candidate.update({
        "name": name or f"{target.host_id} {_METRIC_SHORT[metric]}",
        "target": target.host_id,
        "metric": metric.value,
        "threshold": threshold,
        "duration_seconds": duration,
        "response": response.value,
        "enabled": True,
    })
    result.candidate = candidate
    return result


@dataclass
class CompiledIntent:
    parse: ParseResult
    validation: Optional[ValidationResult]

    @property
    def ok(self) -> bool:
        return self.parse.ok and self.validation is not None and self.validation.valid


def compile_intent(text: str, name: Optional[str] = None) -> CompiledIntent:
    """Parse, then run the same deterministic validator used for structured policies."""
    parsed = parse_intent(text, name=name)
    validation = validate_policy(parsed.candidate) if parsed.ok else None
    return CompiledIntent(parsed, validation)
