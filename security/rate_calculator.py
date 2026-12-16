"""Turn cumulative OpenFlow counters into rates.

OpenFlow flow/port statistics report *cumulative* packet and byte counters. A rate is the
difference between two readings divided by the time between them. This module handles the
awkward cases explicitly instead of producing misleading numbers:

* FIRST      - no previous reading, so no rate yet
* DUPLICATE  - same or older timestamp (repeated/out-of-order reply); ignored
* RESET      - a counter went backwards (flow re-installed, switch reconnected); the
               baseline is restarted and no rate is reported
* GAP        - readings too far apart; a rate is reported but marked incomplete
* OK         - a normal, complete measurement
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Hashable, Optional


class SampleStatus(str, Enum):
    OK = "ok"
    FIRST = "first"
    DUPLICATE = "duplicate"
    RESET = "reset"
    GAP = "gap"


@dataclass(frozen=True)
class _Reading:
    packets: int
    byte_count: int
    timestamp: float


@dataclass(frozen=True)
class RateResult:
    status: SampleStatus
    pps: Optional[float] = None
    bps: Optional[float] = None  # bits per second
    interval: Optional[float] = None

    @property
    def complete(self) -> bool:
        return self.status is SampleStatus.OK


class CounterRateTracker:
    def __init__(self, max_interval: float = 5.0):
        if max_interval <= 0:
            raise ValueError("max_interval must be positive")
        self.max_interval = max_interval
        self._last: dict = {}

    def update(self, key: Hashable, packets: int, byte_count: int, timestamp: float) -> RateResult:
        for label, value in (("packets", packets), ("byte_count", byte_count)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{label} must be a non-negative integer")

        prev = self._last.get(key)
        current = _Reading(packets, byte_count, float(timestamp))
        if prev is None:
            self._last[key] = current
            return RateResult(SampleStatus.FIRST)
        if current.timestamp <= prev.timestamp:
            return RateResult(SampleStatus.DUPLICATE)

        self._last[key] = current
        if packets < prev.packets or byte_count < prev.byte_count:
            return RateResult(SampleStatus.RESET)

        interval = current.timestamp - prev.timestamp
        pps = (packets - prev.packets) / interval
        bps = (byte_count - prev.byte_count) * 8 / interval
        status = SampleStatus.GAP if interval > self.max_interval else SampleStatus.OK
        return RateResult(status, pps, bps, interval)

    def forget(self, key: Hashable) -> None:
        self._last.pop(key, None)

    def forget_idle(self, now: float, idle_seconds: float) -> list:
        """Drop keys not updated for idle_seconds (inactive/removed flows). Returns dropped keys."""
        stale = [k for k, r in self._last.items() if now - r.timestamp > idle_seconds]
        for key in stale:
            del self._last[key]
        return stale

    def __len__(self) -> int:
        return len(self._last)
