"""Turn raw controller/server counter snapshots into per-source rates.

Two measurement sources, never mixed:

* switch-measured: per-flow cumulative packet/byte counters from the forwarding table. The
  controller installs one flow per (in_port, ipv4_src, ipv4_dst), so a source's traffic is
  read on its *ingress* switch only (downstream switches see the same packets again).
* server-reported: cumulative HTTP request counters per client IP from the lab web server.

Each update returns rates for the interval since the previous snapshot. Rates are marked
incomplete when any contributing counter is new, reset or gapped, so the detector never
escalates to CRITICAL on partial evidence.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from network import network_config as net
from security.rate_calculator import CounterRateTracker, SampleStatus


@dataclass
class PairRate:
    src: str
    dst: str
    pps: float
    bps: float
    interval: float
    timestamp: float
    complete: bool


@dataclass
class SwitchReading:
    timestamp: float
    interval: Optional[float]  # None for the first snapshot
    pairs: dict  # (src, dst) -> PairRate


@dataclass
class ServerReading:
    timestamp: float
    interval: Optional[float]
    rps: dict  # src ip -> requests/s
    complete: dict  # src ip -> bool
    logins: dict = field(default_factory=dict)  # src ip -> failed logins/s
    logins_complete: dict = field(default_factory=dict)


def _ingress_dpid(ip: str) -> Optional[int]:
    host = net.host_by_ip(ip)
    if host is None:
        return None
    sw = net.switch_by_name(host.switch)
    return sw.dpid if sw else None


class TrafficMeter:
    def __init__(self, max_interval: float = 5.0, idle_forget_seconds: float = 120.0):
        self.flows = CounterRateTracker(max_interval=max_interval)
        self.http = CounterRateTracker(max_interval=max_interval)
        self.logins = CounterRateTracker(max_interval=max_interval)
        self.idle_forget_seconds = idle_forget_seconds
        self._switch_ts: dict = {}  # dpid -> last snapshot timestamp
        self._server_ts: Optional[float] = None
        self._server_started: Optional[float] = None

    # ------------------------------------------------------------------ switch counters
    def update_switch(self, snapshot: dict) -> Optional[SwitchReading]:
        """Process GET /api/v1/stats. Returns None when no switch has a new snapshot."""
        per_dpid: dict = {}  # dpid -> {(src,dst): [pps, bps, complete]}
        newest_ts, interval = None, None
        for dpid_hex, entry in (snapshot.get("switches") or {}).items():
            ts = entry.get("mono", entry.get("timestamp"))  # monotonic when the controller provides it
            if ts is None:
                continue
            dpid = int(dpid_hex, 16)
            prev_ts = self._switch_ts.get(dpid)
            if prev_ts is not None and ts <= prev_ts:
                continue  # same snapshot as last time
            self._switch_ts[dpid] = ts
            sw_interval = None if prev_ts is None else ts - prev_ts
            newest_ts = ts if newest_ts is None else max(newest_ts, ts)
            if sw_interval is not None:
                interval = sw_interval if interval is None else max(interval, sw_interval)
            pairs = per_dpid.setdefault(dpid, {})
            for f in entry.get("flows") or ():
                src, dst = f.get("ipv4_src"), f.get("ipv4_dst")
                if not src or not dst:
                    continue
                key = (dpid, f.get("in_port"), src, dst)
                try:
                    r = self.flows.update(key, int(f["packets"]), int(f["bytes"]), float(ts))
                except (KeyError, ValueError, TypeError):
                    continue
                acc = pairs.setdefault((src, dst), [0.0, 0.0, True])
                if r.status in (SampleStatus.OK, SampleStatus.GAP):
                    acc[0] += r.pps
                    acc[1] += r.bps
                if r.status is not SampleStatus.OK:
                    acc[2] = False
        if newest_ts is None:
            return None
        self.flows.forget_idle(newest_ts, self.idle_forget_seconds)

        result: dict = {}
        all_pairs = {p for pairs in per_dpid.values() for p in pairs}
        for src, dst in all_pairs:
            ingress = _ingress_dpid(src)
            if ingress is not None:
                acc = per_dpid.get(ingress, {}).get((src, dst))
                if acc is None:
                    continue  # only seen downstream; the ingress switch had no fresh snapshot
                ts = self._switch_ts[ingress]
            else:
                # unknown source: take the switch that saw the most (an ingress sees everything)
                dpid, acc = max(((d, p[(src, dst)]) for d, p in per_dpid.items() if (src, dst) in p),
                                key=lambda x: x[1][0])
                ts = self._switch_ts[dpid]
            result[(src, dst)] = PairRate(src, dst, acc[0], acc[1], interval or 0.0, ts,
                                          complete=acc[2] and interval is not None)
        return SwitchReading(newest_ts, interval, result)

    # ------------------------------------------------------------------ server counters
    def update_server(self, metrics: dict) -> Optional[ServerReading]:
        ts = metrics.get("mono", metrics.get("timestamp"))
        if ts is None or (self._server_ts is not None and ts <= self._server_ts):
            return None
        started = metrics.get("started_at")
        if self._server_started is not None and started != self._server_started:
            self.http = CounterRateTracker(max_interval=self.http.max_interval)  # server restarted
            self.logins = CounterRateTracker(max_interval=self.logins.max_interval)
        self._server_started = started
        interval = None if self._server_ts is None else ts - self._server_ts
        self._server_ts = ts
        rps, complete = self._server_rates(self.http, metrics.get("counters"), ts)
        logins, logins_complete = self._server_rates(self.logins, metrics.get("failed_logins"), ts)
        return ServerReading(ts, interval, rps, complete, logins, logins_complete)

    @staticmethod
    def _server_rates(tracker: CounterRateTracker, counters: Optional[dict], ts) -> tuple:
        rates, complete = {}, {}
        for ip, count in (counters or {}).items():
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                continue
            r = tracker.update(ip, count, 0, float(ts))
            rates[ip] = r.pps if r.pps is not None else 0.0
            complete[ip] = r.status is SampleStatus.OK
        return rates, complete
