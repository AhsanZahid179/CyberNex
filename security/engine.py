"""CYBERNEX security engine: one `step()` = one monitoring cycle.

    controller stats ─┐
                      ├─► TrafficMeter ─► per-source rates ─► traffic_statistics
    server metrics ───┘                        │
                                               ▼
              enabled policies ─► ThresholdDetector (per policy × source)
                                              + GroupDetector (several sources together)
                                               ▼
                                         DecisionEngine (guards: protected, safe mode, controller, duplicates…)
                                               ▼
                        incidents + automatic mitigations (via mitigation_service → controller)
                                               ▼
              recovery: expired automatic mitigations removed; incidents close after sustained normal traffic
              reconciliation: DB view of active rules ⇄ live managed flows on the switches

All dependencies (database, controller client, metrics reader, clock) are injected so the
engine can be exercised end-to-end in tests with a fake controller.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from sqlalchemy import delete, select

from backend.services import audit, settings_service
from controller import rules as R
from database.models import (FlowRule, MitigationAction, NetworkDevice, NetworkHost, SecurityIncident,
                             SecurityPolicy, SystemSetting, TrafficStatistic, utcnow)
from intent.policy_validator import SERVER_METRICS, Metric
from network import network_config as net
from security import mitigation_service
from security.decision_engine import DecisionAction, DecisionEngine, EngineContext
from security.detection_engine import (AdaptiveDetector, Observation, PolicyThreshold, ThreatState,
                                       ThresholdDetector)
from security.burst_detector import METHOD as BURST_METHOD, BurstDetector
from security.group_detector import METHOD as GROUP_METHOD, GroupDetector
from security.measurement import TrafficMeter
from security.recovery import ActiveMitigation, MitigationKind, MitigationRegistry, Origin

LOG = logging.getLogger("sentry.engine")

CLOSE_AFTER_NORMAL_CYCLES = 5  # consecutive normal cycles before an incident closes
RECONCILE_EVERY = 10  # cycles
TOPOLOGY_SYNC_EVERY = 10
PRUNE_EVERY = 300
STALE_STATS_SECONDS = 5.0
INSTALL_RETRY_SECONDS = 15.0
ENGINE_VERSION = "1.0"


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass
class CycleReport:
    controller_connected: bool = False
    stats_fresh: bool = False
    server_metrics: bool = False
    observations: int = 0
    decisions: dict = None
    installed: int = 0
    released: int = 0
    errors: list = None


class SecurityEngine:
    def __init__(self, db, client, metrics_reader: Callable[[], Optional[dict]],
                 clock: Callable[[], float] = time.time, mono: Callable[[], float] = time.monotonic):
        self.db = db
        self.client = client
        self.read_metrics = metrics_reader
        self.clock = clock  # wall clock: database timestamps and mitigation expiry
        self.mono = mono  # monotonic clock: freshness of controller statistics
        self.meter = TrafficMeter()
        self.detector = ThresholdDetector()
        self.group = GroupDetector()
        self.burst = BurstDetector()
        self.detection_mode = "fixed_threshold"  # system setting `detection_mode` switches it per cycle
        self.registry = MitigationRegistry()
        self.decisions = DecisionEngine(self.registry)
        self.cycle = 0
        self._policy_versions: dict = {}
        self._normal_streak: dict = {}  # (policy_id, source) -> cycles
        self._last_guard: dict = {}  # incident id -> guard last audited
        self._last_server: Optional[object] = None
        self._release_failures: dict = {}
        self._controller_was_connected: Optional[bool] = None
        self._open_keys_cache: set = set()  # (policy_id, source) with an open incident
        self._install_backoff: dict = {}  # source -> engine time before which no new install is attempted

    def _now_dt(self) -> datetime:
        """The engine clock as an aware UTC datetime (all DB timestamps written by the engine use it)."""
        return datetime.fromtimestamp(self.clock(), tz=timezone.utc)

    # ================================================================== cycle
    def step(self) -> CycleReport:
        self.cycle += 1
        now = self.clock()
        report = CycleReport(decisions={}, errors=[])
        with self.db.session() as s:
            settings = settings_service.all_settings(s)
            policies = [p.as_policy() for p in s.scalars(select(SecurityPolicy).where(
                SecurityPolicy.deleted_at.is_(None), SecurityPolicy.enabled.is_(True)))]
            versions = {p.id: p.version for p in s.scalars(select(SecurityPolicy))}
        self.decisions.alert_cooldown_seconds = float(settings.get("alert_cooldown_seconds", 30))
        safe_mode = bool(settings.get("safe_mode", True))
        self._select_detector(settings.get("detection_mode", "fixed_threshold"))
        self._forget_changed_policies(versions)

        stats = self.client.stats()
        report.controller_connected = bool(stats.get("ok"))
        self._note_controller_state(report.controller_connected)
        switch_reading = None
        if stats.get("ok"):
            data = stats.get("data") or {}
            switch_reading = self.meter.update_switch(data)
            mono_now = self.mono()
            ages = [(mono_now - e["mono"]) if "mono" in e else (now - e["timestamp"])
                    for e in (data.get("switches") or {}).values() if "timestamp" in e or "mono" in e]
            report.stats_fresh = bool(ages) and min(ages) <= STALE_STATS_SECONDS
            if LOG.isEnabledFor(logging.DEBUG):
                LOG.debug("cycle %d: stats ages=%s reading=%s", self.cycle, [round(a, 2) for a in ages],
                          None if switch_reading is None else
                          {"interval": switch_reading.interval, "pairs": {f"{k[0]}>{k[1]}": round(v.pps)
                                                                          for k, v in switch_reading.pairs.items()}})
            if not report.stats_fresh:
                switch_reading = None
        connected_switches = len((stats.get("data") or {}).get("switches") or {}) if stats.get("ok") else 0

        server_reading = None
        metrics = None
        try:
            metrics = self.read_metrics()
        except Exception as exc:  # metrics are optional; absence is reported, not fatal
            report.errors.append(f"server metrics: {exc}")
        if metrics:
            server_reading = self.meter.update_server(metrics)
            report.server_metrics = True

        self._sync_registry(now)
        self._store_traffic(switch_reading, server_reading)

        ctx = EngineContext(now=now, safe_mode=safe_mode,
                            controller_connected=report.controller_connected and connected_switches > 0,
                            hold_blocks=bool(settings.get("hold_blocks", False)))
        for policy in policies:
            threshold = PolicyThreshold(policy["id"], float(policy["threshold"]), float(policy["duration_seconds"]),
                                        float(policy.get("warning_ratio") or 0.8))
            observed = list(self._observations(policy, switch_reading, server_reading))
            group = self.group.observe(threshold, {ip: o for ip, o in observed if not net.is_protected_ip(ip)})
            for source, obs in observed:
                report.observations += 1
                assessment = self.detector.observe(threshold, source, obs)
                bursts = self.burst.observe(threshold, source, obs)
                if bursts and assessment.state is not ThreatState.CRITICAL:
                    assessment = bursts
                if source in group and assessment.state is not ThreatState.CRITICAL:
                    assessment = group[source]
                decision = self.decisions.decide(assessment, policy, ctx)
                report.decisions[decision.action.value] = report.decisions.get(decision.action.value, 0) + 1
                installed = self._apply(policy, assessment, decision, now)
                report.installed += installed

        report.released += self._expire(now)
        if self.cycle % RECONCILE_EVERY == 1 and report.controller_connected:
            self._reconcile()
        if self.cycle % TOPOLOGY_SYNC_EVERY == 1 and report.controller_connected:
            self._sync_topology()
        if self.cycle % PRUNE_EVERY == 1:
            self._prune(int(settings.get("traffic_retention_hours", 24)))
        self._heartbeat(report, safe_mode)
        return report

    # ================================================================== measurement
    def _observations(self, policy: dict, sw, srv):
        """Yield (source, Observation) for every lab source relevant to the policy."""
        metric = Metric(policy["metric"])
        target = net.host_by_id(policy["target"])
        if target is None:
            return
        if metric in SERVER_METRICS:
            if srv is None or srv.interval is None:
                return
            rates, complete = ((srv.rps, srv.complete) if metric is Metric.HTTP_REQUESTS_PER_SECOND
                               else (srv.logins, srv.logins_complete))
            for ip, rate in rates.items():
                if ip == target.ip:
                    continue
                yield ip, Observation(srv.timestamp, rate, srv.interval, complete.get(ip, False))
            # After a lab restart the server has no counter for an earlier attacker. No requests is a
            # real zero, so its incident can still close.
            for h in net.HOSTS:
                if h.ip != target.ip and h.ip not in rates and (policy["id"], h.ip) in self._open_keys_cache:
                    yield h.ip, Observation(srv.timestamp, 0.0, srv.interval, True)
            return
        if sw is None or sw.interval is None:
            return
        seen = set()
        for (src, dst), pr in sw.pairs.items():
            if dst != target.ip or src == target.ip:
                continue
            value = pr.pps if metric is Metric.PACKETS_PER_SECOND else pr.bps
            seen.add(src)
            yield src, Observation(pr.timestamp, value, pr.interval, pr.complete)
        # Lab hosts with no flow toward the target sent nothing in this interval: that is a real
        # zero (the switch would have a flow otherwise), so their windows decay to NORMAL.
        for h in net.HOSTS:
            if h.ip != target.ip and h.ip not in seen and (policy["id"], h.ip) in self._open_keys_cache:
                yield h.ip, Observation(sw.timestamp, 0.0, sw.interval, True)

    def _store_traffic(self, sw, srv) -> None:
        rows = []
        when = self._now_dt()
        if sw is not None and sw.interval:
            per_src: dict = {}
            for (src, dst), pr in sw.pairs.items():
                acc = per_src.setdefault(src, [0.0, 0.0, True])
                acc[0] += pr.pps
                acc[1] += pr.bps
                acc[2] &= pr.complete
            # One aggregate row per metric per cycle (src_ip NULL), written even when zero: it marks
            # that a measurement happened, so the API can average per cycle instead of per stored row.
            total_pps = sum(v[0] for v in per_src.values())
            total_bps = sum(v[1] for v in per_src.values())
            rows.append(TrafficStatistic(recorded_at=when, measurement_source="switch_measured", src_ip=None,
                                         metric=Metric.PACKETS_PER_SECOND.value, value=round(total_pps, 3),
                                         interval_seconds=sw.interval, complete=True))
            rows.append(TrafficStatistic(recorded_at=when, measurement_source="switch_measured", src_ip=None,
                                         metric=Metric.BITS_PER_SECOND.value, value=round(total_bps, 1),
                                         interval_seconds=sw.interval, complete=True))
            for src, (pps, bps, complete) in per_src.items():
                if pps <= 0 and bps <= 0:
                    continue
                rows.append(TrafficStatistic(recorded_at=when, measurement_source="switch_measured", src_ip=src,
                                             metric=Metric.PACKETS_PER_SECOND.value, value=round(pps, 3),
                                             interval_seconds=sw.interval, complete=complete))
                rows.append(TrafficStatistic(recorded_at=when, measurement_source="switch_measured", src_ip=src,
                                             metric=Metric.BITS_PER_SECOND.value, value=round(bps, 1),
                                             interval_seconds=sw.interval, complete=complete))
        if srv is not None and srv.interval:
            server_ip = next((h.ip for h in net.HOSTS if h.role is net.HostRole.SERVER), None)
            rows.append(TrafficStatistic(recorded_at=when, measurement_source="server_reported", src_ip=None,
                                         dst_ip=server_ip, metric=Metric.HTTP_REQUESTS_PER_SECOND.value,
                                         value=round(sum(srv.rps.values()), 3), interval_seconds=srv.interval,
                                         complete=True))
            for ip, rps in srv.rps.items():
                if rps > 0:
                    rows.append(TrafficStatistic(recorded_at=when, measurement_source="server_reported", src_ip=ip,
                                                 dst_ip=next((h.ip for h in net.HOSTS if h.role is net.HostRole.SERVER), None),
                                                 metric=Metric.HTTP_REQUESTS_PER_SECOND.value, value=round(rps, 3),
                                                 interval_seconds=srv.interval, complete=srv.complete.get(ip, False)))
        if rows:
            with self.db.session() as s:
                s.add_all(rows)

    # ================================================================== decisions → incidents/mitigations
    def _open_incident(self, s, policy_id, source) -> Optional[SecurityIncident]:
        return s.scalars(select(SecurityIncident).where(
            SecurityIncident.policy_id == policy_id, SecurityIncident.source_ip == source,
            SecurityIncident.closed_at.is_(None)).order_by(SecurityIncident.id.desc()).limit(1)).first()

    def _apply(self, policy, assessment, decision, now) -> int:
        key = (policy["id"], assessment.source)
        installed = 0
        with self.db.session() as s:
            inc = self._open_incident(s, policy["id"], assessment.source)
            if assessment.state is ThreatState.NORMAL:
                if inc is None:
                    self._normal_streak.pop(key, None)
                    return 0
                active = [m for m in inc.mitigations if m.status in ("pending", "installed")]
                # while the source is restricted its traffic is dropped, so "normal" proves nothing:
                # only count normal cycles after the restriction is lifted
                streak = 0 if active else self._normal_streak.get(key, 0) + 1
                self._normal_streak[key] = streak
                if streak >= CLOSE_AFTER_NORMAL_CYCLES and not active:
                    had_mitigation = any(m.status == "released" for m in inc.mitigations)
                    inc.closed_at = self._now_dt()
                    inc.status = "recovered" if had_mitigation else "closed"
                    note = (f"Traffic from {assessment.source} back within limits for {streak} consecutive cycles.")
                    inc.recovery_result = ((inc.recovery_result + " ") if inc.recovery_result else "") + note
                    audit.record(s, "system", f"incident_{inc.status}", target=f"incident:{inc.id}",
                                 details={"source_ip": assessment.source, "policy_id": policy["id"]})
                    self._normal_streak.pop(key, None)
                return 0

            self._normal_streak[key] = 0
            if decision.action is DecisionAction.NONE and inc is None:
                return 0  # cooled-down repeat warning with no incident: nothing to record
            if inc is None:
                inc = SecurityIncident(opened_at=self._now_dt(), source_ip=assessment.source,
                                       destination_ip=self._target_ip(policy),
                                       policy_id=policy["id"], threat_level=assessment.state.value,
                                       detection_method=assessment.method, metric=policy["metric"],
                                       observed_value=assessment.observed, threshold=assessment.threshold,
                                       sustained_seconds=assessment.sustained_seconds, decision=decision.action.value,
                                       guard=decision.guard.value if decision.guard else None,
                                       explanation=decision.explanation, status="open")
                s.add(inc)
                s.flush()
                audit.record(s, "system", "incident_opened", target=f"incident:{inc.id}",
                             details={"source_ip": assessment.source, "policy_id": policy["id"],
                                      "level": assessment.state.value, "observed": round(assessment.observed, 2)})
            else:
                if assessment.state is ThreatState.CRITICAL and inc.threat_level != "critical":
                    inc.threat_level = "critical"
                    if assessment.method in (GROUP_METHOD, BURST_METHOD):
                        inc.detection_method, inc.threshold = assessment.method, assessment.threshold
                inc.observed_value = max(inc.observed_value or 0, assessment.observed)
                inc.sustained_seconds = max(inc.sustained_seconds or 0, assessment.sustained_seconds)
                in_backoff = (decision.action is DecisionAction.ENFORCE
                              and now < self._install_backoff.get(assessment.source, 0))
                if decision.action is not DecisionAction.NONE and not in_backoff:
                    if decision.action is not DecisionAction.DUPLICATE or inc.decision in ("alert", "record", "none"):
                        inc.decision = decision.action.value
                        inc.explanation = decision.explanation
                    inc.guard = decision.guard.value if decision.guard else inc.guard

            if decision.action is DecisionAction.SUPPRESSED:
                if inc.status == "open":
                    inc.status = "suppressed"
                if self._last_guard.get(inc.id) != decision.guard:
                    self._last_guard[inc.id] = decision.guard
                    audit.record(s, "system", "enforcement_suppressed", target=f"incident:{inc.id}",
                                 details={"source_ip": assessment.source, "guard": decision.guard.value,
                                          "explanation": decision.explanation})
            elif inc.status == "suppressed" and decision.action is DecisionAction.ENFORCE:
                inc.status = "open"
            incident_id = inc.id

        if decision.action is DecisionAction.ENFORCE:
            kind = decision.response
            if now < self._install_backoff.get(assessment.source, 0):
                return 0  # a recent install for this source failed; retry later, not every cycle
            try:
                m = mitigation_service.install(self.db, self.client, kind=kind, source_ip=assessment.source,
                                               duration=decision.duration_seconds,
                                               kbps=decision.rate_limit_kbps if kind == "rate_limit" else None,
                                               origin="automatic", incident_id=incident_id, clock=self._now_dt)
            except mitigation_service.MitigationError as exc:
                LOG.warning("enforcement refused for %s: %s", assessment.source, exc)
                return 0
            with self.db.session() as s:
                inc = s.get(SecurityIncident, incident_id)
                if m.status == "installed":
                    installed = 1
                    inc.status = "mitigated"
                    notes = (" " + "; ".join(decision.notes)) if decision.notes else ""
                    inc.explanation = decision.explanation + notes + " Rule installed and verified on the switch."
                    self.registry.add(ActiveMitigation(m.id, m.source_ip, MitigationKind(kind), m.switch_name,
                                                       installed_at=now,
                                                       expires_at=now + m.duration_seconds if m.duration_seconds else None,
                                                       # a held block is the administrator's to lift, never recovery's
                                                       origin=Origin.AUTOMATIC if m.duration_seconds else Origin.MANUAL,
                                                       policy_id=policy["id"],
                                                       incident_id=incident_id))
                    self.detector.forget(source=assessment.source)
                    self.group.forget(source=assessment.source)
                    self.burst.forget(source=assessment.source)
                    LOG.info("mitigation %s installed: %s %s %s", m.id, kind, m.source_ip,
                             f"for {m.duration_seconds}s" if m.duration_seconds else "until released")
                else:
                    inc.decision = "failed"
                    inc.explanation = decision.explanation + f" Installing the rule FAILED: {m.error}"
                    self._install_backoff[assessment.source] = now + INSTALL_RETRY_SECONDS
                    LOG.warning("mitigation for %s failed: %s (retry in %ss)", assessment.source, m.error,
                                INSTALL_RETRY_SECONDS)
        return installed

    @staticmethod
    def _target_ip(policy) -> Optional[str]:
        h = net.host_by_id(policy["target"])
        return h.ip if h else None

    # ================================================================== registry / recovery
    def _sync_registry(self, now: float) -> None:
        """Rebuild the in-memory registry from the database (the DB is shared with the web app,
        which can create or release manual mitigations)."""
        reg = MitigationRegistry()
        window_start = self._now_dt() - timedelta(seconds=self.decisions.flap.window_seconds)
        with self.db.session() as s:
            released = s.scalars(select(MitigationAction).where(MitigationAction.status == "released",
                                                                MitigationAction.released_at >= window_start)
                                 .order_by(MitigationAction.released_at)).all()
            active = s.scalars(select(MitigationAction).where(MitigationAction.status == "installed")).all()
            for m in released:
                inst = _aware(m.installed_at or m.requested_at).timestamp()
                rel = _aware(m.released_at).timestamp()
                try:
                    reg.add(ActiveMitigation(("hist", m.id), m.source_ip, MitigationKind(m.kind), m.switch_name or "",
                                             inst, max(rel, inst + 0.001), Origin.AUTOMATIC))
                    reg.release(("hist", m.id), rel, "expired" if m.release_reason == "expired" else m.release_reason or "")
                except Exception:
                    pass
            for m in active:
                inst = _aware(m.installed_at).timestamp() if m.installed_at else now
                exp = _aware(m.expires_at).timestamp() if m.expires_at else None
                origin = Origin(m.origin) if m.origin in ("automatic", "manual") else Origin.MANUAL
                if origin is Origin.AUTOMATIC and exp is None:
                    origin = Origin.MANUAL
                try:
                    reg.add(ActiveMitigation(m.id, m.source_ip, MitigationKind(m.kind), m.switch_name or "",
                                             inst, exp if exp is None or exp > inst else inst + 1, origin,
                                             incident_id=m.incident_id))
                except Exception as exc:
                    LOG.warning("registry: %s", exc)
            self._open_keys_cache = {(i.policy_id, i.source_ip) for i in s.scalars(
                select(SecurityIncident).where(SecurityIncident.closed_at.is_(None)))}
        self.registry = reg
        self.decisions.registry = reg

    def _expire(self, now: float) -> int:
        released = 0
        for m in self.registry.due_for_expiry(now):
            ok, err = mitigation_service.release(self.db, self.client, m.mitigation_id, "expired", clock=self._now_dt)
            if not ok:
                count = self._release_failures.get(m.mitigation_id, 0) + 1
                self._release_failures[m.mitigation_id] = count
                if count == 1:
                    LOG.warning("could not release mitigation %s yet: %s (will retry)", m.mitigation_id, err)
                continue
            self._release_failures.pop(m.mitigation_id, None)
            self.registry.release(m.mitigation_id, now, "expired")
            self.detector.forget(source=m.source_ip)
            self.group.forget(source=m.source_ip)
            released += 1
            with self.db.session() as s:
                if m.incident_id:
                    inc = s.get(SecurityIncident, m.incident_id)
                    if inc is not None and inc.closed_at is None:
                        inc.status = "open"
                        # the removal time is on the mitigation (released_at); keep this text timezone-free
                        inc.recovery_result = (f"Restriction on {m.source_ip} lifted after expiry; "
                                               f"re-evaluating traffic.")
            LOG.info("mitigation %s expired and removed", m.mitigation_id)
        return released

    def _reconcile(self) -> None:
        result = self.client.rules()
        if not result.get("ok"):
            return
        data = result.get("data") or {}
        live = {}  # cookie hex -> dpid hex
        for dpid_hex, flows in (data.get("switches") or {}).items():
            for f in flows:
                live[f["cookie"]] = dpid_hex
        reachable = set((data.get("switches") or {}).keys())
        grace = self._now_dt() - timedelta(seconds=5)
        held = []  # held blocks missing from their switch
        with self.db.session() as s:
            installed = s.scalars(select(FlowRule).where(FlowRule.status == "installed")).all()
            known = {r.cookie for r in installed}
            for r in installed:
                if r.dpid in reachable and r.cookie not in live and r.installed_at and _aware(r.installed_at) < grace:
                    m = r.mitigation
                    if m is not None and m.status == "installed" and m.duration_seconds is None:
                        held.append(m.id)
                    elif m is not None and m.status == "installed":
                        removed = [x for x in data.get("removed_by_switch", []) if x.get("cookie") == r.cookie]
                        reason = "switch_" + removed[-1]["reason"] if removed else "missing_on_switch"
                        mitigation_service.mark_removed_by_switch(s, m, reason)
                        LOG.warning("mitigation %s no longer on switch (%s)", m.id, reason)
                        if m.incident_id:
                            inc = s.get(SecurityIncident, m.incident_id)
                            if inc is not None and inc.closed_at is None:
                                inc.status = "open"
            orphans = []
            for cookie, dpid in live.items():
                if cookie in known:
                    continue
                rule_id = R.rule_id_from_cookie(int(cookie, 16))
                row = s.get(FlowRule, rule_id) if rule_id else None
                if row is not None and row.status == "pending":
                    continue  # install in progress
                orphans.append((rule_id, dpid, cookie))
        for mitigation_id in held:
            LOG.warning("held block %s was missing on its switch: %s", mitigation_id,
                        "restored" if mitigation_service.restore_held(self.db, self.client, mitigation_id) else "not restored")
        for rule_id, dpid, cookie in orphans:
            res = self.client.remove_rule(rule_id, dpid)
            with self.db.session() as s:
                audit.record(s, "mitigation", "orphan_rule_removed" if res.get("ok") else "orphan_rule_remove_failed",
                             target=f"cookie:{cookie}", details={"dpid": dpid, "error": res.get("error")})
            LOG.warning("orphan managed rule %s on %s: removal %s", cookie, dpid, "ok" if res.get("ok") else "failed")

    # ================================================================== bookkeeping
    def _note_controller_state(self, connected: bool) -> None:
        if self._controller_was_connected is not None and connected != self._controller_was_connected:
            with self.db.session() as s:
                audit.record(s, "controller", "controller_connected" if connected else "controller_disconnected",
                             details={"note": "seen by the security engine"})
        self._controller_was_connected = connected

    def _sync_topology(self) -> None:
        st = self.client.status()
        if not st.get("ok"):
            return
        data = st.get("data") or {}
        with self.db.session() as s:
            now = self._now_dt()
            devices = {}
            for sw in data.get("switches", []):
                d = s.scalars(select(NetworkDevice).where(NetworkDevice.dpid == sw["dpid"])).first()
                if d is None:
                    d = NetworkDevice(dpid=sw["dpid"], name=sw["name"])
                    s.add(d)
                d.status = "connected" if sw.get("connected") else "disconnected"
                if sw.get("connected"):
                    d.last_seen = now
                s.flush()
                devices[sw["dpid"]] = d.id
            for h in data.get("hosts", []):
                row = s.scalars(select(NetworkHost).where(NetworkHost.mac == h["mac"])).first()
                if row is None:
                    row = NetworkHost(mac=h["mac"])
                    s.add(row)
                row.ip, row.host_id, row.port_no = h.get("ip"), h.get("host_id"), h.get("port")
                row.device_id = devices.get(h.get("dpid"))
                row.last_seen = now

    def _prune(self, retention_hours: int) -> None:
        cutoff = self._now_dt() - timedelta(hours=retention_hours)
        with self.db.session() as s:
            s.execute(delete(TrafficStatistic).where(TrafficStatistic.recorded_at < cutoff))

    def _heartbeat(self, report: CycleReport, safe_mode: bool) -> None:
        doc = {"heartbeat": self._now_dt().isoformat().replace("+00:00", "Z"), "version": ENGINE_VERSION,
               "cycle": self.cycle, "controller_connected": report.controller_connected,
               "stats_fresh": report.stats_fresh, "server_metrics": report.server_metrics,
               "observations": report.observations, "active_mitigations": len(self.registry.active()),
               "detection_mode": self.detection_mode,
               "safe_mode": safe_mode, "errors": report.errors[:3]}
        with self.db.session() as s:
            row = s.get(SystemSetting, "engine_status")
            if row is None:
                s.add(SystemSetting(key="engine_status", value=json.dumps(doc)))
            else:
                row.value = json.dumps(doc)

    def _select_detector(self, mode: str) -> None:
        mode = mode if mode in ("fixed_threshold", "adaptive_baseline") else "fixed_threshold"
        if mode == self.detection_mode:
            return
        self.detector = AdaptiveDetector() if mode == "adaptive_baseline" else ThresholdDetector()
        LOG.info("detection mode: %s", mode)
        self.detection_mode = mode

    def _forget_changed_policies(self, versions: dict) -> None:
        for pid, version in versions.items():
            old = self._policy_versions.get(pid)
            if old is not None and old != version:
                self.detector.forget(policy_id=pid)
                self.group.forget(policy_id=pid)
                self.burst.forget(policy_id=pid)
                self.decisions.forget_alerts()
        self._policy_versions = dict(versions)
