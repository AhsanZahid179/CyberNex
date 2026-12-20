"""Engine tests: measurement maths and complete detect → enforce → expire → recover cycles,
using a fake controller (in-memory switch state) and a real SQLite database."""
import json
import os
import tempfile
import unittest

from sqlalchemy import select

from database.database import Database, sqlite_url
from database.models import AuditLog, MitigationAction, SecurityIncident, SecurityPolicy, SystemSetting
from security.engine import SecurityEngine
from security.measurement import TrafficMeter

TESTER, CLIENT3, SERVER, ADMIN = "10.0.0.66", "10.0.0.3", "10.0.0.10", "10.0.0.1"
DPID1, DPID2 = "0000000000000001", "0000000000000002"


class FakeClock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class FakeController:
    """Holds per-flow counters and managed rules like the real controller does."""

    def __init__(self, clock):
        self.clock = clock
        self.flows = {}  # (dpid, in_port, src, dst) -> [packets, bytes]
        self.installed = {}  # rule_id -> dict
        self.connected = True
        self.fail_installs = False
        self.calls = []

    def send(self, src, dst, packets, size=100, dpid=DPID1, in_port=3):
        """Add traffic: blocked sources never reach the forwarding table, like on the switch."""
        if any(r["source_ip"] == src and r["kind"] == "block" for r in self.installed.values()):
            return
        acc = self.flows.setdefault((dpid, in_port, src, dst), [0, 0])
        acc[0] += packets
        acc[1] += packets * size

    def _down(self):
        return {"connected": False, "ok": False, "status": None, "error": "controller unreachable"}

    def stats(self):
        if not self.connected:
            return self._down()
        sw = {}
        for (dpid, port, src, dst), (p, b) in self.flows.items():
            sw.setdefault(dpid, {"timestamp": self.clock(), "flows": []})["flows"].append(
                {"in_port": port, "ipv4_src": src, "ipv4_dst": dst, "packets": p, "bytes": b})
        for d in (DPID1, DPID2):
            sw.setdefault(d, {"timestamp": self.clock(), "flows": []})
        return {"connected": True, "ok": True, "status": 200, "data": {"switches": sw}}

    def status(self):
        if not self.connected:
            return self._down()
        return {"connected": True, "ok": True, "status": 200, "data": {
            "switches": [{"name": "s1", "dpid": DPID1, "connected": True},
                         {"name": "s2", "dpid": DPID2, "connected": True}], "hosts": []}}

    def rules(self):
        if not self.connected:
            return self._down()
        live = {DPID1: [], DPID2: []}
        for r in self.installed.values():
            live[r["dpid"]].append({"cookie": r["cookie"], "rule_id": r["rule_id"]})
        return {"connected": True, "ok": True, "status": 200,
                "data": {"switches": live, "errors": {}, "removed_by_switch": []}}

    def _install(self, kind, rule_id, ip, dpid, hard_timeout, kbps=None):
        self.calls.append(("install", kind, rule_id, ip))
        if not self.connected:
            return self._down()
        if self.fail_installs:
            return {"connected": True, "ok": False, "status": 502, "error": "controller returned HTTP 502: boom"}
        cookie = f"{(0x53E7 << 48) | rule_id:016x}"
        self.installed[rule_id] = {"rule_id": rule_id, "cookie": cookie, "kind": kind, "source_ip": ip, "dpid": dpid,
                               "hard_timeout": hard_timeout, "kbps": kbps}
        return {"connected": True, "ok": True, "status": 200, "data": dict(self.installed[rule_id], verified=True)}

    def install_block(self, rule_id, ip, dpid, hard_timeout):
        return self._install("block", rule_id, ip, dpid, hard_timeout)

    def install_ratelimit(self, rule_id, ip, dpid, hard_timeout, kbps):
        return self._install("ratelimit", rule_id, ip, dpid, hard_timeout, kbps)

    def remove_rule(self, rule_id, dpid=None):
        self.calls.append(("remove", rule_id))
        if not self.connected:
            return self._down()
        self.installed.pop(rule_id, None)
        return {"connected": True, "ok": True, "status": 200, "data": {"removed": True}}


class MeasurementTests(unittest.TestCase):
    def snap(self, ts, flows, dpid=DPID1):
        return {"switches": {dpid: {"timestamp": ts, "flows": flows}}}

    def flow(self, src, dst, p, b, port=3):
        return {"in_port": port, "ipv4_src": src, "ipv4_dst": dst, "packets": p, "bytes": b}

    def test_first_snapshot_gives_no_rate(self):
        m = TrafficMeter()
        r = m.update_switch(self.snap(100.0, [self.flow(TESTER, SERVER, 10, 1000)]))
        self.assertIsNone(r.interval)
        self.assertFalse(r.pairs[(TESTER, SERVER)].complete)

    def test_rate_and_duplicate(self):
        m = TrafficMeter()
        m.update_switch(self.snap(100.0, [self.flow(TESTER, SERVER, 10, 1000)]))
        r = m.update_switch(self.snap(101.0, [self.flow(TESTER, SERVER, 510, 51000)]))
        pr = r.pairs[(TESTER, SERVER)]
        self.assertAlmostEqual(pr.pps, 500)
        self.assertAlmostEqual(pr.bps, 400000)
        self.assertTrue(pr.complete)
        self.assertIsNone(m.update_switch(self.snap(101.0, [self.flow(TESTER, SERVER, 999, 99900)])))

    def test_counter_reset_is_incomplete(self):
        m = TrafficMeter()
        m.update_switch(self.snap(100.0, [self.flow(TESTER, SERVER, 1000, 1000)]))
        r = m.update_switch(self.snap(101.0, [self.flow(TESTER, SERVER, 5, 5)]))
        self.assertFalse(r.pairs[(TESTER, SERVER)].complete)
        self.assertEqual(r.pairs[(TESTER, SERVER)].pps, 0)

    def test_only_ingress_switch_counts(self):
        m = TrafficMeter()
        s = lambda ts, p: {"switches": {
            DPID1: {"timestamp": ts, "flows": [self.flow(TESTER, SERVER, p, p * 100, port=3)]},
            DPID2: {"timestamp": ts, "flows": [self.flow(TESTER, SERVER, p, p * 100, port=1)]}}}
        m.update_switch(s(100.0, 0))
        r = m.update_switch(s(101.0, 300))
        self.assertAlmostEqual(r.pairs[(TESTER, SERVER)].pps, 300)  # not 600

    def test_wall_clock_jump_does_not_break_rates(self):
        """Regression: WSL resynced the wall clock by -13 h mid-run; rates must use the monotonic time."""
        m = TrafficMeter()
        snap = lambda wall, mono, p: {"switches": {DPID1: {"timestamp": wall, "mono": mono,
                                                           "flows": [self.flow(TESTER, SERVER, p, p * 100)]}}}
        m.update_switch(snap(1_797_490_000.0, 500.0, 0))
        r = m.update_switch(snap(1_797_490_001.0, 501.0, 3000))
        self.assertAlmostEqual(r.pairs[(TESTER, SERVER)].pps, 3000)
        r = m.update_switch(snap(1_797_443_202.0, 502.0, 6000))  # wall clock jumped back 13 h
        self.assertAlmostEqual(r.pairs[(TESTER, SERVER)].pps, 3000)
        self.assertTrue(r.pairs[(TESTER, SERVER)].complete)
        self.assertAlmostEqual(r.interval, 1.0)

    def test_server_counters_and_restart(self):
        m = TrafficMeter()
        m.update_server({"timestamp": 10.0, "started_at": 1.0, "counters": {TESTER: 100}})
        r = m.update_server({"timestamp": 12.0, "started_at": 1.0, "counters": {TESTER: 300, CLIENT3: 4}})
        self.assertAlmostEqual(r.rps[TESTER], 100)
        self.assertTrue(r.complete[TESTER])
        self.assertFalse(r.complete[CLIENT3])  # first time seen
        r = m.update_server({"timestamp": 13.0, "started_at": 2.0, "counters": {TESTER: 5}})
        self.assertFalse(r.complete[TESTER])  # restarted server: no rate yet


class EngineScenarioTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = Database(sqlite_url(os.path.join(self.tmp, "t.db")))
        self.db.init_schema()
        self.clock = FakeClock()
        self.ctl = FakeController(self.clock)
        self.metrics = None
        self.engine = SecurityEngine(self.db, self.ctl, lambda: self.metrics, clock=self.clock)

    def tearDown(self):
        self.db.engine.dispose()

    def set_safe_mode(self, on):
        with self.db.session() as s:
            s.get(SystemSetting, "safe_mode").value = json.dumps(on)

    def add_policy(self, **kw):
        p = dict(name="Protect web server", target="web_server", metric="packets_per_second", threshold=1000,
                 duration_seconds=3, response="temporary_block", block_duration_seconds=10,
                 rate_limit_kbps=None, warning_ratio=0.8, enabled=True)
        p.update(kw)
        with self.db.session() as s:
            row = SecurityPolicy(**p)
            s.add(row)
            s.flush()
            return row.id

    def tick(self, tester_pps=0, client_pps=50, seconds=1):
        report = None
        for _ in range(seconds):
            self.clock.t += 1
            if tester_pps:
                self.ctl.send(TESTER, SERVER, tester_pps)
            if client_pps:
                self.ctl.send(CLIENT3, SERVER, client_pps, dpid=DPID2, in_port=1)
            report = self.engine.step()
        return report

    def incidents(self):
        with self.db.session() as s:
            return s.scalars(select(SecurityIncident).order_by(SecurityIncident.id)).all()

    def mitigations(self):
        with self.db.session() as s:
            return s.scalars(select(MitigationAction).order_by(MitigationAction.id)).all()

    def test_safe_mode_detects_but_does_not_enforce(self):
        self.add_policy()
        self.tick(seconds=3)
        self.tick(tester_pps=5000, seconds=6)
        inc = self.incidents()
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0].threat_level, "critical")
        self.assertEqual(inc[0].status, "suppressed")
        self.assertEqual(inc[0].guard, "safe_mode")
        self.assertEqual(self.ctl.installed, {})
        self.assertEqual(self.mitigations(), [])
        self.assertIn("safe mode", inc[0].explanation)

    def test_full_cycle_block_expire_recover(self):
        self.add_policy()
        self.set_safe_mode(False)
        self.tick(seconds=3)  # baseline: legitimate client only
        self.assertEqual(self.incidents(), [])
        self.tick(tester_pps=5000, seconds=5)
        m = self.mitigations()
        self.assertEqual(len(m), 1, "exactly one rule for a sustained flood")
        self.assertEqual((m[0].status, m[0].kind, m[0].source_ip, m[0].switch_name),
                         ("installed", "temporary_block", TESTER, "s1"))
        self.assertEqual(len(self.ctl.installed), 1)
        rule = next(iter(self.ctl.installed.values()))
        self.assertEqual(rule["hard_timeout"], 10 + 30)  # duration + backstop
        inc = self.incidents()[0]
        self.assertEqual(inc.status, "mitigated")
        self.assertIn("verified", inc.explanation)
        # legitimate client never restricted
        self.assertFalse(any(c[0] == "install" and c[3] == CLIENT3 for c in self.ctl.calls))

        # flood continues while blocked: no second rule (duplicate guard)
        self.tick(tester_pps=5000, seconds=5)
        self.assertEqual(len(self.mitigations()), 1)

        # attack stops; rule expires after 10 s and is removed through the controller
        self.tick(seconds=6)
        m = self.mitigations()[0]
        self.assertEqual(m.status, "released")
        self.assertEqual(m.release_reason, "expired")
        self.assertEqual(self.ctl.installed, {})
        # normal traffic for CLOSE_AFTER cycles → incident recovered
        self.tick(seconds=6)
        inc = self.incidents()[0]
        self.assertEqual(inc.status, "recovered")
        self.assertIsNotNone(inc.closed_at)

    def _age_rules(self):
        import database.models as M
        from datetime import timedelta
        with self.db.session() as s:
            for r in s.scalars(select(M.FlowRule)):
                r.installed_at = r.installed_at - timedelta(seconds=60)

    def test_held_block_stays_until_released_and_survives_a_switch_restart(self):
        self.add_policy()  # would normally block for 10 s
        self.set_safe_mode(False)
        with self.db.session() as s:
            s.add(SystemSetting(key="hold_blocks", value="true"))
        self.tick(seconds=2)
        self.tick(tester_pps=5000, seconds=5)
        self.tick(seconds=200)  # far beyond the policy duration and the switch backstop
        m = self.mitigations()
        self.assertEqual([(x.status, x.duration_seconds, x.expires_at) for x in m], [("installed", None, None)])
        self.assertEqual(next(iter(self.ctl.installed.values()))["hard_timeout"], 0)
        self.assertIn("until an administrator unblocks it", self.incidents()[0].explanation)

        self.ctl.installed.clear()  # the switch restarted and lost its rules
        self._age_rules()
        self.engine.cycle = 10
        self.tick(seconds=1)
        self.assertEqual([r["source_ip"] for r in self.ctl.installed.values()], [TESTER])
        self.assertEqual(self.mitigations()[0].status, "installed")

        from security import mitigation_service
        self.assertEqual(mitigation_service.release(self.db, self.ctl, m[0].id, "manual_release"), (True, None))
        self.engine.cycle = 10  # reconciliation must not bring it back
        self.tick(seconds=8)
        self.assertEqual(self.ctl.installed, {})
        self.assertEqual(self.incidents()[0].status, "recovered")

    def test_attacker_who_pauses_is_blocked(self):
        self.add_policy()
        self.set_safe_mode(False)
        self.tick(seconds=2)
        for _ in range(8):
            self.tick(tester_pps=5000, seconds=2)
            self.tick(seconds=2)
            if self.mitigations():
                break
        self.assertEqual([m.source_ip for m in self.mitigations()], [TESTER])
        self.assertEqual(self.incidents()[-1].detection_method, "repeated_bursts")

    def test_reoffending_source_gets_escalated_duration(self):
        self.add_policy()
        self.set_safe_mode(False)
        self.tick(seconds=2)
        self.tick(tester_pps=5000, seconds=5)
        self.tick(tester_pps=5000, seconds=12)  # blocked for 10 s, then expires; flood still on
        self.tick(tester_pps=5000, seconds=6)  # re-detected → second block, doubled
        m = self.mitigations()
        self.assertGreaterEqual(len(m), 2)
        self.assertEqual(m[0].duration_seconds, 10)
        self.assertEqual(m[1].duration_seconds, 20)

    def test_protected_source_never_blocked(self):
        self.add_policy()
        self.set_safe_mode(False)
        self.tick(seconds=2)
        for _ in range(6):
            self.clock.t += 1
            self.ctl.send(ADMIN, SERVER, 5000, in_port=1)
            self.engine.step()
        self.assertEqual(self.ctl.installed, {})
        inc = self.incidents()[0]
        self.assertEqual((inc.source_ip, inc.status, inc.guard), (ADMIN, "suppressed", "protected_source"))

    def test_controller_down_suppresses_and_failure_is_recorded(self):
        self.add_policy()
        self.set_safe_mode(False)
        self.tick(seconds=2)
        self.ctl.fail_installs = True
        self.tick(tester_pps=5000, seconds=5)
        m = self.mitigations()
        self.assertEqual(m[0].status, "failed")
        self.assertIn("502", m[0].error)
        self.assertEqual(self.incidents()[0].decision, "failed")
        with self.db.session() as s:
            actions = [a.action for a in s.scalars(select(AuditLog))]
        self.assertIn("mitigation_failed", actions)

    def test_short_spike_is_only_a_warning(self):
        self.add_policy()
        self.set_safe_mode(False)
        self.tick(seconds=2)
        self.tick(tester_pps=5000, seconds=2)  # below the 3 s duration
        self.tick(seconds=3)
        self.assertEqual(self.ctl.installed, {})
        self.assertEqual(self.incidents()[0].threat_level, "warning")

    def test_reconcile_marks_rule_removed_by_switch_and_removes_orphans(self):
        self.add_policy(block_duration_seconds=300)
        self.set_safe_mode(False)
        self.tick(seconds=2)
        self.tick(tester_pps=5000, seconds=5)
        self.assertEqual(self.mitigations()[0].status, "installed")
        # someone deletes the rule on the switch, and an unknown managed rule appears
        self.ctl.installed.clear()
        self.ctl.installed[999] = {"rule_id": 999, "cookie": f"{(0x53E7 << 48) | 999:016x}", "kind": "block",
                               "source_ip": CLIENT3, "dpid": DPID2}
        import database.models as M
        with self.db.session() as s:  # make the install older than the reconcile grace period
            from datetime import timedelta
            for r in s.scalars(select(M.FlowRule)):
                r.installed_at = r.installed_at - timedelta(seconds=60)
        self.engine.cycle = 10  # next step runs reconciliation
        self.tick(seconds=1)
        m = self.mitigations()[0]
        self.assertEqual(m.status, "released")
        self.assertEqual(m.release_reason, "missing_on_switch")
        self.assertNotIn(999, self.ctl.installed)

    def test_http_policy_uses_server_metrics_only(self):
        self.add_policy(name="HTTP flood", metric="http_requests_per_second", threshold=50,
                        duration_seconds=2)
        self.set_safe_mode(False)
        count = 0
        for i in range(8):
            self.clock.t += 1
            count += 200 if i >= 2 else 1
            self.metrics = {"timestamp": self.clock.t, "started_at": 1.0, "counters": {TESTER: count, CLIENT3: i}}
            self.ctl.send(TESTER, SERVER, 5)  # few packets: switch metrics alone would not trigger
            self.engine.step()
        m = self.mitigations()
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0].source_ip, TESTER)
        self.assertEqual(self.incidents()[0].metric, "http_requests_per_second")

    def _web(self, seconds, rates, logins=None):
        """Advance second by second with these request (and failed login) rates per source."""
        self.web = getattr(self, "web", {ip: 0 for ip in rates})
        self.fails = getattr(self, "fails", {ip: 0 for ip in (logins or {})})
        for _ in range(seconds):
            self.clock.t += 1
            for ip, n in rates.items():
                self.web[ip] = self.web.get(ip, 0) + n
            for ip, n in (logins or {}).items():
                self.fails[ip] = self.fails.get(ip, 0) + n
            self.metrics = {"timestamp": self.clock.t, "started_at": 1.0, "counters": dict(self.web),
                            "failed_logins": dict(self.fails)}
            self.engine.step()

    def test_attack_shared_by_several_machines_is_blocked(self):
        c2, c4 = "10.0.0.2", "10.0.0.4"
        self.add_policy(metric="http_requests_per_second", threshold=50)
        self.set_safe_mode(False)
        self._web(5, {TESTER: 2, CLIENT3: 2, c4: 2, c2: 2, ADMIN: 2})
        self._web(6, {TESTER: 35, CLIENT3: 35, c4: 35, c2: 2, ADMIN: 35})
        self.assertEqual({m.source_ip for m in self.mitigations()}, {TESTER, CLIENT3, c4})  # not c2, never the admin
        inc = next(i for i in self.incidents() if i.source_ip == c4)
        self.assertEqual((inc.detection_method, inc.status), ("group_total", "mitigated"))
        self.assertIn("machines together", inc.explanation)

    def test_group_detection_leaves_ordinary_load_alone(self):
        c2 = "10.0.0.2"
        self.add_policy(metric="http_requests_per_second", threshold=50)
        self.set_safe_mode(False)
        self._web(5, {TESTER: 2, CLIENT3: 2, c2: 2})
        self._web(6, {TESTER: 35, CLIENT3: 35, c2: 2})  # 70 in total: under the group limit of 75
        self._web(6, {TESTER: 45, CLIENT3: 2, c2: 2})  # one busy machine is not a group
        self._web(2, {TESTER: 40, CLIENT3: 40, c2: 2})  # two seconds: a short burst
        self._web(5, {TESTER: 2, CLIENT3: 2, c2: 2})
        self.assertEqual(self.mitigations(), [])
        self._web(6, {TESTER: 300, CLIENT3: 30, c2: 2})  # a busy visitor beside one flooder stays free
        self.assertEqual([m.source_ip for m in self.mitigations()], [TESTER])

    def test_password_guessing_is_blocked_far_below_the_request_limit(self):
        self.add_policy(name="web", metric="http_requests_per_second", threshold=50)
        self.add_policy(name="login", metric="failed_logins_per_second", threshold=2)
        self.set_safe_mode(False)
        self._web(4, {TESTER: 1, CLIENT3: 2}, {TESTER: 0, CLIENT3: 0})
        self._web(6, {TESTER: 6, CLIENT3: 2}, {TESTER: 6, CLIENT3: 1})
        self.assertEqual([m.source_ip for m in self.mitigations()], [TESTER])
        self.assertEqual({i.metric for i in self.incidents()}, {"failed_logins_per_second"})

    def test_heartbeat_written(self):
        self.tick(seconds=1)
        with self.db.session() as s:
            doc = json.loads(s.get(SystemSetting, "engine_status").value)
        self.assertTrue(doc["controller_connected"])
        self.assertEqual(doc["cycle"], 1)


if __name__ == "__main__":
    unittest.main()
