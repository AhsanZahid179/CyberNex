import unittest

from security.decision_engine import DecisionAction, DecisionEngine, EngineContext, Guard
from security.detection_engine import Assessment, ThreatState
from security.recovery import ActiveMitigation, MitigationKind, MitigationRegistry, Origin, RegistryError

POLICY = {
    "name": "University Web Protection", "target": "web_server", "metric": "http_requests_per_second",
    "threshold": 500, "duration_seconds": 5, "response": "temporary_block",
    "block_duration_seconds": 60, "rate_limit_kbps": None, "warning_ratio": 0.8, "enabled": True,
}
LIVE = EngineContext(now=1000.0, safe_mode=False, controller_connected=True)


def assessment(state=ThreatState.CRITICAL, source="10.0.0.66"):
    return Assessment(state, 7, source, 900.0, 500, 5.0, 5, True, f"Source {source} exceeded the threshold.")


def mitigation(mid=1, source="10.0.0.66", installed=1000.0, expires=1060.0, origin=Origin.AUTOMATIC):
    return ActiveMitigation(mid, source, MitigationKind.TEMPORARY_BLOCK, "s1", installed, expires, origin, 7)


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.registry = MitigationRegistry()
        self.engine = DecisionEngine(self.registry)

    def test_critical_enforces_on_ingress_switch_with_explanation(self):
        d = self.engine.decide(assessment(), POLICY, LIVE)
        self.assertEqual(d.action, DecisionAction.ENFORCE)
        self.assertEqual((d.switch, d.dpid, d.duration_seconds, d.response), ("s1", 1, 60, "temporary_block"))
        self.assertIn("University Web Protection", d.explanation)
        self.assertIn("60 seconds", d.explanation)

    def test_normal_and_monitor_only(self):
        self.assertEqual(self.engine.decide(assessment(ThreatState.NORMAL), POLICY, LIVE).action,
                         DecisionAction.NONE)
        d = self.engine.decide(assessment(), dict(POLICY, response="monitor_only",
                                                  block_duration_seconds=None), LIVE)
        self.assertEqual(d.action, DecisionAction.RECORD)

    def test_warning_alert_cooldown(self):
        self.assertEqual(self.engine.decide(assessment(ThreatState.WARNING), POLICY, LIVE).action,
                         DecisionAction.ALERT)
        again = self.engine.decide(assessment(ThreatState.WARNING), POLICY,
                                   EngineContext(1010.0, False, True))
        self.assertEqual(again.guard, Guard.ALERT_COOLDOWN)
        later = self.engine.decide(assessment(ThreatState.WARNING), POLICY,
                                   EngineContext(1031.0, False, True))
        self.assertEqual(later.action, DecisionAction.ALERT)

    def test_guards(self):
        cases = [
            ("not-an-ip", LIVE, Guard.INVALID_SOURCE),
            ("8.8.8.8", LIVE, Guard.OUTSIDE_LAB),
            ("10.0.0.10", LIVE, Guard.SOURCE_IS_TARGET),
            ("10.0.0.1", LIVE, Guard.PROTECTED_SOURCE),
            ("10.0.0.200", LIVE, Guard.UNKNOWN_LOCATION),
            ("10.0.0.66", EngineContext(1000.0, True, True), Guard.SAFE_MODE),
            ("10.0.0.66", EngineContext(1000.0, False, False), Guard.CONTROLLER_DOWN),
        ]
        for source, ctx, guard in cases:
            with self.subTest(source=source, guard=guard):
                d = self.engine.decide(assessment(source=source), POLICY, ctx)
                self.assertEqual(d.action, DecisionAction.SUPPRESSED)
                self.assertEqual(d.guard, guard)
                self.assertIn("NOT applied", d.explanation)

    def test_duplicate_suppressed(self):
        self.registry.add(mitigation())
        self.assertEqual(self.engine.decide(assessment(), POLICY, LIVE).action, DecisionAction.DUPLICATE)

    def test_anti_flapping_escalation(self):
        for i, t in enumerate((500.0, 700.0)):
            self.registry.add(mitigation(mid=i, installed=t - 60, expires=t))
            self.registry.release(i, t, "expired")
        d = self.engine.decide(assessment(), POLICY, LIVE)
        self.assertEqual((d.duration_seconds, d.escalation_level), (240, 2))
        self.assertTrue(d.notes)
        # A manual release does not count as an expiry; old expiries fall out of the window.
        later = EngineContext(now=1400.0, safe_mode=False, controller_connected=True)
        self.assertEqual(self.engine.decide(assessment(), POLICY, later).duration_seconds, 60)

    def test_rate_limit_decision(self):
        policy = dict(POLICY, response="rate_limit", rate_limit_kbps=512)
        d = self.engine.decide(assessment(), policy, LIVE)
        self.assertEqual((d.action, d.response, d.rate_limit_kbps), (DecisionAction.ENFORCE, "rate_limit", 512))
        self.assertIn("512 kbps", d.explanation)


class RecoveryRegistryTests(unittest.TestCase):
    def test_only_automatic_temporary_rules_expire(self):
        r = MitigationRegistry()
        r.add(mitigation(1, "10.0.0.66", 0, 60))
        r.add(mitigation(2, "10.0.0.2", 0, 30, origin=Origin.MANUAL))
        r.add(mitigation(3, "10.0.0.3", 0, None, origin=Origin.MANUAL))
        self.assertEqual(r.due_for_expiry(59), [])
        self.assertEqual([m.mitigation_id for m in r.due_for_expiry(61)], [1])

    def test_validation(self):
        r = MitigationRegistry()
        r.add(mitigation(1))
        with self.assertRaises(RegistryError):
            r.add(mitigation(1, source="10.0.0.2"))  # duplicate id
        with self.assertRaises(RegistryError):
            r.add(mitigation(2))  # same source already mitigated
        with self.assertRaises(RegistryError):
            r.add(mitigation(3, source="10.0.0.3", expires=None))  # automatic must expire
        with self.assertRaises(RegistryError):
            r.add(mitigation(4, source="10.0.0.4", installed=100, expires=50))
        with self.assertRaises(RegistryError):
            r.release(99, 0, "expired")

    def test_release_history(self):
        r = MitigationRegistry()
        r.add(mitigation(1))
        released = r.release(1, 1060.0, "expired")
        self.assertEqual(released.mitigation_id, 1)
        self.assertIsNone(r.for_source("10.0.0.66"))
        self.assertEqual(r.releases_since("10.0.0.66", 1000.0), 1)
        self.assertEqual(r.releases_since("10.0.0.66", 1000.0, reason="manual_release"), 0)
        self.assertEqual(r.last_release("10.0.0.66").reason, "expired")


if __name__ == "__main__":
    unittest.main()
