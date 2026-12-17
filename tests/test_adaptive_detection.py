"""Adaptive-baseline detection (research extension) — bounded, explainable, not poisoned by attacks."""
import random
import unittest

from security.detection_engine import (AdaptiveDetector, Observation, PolicyThreshold, ThreatState,
                                       ThresholdDetector)

POLICY = PolicyThreshold(policy_id=1, threshold=2000.0, duration_seconds=3.0, warning_ratio=0.8)


def feed(det, values, source="10.0.0.4", t0=0.0, complete=True):
    out, t = [], t0
    for v in values:
        t += 1.0
        out.append(det.observe(POLICY, source, Observation(timestamp=t, value=float(v), interval=1.0, complete=complete)))
    return out, t


class AdaptiveDetectorTests(unittest.TestCase):
    def setUp(self):
        random.seed(7)
        self.normal = [100 + random.uniform(-10, 10) for _ in range(40)]

    def test_warmup_uses_policy_threshold(self):
        det = AdaptiveDetector(warmup=20)
        res, _ = feed(det, self.normal[:10])
        self.assertTrue(all(a.method == "fixed_threshold" for a in res))
        self.assertIn("warming up", res[-1].reason)
        self.assertEqual(det.effective_threshold(POLICY, "10.0.0.4"), 2000.0)

    def test_sub_threshold_flood_caught_by_adaptive_not_by_fixed(self):
        flood = [1500] * 5  # well below the 2000 pkt/s policy threshold
        fixed, adaptive = ThresholdDetector(), AdaptiveDetector()
        f_res, _ = feed(fixed, self.normal + flood)
        a_res, _ = feed(adaptive, self.normal + flood)
        self.assertNotIn(ThreatState.CRITICAL, [a.state for a in f_res])  # fixed: false negative
        crit = [a for a in a_res if a.state is ThreatState.CRITICAL]
        self.assertTrue(crit, "adaptive should flag a sustained 15x jump over the baseline")
        first = crit[0]
        self.assertEqual(first.method, "adaptive_baseline")
        self.assertEqual(first.threshold, 1000.0)  # floor = 50% of the policy threshold
        self.assertIn("Adaptive baseline", first.reason)
        self.assertIn("policy 2000", first.reason)
        # CRITICAL still needs the full sustain time (3 s), not a single spike
        self.assertGreaterEqual(first.sustained_seconds, 3.0)

    def test_short_spike_is_not_critical(self):
        det = AdaptiveDetector()
        res, _ = feed(det, self.normal + [1500, 1500, 100, 100])
        self.assertNotIn(ThreatState.CRITICAL, [a.state for a in res])

    def test_attack_traffic_is_not_learned(self):
        det = AdaptiveDetector()
        feed(det, self.normal + [1500] * 30)
        b = det.baseline(1, "10.0.0.4")
        self.assertLess(b.mean, 130)
        self.assertEqual(det.effective_threshold(POLICY, "10.0.0.4"), 1000.0)

    def test_never_above_policy_threshold(self):
        det = AdaptiveDetector(warmup=5)
        feed(det, [100, 1500, 50, 1500, 80, 1400, 60, 1500])  # wild but below 80% of the policy
        self.assertLessEqual(det.effective_threshold(POLICY, "10.0.0.4"), POLICY.threshold)
        res, _ = feed(det, [2100] * 4, t0=100)
        self.assertEqual(res[-1].state, ThreatState.CRITICAL)  # policy threshold still enforced

    def test_noisy_normal_traffic_does_not_alarm(self):
        det = AdaptiveDetector()
        noisy = [300 + random.uniform(-150, 150) for _ in range(200)]
        res, _ = feed(det, noisy)
        self.assertNotIn(ThreatState.CRITICAL, [a.state for a in res])

    def test_incomplete_measurements_never_learned_or_critical(self):
        det = AdaptiveDetector()
        feed(det, self.normal)
        n = det.baseline(1, "10.0.0.4").n
        res, _ = feed(det, [1500] * 6, t0=100, complete=False)
        self.assertNotIn(ThreatState.CRITICAL, [a.state for a in res])
        self.assertEqual(det.baseline(1, "10.0.0.4").n, n)

    def test_forget_source_keeps_baseline_policy_change_drops_it(self):
        det = AdaptiveDetector()
        feed(det, self.normal)
        det.forget(source="10.0.0.4")  # e.g. after a mitigation
        self.assertIsNotNone(det.baseline(1, "10.0.0.4"))
        det.forget(policy_id=1)  # policy edited: learned profile no longer valid
        self.assertIsNone(det.baseline(1, "10.0.0.4"))

    def test_baselines_are_per_source(self):
        det = AdaptiveDetector()
        feed(det, self.normal, source="10.0.0.3")
        self.assertEqual(det.effective_threshold(POLICY, "10.0.0.4"), 2000.0)

    def test_invalid_parameters_rejected(self):
        for kw in ({"alpha": 0}, {"k": 0}, {"warmup": 1}, {"floor_ratio": 1.5}):
            with self.assertRaises(ValueError):
                AdaptiveDetector(**kw)


class EngineDetectionModeTests(unittest.TestCase):
    def test_engine_switches_detector_from_setting_and_reports_it(self):
        import json
        import os
        import shutil
        import tempfile
        from backend.services import settings_service
        from database.database import Database, sqlite_url
        from database.models import SystemSetting
        from security.engine import SecurityEngine
        from tests.test_engine import FakeClock, FakeController

        tmp = tempfile.mkdtemp()
        try:
            db = Database(sqlite_url(os.path.join(tmp, "e.db")))
            db.init_schema()
            clock = FakeClock()
            engine = SecurityEngine(db, FakeController(clock), lambda: None, clock=clock, mono=clock)
            engine.step()
            self.assertIsInstance(engine.detector, ThresholdDetector)
            self.assertNotIsInstance(engine.detector, AdaptiveDetector)
            with db.session() as s:
                settings_service.set_setting(s, "detection_mode", "adaptive_baseline")
            clock.t += 1
            engine.step()
            self.assertIsInstance(engine.detector, AdaptiveDetector)
            with db.session() as s:
                self.assertEqual(json.loads(s.get(SystemSetting, "engine_status").value)["detection_mode"], "adaptive_baseline")
            db.engine.dispose()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
