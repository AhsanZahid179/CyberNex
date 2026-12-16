import unittest

from security.detection_engine import Observation, PolicyThreshold, ThreatState, ThresholdDetector
from security.rate_calculator import CounterRateTracker, SampleStatus


class RateCalculatorTests(unittest.TestCase):
    def test_normal_rate(self):
        t = CounterRateTracker()
        self.assertEqual(t.update("f", 100, 10_000, 10.0).status, SampleStatus.FIRST)
        r = t.update("f", 600, 60_000, 11.0)
        self.assertEqual(r.status, SampleStatus.OK)
        self.assertAlmostEqual(r.pps, 500)
        self.assertAlmostEqual(r.bps, 400_000)

    def test_reset_duplicate_and_gap(self):
        t = CounterRateTracker(max_interval=5)
        t.update("f", 1000, 1000, 1.0)
        self.assertEqual(t.update("f", 1200, 1200, 1.0).status, SampleStatus.DUPLICATE)
        self.assertEqual(t.update("f", 5, 5, 2.0).status, SampleStatus.RESET)
        r = t.update("f", 105, 105, 3.0)  # baseline restarted at the reset reading
        self.assertEqual(r.status, SampleStatus.OK)
        self.assertAlmostEqual(r.pps, 100)
        gap = t.update("f", 205, 205, 13.0)
        self.assertEqual(gap.status, SampleStatus.GAP)
        self.assertFalse(gap.complete)

    def test_rejects_bad_counters_and_forgets_idle(self):
        t = CounterRateTracker()
        with self.assertRaises(ValueError):
            t.update("f", -1, 0, 1.0)
        with self.assertRaises(ValueError):
            t.update("f", True, 0, 1.0)
        t.update("a", 1, 1, 1.0)
        t.update("b", 1, 1, 50.0)
        self.assertEqual(t.forget_idle(now=60.0, idle_seconds=30), ["a"])
        self.assertEqual(len(t), 1)


POLICY = PolicyThreshold(policy_id=1, threshold=500, duration_seconds=5, warning_ratio=0.8)


def feed(detector, values, start=100.0, complete=None, source="10.0.0.66"):
    result = None
    for i, v in enumerate(values):
        ok = True if complete is None else complete[i]
        result = detector.observe(POLICY, source, Observation(start + i, v, 1.0, ok))
    return result


class DetectionTests(unittest.TestCase):
    def test_normal_and_approaching(self):
        d = ThresholdDetector()
        self.assertEqual(feed(d, [100, 120]).state, ThreatState.NORMAL)
        self.assertEqual(feed(d, [450], start=102.0).state, ThreatState.WARNING)

    def test_critical_only_after_sustained_duration(self):
        d = ThresholdDetector()
        self.assertEqual(feed(d, [900] * 4).state, ThreatState.WARNING)
        result = feed(d, [900], start=104.0)
        self.assertEqual(result.state, ThreatState.CRITICAL)
        self.assertAlmostEqual(result.sustained_seconds, 5.0)
        self.assertIn("10.0.0.66", result.reason)

    def test_short_burst_is_not_critical(self):
        d = ThresholdDetector()
        result = feed(d, [900, 900, 900, 100, 900, 900, 900])
        self.assertEqual(result.state, ThreatState.WARNING)
        self.assertAlmostEqual(result.sustained_seconds, 3.0)

    def test_incomplete_data_never_critical(self):
        d = ThresholdDetector()
        result = feed(d, [900] * 8, complete=[True] * 7 + [False])
        self.assertEqual(result.state, ThreatState.WARNING)
        self.assertFalse(result.complete)
        self.assertIn("incomplete", result.reason)

    def test_time_gap_breaks_evidence(self):
        d = ThresholdDetector()
        feed(d, [900] * 3, start=100.0)
        result = feed(d, [900] * 3, start=110.0)  # 7 s with no samples in between
        self.assertEqual(result.state, ThreatState.WARNING)
        self.assertAlmostEqual(result.sustained_seconds, 3.0)

    def test_sources_are_independent_and_forgettable(self):
        d = ThresholdDetector()
        feed(d, [900] * 5, source="10.0.0.66")
        self.assertEqual(feed(d, [100], start=104.0, source="10.0.0.2").state, ThreatState.NORMAL)
        d.forget(source="10.0.0.66")
        self.assertEqual(feed(d, [900], start=105.0).state, ThreatState.WARNING)

    def test_out_of_order_observation_ignored(self):
        d = ThresholdDetector()
        feed(d, [900] * 5)
        result = d.observe(POLICY, "10.0.0.66", Observation(101.0, 0.0, 1.0))
        self.assertEqual(result.state, ThreatState.CRITICAL)


if __name__ == "__main__":
    unittest.main()
