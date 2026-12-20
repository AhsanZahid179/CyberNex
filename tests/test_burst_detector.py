import unittest

from security.burst_detector import METHOD, BurstDetector
from security.detection_engine import Observation, PolicyThreshold, ThreatState

POLICY = PolicyThreshold(policy_id=1, threshold=50, duration_seconds=3)


def feed(values, complete=True):
    d, out = BurstDetector(), []
    for i, v in enumerate(values):
        out.append(d.observe(POLICY, "10.0.0.66", Observation(100.0 + i, v, 1.0, complete)))
    return d, out


class BurstTests(unittest.TestCase):
    def test_pausing_every_two_seconds_is_caught(self):
        _, out = feed([110, 110, 0, 0] * 3)
        self.assertEqual([i for i, a in enumerate(out) if a], [9])  # the sixth second over the limit
        self.assertEqual((out[9].state, out[9].method, out[9].sustained_seconds), (ThreatState.CRITICAL, METHOD, 6.0))

    def test_one_or_two_short_bursts_are_allowed(self):
        self.assertFalse(any(feed([110, 110, 0, 0, 110, 110] + [2] * 20)[1]))

    def test_rare_bursts_and_normal_visitors_are_allowed(self):
        self.assertFalse(any(feed([110, 2, 2, 2, 2] * 12)[1]))
        self.assertFalse(any(feed([2] * 60)[1]))

    def test_incomplete_measurements_are_not_evidence(self):
        self.assertFalse(any(feed([110, 110, 0, 0] * 5, complete=False)[1]))

    def test_forget_starts_again(self):
        d, _ = feed([110] * 5)
        d.forget(source="10.0.0.66")
        self.assertIsNone(d.observe(POLICY, "10.0.0.66", Observation(105.0, 110, 1.0)))


if __name__ == "__main__":
    unittest.main()
