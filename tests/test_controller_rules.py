import unittest

from controller import rules as R


def body(**kw):
    base = {"rule_id": 7, "source_ip": "10.0.0.66", "dpid": "0000000000000001", "hard_timeout": 60}
    base.update(kw)
    return {k: v for k, v in base.items() if v is not None}


DPIDS = {1, 2}


class CookieTests(unittest.TestCase):
    def test_roundtrip(self):
        c = R.managed_cookie(101)
        self.assertTrue(R.is_managed_cookie(c))
        self.assertEqual(R.rule_id_from_cookie(c), 101)
        self.assertEqual(R.cookie_hex(c), "53e7000000000065")

    def test_forwarding_cookie_not_managed(self):
        self.assertFalse(R.is_managed_cookie(R.FORWARDING_COOKIE))
        self.assertIsNone(R.rule_id_from_cookie(R.FORWARDING_COOKIE))
        self.assertFalse(R.is_managed_cookie(0))

    def test_rule_id_bounds(self):
        for bad in (0, -1, R.MAX_RULE_ID + 1, True, "5", 1.0):
            with self.assertRaises(ValueError):
                R.managed_cookie(bad)
        R.managed_cookie(R.MAX_RULE_ID)

    def test_parse_dpid(self):
        self.assertEqual(R.parse_dpid("0000000000000001"), 1)
        self.assertEqual(R.parse_dpid("0x2"), 2)
        self.assertEqual(R.parse_dpid(2), 2)
        for bad in (True, 0, "zz", "", None, 1 << 64, "1" * 19):
            self.assertIsNone(R.parse_dpid(bad))


class ValidationTests(unittest.TestCase):
    def test_valid_block(self):
        req = R.validate_rule_request("block", body(), DPIDS)
        self.assertEqual((req.rule_id, req.source_ip, req.dpid, req.hard_timeout), (7, "10.0.0.66", 1, 60))

    def test_valid_ratelimit(self):
        req = R.validate_rule_request("ratelimit", body(kbps=500), DPIDS)
        self.assertEqual(req.kbps, 500)

    def assertRejected(self, kind, b, fragment):
        with self.assertRaises(R.RuleRequestError) as ctx:
            R.validate_rule_request(kind, b, DPIDS)
        self.assertTrue(any(fragment in e for e in ctx.exception.errors), ctx.exception.errors)

    def test_protected_hosts_refused(self):
        self.assertRejected("block", body(source_ip="10.0.0.1"), "protected")
        self.assertRejected("block", body(source_ip="10.0.0.10", dpid="2"), "protected")

    def test_outside_lab_and_unknown(self):
        self.assertRejected("block", body(source_ip="8.8.8.8"), "lab subnet")
        self.assertRejected("block", body(source_ip="10.0.0.200"), "not a known lab host")
        self.assertRejected("block", body(source_ip="::1"), "lab subnet")
        self.assertRejected("block", body(source_ip="not-an-ip"), "valid IP")

    def test_ingress_switch_enforced(self):
        self.assertRejected("block", body(dpid="2"), "ingress")
        self.assertRejected("block", body(dpid="9"), "configured lab switch")

    def test_unknown_fields_and_kinds(self):
        self.assertRejected("block", body(actions="output:1"), "unknown field")
        self.assertRejected("block", body(kbps=100), "unknown field")
        with self.assertRaises(R.RuleRequestError):
            R.validate_rule_request("flow", body(), DPIDS)
        with self.assertRaises(R.RuleRequestError):
            R.validate_rule_request("block", ["not", "a", "dict"], DPIDS)

    def test_ranges_and_types(self):
        self.assertRejected("block", body(hard_timeout=5), "hard_timeout")
        self.assertRejected("block", body(hard_timeout=False), "hard_timeout")
        self.assertEqual(R.validate_rule_request("block", body(hard_timeout=0), {1, 2}).hard_timeout, 0)  # held block
        self.assertRejected("ratelimit", body(hard_timeout=0, kbps=500), "hard_timeout")
        self.assertRejected("block", body(hard_timeout=True), "hard_timeout")
        self.assertRejected("block", body(hard_timeout=60.0), "hard_timeout")
        self.assertRejected("block", body(rule_id=0), "rule_id")
        self.assertRejected("block", body(rule_id="7"), "rule_id")
        self.assertRejected("ratelimit", body(), "kbps")
        self.assertRejected("ratelimit", body(kbps=1), "kbps")


if __name__ == "__main__":
    unittest.main()
