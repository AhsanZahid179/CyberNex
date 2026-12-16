import unittest

from intent.intent_parser import compile_intent, parse_intent


class IntentParserTests(unittest.TestCase):
    def test_brief_example(self):
        text = ("Protect the university web server. If a source sends more than 500 HTTP requests "
                "per second for five consecutive seconds, automatically restrict it.")
        compiled = compile_intent(text)
        self.assertTrue(compiled.ok, (compiled.parse.errors, compiled.validation and compiled.validation.errors))
        policy = compiled.validation.policy
        self.assertEqual(policy["target"], "web_server")
        self.assertEqual(policy["metric"], "http_requests_per_second")
        self.assertEqual(policy["threshold"], 500)
        self.assertEqual(policy["duration_seconds"], 5)
        self.assertEqual(policy["response"], "temporary_block")
        self.assertEqual(policy["block_duration_seconds"], 60)
        joined = " ".join(compiled.parse.assumptions)
        self.assertIn("restrict", joined)
        self.assertIn("restriction time", joined)

    def test_explicit_block_duration_and_flexible_order(self):
        text = "Block any source for 2 minutes if it sends over 1,000 requests/s for 10 seconds to the web server"
        p = parse_intent(text)
        self.assertTrue(p.ok, p.errors)
        self.assertEqual(p.candidate["threshold"], 1000)
        self.assertEqual(p.candidate["duration_seconds"], 10)
        self.assertEqual(p.candidate["block_duration_seconds"], 120)

    def test_rate_limit_bandwidth(self):
        text = "Rate-limit any source sending more than 5 Mbps to client_3 for 3 seconds, limit it to 512 kbps for 30 seconds"
        compiled = compile_intent(text)
        self.assertTrue(compiled.ok, compiled.parse.errors)
        policy = compiled.validation.policy
        self.assertEqual(policy["metric"], "bits_per_second")
        self.assertEqual(policy["threshold"], 5_000_000)
        self.assertEqual(policy["rate_limit_kbps"], 512)
        self.assertEqual(policy["block_duration_seconds"], 30)

    def test_monitor_without_blocking(self):
        text = "Monitor the test host if it sends more than 2000 packets per second, without blocking it"
        p = parse_intent(text)
        self.assertTrue(p.ok, p.errors)
        self.assertEqual(p.candidate["response"], "monitor_only")
        self.assertNotIn("block_duration_seconds", p.candidate)
        self.assertTrue(compile_intent(text).ok)

    def test_ip_target_at_sentence_end(self):
        p = parse_intent("Warn me when traffic exceeds 900 packets per second towards 10.0.0.10.")
        self.assertTrue(p.ok, p.errors)
        self.assertEqual(p.candidate["target"], "web_server")
        self.assertEqual(p.candidate["response"], "warning")

    def test_rejections(self):
        cases = {
            "": "empty",
            "Permanently block anyone sending more than 10 requests per second to the web server": "permanent",
            "Prioritize the admin workstation traffic": "QoS",
            "Block sources sending more than 500 requests to the web server": "per second",
            "Block the web server and client_3 above 500 packets per second": "more than one host",
            "Block anything sending more than 500 packets per second": "no protected target",
            "Protect the web server": "no threshold",
            "Throttle more than 5 mbps to the web server": "needs a rate",
            "x" * 501: "at most",
        }
        for text, expected in cases.items():
            with self.subTest(text=text[:40]):
                p = parse_intent(text)
                self.assertFalse(p.ok)
                self.assertIn(expected, " ".join(p.errors))

    def test_validator_still_applies(self):
        # Parses, but HTTP metrics on a non-server target are rejected by the validator.
        compiled = compile_intent("Block sources sending more than 50 HTTP requests per second to client_2")
        self.assertTrue(compiled.parse.ok)
        self.assertFalse(compiled.ok)


if __name__ == "__main__":
    unittest.main()
