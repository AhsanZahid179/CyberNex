import unittest

from intent.policy_validator import find_conflicts, validate_policy


def base_policy(**overrides):
    policy = {
        "name": "University Web Protection",
        "target": "web_server",
        "metric": "http_requests_per_second",
        "threshold": 500,
        "duration_seconds": 5,
        "response": "temporary_block",
        "block_duration_seconds": 60,
        "enabled": True,
    }
    policy.update(overrides)
    return policy


def error_fields(result):
    return {e.field for e in result.errors}


class PolicyValidatorTests(unittest.TestCase):
    def test_example_policy_from_brief_is_valid(self):
        result = validate_policy(base_policy())
        self.assertTrue(result.valid, result.errors)
        self.assertEqual(result.policy["warning_ratio"], 0.8)
        self.assertIsNone(result.policy["rate_limit_kbps"])

    def test_rejects_non_mapping_and_unknown_fields(self):
        self.assertFalse(validate_policy(["x"]).valid)
        result = validate_policy(base_policy(command="rm -rf /"))
        self.assertIn("command", error_fields(result))

    def test_missing_required_fields(self):
        result = validate_policy({})
        self.assertTrue({"name", "target", "metric", "threshold", "duration_seconds", "response"}
                        <= error_fields(result))

    def test_type_strictness(self):
        self.assertIn("threshold", error_fields(validate_policy(base_policy(threshold=True))))
        self.assertIn("threshold", error_fields(validate_policy(base_policy(threshold="500"))))
        self.assertIn("threshold", error_fields(validate_policy(base_policy(threshold=float("nan")))))
        self.assertIn("threshold", error_fields(validate_policy(base_policy(threshold=-1))))
        self.assertIn("duration_seconds", error_fields(validate_policy(base_policy(duration_seconds=2.5))))
        self.assertIn("enabled", error_fields(validate_policy(base_policy(enabled="yes"))))

    def test_ranges(self):
        self.assertIn("duration_seconds", error_fields(validate_policy(base_policy(duration_seconds=0))))
        self.assertIn("duration_seconds", error_fields(validate_policy(base_policy(duration_seconds=301))))
        self.assertIn("block_duration_seconds",
                      error_fields(validate_policy(base_policy(block_duration_seconds=5))))
        self.assertIn("threshold", error_fields(validate_policy(base_policy(threshold=10 ** 9))))

    def test_target_must_exist_and_http_needs_server(self):
        self.assertIn("target", error_fields(validate_policy(base_policy(target="10.0.0.10; drop"))))
        self.assertIn("target", error_fields(validate_policy(base_policy(target="client_2"))))
        ok = validate_policy(base_policy(target="client_2", metric="packets_per_second"))
        self.assertTrue(ok.valid, ok.errors)

    def test_response_specific_fields(self):
        result = validate_policy(base_policy(response="rate_limit"))
        self.assertIn("rate_limit_kbps", error_fields(result))
        ok = validate_policy(base_policy(response="rate_limit", rate_limit_kbps=512))
        self.assertTrue(ok.valid, ok.errors)
        result = validate_policy(base_policy(response="monitor_only"))
        self.assertIn("block_duration_seconds", error_fields(result))
        ok = validate_policy(base_policy(response="warning", block_duration_seconds=None))
        self.assertTrue(ok.valid, ok.errors)

    def test_name_rejects_markup(self):
        self.assertIn("name", error_fields(validate_policy(base_policy(name="<script>alert(1)</script>"))))

    def test_conflicts(self):
        existing = [dict(base_policy(), id=1)]
        self.assertTrue(find_conflicts(base_policy(), existing))
        self.assertEqual(find_conflicts(base_policy(), existing, candidate_id=1), [])
        self.assertEqual(find_conflicts(base_policy(enabled=False), existing), [])
        self.assertEqual(find_conflicts(base_policy(metric="packets_per_second"), existing), [])


if __name__ == "__main__":
    unittest.main()
