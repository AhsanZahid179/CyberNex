"""Backend security and behaviour tests (Flask test client, real SQLite file, CSRF enabled)."""
import json
import os
import re
import shutil
import tempfile
import unittest

try:
    import flask  # noqa: F401
    HAVE_DEPS = True
except ImportError:  # running with a Python that lacks the backend dependencies
    HAVE_DEPS = False

STRONG_PASSWORD = "correct-horse-battery-staple"
POLICY = {
    "name": "University Web Protection", "target": "web_server", "metric": "http_requests_per_second",
    "threshold": 500, "duration_seconds": 5, "response": "temporary_block", "block_duration_seconds": 60,
    "enabled": True,
}


@unittest.skipUnless(HAVE_DEPS, "backend dependencies not installed")
class BackendTests(unittest.TestCase):
    def setUp(self):
        from backend.app import create_app
        from backend.authentication.auth import hash_password
        from database.database import sqlite_url
        from database.models import Administrator

        self.tmp = tempfile.mkdtemp()
        self.app = create_app({
            "SECRET_KEY": "k" * 48,
            "SENTRY_DB_URL": sqlite_url(os.path.join(self.tmp, "test.db")),
            "SENTRY_CONTROLLER_API": "http://127.0.0.1:9",  # nothing listens here
            "SENTRY_CONTROLLER_TOKEN": "test-token",
        })
        with self.app.extensions["sentry_db"].session() as s:
            s.add(Administrator(username="admin", password_hash=hash_password(STRONG_PASSWORD)))
        self.client = self.app.test_client()

    def tearDown(self):
        self.app.extensions["sentry_db"].engine.dispose()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # --- helpers ---
    def _token(self, path="/login"):
        html = self.client.get(path).get_data(as_text=True)
        m = re.search(r'name="csrf_token" value="([^"]+)"', html) or re.search(r'name="csrf-token" content="([^"]+)"', html)
        return m.group(1)

    def _login(self, password=STRONG_PASSWORD, username="admin"):
        return self.client.post("/login", data={"username": username, "password": password,
                                                "csrf_token": self._token()})

    def _api(self, method, url, body=None):
        token = self._token("/dashboard")
        return self.client.open(url, method=method, json=body, headers={"X-CSRFToken": token})

    def _audit_actions(self):
        from database.models import AuditLog
        with self.app.extensions["sentry_db"].session() as s:
            return [a.action for a in s.query(AuditLog).all()]

    # --- configuration ---
    def test_config_refuses_weak_secret_and_remote_controller(self):
        from backend.config import ConfigError, load_config
        with self.assertRaises(ConfigError):
            load_config({"SECRET_KEY": "short"})
        with self.assertRaises(ConfigError):
            load_config({"SECRET_KEY": "k" * 48, "SENTRY_CONTROLLER_API": "http://192.168.1.5:8081"})
        self.assertEqual(load_config({"SECRET_KEY": "k" * 48, "SENTRY_CONTROLLER_API": "http://localhost:8081/"})
                         ["SENTRY_CONTROLLER_API"], "http://localhost:8081")

    # --- authentication ---
    def test_every_route_requires_login(self):
        for rule in self.app.url_map.iter_rules():
            if rule.endpoint in ("static", "auth.login") or "GET" not in rule.methods:
                continue
            url = re.sub(r"<int:\w+>", "1", rule.rule)
            resp = self.client.get(url)
            with self.subTest(url=url):
                if url.startswith("/api/"):
                    self.assertEqual(resp.status_code, 401)
                else:
                    self.assertIn(resp.status_code, (302, 308))
                    self.assertIn("/login", resp.headers["Location"])

    def test_password_hash_is_argon2id(self):
        from database.models import Administrator
        with self.app.extensions["sentry_db"].session() as s:
            self.assertTrue(s.query(Administrator).one().password_hash.startswith("$argon2id$"))

    def test_login_requires_csrf(self):
        resp = self.client.post("/login", data={"username": "admin", "password": STRONG_PASSWORD})
        self.assertEqual(resp.status_code, 400)

    def test_login_success_sets_safe_cookie_and_headers(self):
        resp = self._login()
        self.assertEqual(resp.status_code, 302)
        cookie = resp.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        page = self.client.get("/dashboard")
        self.assertEqual(page.status_code, 200)
        for header in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"):
            self.assertIn(header, page.headers)
        self.assertNotIn("unsafe-inline", page.headers["Content-Security-Policy"])
        self.assertIn("login_success", self._audit_actions())

    def test_wrong_password_and_lockout(self):
        for _ in range(5):
            self.assertEqual(self._login("wrong-password-123").status_code, 401)
        # Locked now: even the correct password is refused.
        self.assertEqual(self._login().status_code, 429)
        actions = self._audit_actions()
        self.assertIn("account_locked", actions)
        self.assertIn("login_while_locked", actions)

    def test_unknown_user_gets_generic_message(self):
        resp = self._login(username="nobody")
        self.assertEqual(resp.status_code, 401)
        self.assertIn("Invalid username or password", resp.get_data(as_text=True))

    def test_logout_requires_post(self):
        self._login()
        self.assertEqual(self.client.get("/logout").status_code, 405)

    # --- API ---
    def test_api_requires_csrf_header(self):
        self._login()
        resp = self.client.post("/api/policies", json=POLICY)
        self.assertEqual(resp.status_code, 400)

    def test_policy_lifecycle_history_and_audit(self):
        self._login()
        resp = self._api("POST", "/api/policies", POLICY)
        self.assertEqual(resp.status_code, 201, resp.get_json())
        pid = resp.get_json()["id"]

        dup = self._api("POST", "/api/policies", dict(POLICY, name="Second"))
        self.assertEqual(dup.status_code, 400)
        self.assertIn("already watches", json.dumps(dup.get_json()))

        bad = self._api("POST", "/api/policies", dict(POLICY, name="<script>x</script>", metric="packets_per_second"))
        self.assertEqual(bad.status_code, 400)

        upd = self._api("PUT", f"/api/policies/{pid}", dict(POLICY, threshold=800))
        self.assertEqual(upd.get_json()["threshold"], 800)
        self.assertEqual(self._api("POST", f"/api/policies/{pid}/enabled", {"enabled": False}).status_code, 200)

        self.assertEqual(self._api("DELETE", f"/api/policies/{pid}", {}).status_code, 400)  # not confirmed
        self.assertEqual(self._api("DELETE", f"/api/policies/{pid}", {"confirm": True}).status_code, 200)
        self.assertEqual(self.client.get("/api/policies").get_json(), [])

        history = self.client.get(f"/api/policies/{pid}/history").get_json()
        self.assertEqual([h["change_type"] for h in history], ["deleted", "disabled", "updated", "created"])
        actions = self._audit_actions()
        for a in ("policy_created", "policy_updated", "policy_disabled", "policy_deleted"):
            self.assertIn(a, actions)

    def test_intent_preview_and_save(self):
        self._login()
        text = ("Protect the university web server. If a source sends more than 500 HTTP requests per "
                "second for five consecutive seconds, automatically restrict it.")
        preview = self._api("POST", "/api/intent/preview", {"text": text}).get_json()
        self.assertTrue(preview["ok"], preview)
        self.assertTrue(preview["assumptions"])
        saved = self._api("POST", "/api/policies", dict(preview["candidate"], intent_text=text))
        self.assertEqual(saved.status_code, 201, saved.get_json())
        self.assertEqual(saved.get_json()["origin"], "intent")

    def test_safe_mode_default_and_confirmation(self):
        self._login()
        self.assertTrue(self.client.get("/api/settings").get_json()["safe_mode"])
        self.assertEqual(self._api("PUT", "/api/settings", {"safe_mode": False}).status_code, 400)
        self.assertFalse(self._api("PUT", "/api/settings", {"safe_mode": False, "confirm": True}).get_json()["safe_mode"])
        self.assertEqual(self._api("PUT", "/api/settings", {"schema_version": 99}).status_code, 400)
        self.assertEqual(self._api("PUT", "/api/settings", {"poll_interval_seconds": 0}).status_code, 400)
        self.assertIn("settings_changed", self._audit_actions())

    def test_overview_reports_disconnected_controller_without_inventing_data(self):
        self._login()
        o = self.client.get("/api/overview").get_json()
        self.assertFalse(o["controller"]["connected"])
        self.assertIsNone(o["switches"])
        self.assertIsNone(o["hosts"])
        self.assertEqual(o["recent_events"], [])
        self.assertEqual(self.client.get("/api/traffic").get_json()["series"], [])

    def test_manual_mitigation_refused_until_controller_api_exists(self):
        self._login()
        resp = self._api("POST", "/api/mitigations", {"source_ip": "10.0.0.66", "confirm": True})
        self.assertEqual(resp.status_code, 503)
        self.assertIn("manual_action_refused", self._audit_actions())

    def test_audit_never_stores_passwords(self):
        self._login("wrong-password-123")
        self._login()
        from database.models import AuditLog
        with self.app.extensions["sentry_db"].session() as s:
            blob = json.dumps([[a.details, a.target] for a in s.query(AuditLog).all()])
        self.assertNotIn(STRONG_PASSWORD, blob)
        self.assertNotIn("wrong-password-123", blob)

    def test_create_admin_cli(self):
        runner = self.app.test_cli_runner()
        weak = runner.invoke(args=["create-admin", "bob", "--password-stdin"], input="short\n")
        self.assertNotEqual(weak.exit_code, 0)
        ok = runner.invoke(args=["create-admin", "bob", "--password-stdin"], input=STRONG_PASSWORD + "\n")
        self.assertEqual(ok.exit_code, 0, ok.output)
        self.assertEqual(self._login(username="bob").status_code, 302)


if __name__ == "__main__":
    unittest.main()
