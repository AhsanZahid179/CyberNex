"""Backend security and behaviour tests (Flask test client, real SQLite file, CSRF enabled)."""
import json
import os
import re
import shutil
import tempfile
import time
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

    # --- live demo ---
    def test_demo_start_sets_what_each_attack_needs(self):
        from unittest import mock
        from backend.services import demo_service, settings_service
        self._login()
        self.assertEqual(self._api("POST", "/api/policies", {**POLICY, "threshold": 50}).status_code, 201)
        lab = {"ok": True, "runs": [], "visitors_on": True, "visitor_points": [], "site_port": None, "now": time.time()}

        def settings():
            with self.app.extensions["sentry_db"].session() as s:
                return [settings_service.get_setting(s, k) for k in ("detection_mode", "hold_blocks", "safe_mode")]
        before = settings()
        with mock.patch.object(demo_service, "ask", side_effect=demo_service.DemoUnavailable("off")):
            self.assertEqual(self._api("POST", "/api/demo/start", {"scenario": "sneaky"}).status_code, 503)
        self.assertEqual(settings(), before)  # no lab, nothing changed
        with mock.patch.object(demo_service, "ask", return_value=lab) as ask:
            for bad in (None, "udp", {"x": 1}, ["flood"]):
                self.assertEqual(self._api("POST", "/api/demo/start", {"scenario": bad}).status_code, 400)
            ask.assert_not_called()
            self.assertEqual(self._api("POST", "/api/demo/start", {"scenario": "sneaky"}).status_code, 200)
            self.assertEqual(settings(), ["adaptive_baseline", True, True])  # protection is never switched on here
            self.assertEqual(self._api("POST", "/api/demo/start", {"scenario": "flood"}).status_code, 200)
            self.assertEqual(settings(), ["fixed_threshold", True, True])
            for _ in range(2):  # the sign-in policy is created once
                self.assertEqual(self._api("POST", "/api/demo/start", {"scenario": "password"}).status_code, 200)
            self.assertEqual([p["metric"] for p in self.client.get("/api/policies").get_json()].count("failed_logins_per_second"), 1)
            self.assertEqual(self._api("POST", "/api/demo/start", {"scenario": "group"}).status_code, 200)
            self.assertEqual(self._api("PUT", "/api/settings", {"hold_blocks": False}).status_code, 200)
            self.assertEqual(self._api("POST", "/api/demo/start", {"scenario": "flood"}).status_code, 200)
            self.assertEqual(settings()[1], False)  # the administrator's choice is kept
        self.assertIn("settings_changed", self._audit_actions())

    def test_pages_render_and_old_threat_monitor_address_redirects(self):
        from backend.routes.pages import PAGES
        self._login()
        for _e, url, *_ in PAGES:
            self.assertEqual(self.client.get(url).status_code, 200, url)
        r = self.client.get("/threats")
        self.assertEqual((r.status_code, r.headers["Location"]), (302, "/incidents?show=active"))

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

    def test_manual_mitigation_validation_and_controller_down(self):
        self._login()
        req = {"source_ip": "10.0.0.66", "kind": "temporary_block", "duration_seconds": 60}
        self.assertEqual(self._api("POST", "/api/mitigations", req).status_code, 400)  # not confirmed
        bad = [dict(req, source_ip="10.0.0.1"), dict(req, source_ip="8.8.8.8"), dict(req, duration_seconds=5),
               dict(req, kind="drop_everything"), dict(req, kind="rate_limit"), dict(req, match="any")]
        for body in bad:
            resp = self._api("POST", "/api/mitigations", dict(body, confirm=True))
            self.assertEqual(resp.status_code, 400, body)
        # controller unreachable: recorded as failed, honestly reported
        resp = self._api("POST", "/api/mitigations", dict(req, confirm=True))
        self.assertEqual(resp.status_code, 502)
        self.assertEqual(resp.get_json()["mitigation"]["status"], "failed")
        self.assertIn("mitigation_failed", self._audit_actions())

    def test_manual_mitigation_install_and_release(self):
        from tests.test_engine import FakeClock, FakeController
        fake = FakeController(FakeClock())
        self.app.extensions["sentry_controller"] = fake
        self._login()
        resp = self._api("POST", "/api/mitigations", {"source_ip": "10.0.0.66", "kind": "rate_limit",
                                                      "duration_seconds": 60, "rate_limit_kbps": 256, "confirm": True})
        self.assertEqual(resp.status_code, 201, resp.get_json())
        m = resp.get_json()
        self.assertEqual((m["status"], m["origin"], m["switch"]), ("installed", "manual", "s1"))
        rule = next(iter(fake.installed.values()))
        self.assertEqual((rule["kind"], rule["kbps"], rule["hard_timeout"]), ("ratelimit", 256, 60))
        dup = self._api("POST", "/api/mitigations", {"source_ip": "10.0.0.66", "kind": "temporary_block",
                                                     "duration_seconds": 60, "confirm": True})
        self.assertEqual(dup.status_code, 400)  # one active mitigation per source
        self.assertEqual(self._api("POST", f"/api/mitigations/{m['id']}/release", {}).status_code, 400)
        rel = self._api("POST", f"/api/mitigations/{m['id']}/release", {"confirm": True})
        self.assertEqual(rel.get_json()["status"], "released")
        self.assertEqual(fake.installed, {})
        self.assertEqual(self._api("POST", f"/api/mitigations/{m['id']}/release", {"confirm": True}).status_code, 409)
        actions = self._audit_actions()
        self.assertIn("mitigation_installed", actions)
        self.assertIn("mitigation_released", actions)

    def test_traffic_is_averaged_per_cycle_not_summed(self):
        from datetime import timedelta
        from database.models import TrafficStatistic, utcnow
        base = utcnow().replace(microsecond=0)
        base = base - timedelta(seconds=base.second % 5 + 10)  # start of a 5 s bucket, safely in the past
        with self.app.extensions["sentry_db"].session() as s:
            for i in range(5):  # five 1 s cycles: tester sends 3000 pkt/s in 4 of them
                t = base + timedelta(seconds=i)
                s.add(TrafficStatistic(recorded_at=t, measurement_source="switch_measured", src_ip=None,
                                       metric="packets_per_second", value=3000.0 if i else 0.0, interval_seconds=1))
                if i:
                    s.add(TrafficStatistic(recorded_at=t, measurement_source="switch_measured", src_ip="10.0.0.66",
                                           metric="packets_per_second", value=3000.0, interval_seconds=1))
        self._login()
        data = self.client.get("/api/traffic?minutes=5&bucket=5&by=source").get_json()
        total = next(x for x in data["series"] if x["src_ip"] is None)
        tester = next(x for x in data["series"] if x["src_ip"] == "10.0.0.66")
        self.assertEqual(total["points"][0]["v"], 2400.0)  # mean of 0,3000,3000,3000,3000 - not 12000
        self.assertEqual(tester["points"][0]["v"], 2400.0)
        self.assertEqual(tester["host_id"], "tester")

    def test_every_page_renders_and_is_csp_clean(self):
        from backend.routes.pages import PAGES
        self._login()
        for endpoint, url, title, _t, _s in PAGES:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, url)
            html = resp.get_data(as_text=True)
            self.assertIn(title.replace("&", "&amp;"), html)
            self.assertNotRegex(html, r"\sstyle=", url)  # CSP style-src 'self': no inline styles
            self.assertNotRegex(html, r"<script>(?!</script>)|<script(?![^>]*\bsrc=)[^>]*>", url)  # no inline JS
            self.assertNotRegex(html, r"\son[a-z]+=", url)  # no inline event handlers
            csp = resp.headers.get("Content-Security-Policy", "")
            self.assertIn("script-src 'self'", csp)
        login_html = self.client.get("/login").get_data(as_text=True)  # signed in -> redirect
        self.assertNotIn("style=", login_html)
        self.assertEqual(self.client.get("/does-not-exist").status_code, 404)

    def test_detection_mode_setting_needs_confirmation(self):
        self._login()
        self.assertEqual(self.client.get("/api/settings").get_json()["detection_mode"], "fixed_threshold")
        self.assertEqual(self._api("PUT", "/api/settings", {"detection_mode": "adaptive_baseline"}).status_code, 400)
        self.assertEqual(self._api("PUT", "/api/settings", {"detection_mode": "magic", "confirm": True}).status_code, 400)
        r = self._api("PUT", "/api/settings", {"detection_mode": "adaptive_baseline", "confirm": True})
        self.assertEqual(r.get_json()["detection_mode"], "adaptive_baseline")
        self.assertEqual(self._api("PUT", "/api/settings", {"detection_mode": "fixed_threshold"}).status_code, 200)

    # --- session timeouts ---
    def _age_session(self, idle=0, since_login=0):
        with self.client.session_transaction() as sess:
            sess["last_active"] -= idle
            sess["login_at"] -= since_login

    def test_background_refresh_does_not_keep_session_alive(self):
        self._login()
        idle = self.app.config["SESSION_IDLE_SECONDS"]
        self._age_session(idle=idle - 30)
        # a background poll (no activity header) is answered but does not reset the idle clock
        self.assertEqual(self.client.get("/api/overview").status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertLess(sess["last_active"], int(time.time()) - idle + 40)
        self._age_session(idle=40)  # now past the idle limit
        r = self.client.get("/api/overview")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.get_json()["error"], "session expired")
        self.assertEqual(self.client.get("/api/overview").status_code, 401)  # really signed out
        page = self.client.get("/login").get_data(as_text=True)
        self.assertIn("inactivity", page)
        self.assertIn("session_expired", self._audit_actions())

    def test_user_activity_keeps_session_alive(self):
        self._login()
        idle = self.app.config["SESSION_IDLE_SECONDS"]
        self._age_session(idle=idle - 30)
        self.assertEqual(self.client.get("/api/overview", headers={"X-SNG-Activity": "1"}).status_code, 200)
        self._age_session(idle=40)  # 40 s after the reported activity: still fine
        self.assertEqual(self.client.get("/api/overview").status_code, 200)
        self._age_session(idle=idle - 70)  # 30 s before the limit (ages add up)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)  # a page load is activity
        self._age_session(idle=40)
        self.assertEqual(self.client.get("/api/overview").status_code, 200)

    def test_idle_page_load_redirects_to_login(self):
        self._login()
        self._age_session(idle=self.app.config["SESSION_IDLE_SECONDS"] + 5)
        r = self.client.get("/dashboard")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])

    def test_absolute_session_lifetime(self):
        self._login()
        self._age_session(since_login=self.app.config["SESSION_MAX_SECONDS"] + 5)
        r = self.client.get("/api/overview", headers={"X-SNG-Activity": "1"})
        self.assertEqual(r.status_code, 401)  # activity cannot extend past the absolute limit
        self.assertIn("expired", self.client.get("/login").get_data(as_text=True))

    def test_session_info_endpoint(self):
        self.assertEqual(self.client.get("/api/session").status_code, 401)
        self._login()
        info = self.client.get("/api/session").get_json()
        self.assertEqual(info["idle_timeout_seconds"], self.app.config["SESSION_IDLE_SECONDS"])
        self.assertGreater(info["idle_seconds_left"], self.app.config["SESSION_IDLE_SECONDS"] - 5)

    def test_session_timeout_config_is_validated(self):
        from backend.config import ConfigError, load_config
        with self.assertRaises(ConfigError):
            load_config({"SECRET_KEY": "k" * 48, "SESSION_IDLE_SECONDS": 5})

    def test_overview_names_hosts(self):
        from database.models import SecurityIncident
        self._login()
        with self.app.extensions["sentry_db"].session() as s:
            s.add(SecurityIncident(source_ip="10.0.0.66", threat_level="critical", status="open", metric="packets_per_second",
                                   observed_value=4000, threshold=2000, explanation="x", detection_method="fixed_threshold",
                                   decision="enforce"))
        ev = self.client.get("/api/overview").get_json()["recent_events"][0]
        self.assertEqual(ev["source_host"], "tester")

    def test_analytics_reads_recorded_experiments_and_skips_bad_lines(self):
        from backend.routes import api as api_mod
        self._login()
        d = os.path.join(self.tmp, "exp")
        os.makedirs(d)
        with open(os.path.join(d, "runs.jsonl"), "w") as f:
            f.write('{"scenario": "B_fixed_flood", "run": 1, "detected": true, "detection_s": 2.3}\n')
            f.write("not json\n[1,2]\n")
            f.write('{"scenario": "B_fixed_subthreshold", "run": 1, "detected": false, "detection_s": 2.2}\n')
        with open(os.path.join(d, "summary.json"), "w") as f:
            f.write('{"scenarios": {"B_fixed_flood": {"runs": 1}}}')
        old = api_mod.EXPERIMENT_DIR
        api_mod.EXPERIMENT_DIR = d
        try:
            a = self.client.get("/api/analytics").get_json()
        finally:
            api_mod.EXPERIMENT_DIR = old
        self.assertEqual([r["scenario"] for r in a["experiments"]], ["B_fixed_flood", "B_fixed_subthreshold"])
        self.assertIsNone(a["experiments"][1]["detection_s"])  # a warning-only flag is not a detection
        self.assertEqual(a["experiment_summary"]["scenarios"]["B_fixed_flood"]["runs"], 1)
        api_mod.EXPERIMENT_DIR = os.path.join(self.tmp, "missing")
        try:
            a = self.client.get("/api/analytics").get_json()
        finally:
            api_mod.EXPERIMENT_DIR = old
        self.assertEqual(a["experiments"], [])
        self.assertIsNone(a["experiment_summary"])

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_database_file_is_owner_only(self):
        mode = os.stat(os.path.join(self.tmp, "test.db")).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_overview_reports_engine_not_running(self):
        self._login()
        o = self.client.get("/api/overview").get_json()
        self.assertFalse(o["engine"]["running"])
        self.assertEqual(o["active_mitigations"], [])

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
