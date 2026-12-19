"""Live Demo: traffic control inside the lab, per-page counters, and the report built from a run."""
import json
import os
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from network import lab_web_server as web
from network.demo_control import DemoControl, DemoError

try:
    from backend.services import demo_service
except ImportError:  # Python without the backend dependencies
    demo_service = None


class FakeProc:
    """Stands in for a traffic process: emits one JSON line, then runs until terminated."""

    def __init__(self, seconds):
        self.stdout = iter([json.dumps({"t": time.time(), "sent": 5, "ok": 5, "failed": 0, "ms": 2.0}) + "\n", "noise\n"])
        self._until, self._dead = time.time() + seconds, False

    def poll(self):
        return 0 if self._dead or time.time() >= self._until else None

    def terminate(self):
        self._dead = True

    def wait(self, _timeout=None):
        return 0


class SiteTests(unittest.TestCase):
    def test_site_is_bundled_and_works_offline(self):
        kind, body = web.SITE["/"]
        self.assertTrue(kind.startswith("text/html"))
        self.assertIn(b"Rydex", body)
        self.assertNotIn(b"https://", body)
        for path in ("/index.php", "/img/car1.jpg", "/vendor/tailwind.js"):
            self.assertIn(path, web.SITE)

    def test_failed_logins_are_counted_and_nothing_is_stored(self):
        import http.client
        server = web.Server(("127.0.0.1", 0), web.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        subnet, web.LAB_SUBNET = web.LAB_SUBNET, web.ipaddress.ip_network("127.0.0.0/8")
        self.addCleanup(setattr, web, "LAB_SUBNET", subnet)
        conn = http.client.HTTPConnection(*server.server_address, timeout=5)
        answers = []
        for path, body in (("/login.php", "username=a&password=secret-xyz"), ("/login.php", ""), ("/other", "x"),
                           ("/login.php", "x" * (web.MAX_FORM + 1))):
            conn.request("POST", path, body=body)
            r = conn.getresponse()
            r.read()
            answers.append(r.status)
        self.assertEqual(answers, [401, 401, 404, 413])
        doc = web._metrics_snapshot()
        self.assertEqual(json.loads(doc)["failed_logins"]["127.0.0.1"], 2)
        self.assertNotIn(b"secret-xyz", doc)

    def test_counts_per_page_and_bounds_memory(self):
        ip = "10.0.0.4"
        for i in range(web.MAX_PATHS + 25):
            web._count(ip, f"/random-{i}")
        web._count(ip, "/random-0")
        doc = json.loads(web._metrics_snapshot())
        self.assertEqual(doc["counters"][ip], web.MAX_PATHS + 26)
        self.assertEqual(doc["paths"][ip]["/random-0"], 2)
        self.assertEqual(doc["paths"][ip]["(other)"], 25)


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.launched = []
        self.hits = {"/": 100}

        def launch(host, argv, **_kw):
            self.launched.append((host, argv))
            return FakeProc(60)
        self.demo = DemoControl(launch, lambda: {"paths": {"10.0.0.66": self.hits}}, "10.0.0.10", lead=0)
        self.addCleanup(self.demo.close)

    def _wait(self, status):
        for _ in range(60):
            run = self.demo.status()["runs"][-1]
            if run["status"] == status:
                return run
            time.sleep(0.05)
        self.fail(f"run never became {status}: {run['status']}")

    def test_run_lifecycle(self):
        self.assertTrue(self.demo.handle({"cmd": "start", "scenario": "flood", "protection": True})["ok"])
        self._wait("running")
        self.assertFalse(self.demo.handle({"cmd": "start", "scenario": "flood"})["ok"])  # one at a time
        self.hits = {"/": 130, "/index.php": 7}
        self.demo.handle({"cmd": "stop"})
        run = self._wait("stopped")
        self.assertEqual(run["paths"], {"/": 30, "/index.php": 7})  # only this run's requests
        self.assertEqual(run["points"][0]["ok"], 5)
        self.assertEqual({h for h, _ in self.launched}, {"tester", "client_2", "client_3", "client_4"})

    def test_attack_from_three_machines(self):
        self.demo.handle({"cmd": "start", "scenario": "group"})
        run = self._wait("running")
        self.assertEqual([s["host"] for s in run["sources"]], ["tester", "client_3", "client_4"])
        self.assertEqual([h for h, argv in self.launched if "visitor" in argv], ["client_2"])
        self.assertEqual({h for h, argv in self.launched if "flood" in argv}, {"tester", "client_3", "client_4"})
        self.demo.handle({"cmd": "stop"})
        run = self._wait("stopped")
        self.assertEqual([p["sent"] for p in run["points"]], [15])  # one second, all machines added up
        self.assertEqual({h for h, argv in self.launched if "visitor" in argv}, {"client_2", "client_3", "client_4"})

    def test_password_guessing_uses_the_sign_in_page(self):
        self.demo.handle({"cmd": "start", "scenario": "password"})
        self._wait("running")
        self.assertEqual([h for h, argv in self.launched if "guess" in argv], ["tester"])

    def test_previous_attack_does_not_spoil_the_before_figure(self):
        self.demo.handle({"cmd": "start", "scenario": "flood"})
        self._wait("running")
        self.demo.handle({"cmd": "stop"})
        first = self._wait("stopped")
        self.demo.handle({"cmd": "start", "scenario": "flood"})
        self.assertGreaterEqual(self._wait("running")["visits_from"], first["ended_at"] + 3)

    def test_only_fixed_scenarios_are_accepted(self):
        for bad in ("udp", None, "flood; reboot", {"x": 1}):
            with self.subTest(bad=bad):
                try:
                    ok = self.demo.handle({"cmd": "start", "scenario": bad})["ok"]
                except TypeError:  # unhashable: never reaches a command either
                    ok = False
                self.assertFalse(ok)
        self.assertFalse(self.demo.handle({"cmd": "exec"})["ok"])
        self.assertEqual(self.launched, [])

    def test_socket_is_private_and_answers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "demo.sock")
            self.demo.serve(path)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            if demo_service is not None:
                self.assertTrue(demo_service.ask({"cmd": "status"}, path)["ok"])
                with self.assertRaises(demo_service.DemoUnavailable):
                    demo_service.ask({"cmd": "status"}, path + ".missing")


@unittest.skipIf(demo_service is None, "backend dependencies not installed")
class ReportTests(unittest.TestCase):
    T = 1_700_000_000.0

    def _at(self, s):
        return datetime.fromtimestamp(self.T + s, tz=timezone.utc)

    def _run(self, protection=True):
        visit = lambda s, ms: {"t": self.T + s, "ok": 2, "failed": 0, "ms": ms}  # noqa: E731
        return {"id": 1, "scenario": "flood", "label": "Website flood", "protection": protection, "status": "finished",
                "source_ip": "10.0.0.66", "source_host": "tester", "requested_at": self.T - 6, "visits_from": self.T - 6, "started_at": self.T,
                "attack_at": self.T, "ended_at": self.T + 25, "paths": {"/": 400, "/index.php": 90},
                "points": [{"t": self.T + 1, "sent": 120, "ok": 118, "failed": 2, "ms": 9},
                           {"t": self.T + 10, "sent": 8, "ok": 0, "failed": 8, "ms": None}],
                "visitor_points": [visit(-3, 4), visit(3, 600), visit(4, 400), visit(12, 5)]}

    def test_blocked_run(self):
        m = SimpleNamespace(id=1, installed_at=self._at(5), requested_at=self._at(4.8), released_at=self._at(35),
                            switch_name="s1", kind="temporary_block", duration_seconds=30, flow_rules=[])
        inc = SimpleNamespace(id=9, mitigations=[m], opened_at=self._at(2), closed_at=self._at(42), status="recovered",
                              detection_method="fixed_threshold", explanation="x", guard=None, observed_value=118.0,
                              threshold=50.0, metric="http_requests_per_second")
        r = demo_service.report(self._run(), inc, self.T + 60)
        self.assertEqual((r["detected_at"], r["blocked_at"]), (self.T + 2, self.T + 5))
        self.assertEqual((r["visit_ms_before"], r["visit_ms_attack"], r["visit_ms_after"]), (4, 500, 5))
        self.assertEqual((r["requests_reached"], r["requests_failed"], r["peak_rps"]), (490, 10, 118))
        self.assertEqual(r["exposed_seconds"], 5.0)

    def test_recovery_is_measured_on_the_website_not_on_the_unblock(self):
        visit = lambda s, ms, failed=0: {"t": self.T + s, "ok": 2, "failed": failed, "ms": ms}  # noqa: E731
        m = SimpleNamespace(id=1, installed_at=self._at(3), requested_at=self._at(3), released_at=None,
                            switch_name="s1", kind="temporary_block", duration_seconds=None, flow_rules=[])
        inc = SimpleNamespace(id=9, mitigations=[m], opened_at=self._at(1), closed_at=None, status="mitigated",
                              detection_method="fixed_threshold", explanation="x", guard=None, observed_value=118.0,
                              threshold=50.0, metric="http_requests_per_second")
        run = self._run()
        run["visitor_points"] = [visit(-3, 4), visit(2, 300), visit(4, 250), visit(5, 5), visit(6, 90), visit(7, 5, 1),
                                 visit(8, 5), visit(9, 4)]
        r = demo_service.report(run, inc, self.T + 60)
        self.assertEqual((r["recovered_at"], r["recovered_ms"]), (self.T + 9, 4))  # still blocked, two good seconds
        self.assertIsNone(r["released_at"])
        run["visitor_points"] = [visit(-3, 4), visit(4, 250), visit(5, 260)]
        self.assertIsNone(demo_service.report(run, inc, self.T + 60)["recovered_at"])  # never claimed without proof

    def test_unprotected_run_claims_no_block(self):
        r = demo_service.report(self._run(protection=False), None, self.T + 60)
        self.assertIsNone(r["blocked_at"])
        self.assertIsNone(r["recovered_at"])
        self.assertIsNone(r["visit_ms_after"])
        self.assertEqual(r["exposed_seconds"], 25.0)


if __name__ == "__main__":
    unittest.main()
