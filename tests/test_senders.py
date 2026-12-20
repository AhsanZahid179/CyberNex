import os
import sqlite3
import tempfile
import unittest

from controller.rules import true_sender
from network import network_config as net


class SenderTests(unittest.TestCase):
    MAC, IP = "00:00:00:00:00:66", "10.0.0.66"

    def test_ports_match_the_lab(self):
        ports = {h.host_id: key for key, h in net.edge_ports().items()}
        self.assertEqual(ports["tester"], ("s1", 4))
        self.assertEqual(ports["web_server"], ("s2", 4))
        self.assertNotIn(("s1", 1), net.edge_ports())  # the link between the switches

    def test_only_its_own_address(self):
        self.assertTrue(true_sender("s1", 4, self.MAC, self.IP))
        for ip in ("10.0.0.77", "10.0.0.1", "10.0.0.2"):
            self.assertFalse(true_sender("s1", 4, self.MAC, ip))
        self.assertFalse(true_sender("s1", 4, "00:00:00:00:00:01", "10.0.0.1"))  # MAC changed as well

    def test_traffic_from_the_other_switch_is_not_checked_twice(self):
        self.assertTrue(true_sender("s2", 1, self.MAC, self.IP))


class ClearHistoryTests(unittest.TestCase):
    def test_backup_first_then_clear_and_refuse_while_blocked(self):
        from unittest import mock
        from database.database import Database, sqlite_url
        from database.models import MitigationAction, SecurityIncident, utcnow
        from scripts import clear_history
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.db")
            db = Database(sqlite_url(path))
            db.init_schema()
            with db.session() as s:
                i = SecurityIncident(source_ip="10.0.0.66", threat_level="critical", detection_method="fixed_threshold", metric="m",
                                     observed_value=1, threshold=1, decision="enforce", explanation="x", closed_at=utcnow())
                s.add(i)
                s.flush()
                s.add(MitigationAction(incident_id=i.id, origin="automatic", kind="temporary_block", source_ip="10.0.0.66", status="installed"))
            with mock.patch.object(clear_history, "load_config", return_value={"SENTRY_DB_PATH": path}):
                self.assertEqual(clear_history.main(), 1)  # a block is active
                self.assertFalse(os.path.exists(os.path.join(d, "backups")))
                with db.session() as s:
                    s.query(MitigationAction).update({"status": "released"})
                self.assertEqual(clear_history.main(), 0)
            saved = os.path.join(d, "backups", os.listdir(os.path.join(d, "backups"))[0])
            count = lambda p: sqlite3.connect(p).execute("SELECT count(*) FROM security_incidents").fetchone()[0]  # noqa: E731
            self.assertEqual((count(saved), count(path)), (1, 0))


if __name__ == "__main__":
    unittest.main()
