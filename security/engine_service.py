"""Run the security engine as its own process.

    .venv/bin/python -m security.engine_service

Reads the same configuration as the web backend (.env). Loops every
`poll_interval_seconds` (a system setting, default 1 s). Stops cleanly on SIGTERM/SIGINT.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import sys
import threading
import time

from backend.config import PROJECT_ROOT, load_config
from backend.services import settings_service
from backend.services.controller_client import ControllerClient
from database.database import Database, sqlite_url
from security.engine import SecurityEngine

LOG = logging.getLogger("sentry.engine")
DEFAULT_SOCKET = os.path.join(PROJECT_ROOT, "runtime", "web_metrics.sock")


def make_metrics_reader(path: str):
    def read():
        if not os.path.exists(path):
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            s.connect(path)
            chunks = []
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                if sum(map(len, chunks)) > 1_000_000:
                    raise ValueError("metrics document too large")
        doc = json.loads(b"".join(chunks))
        return doc if isinstance(doc, dict) else None
    return read


def main() -> int:
    logging.basicConfig(level=os.environ.get("SENTRY_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config()
    db = Database(cfg["SENTRY_DB_URL"] or sqlite_url(cfg["SENTRY_DB_PATH"]))
    db.init_schema()
    client = ControllerClient(cfg["SENTRY_CONTROLLER_API"], cfg["SENTRY_CONTROLLER_TOKEN"])
    engine = SecurityEngine(db, client, make_metrics_reader(os.environ.get("SENTRY_METRICS_SOCKET", DEFAULT_SOCKET)))

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    LOG.info("security engine started (db=%s)", cfg["SENTRY_DB_PATH"])
    last_summary = 0.0
    while not stop.is_set():
        started = time.monotonic()
        try:
            report = engine.step()
            if report.installed or report.released or time.monotonic() - last_summary > 60:
                last_summary = time.monotonic()
                LOG.info("cycle %d: controller=%s fresh=%s server=%s obs=%d decisions=%s installed=%d released=%d",
                         engine.cycle, report.controller_connected, report.stats_fresh, report.server_metrics,
                         report.observations, report.decisions, report.installed, report.released)
        except Exception:
            LOG.exception("engine cycle failed; continuing")
        with db.session() as s:
            interval = settings_service.get_setting(s, "poll_interval_seconds", 1)
        stop.wait(max(0.05, float(interval) - (time.monotonic() - started)))
    LOG.info("security engine stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
