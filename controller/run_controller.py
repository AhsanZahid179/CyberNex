#!/usr/bin/env python3
"""Start the SENTRY-NG controller: OS-Ken (OpenFlow 1.3 on 127.0.0.1:6653) + REST API (127.0.0.1:8081).

    .venv-controller/bin/python controller/run_controller.py

Reads SENTRY_CONTROLLER_TOKEN (and optional SENTRY_CONTROLLER_API, SENTRY_OFP_PORT) from the
environment or the project's .env file. Refuses to start without a token.
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _load_env_file(path: str) -> None:
    """Minimal .env reader (KEY=VALUE lines); existing environment variables win."""
    if not os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def main() -> int:
    _load_env_file(os.path.join(ROOT, ".env"))
    logging.basicConfig(level=os.environ.get("SENTRY_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    token = os.environ.get("SENTRY_CONTROLLER_TOKEN", "")
    if len(token) < 32:
        print("SENTRY_CONTROLLER_TOKEN must be set (>= 32 chars)", file=sys.stderr)
        return 2
    api = urlparse(os.environ.get("SENTRY_CONTROLLER_API", "http://127.0.0.1:8081"))
    ofp_port = os.environ.get("SENTRY_OFP_PORT", "6653")

    from os_ken import cfg
    from os_ken.base import app_manager  # must come before os_ken.controller.controller (circular import)
    import os_ken.controller.controller  # noqa: F401  (registers the ofp-* options)

    cfg.CONF(args=["--ofp-listen-host", "127.0.0.1", "--ofp-tcp-listen-port", ofp_port], project="os_ken")

    from controller.rest_api import make_server

    def serve_api():
        app = None
        for _ in range(200):
            app = app_manager.lookup_service_brick("SentryController")
            if app is not None:
                break
            time.sleep(0.05)
        if app is None:
            logging.error("controller app did not start; REST API not started")
            os._exit(1)
        server = make_server(app, api.hostname, api.port or 8081, token)
        logging.info("REST API on %s:%s", api.hostname, api.port or 8081)
        server.serve_forever()

    threading.Thread(target=serve_api, name="rest-api", daemon=True).start()
    app_manager.AppManager.run_apps(["controller.sentry_controller", "os_ken.controller.ofp_handler"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
