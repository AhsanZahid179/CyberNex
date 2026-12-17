"""Serve the SENTRY-NG web application with waitress (production WSGI server, not Flask's dev server).

    .venv/bin/python -m backend.serve

Binds to 127.0.0.1:5000 by default (SENTRY_WEB_HOST / SENTRY_WEB_PORT). Only loopback addresses
are accepted: on WSL2, Windows reaches it at http://localhost:5000 through localhost forwarding,
while nothing on the LAN can.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import sys

from waitress import serve

from backend.app import create_app


def main() -> int:
    logging.basicConfig(level=os.environ.get("SENTRY_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    host = os.environ.get("SENTRY_WEB_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTRY_WEB_PORT", "5000"))
    if not ipaddress.ip_address(host).is_loopback:
        print("SENTRY_WEB_HOST must be a loopback address", file=sys.stderr)
        return 2
    app = create_app()
    logging.getLogger("sentry.web").info("serving on http://%s:%d", host, port)
    serve(app, host=host, port=port, threads=8, ident="SENTRY-NG", clear_untrusted_proxy_headers=True,
          max_request_body_size=64 * 1024)
    return 0


if __name__ == "__main__":
    sys.exit(main())
