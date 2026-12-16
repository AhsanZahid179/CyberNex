"""The controller's REST API: loopback only, bearer token, narrow typed endpoints.

    GET    /api/v1/status              switches, learned hosts, links, managed-rule count
    GET    /api/v1/stats               latest raw flow/port counters per switch
    GET    /api/v1/rules               live dump of managed rules from the switches
    POST   /api/v1/rules/block         {rule_id, source_ip, dpid, hard_timeout}
    POST   /api/v1/rules/ratelimit     {rule_id, source_ip, dpid, hard_timeout, kbps}
    DELETE /api/v1/rules/<rule_id>     remove one managed rule (exact cookie)

There is deliberately no endpoint that installs an arbitrary flow.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from controller import rules as R

LOG = logging.getLogger("sentry.controller.api")
MAX_BODY = 4096
_RULE_PATH = re.compile(r"^/api/v1/rules/(\d{1,15})$")


def make_server(app, host: str, port: int, token: str) -> ThreadingHTTPServer:
    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError("the controller API may only listen on a loopback address")
    if len(token) < 32:
        raise ValueError("controller token must be at least 32 characters")
    expected = f"Bearer {token}".encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "SentryController"
        sys_version = ""

        def log_message(self, fmt, *args):
            LOG.debug("%s " + fmt, self.client_address[0], *args)

        def _reply(self, status: int, body) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            got = (self.headers.get("Authorization") or "").encode()
            if hmac.compare_digest(got, expected):
                return True
            LOG.warning("rejected unauthenticated %s %s from %s", self.command, self.path, self.client_address[0])
            self._reply(401, {"error": "unauthorized"})
            return False

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self._reply(413, {"error": "body too large"})
                return None
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                self._reply(415, {"error": "Content-Type must be application/json"})
                return None
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                self._reply(400, {"error": "invalid JSON"})
                return None
            if not isinstance(body, dict):
                self._reply(400, {"error": "body must be a JSON object"})
                return None
            return body

        def do_GET(self):  # noqa: N802
            if not self._authorized():
                return
            path = self.path.split("?")[0]
            if path == "/api/v1/status":
                self._reply(200, app.status_snapshot())
            elif path == "/api/v1/stats":
                self._reply(200, app.stats_snapshot())
            elif path == "/api/v1/rules":
                self._reply(200, app.list_rules())
            else:
                self._reply(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            if not self._authorized():
                return
            path = self.path.split("?")[0]
            kind = {"/api/v1/rules/block": "block", "/api/v1/rules/ratelimit": "ratelimit"}.get(path)
            if kind is None:
                self._reply(404, {"error": "not found"})
                return
            body = self._body()
            if body is None:  # _body already replied with the error
                return
            try:
                req = R.validate_rule_request(kind, body, set(app.configured_dpids))
            except R.RuleRequestError as exc:
                self._reply(400, {"error": "invalid request", "details": exc.errors})
                return
            status, result = app.install_rule(req)
            self._reply(status, result)

        def do_DELETE(self):  # noqa: N802
            if not self._authorized():
                return
            m = _RULE_PATH.match(self.path.split("?")[0])
            if not m:
                self._reply(404, {"error": "not found"})
                return
            rule_id = int(m.group(1))
            if not 1 <= rule_id <= R.MAX_RULE_ID:
                self._reply(400, {"error": "rule_id out of range"})
                return
            dpid = None
            if "?" in self.path:
                q = dict(part.split("=", 1) for part in self.path.split("?", 1)[1].split("&") if "=" in part)
                if "dpid" in q:
                    dpid = R.parse_dpid(q["dpid"])
                    if dpid is None or dpid not in app.configured_dpids:
                        self._reply(400, {"error": "invalid dpid"})
                        return
            status, result = app.remove_rule(rule_id, dpid)
            self._reply(status, result)

        def do_PUT(self):  # noqa: N802
            self._reply(405, {"error": "method not allowed"})

        do_PATCH = do_PUT

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    return Server((host, port), Handler)
