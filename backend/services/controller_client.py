"""Client for the SDN controller's local REST API.

The backend (web app and security engine) is the controller's only client; the browser never
talks to it. When the controller is unreachable every call reports `connected: False` with
the reason, and the dashboard shows that state instead of inventing data.

Every call returns a dict:
    {"connected": bool, "ok": bool, "status": <HTTP status or None>, "data": ..., "error": str}
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Optional


class ControllerClient:
    def __init__(self, base_url: str, token: str, timeout: float = 1.5, cache_seconds: float = 2.0,
                 rule_timeout: float = 8.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.rule_timeout = rule_timeout  # install/remove wait for barrier + read-back on the switch
        self.cache_seconds = cache_seconds
        self._lock = threading.Lock()
        self._cache: Optional[tuple] = None  # (timestamp, result)

    def _request(self, method: str, path: str, body: Optional[dict] = None, timeout: Optional[float] = None) -> dict:
        if not self.token:
            return {"connected": False, "ok": False, "status": None, "error": "controller token not configured"}
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                payload = json.loads(resp.read(5_000_000) or b"{}")
                return {"connected": True, "ok": True, "status": resp.status, "data": payload}
        except urllib.error.HTTPError as exc:
            detail = None
            try:
                detail = json.loads(exc.read(100_000) or b"{}")
            except (ValueError, OSError):
                pass
            message = detail.get("error") if isinstance(detail, dict) else None
            return {"connected": True, "ok": False, "status": exc.code, "data": detail,
                    "error": f"controller returned HTTP {exc.code}" + (f": {message}" if message else "")}
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
            return {"connected": False, "ok": False, "status": None, "error": "controller unreachable"}
        except ValueError:
            return {"connected": True, "ok": False, "status": None, "error": "controller sent invalid JSON"}

    # --- read ----------------------------------------------------------------------------
    def status(self) -> dict:
        """Topology/status snapshot, cached briefly so page loads do not hammer the controller."""
        with self._lock:
            now = time.monotonic()
            if self._cache and now - self._cache[0] < self.cache_seconds:
                return self._cache[1]
            result = self._request("GET", "/api/v1/status")
            if not result.get("ok"):
                result.pop("data", None)
            self._cache = (now, result)
            return result

    def stats(self) -> dict:
        return self._request("GET", "/api/v1/stats")

    def rules(self) -> dict:
        return self._request("GET", "/api/v1/rules", timeout=self.rule_timeout)

    # --- write (typed; there is no generic flow API) ---------------------------------------
    def install_block(self, rule_id: int, source_ip: str, dpid: str, hard_timeout: int) -> dict:
        return self._request("POST", "/api/v1/rules/block",
                             {"rule_id": rule_id, "source_ip": source_ip, "dpid": dpid, "hard_timeout": hard_timeout},
                             timeout=self.rule_timeout)

    def install_ratelimit(self, rule_id: int, source_ip: str, dpid: str, hard_timeout: int, kbps: int) -> dict:
        return self._request("POST", "/api/v1/rules/ratelimit",
                             {"rule_id": rule_id, "source_ip": source_ip, "dpid": dpid,
                              "hard_timeout": hard_timeout, "kbps": kbps}, timeout=self.rule_timeout)

    def remove_rule(self, rule_id: int, dpid: Optional[str] = None) -> dict:
        path = f"/api/v1/rules/{int(rule_id)}" + (f"?dpid={dpid}" if dpid else "")
        return self._request("DELETE", path, timeout=self.rule_timeout)

    def invalidate(self) -> None:
        with self._lock:
            self._cache = None
