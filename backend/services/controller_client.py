"""Client for the SDN controller's local REST API.

The backend is the controller's only client; the browser never talks to it. When the
controller is unreachable every call reports `connected: False` with the reason, and the
dashboard shows that state instead of inventing data.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Optional


class ControllerClient:
    def __init__(self, base_url: str, token: str, timeout: float = 1.5, cache_seconds: float = 2.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.cache_seconds = cache_seconds
        self._lock = threading.Lock()
        self._cache: Optional[tuple] = None  # (timestamp, result)

    def _request(self, method: str, path: str, body: Optional[dict] = None) -> dict:
        if not self.token:
            return {"connected": False, "error": "controller token not configured"}
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read(1_000_000) or b"{}")
                return {"connected": True, "data": payload}
        except urllib.error.HTTPError as exc:
            return {"connected": True, "error": f"controller returned HTTP {exc.code}"}
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
            return {"connected": False, "error": "controller unreachable"}
        except ValueError:
            return {"connected": True, "error": "controller sent invalid JSON"}

    def status(self) -> dict:
        """Topology/status snapshot, cached briefly so page loads do not hammer the controller."""
        with self._lock:
            now = time.monotonic()
            if self._cache and now - self._cache[0] < self.cache_seconds:
                return self._cache[1]
            result = self._request("GET", "/api/v1/status")
            self._cache = (now, result)
            return result
