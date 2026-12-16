#!/usr/bin/env python3
"""Tiny CLI for the controller REST API (operator/debug use).

    python3 scripts/ctlapi.py GET /api/v1/status
    python3 scripts/ctlapi.py POST /api/v1/rules/block '{"rule_id":1,"source_ip":"10.0.0.66","dpid":"1","hard_timeout":60}'
    python3 scripts/ctlapi.py DELETE /api/v1/rules/1
"""
import json
import os
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def env(key, default=""):
    if key in os.environ:
        return os.environ[key]
    try:
        with open(os.path.join(ROOT, ".env")) as f:
            for line in f:
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip()
    except FileNotFoundError:
        pass
    return default


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    method, path = sys.argv[1].upper(), sys.argv[2]
    body = sys.argv[3].encode() if len(sys.argv) > 3 else None
    req = urllib.request.Request(env("SENTRY_CONTROLLER_API", "http://127.0.0.1:8081") + path, data=body, method=method)
    req.add_header("Authorization", "Bearer " + env("SENTRY_CONTROLLER_TOKEN"))
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            print(r.status, r.read().decode())
            return 0
    except urllib.error.HTTPError as e:
        print(e.code, e.read().decode())
        return 1


if __name__ == "__main__":
    sys.exit(main())
