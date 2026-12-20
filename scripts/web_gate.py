"""Phase 6 live checks: the web application against the running controller, lab and engine.

Run by scripts/gate_phase6.sh as root (it needs ovs-ofctl and labctl). Talks HTTP to
127.0.0.1:5000 like a browser: cookie session, CSRF token from the page's meta tag.
Usage: python3 scripts/web_gate.py USERNAME   (password on stdin)
"""
import http.cookiejar
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:5000"
PAGES = ["/demo", "/policies", "/incidents", "/analytics", "/guide"]
results = {"pass": 0, "fail": 0}


def check(name, ok, detail=""):
    results["pass" if ok else "fail"] += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}{f'  [{detail}]' if detail and not ok else ''}", flush=True)
    return ok


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)


def req(method, path, body=None, form=None, headers=None):
    data, hdrs = None, dict(headers or {})
    if body is not None:
        data, hdrs["Content-Type"] = json.dumps(body).encode(), "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=hdrs)
    try:
        resp = opener.open(r, timeout=20)
        return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


def jbody(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def csrf_from(path):
    _, _, html = req("GET", path)
    m = re.search(r'name="csrf-token" content="([^"]+)"', html) or re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


def flows(sw):
    return sh(f"ovs-ofctl -O OpenFlow13 dump-flows {sw} table=0")


def lab(host, cmd):
    return subprocess.run(f"python3 network/labctl.py run {host} -- {cmd}", shell=True, capture_output=True, text=True).returncode


def wait(pred, seconds, step=0.5):
    end = time.time() + seconds
    while time.time() < end:
        if pred():
            return True
        time.sleep(step)
    return pred()


def main():
    user, password = sys.argv[1], sys.stdin.readline().rstrip("\n")

    print("== HTTP security")
    st, h, _ = req("GET", "/login")
    check("login page served by waitress (200)", st == 200)
    csp = h.get("Content-Security-Policy", "")
    check("CSP: default-src 'self', no unsafe-inline scripts", "default-src 'self'" in csp and "unsafe-inline" not in csp.split("script-src")[-1].split(";")[0], csp)
    check("X-Frame-Options DENY / frame-ancestors none", h.get("X-Frame-Options") == "DENY" or "frame-ancestors 'none'" in csp)
    check("X-Content-Type-Options nosniff", h.get("X-Content-Type-Options") == "nosniff")
    check("server header reveals no version", "waitress" not in h.get("Server", "").lower(), h.get("Server"))
    st, _, body = req("GET", "/api/overview")
    check("API without session -> 401 JSON", st == 401 and jbody(body) == {"error": "authentication required"}, st)
    st, h, _ = req("GET", "/demo")
    check("page without session -> redirect to /login", st == 302 and h.get("Location", "").endswith("/login"), st)
    st, _, _ = req("POST", "/login", form={"username": user, "password": password})
    check("login without CSRF token refused (400)", st == 400, st)
    st, _, _ = req("POST", "/login", form={"username": user, "password": "wrong-password-xyz", "csrf_token": csrf_from("/login")})
    check("wrong password refused (401)", st == 401, st)
    st, h, _ = req("POST", "/login", form={"username": user, "password": password, "csrf_token": csrf_from("/login")})
    cookie = h.get("Set-Cookie", "")
    check("correct login -> redirect to Live Demo", st == 302 and h.get("Location", "").endswith("/demo"), st)
    check("session cookie HttpOnly + SameSite", "HttpOnly" in cookie and "SameSite" in cookie, cookie)

    print("== pages and assets")
    for p in PAGES:
        st, _, html = req("GET", p)
        check(f"page {p} renders", st == 200 and "CYBERNEX" in html and " style=" not in html, st)
    for a in ["/static/css/sentry.css", "/static/js/common.js", "/static/js/chart.js", "/static/js/demo.js"]:
        st, _, _ = req("GET", a)
        check(f"asset {a}", st == 200, st)

    print("== live data")
    token = csrf_from("/demo")
    ok = wait(lambda: (jbody(req("GET", "/api/overview")[2]) or {}).get("engine", {}).get("running"), 20)
    o = jbody(req("GET", "/api/overview")[2]) or {}
    check("overview: controller connected, 2 switches", o.get("controller", {}).get("connected") and o.get("switches") == 2, o.get("controller"))
    check("overview: engine heartbeat running", ok and o["engine"]["heartbeat_age_seconds"] < 10, o.get("engine"))
    check("overview: safe mode on by default", o.get("safe_mode") is True)

    print("== traffic chart values are per-second averages (UDP 1000 pkt/s from client_3)")
    p = subprocess.Popen("python3 network/labctl.py run client_3 -- python3 network/traffic.py udp --dst 10.0.0.10 --pps 1000 --size 200 --seconds 14",
                         shell=True, stdout=subprocess.DEVNULL)
    time.sleep(12)
    tr = jbody(req("GET", "/api/traffic?minutes=2&bucket=5&by=source")[2]) or {"series": []}
    c3 = next((s for s in tr["series"] if s.get("src_ip") == "10.0.0.3" and s["metric"] == "packets_per_second"), None)
    peak = max((pt["v"] for pt in (c3 or {}).get("points", [])), default=0)
    check("per-source series for client_3 peaks near 1000 pkt/s (700-1400)", 700 <= peak <= 1400, f"peak={peak}")
    tot = next((s for s in tr["series"] if s.get("src_ip") is None and s["metric"] == "packets_per_second"), None)
    check("aggregate series present", tot is not None and len(tot["points"]) >= 2)
    p.wait()

    print("== unblocking needs a CSRF token and a confirmation")
    url, hdr = "/api/mitigations/999/release", {"X-CSRFToken": token}
    for name, body, headers, want in (("no CSRF token", {"confirm": True}, None, 400), ("not confirmed", {}, hdr, 400), ("unknown block", {"confirm": True}, hdr, 404)):
        st, _, _ = req("POST", url, body=body, headers=headers)
        check(f"refused: {name} ({want})", st == want, st)

    print("== audit log and logout")
    with sqlite3.connect(f"file:{os.environ['SENTRY_DB_PATH']}?mode=ro", uri=True) as db:
        acts = {a for (a,) in db.execute("SELECT action FROM audit_logs")}
    check("audit log records sign-in and failed sign-in", {"login_success", "login_failed"} <= acts, acts)
    st, _, _ = req("POST", "/logout", form={"csrf_token": token})
    check("logout", st == 302, st)
    st, _, _ = req("GET", "/api/overview")
    check("session invalid after logout (401)", st == 401, st)
    print(f"WEB RESULT: {results['pass']} passed, {results['fail']} failed")
    return 1 if results["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
