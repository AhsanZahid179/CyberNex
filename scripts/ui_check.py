"""Browser-level UI check (headless Chromium via Playwright, dev-only venv .venv-ui).

Signs in like a user, opens every page, waits for its scripts to load live data, and fails on
any console error, uncaught exception, CSP violation or failed same-origin request. Saves a
full-page screenshot of each page.

    .venv-ui/bin/python scripts/ui_check.py USERNAME OUTDIR [--tag NAME]   (password on stdin)
"""
import os
import sys

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:5000"
PAGES = ["demo", "dashboard", "topology", "policies", "threats", "incidents", "mitigations", "analytics", "audit"]


def main() -> int:
    user, outdir = sys.argv[1], sys.argv[2]
    tag = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else ""
    password = sys.stdin.readline().rstrip("\n")
    os.makedirs(outdir, exist_ok=True)
    problems, passed = [], 0

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        page = ctx.new_page()
        current = {"name": "login"}
        # During the idle test the server answers 401 once the session has expired (that is the
        # point of the test); Chromium logs those responses as console errors.
        page.on("console", lambda m: m.type == "error"
                and not (current["name"] == "idle" and "status of 401" in m.text)
                and problems.append(f"{current['name']}: console: {m.text}"))
        page.on("pageerror", lambda e: problems.append(f"{current['name']}: exception: {e}"))
        # ERR_ABORTED = a poll still in flight when the test navigates away: not an app failure
        page.on("requestfailed", lambda r: r.url.startswith(BASE) and "ERR_ABORTED" not in (r.failure or "") and problems.append(
            f"{current['name']}: request failed: {r.url} {r.failure}"))
        page.on("response", lambda r: r.url.startswith(BASE) and r.status >= 400 and r.status != 401 and problems.append(
            f"{current['name']}: HTTP {r.status} {r.url}"))

        page.goto(f"{BASE}/login")
        page.screenshot(path=f"{outdir}/{tag}login.png")
        page.fill("#username", user)
        page.fill("#password", password)
        page.click("button[type=submit]")
        page.wait_for_url(f"{BASE}/dashboard")

        for name in PAGES:
            current["name"] = name
            before = len(problems)
            page.goto(f"{BASE}/{name}")
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(2500)  # let polling loaders render live data
            # the topbar must have been filled from /api/overview by page scripts
            pill = page.text_content("#ctrl-pill") or ""
            if "checking" in pill:
                problems.append(f"{name}: topbar never updated ({pill.strip()})")
            page.screenshot(path=f"{outdir}/{tag}{name}.png", full_page=True)
            if len(problems) == before:
                passed += 1
                print(f"PASS  ui {name}")
            else:
                print(f"FAIL  ui {name}")

        # interactions: incident detail dialog and chart table toggle
        current["name"] = "incident-detail"
        page.goto(f"{BASE}/incidents")
        page.wait_for_timeout(1500)
        rows = page.locator("#incident-rows tr.clickable")
        if rows.count():
            rows.first.click()
            page.wait_for_selector("#detail-dialog[open]", timeout=5000)
            page.wait_for_timeout(400)
            page.screenshot(path=f"{outdir}/{tag}incident-detail.png")
            ok = page.locator("#detail-body ol.steps li").count() >= 3
            print(f"{'PASS' if ok else 'FAIL'}  ui incident decision trail ({page.locator('#detail-body ol.steps li').count()} steps)")
            passed += ok
            if not ok:
                problems.append("incident detail: decision trail missing")
        else:
            print("SKIP  ui incident detail (no incidents in this database)")
        current["name"] = "dashboard-table"
        page.goto(f"{BASE}/dashboard")
        page.wait_for_timeout(2500)
        btn = page.locator("#chart-switch .link-btn")
        if btn.count():
            btn.first.click()
            # the dashboard refreshes every 5 s: the table must survive several refreshes
            page.wait_for_timeout(12000)
            rows = page.locator("#chart-switch .chart-table:not(.hidden) tbody tr").count()
            label = page.text_content("#chart-switch .link-btn") or ""
            ok = rows > 0 and label.strip() == "Hide table"
            print(f"{'PASS' if ok else 'FAIL'}  ui chart table stays open across refreshes ({rows} rows, button '{label.strip()}')")
            passed += ok
            if not ok:
                problems.append("dashboard: chart table closed by a refresh")
            page.screenshot(path=f"{outdir}/{tag}dashboard-table.png", full_page=True)
            page.locator("#chart-switch .link-btn").click()
        else:
            print("SKIP  ui chart table (no traffic data)")

        current["name"] = "dashboard-tabs"
        page.click(".seg [data-view=http]")
        page.wait_for_timeout(300)
        ok = page.locator("#chart-http").is_visible() and not page.locator("#chart-switch").is_visible() \
            and "HTTP" in (page.text_content("#chart-title") or "")
        page.wait_for_timeout(6000)  # a refresh must not switch the view back
        ok = ok and page.locator("#chart-http").is_visible()
        print(f"{'PASS' if ok else 'FAIL'}  ui traffic view switch (Packets / HTTP)")
        passed += ok
        if not ok:
            problems.append("dashboard: traffic view switch")
        page.click(".seg [data-view=switch]")

        current["name"] = "dashboard-event"
        ev = page.locator("#events tr.clickable")
        if ev.count():
            ev.first.click()
            page.wait_for_selector("#detail-dialog[open]", timeout=5000)
            ok = "Explanation" in (page.text_content("#detail-body") or "")
            page.screenshot(path=f"{outdir}/{tag}dashboard-event.png")
            page.click("#detail-close")
            print(f"{'PASS' if ok else 'FAIL'}  ui dashboard event details")
            passed += ok
            if not ok:
                problems.append("dashboard: event detail missing explanation")
        else:
            print("SKIP  ui dashboard event details (no events)")

        if "--idle-test" in sys.argv:
            # needs the web app started with SENTRY_IDLE_MINUTES=1. No input from here on:
            # background refreshes continue, but must not keep the session alive.
            current["name"] = "idle"
            page.goto(f"{BASE}/dashboard")
            page.wait_for_selector("#idle-warning:not(.hidden)", timeout=60000)
            page.screenshot(path=f"{outdir}/{tag}idle-warning.png")
            page.click("#idle-stay")
            page.wait_for_timeout(1500)
            stayed = page.url.endswith("/dashboard") and not page.locator("#idle-warning").is_visible()
            print(f"{'PASS' if stayed else 'FAIL'}  ui idle warning shown, 'Stay signed in' keeps the session")
            passed += stayed
            page.wait_for_url(f"{BASE}/login", timeout=90000)
            page.wait_for_timeout(500)
            msg = page.text_content(".flash") or ""
            out = "inactivity" in msg
            page.screenshot(path=f"{outdir}/{tag}idle-signed-out.png")
            print(f"{'PASS' if out else 'FAIL'}  ui signed out after inactivity ('{msg.strip()}')")
            passed += out
            r = page.request.get(f"{BASE}/api/overview")
            gone = r.status == 401
            print(f"{'PASS' if gone else 'FAIL'}  ui session really ended (API {r.status})")
            passed += gone
            for name, good in (("idle warning", stayed), ("idle sign-out", out), ("session ended", gone)):
                if not good:
                    problems.append(f"idle: {name}")
        browser.close()

    for p_ in problems:
        print(f"  problem: {p_}")
    print(f"UI RESULT: {passed} passed, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
