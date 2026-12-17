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
PAGES = ["dashboard", "topology", "policies", "threats", "incidents", "mitigations", "analytics", "audit"]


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
        page.on("console", lambda m: m.type == "error" and problems.append(f"{current['name']}: console: {m.text}"))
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
            ok = page.locator("#chart-switch .table-wrap:not(.hidden) tbody tr").count() > 0
            print(f"{'PASS' if ok else 'FAIL'}  ui chart table view")
            passed += ok
        browser.close()

    for p_ in problems:
        print(f"  problem: {p_}")
    print(f"UI RESULT: {passed} passed, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
