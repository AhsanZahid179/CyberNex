"""Live Demo and false-address checks on the running lab. Run by scripts/gate_demo.sh as root.

Usage: python3 scripts/demo_gate.py USERNAME   (password on stdin)
"""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web_gate import check, csrf_from, flows, jbody, lab, req, results, sh, wait  # noqa: E402

WEB = "curl -s -o /dev/null --max-time 3 http://10.0.0.10/"
IP = {"tester": "10.0.0.66", "client_3": "10.0.0.3", "client_4": "10.0.0.4"}
SWITCH = {"tester": "s1", "client_3": "s2", "client_4": "s2"}


def main():
    user, password = sys.argv[1], sys.stdin.readline().rstrip("\n")
    req("POST", "/login", form={"username": user, "password": password, "csrf_token": csrf_from("/login")})
    hdr = {"X-CSRFToken": csrf_from("/dashboard")}
    call = lambda m, p, b=None: (lambda r: (r[0], jbody(r[2])))(req(m, p, body=b, headers=hdr))  # noqa: E731
    state = lambda: call("GET", "/api/demo")[1] or {}  # noqa: E731
    last = lambda: (state().get("runs") or [{}])[-1]  # noqa: E731
    active = lambda: (call("GET", "/api/mitigations")[1] or {}).get("active", [])  # noqa: E731
    blocked = lambda h: f"priority=2000,ip,nw_src={IP[h]} actions=drop" in flows(SWITCH[h])  # noqa: E731
    reach = lambda: (call("POST", "/api/demo/probe", {})[1] or {}).get("reached")  # noqa: E731

    def release():
        for m in active():
            call("POST", f"/api/mitigations/{m['id']}/release", {"confirm": True})
        wait(lambda: not active(), 5)

    st, _ = call("POST", "/api/policies", {"name": "Rydex website protection", "target": "web_server",
                 "metric": "http_requests_per_second", "threshold": 50, "duration_seconds": 3, "response": "temporary_block",
                 "block_duration_seconds": 30, "enabled": True})
    check("website policy created", st == 201, st)
    check("protection turned on", call("PUT", "/api/settings", {"safe_mode": False, "confirm": True})[0] == 200)
    call("POST", "/api/demo/visitors", {"on": True})
    time.sleep(8)
    quiet = [p["ms"] for p in state().get("visitor_points", [])[-5:] if p["ms"]]
    check("visitors load the page fast before the attack (< 100 ms)", quiet and max(quiet) < 100, quiet)

    print("== website preview does not slow the visitor")
    t0 = time.time()
    loads = [subprocess.Popen(["curl", "-s", "-o", os.devnull, f"http://127.0.0.1:8080/img/{n}.png"]) for n in
             ("Background-home", "part1", "part2", "part3", "part4", "part5")]
    for p in loads:
        p.wait()
    time.sleep(1.5)
    during = [p["ms"] for p in state()["visitor_points"] if p["t"] > t0 and p["ms"]]
    print(f"  preview pictures took {time.time() - t0 - 1.5:.1f} s; visitor page load up to {max(during)} ms")
    check("visitor page load stays under 100 ms while the preview loads", max(during) < 100, during)

    for scenario, hosts in (("flood", ["tester"]), ("group", ["tester", "client_3", "client_4"]), ("password", ["tester"])):
        print(f"== {scenario}")
        wait(lambda: not state().get("busy"), 60)
        st, _ = call("POST", "/api/demo/start", {"scenario": scenario})
        check(f"{scenario}: attack starts", st == 200, st)
        wait(lambda: last().get("blocked_at"), 45)
        r = last()
        took = r["blocked_at"] - r["attack_at"] if r.get("blocked_at") else None
        print(f"  blocked after {took and round(took, 1)} s by {r.get('method')}; peak {r.get('peak_rps')}/s")
        check(f"{scenario}: drop rule on the switch for every attacker", all(blocked(h) for h in hosts))
        check(f"{scenario}: attacker cannot open the website", reach() is False)
        check(f"{scenario}: client_2 can open the website", lab("client_2", WEB) == 0)
        wait(lambda: last().get("ended_at"), 45)
        check(f"{scenario}: website recovered for the visitor", wait(lambda: last().get("recovered_at"), 10))
        release()
        check(f"{scenario}: access works after unblocking", reach() is True)
        time.sleep(9)
        check(f"{scenario}: not blocked again", not active() and not any(blocked(h) for h in hosts))

    print("== attacker who pauses (1 s on, 2 s off)")
    wait(lambda: not state().get("busy"), 60)
    time.sleep(20)
    p = subprocess.Popen("python3 network/labctl.py run tester -- python3 network/demo_traffic.py flood --dst 10.0.0.10 --profile "
                         + ",".join(["200:1,1:2"] * 10), shell=True, stdout=subprocess.DEVNULL)
    check("pausing attacker is blocked", wait(lambda: blocked("tester"), 36, 0.3))
    method = (call("GET", "/api/incidents")[1] or [{}])[0].get("detection_method")
    print(f"  method: {method}")
    p.wait()

    print("== blocked attacker changes its address")
    check("still blocked before the change", lab("tester", WEB) != 0)
    use = lambda old, new: (lab("tester", f"ip addr del {old}/24 dev tst-eth0"), lab("tester", f"ip addr add {new}/24 dev tst-eth0"))  # noqa: E731
    current = IP["tester"]
    try:
        for new, name in (("10.0.0.77", "an unused address"), ("10.0.0.1", "the administrator's address"), ("10.0.0.2", "client_2's address")):
            use(current, new)
            current = new
            got = lab("tester", WEB) == 0
            ping = lab("tester", "ping -c2 -W1 10.0.0.10") == 0
            check(f"with {name} ({new}) it cannot reach the website", not got and not ping, f"http={got} ping={ping}")
            check("  the real admin_ws and client_2 still can", lab("admin_ws", WEB) == 0 and lab("client_2", WEB) == 0)
    finally:
        use(current, IP["tester"])
    print(sh("ovs-ofctl -O OpenFlow13 dump-flows s1 table=1 | grep priority=5"), end="")
    release()
    check("with its own address, unblocked, it can again", wait(lambda: lab("tester", WEB) == 0, 12))
    check("admin_ws was never blocked", not any(m["source_ip"] == "10.0.0.1" for m in (call("GET", "/api/mitigations")[1] or {}).get("recent", [])))
    a = call("GET", "/api/analytics")[1] or {}
    print("  alert to block by method:", {k: round(v["mean"], 1) for k, v in a.get("mitigation_latency_by_method", {}).items()})
    print(f"DEMO RESULT: {results['pass']} passed, {results['fail']} failed")
    return 1 if results["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
