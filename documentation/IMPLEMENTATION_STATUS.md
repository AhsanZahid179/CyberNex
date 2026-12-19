# SENTRY-NG — Implementation Status

Legend: ✅ verified · 🟡 in progress · ⏳ not started · ⛔ blocked

Last updated: 2026-12-19

## Added after Phase 9 (branch `live-demo`)

Live Demo page with the Rydex website, held blocks, attacker device details, access test, PDF report, presentation
view and the How it works page. The Threat Monitor page became the "Happening now" filter on Incidents.
Checked on 2026-12-19: 125 unit tests; every page and button in a browser rehearsal with a simulated controller;
attack, block, access test and unblock, plus a timed block and a rate limit, on the real lab switches.
The phase gates and the resilience suite below were last run on 2026-12-17, before these changes.

## Phase summary

| Phase | Status | Verified by (final re-run on 2026-12-17, same code as commit 31571bf+) |
|---|---|---|
| 1 Environment & feasibility | ✅ | WSL2 Ubuntu 22.04 on D:, systemd, kernel OVS datapath, 3 GB RAM cap (log below) |
| 2 Virtual network | ✅ | Mininet lab self-test (pingall 0 % loss, HTTP 200); exercised by every later gate |
| 3 SDN controller | ✅ | `scripts/gate_phase3.sh` **30/30** — `evidence/gate_phase3_20261217T100528Z.txt` |
| 4 Security engine | ✅ | `scripts/gate_phase4.sh` **19/19** — `evidence/gate_phase4_20261217T100652Z.txt` |
| 5 Intent engine | ✅ | `scripts/gate_phase5.sh` **12/12** — `evidence/gate_phase5_20261217T100928Z.txt` (earlier files: the runs that found and fixed Phase 5 bugs) |
| 6 Web application | ✅ | `scripts/gate_phase6.sh` **51/51** — `evidence/gate_phase6_20261217T101144Z.txt`; browser check 10/10 online and offline |
| 7 Advanced features | ✅ | Adaptive baseline detection: 11 unit tests + 5/5 live detections of a sub-threshold flood (Phase 8) |
| 8 Integration & testing | ✅ | 25 experiment runs (`experiments/results/`), resilience **18/18** (`evidence/resilience_20261217T095956Z.txt`), **107** unit tests, browser check 39/39 (incl. inactivity sign-out) |
| 9 Documentation | ✅ | README, `.env.example`, this file, screenshots; presentation slides not made |

## What exists (Phases 2–8)

| Area | Implementation | Evidence |
|---|---|---|
| Lab | 2 OVS switches (s1, s2, OpenFlow 1.3, fail-mode secure), 6 hosts on 10.0.0.0/24, lab web server on web_server:80 with request counters on a 0600 Unix socket; optional tc-shaped s1–s2 trunk for experiments | gate 3 |
| Controller | OS-Ken app: table 0 security (drop prio 2000, meter prio 1000), table 1 learning forwarding; per-source flow stats; rules installed with barrier + read-back, cookie namespace 0x53E7; REST on 127.0.0.1:8081 with bearer token; unknown DPIDs rejected | gate 3 |
| Engine | Measures switch pps/bps per source and server HTTP rps and failed logins; fixed or adaptive detection per source, plus group detection (sources under the limit that exceed 1.5x of it together) with sustained-evidence rule; decision guards (safe mode, protected hosts, lab-only sources, controller down, duplicates, flapping escalation); verified install, timed expiry with a switch hard-timeout backstop, reconciliation against the switches | gates 4–5, resilience |
| Intents | Restricted natural-language intent → previewed policy with listed assumptions → strict validation | gate 5, unit tests |
| Web | Flask on waitress, Argon2id, CSRF, lockout, strict CSP, SameSite=Strict sessions (30 min), 9 pages, manual block/rate-limit with confirmation, live status pills | gate 6, UI check, screenshots |
| Experiments | `experiments/runner.py` (fresh DB per run), `experiments/resilience.py` | `experiments/results/summary.md` |

## Phase 8 results (5 runs per scenario, 10 Mbit/s trunk, mean ± sd)

The tester floods UDP (500-byte packets) at the web server across the trunk; client_2 makes
10 HTTP requests/s and pings 5/s during the 20 s attack window; client_3 sends variable
legitimate UDP (100–350 pkt/s) the whole time as a false-positive probe. Policy: 2000 pkt/s for
3 s → block 20 s. Times are measured from the first attack packet.

| Scenario | Detected | Missed | False mitigations | Detection (s) | Block installed (s) | Legit HTTP p95 (ms) | Legit ping RTT (ms) |
|---|---|---|---|---|---|---|---|
| A0 no attack | — | — | 0 | — | — | 1.96 ± 0.10 | 0.07 ± 0.00 |
| A flood 4000 pkt/s, no enforcement | 5/5 | 0 | 0 | 2.31 ± 0.03 | — | 69.78 ± 0.06 | 67.45 ± 0.04 |
| B flood 4000 pkt/s, fixed threshold | 5/5 | 0 | 0 | 2.28 ± 0.02 | 4.29 ± 0.02 | 69.27 ± 0.15 | 14.58 ± 0.05 |
| B sub-threshold 1500 pkt/s, fixed | 0/5 | 5 | 0 | — | — | 1.77 ± 0.07 | 0.13 ± 0.01 |
| B sub-threshold 1500 pkt/s, adaptive | 5/5 | 0 | 0 | 2.01 ± 0.47 | 4.03 ± 0.47 | 1.93 ± 0.09 | 0.12 ± 0.02 |

Reading the numbers honestly:
* Enforcement cut average legitimate ping RTT from 67 ms to 15 ms over the window. The HTTP
  p95 stays near 69 ms in B because the 4 s before the block are congested, and p95 over a
  20 s window includes them.
* No legitimate request failed in any scenario: the shaped link queues rather than drops at
  this load, so the harm of an undefended flood here is latency, not loss.
* "Detection" is when the incident opened (a WARNING already counts if it later became
  CRITICAL); the block follows after the policy's 3 s sustain period plus one engine cycle.
* The fixed threshold never sees a 1500 pkt/s flood under a 2000 pkt/s policy (by design);
  the adaptive baseline, learned from 30 s of 100 pkt/s, does, and it raised no false
  mitigation against client_3's varying traffic in any run.

## Resilience (`experiments/resilience.py`, 18/18)

| Restart during an active block | Observed |
|---|---|
| Controller | Block stays on the switch (fail-secure); forwarding continues; after reconnect the mitigation is still tracked |
| Engine | Mitigation picked up from the database and removed exactly on schedule (installed 09:58:44, released at 45 s) |
| Switches (whole lab) | Rule lost with the switch; the engine records `switch_deleted`; a continuing attack is blocked again within ~5 s |

The switch-restart case found a real bug (first run 17/18, `evidence/resilience_20261217T095502Z.txt`):
the controller kept a stale registry entry and refused to block the same source again
("source already restricted"). Fixed in commit 31571bf.

## Accepted risks and limitations

| Item | Why accepted / what limits it |
|---|---|
| ~~Session refreshed by dashboard polling~~ | **Fixed 2026-12-17:** only real input (pointer, keys, scroll) and page loads count as activity; sign-out after 15 min idle (warning 60 s before) and 8 h after sign-in. Unit tests + browser test with a 1 min timeout |
| Session cookie not `Secure` | The app serves plain HTTP on loopback only; set `SENTRY_COOKIE_SECURE=true` behind HTTPS |
| A local process could connect to 127.0.0.1:6653 claiming a configured DPID | OpenFlow listens on loopback only; anyone able to do this already has a local account on the lab machine |
| Group detection needs each source above 25% of the limit | Floods spread more thinly, and spoofed sources, are not caught; several busy honest sources could look like a group. Rehearsed with three sources |
| Experiments are single-machine | Absolute latencies reflect WSL2 on a laptop; comparisons between scenarios are the meaningful result |

## Phase 1 log

| Date | Item | Result | Evidence |
|---|---|---|---|
| 2026-12-16 | Workspace inspection | ✅ | `CYBERNEX` was empty; no existing files at risk |
| 2026-12-16 | Machine inspection | ✅ | Win 11 Pro 26300 x64; i5-10400H 4C/8T; 7.6 GB RAM; C: 8.9 GB free, D: 108 GB free; hypervisor + VBS running |
| 2026-12-16 | Linux availability | ✅ checked | WSL not installed; no VirtualBox/VMware/Docker |
| 2026-12-16 | Tooling | ✅ checked | Git missing; Python 3.14.6 (Windows, not used by project); Node, VS Code, winget present |
| 2026-12-16 | Initial documentation | ✅ | 6 files in `documentation/` |
| 2026-12-16 | `.wslconfig` (3 GB RAM, 2 GB swap, 4 CPUs) | ✅ written | `C:\Users\Dell\.wslconfig`; takes effect once WSL is installed |
| 2026-12-16 | `wsl --install --no-distribution` (elevated) | ⛔ failed | Installer download returned **HTTP 403 Forbidden**; first attempt also exited 1 |
| 2026-12-16 | Workaround: official WSL 3.0.5 MSI from github.com/microsoft/WSL releases → `D:\WSL\installer\` | ✅ | 367,788,032 bytes (exact); Authenticode **Valid**, signer CN=Microsoft Corporation; one dropped connection resumed with `curl -C -` |
| 2026-12-16 | WSL MSI install (elevated) | ✅ | "Installation completed successfully"; `wsl --version` → WSL 3.0.5.0, kernel 6.18.58.1-1 |
| 2026-12-16 | Enable Virtual Machine Platform (`dism /enable-feature`) | ✅ needs reboot | DISM exit 3010 = success, restart required |
| 2026-12-16 | Ubuntu 22.04.5 WSL image → `D:\WSL\installer\ubuntu-22.04.5-wsl-amd64.wsl` | ✅ | Resumed after the reboot (cut off at 70 MB); 360,684,292 bytes; SHA256 matches Microsoft's DistributionInfo.json: `4499c4fe257f2fc83145b429ce211a0a43fd590e70d6261ede616210947d9f8f` |
| 2026-12-16 | Reboot (Virtual Machine Platform) | ✅ | Booted 21:54 |
| 2026-12-16 | `wsl --install --from-file … --location D:\WSL\Ubuntu-22.04 --name Ubuntu-22.04 --no-launch` | ✅ | WSL2; Ubuntu 22.04.5 LTS; kernel 6.18.58.1-microsoft-standard-WSL2 |
| 2026-12-16 | Distro checks | ✅ | systemd is PID 1 (image ships `systemd=true`); 2.9 GB RAM + 2 GB swap visible (`.wslconfig` cap applied); 4 CPUs; Python 3.10.12 |
| 2026-12-16 | Kernel support for the lab | ✅ | `CONFIG_OPENVSWITCH=m` (`modprobe -n openvswitch` resolves to nf_conncount, nsh, openvswitch .ko), `CONFIG_NET_SCH_HTB=m`, `CONFIG_VETH=y`, `CONFIG_NET_NS=y`: the **kernel OVS datapath** should work, so no userspace fallback is needed (confirm in Phase 2) |
| 2026-12-16 | Linux user `ahsan` (uid 1000, in `sudo`), default WSL user | ✅ | Created by the user; `/etc/wsl.conf` `[user] default=ahsan`; `whoami` → ahsan after restart |
| — | Git, venv, repo init | ⏳ | |

---

*The sections below are the historical log from Phase 1 and the early build, kept as written
at the time. Statements such as "not run against a live network yet" or "manual mitigation
returns 503" were true then and are superseded by the results above.*

## Environment-independent logic (built early, while WSL downloads)

This code has no Linux dependency. It is unit-tested now and gets wired into the controller and
backend in Phases 4–5. It has **not** been run against a live network yet.

| Module | Purpose | Tests |
|---|---|---|
| `network/network_config.py` | Single lab definition: hosts, IPs, MACs, switches, roles, protected hosts, validation | `tests/test_network_config.py` |
| `intent/policy_validator.py` | Strict policy validation (types, ranges, topology-aware targets, metric/target rules, conflicts) | `tests/test_policy_validator.py` |
| `intent/intent_parser.py` | Restricted NL intent → candidate policy with listed assumptions; always re-validated | `tests/test_intent_parser.py` |
| `security/rate_calculator.py` | Counter deltas → pps/bps with FIRST/DUPLICATE/RESET/GAP handling | `tests/test_rate_and_detection.py` |
| `security/detection_engine.py` | Fixed-threshold NORMAL/WARNING/CRITICAL; CRITICAL needs sustained, complete, contiguous evidence | `tests/test_rate_and_detection.py` |

| `security/decision_engine.py` | Assessment → action with guards (invalid/outside-lab/target/protected/unknown source, safe mode, controller down), duplicate suppression, alert cooldown, anti-flapping escalation, explanations | `tests/test_decision_and_recovery.py` |
| `security/recovery.py` | Active-mitigation registry; only automatic temporary rules expire; release history for flap detection | `tests/test_decision_and_recovery.py` |

Result 2026-12-16: `py -3.14 -B -m unittest discover -s tests -t .` → **40 tests, all passed**
(Windows Python 3.14). Re-run on Ubuntu's Python 3.10 once WSL is up; the code avoids
3.11+ features.

## Backend and dashboard (built early, at the user's request, 2026-12-16)

Built ahead of the roadmap order (Phase 6) because the user asked for it while WSL downloads.
It shows **only real data**: until the controller exists, every network figure is "n/a" or an
empty state, and the dashboard says why.

| Area | State | Evidence |
|---|---|---|
| DB schema (`database/`): administrators, login_attempts, security_policies, policy_history, network_devices, network_hosts, traffic_statistics, security_incidents, mitigation_actions, flow_rules, audit_logs, system_settings | ✅ created by `init_schema`; safe mode ON by default | backend tests |
| Auth: Argon2id, CSRF on forms and JSON, lockout (5/user, 20/IP per 15 min), generic errors, POST-only logout, session cleared on login, cookies HttpOnly + SameSite=Strict | ✅ tested | `tests/test_backend.py` |
| Security headers: strict CSP (no inline, no CDN), X-Frame-Options, nosniff, Referrer-Policy, no-store | ✅ tested | `tests/test_backend.py` |
| Policy API: create/update/enable/disable/soft-delete (confirmation required), conflicts, history, audit | ✅ tested | `tests/test_backend.py` |
| Intent preview + save from intent | ✅ tested (API + real browser) | tests + screenshots |
| Settings: safe-mode toggle needs confirmation; only whitelisted keys/ranges | ✅ tested | `tests/test_backend.py` |
| Controller client (loopback-only URL, bearer token, 2 s cache) | 🟡 disconnected path tested; connected path needs the Phase 3 controller | |
| Manual mitigation endpoints | ⛔ intentionally return 503 (audited) until the controller rule API exists | `tests/test_backend.py` |
| 9 pages: login, overview, topology, policies, threats, incidents, mitigation, analytics, audit/settings | ✅ rendered in headless Edge; no CSP or JS errors | screenshots in scratchpad |
| Traffic charts, incidents, mitigations, analytics | 🟡 render real DB data; empty until monitoring/engine run (Phases 3–4, 8) | |

Result 2026-12-16 (project venv, Python 3.14): `.venv\Scripts\python.exe -B -m unittest discover -s tests -t .`
→ **56 tests, all passed**.

Bugs found by the tests and fixed: the `create-admin` CLI lacked an app context; `/` was not
itself login-protected (it redirected via `/dashboard`).

## Open risks

| Risk | Mitigation | Outcome |
|---|---|---|
| WSL2 kernel may lack `openvswitch` module | Userspace datapath as fallback | ✅ resolved: kernel datapath works |
| Low free RAM (~0.6 GB at inspection) | Cap WSL at 3 GB; close Chrome tabs during labs and demo | ✅ all gates and 25 experiment runs completed within the cap |
| C: has only 8.9 GB free | Install the distro on D: | ✅ distro on D: |
| OS-Ken install on Python 3.10 | Fall back to Ryu with pinned dependencies | ✅ OS-Ken 5.0.0 in `.venv-controller` |
| Meter support in the chosen datapath | OVS queues + `set_queue` | ✅ OVS 2.17 kernel datapath meters work (rate-limit verified in gates 3, 5, 6) |
