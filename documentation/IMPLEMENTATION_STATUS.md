# SENTRY-NG — Implementation Status

Legend: ✅ verified · 🟡 in progress · ⏳ not started · ⛔ blocked

Last updated: 2026-12-16

## Phase summary

| Phase | Status | Notes |
|---|---|---|
| 1 Environment & feasibility | 🟡 | Inspection and docs done; Linux environment install awaiting approval |
| 2 Virtual network | ⏳ | |
| 3 SDN controller | ⏳ | |
| 4 Security engine | ⏳ | |
| 5 Intent engine | ⏳ | |
| 6 Web application | ⏳ | |
| 7 Advanced features | ⏳ | |
| 8 Integration & testing | ⏳ | |
| 9 Documentation & presentation | ⏳ | |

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

| Risk | Mitigation | Verify in |
|---|---|---|
| WSL2 kernel may lack `openvswitch` module | Largely resolved: the module is present (`CONFIG_OPENVSWITCH=m`). Userspace datapath stays as the fallback | Phase 2 (load it for real) |
| Low free RAM (~0.6 GB at inspection) | Cap WSL at 3 GB; close Chrome tabs during labs and demo | Phase 1–2 |
| C: has only 8.9 GB free | Install the distro on D: | Phase 1 |
| OS-Ken install on Python 3.10 | Fall back to Ryu with pinned dependencies | Phase 3 |
| Meter support in the chosen datapath | OVS queues + `set_queue` | Phase 3 |
