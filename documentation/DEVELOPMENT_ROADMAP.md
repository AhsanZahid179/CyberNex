# SENTRY-NG — Development Roadmap

Each phase ends with a **verification gate**. The next phase starts only once the gate passes,
with evidence recorded in `IMPLEMENTATION_STATUS.md`.

| Phase | Goal | Verification gate |
|---|---|---|
| 1 Environment & feasibility | WSL2 + Ubuntu 22.04 on D:, Git, Python 3.10 venv, repo skeleton | `wsl -l -v` shows Ubuntu-22.04 v2; `python3 --version`; `git --version`; systemd active |
| 2 Virtual network | Mininet + OVS, two-switch topology, lab web server | `sudo mn --test pingall` passes; custom topology `pingall` 0% loss with a standalone switch; `curl` from h1 to srv succeeds; OVS datapath mode recorded |
| 3 SDN controller | OS-Ken app: OF1.3 handshake, L2 forwarding, stats, block rule | Switches connect to OS-Ken; pingall through controller; flow stats received; a test drop rule installed by cookie, seen in `ovs-ofctl -O OpenFlow13 dump-flows`, ping from blocked host fails while others succeed; rule removed and ping recovers; meter support checked |
| 4 Security engine | Monitoring, threshold detection, mitigation, expiry, recovery | Unit tests for rate calculation (resets, gaps), detector state machine, decision guards; scripted lab run: tester exceeds threshold → rule installed on s1 → legitimate h3 still reaches srv → rule expires → recovered |
| 5 Intent engine | Policy builder, validator, restricted NL parser, policy store | Unit tests: valid intents compile, invalid/ambiguous intents rejected with reasons, conflicts detected; policy drives Phase 4 engine end-to-end |
| 6 Web application | Auth, APIs, all 9 pages with live data | Security tests (CSRF, auth required on every route, lockout, headers, XSS output encoding); every dashboard number traced to a backend source |
| 7 Advanced | Adaptive detection, explainability, QoS, reporting | Adaptive vs threshold evaluated on the same recorded workloads; QoS rule shown to protect admin traffic under load |
| 8 Integration & testing | Full scenarios A and B, failure tests, measurements | Scenario A/B scripts run repeatably (≥5 runs each); controller/switch/backend restart tests; results exported |
| 9 Documentation & presentation | Report, diagrams, ERD, results, slides | Every claimed number references a stored experiment run |

## Phase 1 — Detailed Steps

1. ✅ Inspect workspace and machine (done 2026-12-16).
2. ✅ Write initial documentation (this set).
3. ⏳ **Needs approval:** install WSL2 and Ubuntu 22.04 on D: (admin rights, possible reboot).
4. ⏳ Configure `.wslconfig` (memory cap ~3 GB, swap 2 GB) and enable systemd in `/etc/wsl.conf`.
5. ⏳ In Ubuntu: `apt update`, install `git python3-venv python3-pip`. No other packages yet.
6. ⏳ Create venv `~/.venvs/sentry-ng`; `git init` the repo; add `.gitignore`, `.env.example`, `README.md`.
7. ⏳ Record versions and results in `IMPLEMENTATION_STATUS.md`.

## Phase 2 — Package List (installed only when Phase 2 starts)
`mininet`, `openvswitch-switch`, `iperf3`, `curl` (apt). Nothing else until a phase needs it.
