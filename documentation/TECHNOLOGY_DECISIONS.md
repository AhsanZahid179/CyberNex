# SENTRY-NG — Technology Decisions

Each decision records what we chose, why, and what still has to be verified. "Verify" items are
not facts yet: they are checked in the phase named.

## Environment findings (2026-12-16)

| Item | Finding | Impact |
|---|---|---|
| OS | Windows 11 Pro 10.0.26300, x64 | Mininet/OVS cannot run natively → Linux needed |
| CPU | Intel i5-10400H, 4 cores / 8 threads | Enough for a 6-host Mininet lab |
| RAM | 7.6 GB total, ~0.6 GB free at inspection (Chrome, IDE) | **Tight.** Linux env must be memory-capped; close browser tabs during demos |
| Disk | C: 8.9 GB free · D: 108 GB free | **Put the Linux environment on D:** |
| Virtualization | Hypervisor present, VBS running | Hardware virtualization enabled; WSL2 will work. VirtualBox would run on top of Hyper-V (slower) |
| WSL | Not installed | Needs install (admin + likely reboot) |
| VirtualBox / VMware / Docker | Not installed | — |
| Git | Not installed on Windows | Use Git inside Ubuntu, or install Git for Windows |
| Python (Windows) | 3.14.6 with Flask, Flask-SocketIO, eventlet etc. installed globally | Not used for SENTRY-NG; left untouched |
| Node.js, VS Code, winget | Available | Not required by the stack |

## D1 — Linux environment: WSL2 + Ubuntu 22.04 LTS (on D:)

**Chosen** over a VirtualBox/VMware VM.

- WSL2 is a real Linux kernel in a lightweight Hyper-V VM; Hyper-V is already active here, so
  there is no conflict, and RAM is allocated dynamically (we cap it at ~3 GB in `.wslconfig`).
- A full VirtualBox VM needs a fixed 3–4 GB allocation plus a desktop, which this 7.6 GB
  machine cannot spare comfortably, and VirtualBox on top of Hyper-V is noticeably slower.
- Ubuntu 22.04 ships Python 3.10, Mininet 2.3.0 and Open vSwitch 2.17 as apt packages.

**Risks to verify in Phase 2**
1. *OVS kernel datapath.* Whether the stock WSL2 kernel provides the `openvswitch` module.
   If not: run OVS with the **userspace datapath** (`datapath='user'` / `netdev`). That needs no
   kernel module, supports OpenFlow 1.3 and meters, and is fast enough for this lab.
   Building a custom WSL kernel is a last resort.
2. *systemd* must be enabled in WSL (`/etc/wsl.conf`) so `openvswitch-switch` runs as a service.
3. *tc/netem* availability for Mininet `TCLink` bandwidth limits (used in experiments).

**Fallback:** if WSL2 cannot run Mininet reliably, use an Ubuntu 22.04 Server VM (no desktop,
2.5 GB RAM) in VirtualBox stored on D:.

## D2 — SDN controller: OS-Ken (Ryu API-compatible fork)

- Ryu has been unmaintained for years. On Python ≥ 3.10 it needs old pins (e.g. `eventlet==0.30.2`,
  old setuptools) and is fragile to install.
- OS-Ken is the OpenStack-maintained fork of Ryu. It has the same programming model
  (`app_manager.OSKenApp`, `ofp_event`, `set_ev_cls`, OpenFlow 1.3 parser) and supports
  current Python versions. Ryu tutorials and textbooks translate almost one-to-one.
- **Verify in Phase 3:** install into a venv on Python 3.10, connect a switch, receive
  `EventOFPSwitchFeatures`, install and read back a flow. If OS-Ken fails, fall back to Ryu with
  documented pins.

## D3 — OpenFlow 1.3 rate limiting: meters (verify), queues as fallback

- Preferred: OF1.3 meter (`OFPMeterMod`, band type DROP) + `OFPInstructionMeter`.
- **Verify in Phase 3** that the datapath in use (kernel or userspace) applies meters.
- Fallback: OVS linux-htb queues configured on egress ports + `set_queue` action.

## D4 — Backend: Flask 3 + Flask-SocketIO in threading mode

- Flask is simple, well understood and testable.
- Flask-SocketIO runs in **threading mode** with `simple-websocket`. eventlet is deprecated
  upstream and we do not want two eventlet loops (OS-Ken uses its own hub) to interact. Separate
  processes keep them apart regardless.
- Background engine loops (detection tick, recovery scheduler) run as managed threads in the
  backend process.

## D5 — Data: SQLite + SQLAlchemy 2.x

- One file, no server, enough for a single-admin lab. WAL mode is enabled for concurrent reads.
- Schema created through a versioned initialisation module. Alembic is added only if the schema
  starts changing after data exists that we must keep.

## D6 — Security libraries

| Need | Library |
|---|---|
| Password hashing | `argon2-cffi` (Argon2id) |
| Login/session | Flask sessions + `Flask-Login` |
| CSRF | `Flask-WTF` CSRFProtect (forms and JSON via header token) |
| Rate limiting / lockout | Small in-house limiter backed by the DB (login attempts must be persisted for audit anyway) |
| Security headers | Set explicitly in an `after_request` hook (CSP, X-Frame-Options, etc.) |
| Secrets | Environment variables via `.env` (gitignored), `.env.example` committed |

## D7 — Frontend: server-rendered Jinja templates + vanilla JS + own SVG charts (revised 2026-12-16)

- No SPA build chain. Pages are rendered by Flask; data comes from JSON APIs, polled every
  3–5 s (paused while the tab is hidden).
- **Changed from the original plan:** Chart.js and Cytoscape.js are *not* used. The charts
  needed are two single-series time lines and one small fixed topology, so a ~150-line SVG
  module (`frontend/static/js/chart.js`) and an SVG topology renderer are enough. This means
  no third-party JavaScript, no downloads over the slow link, and a strict CSP
  (`script-src 'self'`, no inline script or style). Each chart has a hover tooltip and a table view.
- Chart colours were checked with a palette validator against the navy surface `#131b2a`.
  Series slots blue `#338ced`, orange `#e76624` and aqua `#00a888` pass all checks. The status
  colours good/warning/critical are always shown with a text label.
- **Socket.IO deferred.** Polling is simpler and enough for a 6-host lab. Push updates can be
  added in Phase 6/8 if latency on the dashboard matters for the demo.

## D8 — Lab traffic tools

- `iperf3` for throughput and loss, plus a Python request generator for HTTP load.
- The generator has hard limits: it refuses any target outside the configured lab subnet
  (10.0.0.0/24), caps rate and duration, and runs only inside a Mininet host namespace.
- Scapy only where crafted packets are actually needed (e.g. specific test cases).

## D9 — Where the code lives

- The repository stays in `C:\Users\Dell\Desktop\CYBERNEX` so the Windows IDE can edit it.
  Ubuntu sees it at `/mnt/c/Users/Dell/Desktop/CYBERNEX`.
- The Python venv, the SQLite DB and runtime sockets live on the Linux filesystem
  (`~/.venvs/sentry-ng`, `/var/lib/sentry-ng`, `/run/sentry-ng`). The Windows-mounted drive is
  slow and does not support Unix sockets or Linux permissions properly.
- Alternative if file I/O through `/mnt/c` proves too slow: move the repo into the Ubuntu home
  and open it from the IDE over WSL remoting.
