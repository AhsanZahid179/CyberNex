# SENTRY-NG — System Architecture (initial design)

Status: **proposed** — will be revised as Phases 2–3 verify assumptions on the real environment.

## 1. Runtime Layout

Everything that touches the network runs inside **Ubuntu 22.04 on WSL2**. The administrator uses a
browser on Windows, reaching the dashboard through WSL2 localhost forwarding.

```
 Windows host
 ┌──────────────────────────────────────────────────────────────────────────────┐
 │  Browser ──HTTPS/HTTP (localhost only)──┐                                    │
 │                                         │                                    │
 │  WSL2 · Ubuntu 22.04                    ▼                                    │
 │  ┌────────────────────────────────────────────────────────────────────────┐  │
 │  │  [P2] Backend process (Flask + Flask-SocketIO, threading mode)         │  │
 │  │     auth · REST API · dashboard · intent engine · detection engine     │  │
 │  │     decision engine · recovery scheduler · audit · SQLite (SQLAlchemy) │  │
 │  │            │ REST (127.0.0.1:8081, bearer token)    ▲ Unix socket      │  │
 │  │            ▼                                        │ (HTTP metrics)   │  │
 │  │  [P1] Controller process (OS-Ken app, OpenFlow 1.3, 127.0.0.1:6653)    │  │
 │  │     switch manager · L2 forwarding · stats poller · flow manager       │  │
 │  │     (managed-rule registry, cookies, priorities, verification)         │  │
 │  │            │ OpenFlow 1.3                           │                  │  │
 │  │            ▼                                        │                  │  │
 │  │  [P3] Mininet + Open vSwitch                        │                  │  │
 │  │      s1 ─────────── s2                              │                  │  │
 │  │     / | \          / | \                            │                  │  │
 │  │   h1 h2 tst      h3 h4 srv ── lab web server ───────┘                  │  │
 │  └────────────────────────────────────────────────────────────────────────┘  │
 └──────────────────────────────────────────────────────────────────────────────┘
```

Three processes, each with one job:

| Process | Owns | Must never |
|---|---|---|
| P1 Controller (OS-Ken) | OpenFlow sessions, forwarding, flow/port stats, rule install/remove/verify | Make policy decisions; accept requests from anything but the backend |
| P2 Backend | Users, policies, detection, decisions, incidents, audit, DB, dashboard | Talk OpenFlow directly; let the browser reach the controller |
| P3 Mininet/OVS | Emulated data plane, lab hosts, web server | Have a route to any real network |

## 2. Initial Topology (configurable in `network/network_config.py`)

| Node | Role | IP (planned) | Switch |
|---|---|---|---|
| h1 | Admin workstation (protected / allowlisted) | 10.0.0.1 | s1 |
| h2 | Client | 10.0.0.2 | s1 |
| tst | Isolated traffic-testing host | 10.0.0.66 | s1 |
| h3 | Client | 10.0.0.3 | s2 |
| h4 | Client | 10.0.0.4 | s2 |
| srv | University web server | 10.0.0.10 | s2 |

Mininet is started **without** NAT or a link to the host network, so lab traffic cannot leave it.

## 3. Measurement Sources (kept separate on purpose)

| Source | What it measures | How | Label in UI |
|---|---|---|---|
| Switch flow stats (OpenFlow `OFPFlowStatsRequest`) | packets/bytes per flow → pps, bps per source | Counter deltas over the polling interval, reset-aware | "Switch-measured" |
| Switch port stats (`OFPPortStatsRequest`) | per-port rx/tx, drops | Counter deltas | "Switch-measured" |
| Web server metrics | HTTP requests and failed logins per source per second | The lab web server counts requests and exposes them over a **Unix domain socket** (shared filesystem, no network exposure) | "Server-reported" |

OpenFlow counters never become "HTTP requests per second". A policy names its metric, and the
detector only evaluates it against the matching source.

Counter handling: if a counter goes backwards (flow re-installed / switch reconnect) the sample
is discarded and the baseline restarted. Missing or late samples mark the window *incomplete*;
an incomplete window can raise WARNING but never CRITICAL.

## 4. Security Pipeline

```
 samples ─► Detection (per source × policy, sliding window; plus groups of sources)
              │  NORMAL / WARNING / CRITICAL + evidence
              ▼
           Decision Engine
              │  checks: safe mode · allowlist · policy allows action · dedupe ·
              │          cooldown/flap guard · target host/switch known
              ▼
           Mitigation (backend → controller REST)
              │  controller builds narrowest match (eth_type, ipv4_src[, ipv4_dst, ip_proto, tcp_dst])
              │  install on ingress switch of the source, cookie + priority, hard_timeout as backstop
              │  barrier → read back flow → report installed/failed
              ▼
           Incident record + explanation ─► dashboard (Socket.IO) + audit log
              ▼
           Recovery scheduler: on expiry remove rule → re-evaluate → recovered / re-escalated
```

## 5. OpenFlow Rule Conventions

| Priority | Purpose | Owner |
|---|---|---|
| 0 | table-miss → controller | controller |
| 10 | learned L2/L3 forwarding | controller |
| 100 | QoS / prioritisation | SENTRY-NG managed |
| 1000 | rate limit (meter) | SENTRY-NG managed |
| 2000 | block (drop) | SENTRY-NG managed |

- Every managed rule carries a cookie in the SENTRY-NG namespace (high 16 bits fixed,
  low bits = DB rule id). Deletes always use `cookie` + `cookie_mask`, so unrelated flows are
  never touched.
- Temporary rules get `hard_timeout` slightly longer than the planned expiry as a backstop if
  the backend dies; the recovery scheduler normally removes them first and records why.
- Permanent / administrator-created rules are never removed by the recovery engine.

## 6. Controller ↔ Backend Interface

- Controller REST bound to `127.0.0.1` only, bearer token from environment variable.
- Narrow, typed endpoints (e.g. `GET /switches`, `GET /hosts`, `GET /stats`, `POST /rules/block`,
  `POST /rules/ratelimit`, `DELETE /rules/{id}`); no generic "install arbitrary flow" endpoint.
- Controller re-validates every request (known DPID, valid IPv4, not protected, action type allowed).

## 7. Restart / Failure Behaviour (target)

- Backend restart: active rules are loaded from DB and reconciled with the switches' actual
  managed flows (cookie dump). Orphans are removed; missing rules are marked failed.
- Switch reconnect: controller re-installs table-miss; backend reconciles managed rules.
- Controller down: dashboard shows "controller disconnected"; detection continues in monitor-only.
- Safe mode: detection and alerting stay on, automated enforcement is off.

## 8. Components to Be Documented Later
Use-case, DFD, sequence diagrams and ERD are produced in Phase 9 from the implemented system.
