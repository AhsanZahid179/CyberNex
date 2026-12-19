# SENTRY-NG — Intent-Based Self-Defending Network Using SDN

University NGN project: a virtual SDN lab (Mininet + Open vSwitch + an OS-Ken OpenFlow 1.3
controller) that turns administrator security intents into validated policies, measures real
traffic, detects violations, enforces narrowly scoped OpenFlow rules (drop or meter), and
recovers automatically. Everything shown on the dashboard comes from the live network or the
database; nothing is simulated or estimated.

Status of every phase, with evidence: `documentation/IMPLEMENTATION_STATUS.md`.

## Components

| Component | Runs as | Listens on | Code |
|---|---|---|---|
| SDN controller (OS-Ken, OpenFlow 1.3) | owner, `.venv-controller` | OpenFlow 127.0.0.1:6653, REST 127.0.0.1:8081 (bearer token) | `controller/` |
| Lab network (Mininet, 2 OVS switches, 6 hosts, lab web server) | root | isolated 10.0.0.0/24, no route out | `network/` |
| Security engine (measure → detect → decide → enforce → expire → reconcile) | owner, `.venv` | — | `security/` |
| Web dashboard (Flask on waitress) | owner, `.venv` | 127.0.0.1:5000 | `backend/`, `frontend/` |
| Database (SQLite, WAL, mode 0600) | shared | — | `database/` |

## Repository layout

| Path | Contents |
|---|---|
| `network/` | Topology definition, Mininet lab, lab web server, `labctl.py` (run commands in lab hosts), traffic generator (lab-only targets) |
| `controller/` | OS-Ken app: two-table pipeline, learning forwarding, per-source stats, verified block/meter rules, loopback REST API |
| `security/` | Rate calculation, fixed-threshold and adaptive-baseline detection, decision guards, mitigation service, engine service |
| `intent/` | Policy validator and restricted natural-language intent parser |
| `backend/` | Flask app: auth, JSON API, services, `serve.py` (waitress) |
| `frontend/` | Templates, CSS, page scripts, SVG charts (strict CSP: no inline script or style) |
| `database/` | SQLAlchemy models and schema |
| `scripts/` | `sentry.sh` service manager, `admin_tool.py` CLI, phase gates, UI check |
| `experiments/` | Experiment runner, resilience suite, recorded results |
| `tests/` | Unit and integration tests (`unittest`) |
| `documentation/` | Architecture, decisions, security requirements, status, gate evidence, screenshots |

## Setup (Ubuntu 22.04, e.g. WSL2)

```bash
sudo apt install mininet openvswitch-switch python3-venv curl
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
python3 -m venv .venv-controller && .venv-controller/bin/pip install -r requirements-controller.txt
cp .env.example .env    # then fill in SENTRY_SECRET_KEY and SENTRY_CONTROLLER_TOKEN
```

Create the database and the first administrator (password asked twice, at least 12 characters):

```bash
.venv/bin/flask --app backend.app init-db
.venv/bin/flask --app backend.app create-admin <username>
```

There are no default or built-in credentials. Never commit `.env`.

## Running

```bash
sudo bash scripts/sentry.sh start      # controller, lab, engine, web (or name one component)
sudo bash scripts/sentry.sh status
sudo bash scripts/sentry.sh stop
```

Open http://localhost:5000 and sign in. Logs are in `runtime/logs/`. You are signed out after
15 minutes without using the page (a "Still there?" warning appears 60 seconds before) and
8 hours after signing in; change this with `SENTRY_IDLE_MINUTES` / `SENTRY_SESSION_MAX_HOURS` in `.env`.

**Safe mode is ON by default.** Detection, incidents and alerts run, but no rule is installed
automatically until an administrator turns enforcement on (with confirmation) on the
Audit & Settings page. Manual restrictions from the Mitigation page always need confirmation,
and protected hosts (the web server and the admin workstation) can never be restricted.

### Demo

The **Live Demo** page runs everything below with one button: see `documentation/DEMO_SCRIPT.md`.
New to the project? Start with `documentation/TEAM_GUIDE.md` or the **How it works** page. By hand:

1. Intents & Policies: type an intent such as *"Protect the web server from any host sending
   more than 2000 packets per second for 3 seconds; block for 30 seconds"*, preview, save.
2. Audit & Settings: turn protection on (this is safe mode off).
3. Start a flood inside the lab:
   ```bash
   python3 network/labctl.py run tester -- python3 network/traffic.py udp --dst 10.0.0.10 --pps 4000 --seconds 30
   ```
4. Watch Overview, Incidents (decision trail) and Topology (host shown blocked).
   The block is removed when it expires and the incident closes once traffic is normal.

Command-line equivalents: `.venv/bin/python scripts/admin_tool.py --help`.

### Detection modes

* `fixed_threshold` (default): the policy threshold, sustained for its duration.
* `adaptive_baseline`: per-source EWMA baseline; after 20 normal samples the effective
  threshold becomes `min(policy threshold, max(0.5 × threshold, mean + 4σ))`. It can only make
  detection more sensitive, never less, and every alert explains the baseline it used.

## Tests and verification

```bash
.venv/bin/python -m unittest discover -s tests          # 125 tests
sudo bash scripts/gate_phase6.sh                        # live end-to-end web + enforcement gate
sudo python3 experiments/runner.py --runs 5             # Scenario A/B experiments (about 30 min)
sudo python3 experiments/resilience.py                  # controller / engine / switch restarts
sudo bash scripts/ui_scenario.sh                        # browser check of every page (needs .venv-ui)
```

Results: `experiments/results/summary.md`, `documentation/evidence/`, `documentation/screenshots/`.

## Safety

All traffic runs only inside the isolated Mininet network (10.0.0.0/24) on this machine; the
traffic generator refuses any target outside it. The controller API and the dashboard listen
on loopback only, and the configuration refuses any other address.
