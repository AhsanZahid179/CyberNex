# SENTRY-NG — Intent-Based Self-Defending Network Using SDN

University NGN project: a virtual SDN lab (Mininet + Open vSwitch + an OS-Ken OpenFlow 1.3
controller) that turns administrator security intents into validated policies, detects
violations, enforces narrowly scoped OpenFlow rules, and recovers automatically.

> **Status:** environment setup in progress (see `documentation/IMPLEMENTATION_STATUS.md`).
> The decision logic and the dashboard are built and tested. The virtual network and
> controller (Phases 2–3) are not built yet, so the dashboard shows network data as unavailable.

## Repository layout

| Path | Contents |
|---|---|
| `network/` | Lab topology definition (`network_config.py`); Mininet topology comes in Phase 2 |
| `intent/` | Policy validator and restricted natural-language intent parser |
| `security/` | Rate calculation, threshold detection, decision engine, mitigation registry/recovery |
| `backend/` | Flask app: auth, JSON API, services (policies, audit, settings, controller client) |
| `database/` | SQLAlchemy models and schema initialisation |
| `frontend/` | Jinja templates, CSS, page scripts, SVG charts |
| `tests/` | Automated tests (`unittest`) |
| `documentation/` | Overview, architecture, technology decisions, roadmap, security requirements, status |

## Running the dashboard (development, Windows or Linux)

```powershell
# 1. Create a virtual environment and install dependencies
py -3 -m venv .venv                      # Linux: python3 -m venv ~/.venvs/sentry-ng
.\.venv\Scripts\pip install -r requirements.txt

# 2. Configure secrets: copy .env.example to .env and fill in SENTRY_SECRET_KEY and SENTRY_CONTROLLER_TOKEN.
#    Generate each value with:
python -c "import secrets; print(secrets.token_urlsafe(48))"
#    On Windows, also set SENTRY_DB_PATH (e.g. instance/sentry.db); the example path is for Linux.

# 3. Create the database and a development administrator (password asked interactively, min 12 chars)
.\.venv\Scripts\flask --app backend.app init-db
.\.venv\Scripts\flask --app backend.app create-admin <username>

# 4. Run on the local interface only
.\.venv\Scripts\flask --app backend.app run --host 127.0.0.1 --port 5000
```

Open http://127.0.0.1:5000 and sign in. **Safe mode is ON by default**: detection and alerting
run, but no OpenFlow rule is installed automatically until an administrator enables enforcement
(with confirmation) on the Audit & Settings page.

There are no default or hardcoded credentials. Never commit `.env`.

## Tests

```powershell
.\.venv\Scripts\python -B -m unittest discover -s tests -t .
```

## Safety

All traffic experiments run only inside the isolated Mininet network (10.0.0.0/24) on this
machine. The controller API listens on the loopback interface only, and the application refuses
any other address.
