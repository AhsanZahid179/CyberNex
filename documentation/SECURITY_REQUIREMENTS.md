# SENTRY-NG — Security Requirements

Each requirement has an ID so tests and the final report can refer to it. Status is tracked in
`IMPLEMENTATION_STATUS.md`. A requirement counts as met only when a test or a recorded manual
check demonstrates it.

## 1. Application Security (APP)

| ID | Requirement | Planned verification |
|---|---|---|
| APP-01 | Passwords hashed with Argon2id; plaintext never stored or logged | Unit test inspects stored hash format; log grep |
| APP-02 | Every page and API route requires an authenticated admin, except login and static assets | Automated route sweep: unauthenticated request → 302/401 |
| APP-03 | CSRF protection on all state-changing requests (forms and JSON) | Test: POST without token → 400 |
| APP-04 | Server-side validation of all inputs (types, ranges, IPs, enums) | Validator unit tests incl. malformed input |
| APP-05 | Output encoding: Jinja autoescape on, no `|safe` on user data, DOM inserted via `textContent` | Test with `<script>` payloads in policy names / intents |
| APP-06 | SQL only through SQLAlchemy parameterised queries | Code review; injection test strings |
| APP-07 | Session cookies `HttpOnly`, `SameSite=Lax`/`Strict`, `Secure` when served over HTTPS; session timeout; new session ID on login | Header inspection test |
| APP-08 | Login lockout / backoff after repeated failures, per account and per client | Test: N failures → locked, audit entry written |
| APP-09 | Rate limits on login and sensitive APIs | Test |
| APP-10 | Generic error pages; no stack traces outside debug; debug off by default | Test with debug disabled |
| APP-11 | Security headers: CSP (no inline script, no CDN), X-Frame-Options DENY, X-Content-Type-Options, Referrer-Policy | Header test |
| APP-12 | Secrets (Flask secret key, controller token, admin bootstrap password) only from environment; `.env` gitignored | Repo scan before every commit |
| APP-13 | No default production credentials; development admin created by explicit CLI command | Documented in README |

## 2. Network Security (NET)

| ID | Requirement |
|---|---|
| NET-01 | Lab network isolated: no NAT and no bridge from Mininet to the host or physical network |
| NET-02 | Traffic generators refuse targets outside the lab subnet and enforce max rate and duration |
| NET-03 | Controller OpenFlow listener and REST API bound to 127.0.0.1 only |
| NET-04 | Controller REST requires a bearer token; only the backend holds it; the browser never reaches it |
| NET-05 | Controller accepts only typed actions (block, rate-limit, remove managed rule, QoS); no raw flow-mod passthrough |
| NET-06 | DPIDs and IPv4 addresses validated against the known topology before any rule is installed |
| NET-07 | Protected sources (admin workstation, server, gateway/infrastructure) can never be blocked automatically |
| NET-08 | Managed rules use SENTRY-NG cookies and fixed priorities; deletions always use cookie masks |
| NET-09 | Narrowest match: never wildcard-drop; a block must match at least `eth_type=IPv4, ipv4_src=<single /32>` |
| NET-10 | Rollback: each install records enough state to remove it exactly; reconciliation removes orphans |

## 3. Authorization & Safety (SAF)

| ID | Requirement |
|---|---|
| SAF-01 | Only authenticated administrators can create, edit, enable, disable or delete policies |
| SAF-02 | Every mitigation is validated by the decision engine (policy allows action, target known, not protected, not duplicate) |
| SAF-03 | Manual high-impact actions (emergency block, release, safe-mode toggle, policy delete) require explicit confirmation |
| SAF-04 | Audit log for authentication, policy, mitigation, settings and controller events; append-only from the app |
| SAF-05 | No shell execution of administrator input anywhere in the product |
| SAF-06 | Natural-language input only produces a *candidate* policy; it must pass the deterministic validator and an explicit admin save |
| SAF-07 | Safe mode disables automated enforcement and keeps monitoring and alerting running |
| SAF-08 | Any future LLM integration is advisory only: candidate policy → validator → admin approval |

## 4. Reliability (REL)

| ID | Requirement |
|---|---|
| REL-01 | Controller disconnect detected and shown; engine degrades to monitor-only |
| REL-02 | Switch disconnect/reconnect handled; managed rules reconciled |
| REL-03 | Missing or late statistics mark samples incomplete; incomplete data cannot trigger CRITICAL |
| REL-04 | Counter resets detected; no negative or spike rates |
| REL-05 | DB errors handled without crashing loops; failures logged |
| REL-06 | Duplicate mitigation for the same (source, policy) suppressed |
| REL-07 | Anti-flapping: escalating cooldown after repeated block/release cycles |
| REL-08 | Clean recovery after backend restart (state reloaded from DB and reconciled with switches) |
| REL-09 | Logs never include secrets, tokens or password material |

## 5. Explicit Non-Claims
- A login page alone is not "secure". Each control above is claimed only once it has been tested.
- SENTRY-NG is a lab demonstration, not production DDoS protection.
