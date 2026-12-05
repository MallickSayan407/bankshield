# 🛡️ BankShield — Multi-Agent Intrusion & Fraud Defense for Banking, Net-Banking and E-commerce

BankShield is a self-hostable **multi-agent security platform**. Your banking or e-commerce backend sends it events (logins, transactions, web requests, server logs). A team of specialised agents analyses every event in real time and returns an **inline decision** (`allow`, `step_up`, `hold`, `block`), contains the attacker, and **traces the technical source** of the intrusion into an incident profile with tamper-evident evidence.

> **Defensive use only.** BankShield analyses telemetry from systems you own or are authorised to protect. It never scans, exploits or "hacks back" at third-party systems. "Source tracing" means *technical* attribution (IP, ASN, device, beneficiary accounts) that you hand to partner banks, your regulator or law enforcement.

**Status:** 29 detection rules · 6 agents · 12 automated tests passing · measured ~5x throughput gain from the scaling upgrade (see [Performance](#performance)). The core engine is tested; the FastAPI layer, dashboard and Redis backend are thin wrappers that you should smoke-test in your own environment (see [Honest status](#honest-status)).

---

## Contents
1. [What it protects against](#what-it-protects-against)
2. [Architecture](#architecture)
3. [Data flow (life of one event)](#data-flow)
4. [The agents and how each works](#the-agents)
5. [Algorithms and working principles](#algorithms)
6. [Models: ML, LLM, behavioural profiles, data model](#models)
7. [Source tracing / attribution](#source-tracing)
8. [Performance and scaling upgrade](#performance)
9. [Project layout](#project-layout)
10. [Quick start](#quick-start)
11. [Integration and API reference](#api)
12. [Configuration](#configuration)
13. [Security of the system itself](#security)
14. [Testing](#testing)
15. [Modification history: everything we changed](#history)
16. [Push to GitHub from an Android phone (Termux)](#github)
17. [Deploy: Vercel (dashboard) + Render (API)](#deploy)
18. [Honest status, limitations, roadmap](#honest-status)

---

## What it protects against <a name="what-it-protects-against"></a>

| Threat | Examples detected |
|---|---|
| **Intrusion / illegal access** | SSH brute force, password spraying, root logins, login after repeated failures, SQL injection, XSS, path traversal, command injection, scanners (sqlmap, nikto…), 404 content discovery, request floods |
| **Account takeover (net-banking)** | credential stuffing, distributed brute force, impossible travel, new device, Tor/VPN/hosting logins, session hijack, untrusted password/phone/MFA changes |
| **Payment fraud (banking & e-commerce)** | amount anomaly vs. customer history, new high-value beneficiary, velocity, structuring (amounts just under a limit), account drain, **mule accounts**, **card testing** |
| **Source tracing** | graph linking IPs ↔ devices ↔ accounts ↔ beneficiaries, IP/ASN enrichment, MITRE ATT&CK mapping, kill-chain timeline, hashed evidence bundle |
| **Prevention** | inline decisions, auto IP blocking (WAF blocklist feed), held transactions, account-lock recommendations with human approval |

---

## Architecture <a name="architecture"></a>

```mermaid
flowchart LR
  subgraph Your platform
    A[Net-banking app] --> SDK
    B[E-commerce checkout] --> SDK
    C[WAF / reverse proxy] --> SDK
    D[Servers: auth.log, nginx] --> L[Log shipper]
  end
  SDK[Shield client SDK] -- event / batch + sync decision --> API
  L -- raw lines --> API

  subgraph BankShield
    API[FastAPI gateway<br/>auth, rate limit, metrics] --> ENG[Orchestrator / Engine]
    ENG --> LA[Log / IDS agent<br/>rules + IsolationForest]
    ENG --> AA[Account-takeover agent]
    ENG --> FA[Fraud agent]
    LA & AA & FA --> F[(Findings)]
    F --> ATT[Attribution agent<br/>graph + intel + ATT&CK]
    F --> RESP[Response agent<br/>risk score + policy + actions]
    ENG <--> CACHE[(Cache: Redis or in-process<br/>blocklist, locks, views,<br/>idempotency, rate limits)]
    ATT --> DB[(SQLite WAL<br/>findings, links, actions,<br/>profiles, hash-chained audit)]
    RESP --> DB
    ATT --> AN[Analyst agent<br/>LLM report, advisory only]
  end

  RESP -- decision --> SDK
  RESP -- webhook --> S[Slack / SIEM]
  RESP -- /blocklist --> W[WAF / firewall]
  DB --> UI[SOC dashboard]
  UI -- approve / release --> API
  API --> OBS[/metrics, /latency/]
```

**Design principles**
* **Inline prevention** – every event returns a decision in milliseconds, before money moves.
* **Many small specialised agents** behind one interface (`handle(event) → findings`, `learn(...)`). Adding an agent = one file + one line in the engine.
* **Human in the loop** – IP blocks are automatic and expire; account locks and held payments wait for analyst approval.
* **Evidence by design** – SHA-256 hash-chained audit log + exportable evidence bundle.
* **Untrusted-input hygiene** – logs and request fields are attacker-controlled: validated, length-capped, HTML-escaped in the UI, passed to the LLM only as data.
* **Fail-safe** – if Shield is unreachable the client SDK returns `step_up` for money movement, never silent approval.

Deeper scale-out design (sharding, Kafka, Redis-backed windows, Postgres, failure modes): **[docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md)**.

---

## Data flow (life of one event) <a name="data-flow"></a>

```mermaid
sequenceDiagram
  participant App as Bank/shop backend
  participant API as FastAPI
  participant Eng as Engine
  participant Ag as Agents
  participant Rsp as Response agent
  participant Db as SQLite + Cache
  App->>API: POST /api/v1/events (X-API-Key)
  API->>API: auth, rate-limit, latency timer
  API->>Eng: ingest(event)
  Eng->>Eng: clean() validate + cap + clamp time
  Eng->>Db: idempotency check (event_id)
  Eng->>Eng: enrich IP (LRU cached): geo, ASN, type, Tor
  Eng->>Ag: handle(event) for Log/IDS, ATO, Fraud
  Ag-->>Eng: findings (rule, severity, evidence)
  Eng->>Db: store findings, link entities (one transaction)
  Eng->>Ag: learn() only from clean events
  Eng->>Rsp: decide(event, findings)
  Rsp->>Db: blocklist / lock lookup (cache-aside)
  Rsp-->>Eng: decision + actions (block IP, hold txn, lock account)
  Eng->>Db: audit row (hash chain)
  Eng-->>API: {decision, risk, reasons, findings, actions}
  API-->>App: allow | step_up | hold | block
```

| Step | Code | What happens |
|---|---|---|
| 1 Validate | `engine.clean()` | whitelist event type/fields, cap strings (300; 2000 for log lines), validate IP, clamp future timestamps to now+5 min |
| 2 Idempotency | `engine.ingest()` | same `event_id` within 10 min returns the same decision (safe retries) |
| 3 Enrich | `intel.IPIntel.lookup()` | country, city, lat/lon, ASN, org, type (`residential`, `vpn`, `datacenter`, `tor`, `private`); LRU-cached |
| 4 Analyse | `agent.handle()` | each agent returns 0..n `Finding`s; a crashing agent is isolated and logged |
| 5 Attribute | `attribution.on_finding()` | record sightings, link entities (`ip:`, `user:`, `dev:`, `acct:`) in the incident graph |
| 6 Learn | `agent.learn()` | profiles updated **only** if the event raised no medium+ finding |
| 7 Score & decide | `response.decide()` | decayed risk per entity → thresholds → decision |
| 8 Act | `response.decide()` | auto-block public IPs, create pending lock/hold tasks, webhooks |
| 9 Audit | `store.audit()` | hash-chained record of anything that mattered |

All writes of steps 5–9 happen in **one database transaction** per event (or per batch).

---

## The agents and how each works <a name="the-agents"></a>

| Agent | File | Input | Technique | Output |
|---|---|---|---|---|
| **Log / IDS** | `agents/log_agent.py`, `agents/ids_agent.py` | raw sshd/nginx/apache lines, structured WAF events | regex signatures, sliding-window thresholds, optional **Isolation Forest** | brute force, injection, recon, flood, `ml_anomaly` |
| **Account takeover** | `agents/ato_agent.py` | logins, profile changes, API calls | sliding windows, per-user profile (known devices, last location), haversine impossible-travel, session fingerprint | stuffing, ATO, new device, anonymised login, hijack |
| **Fraud** | `agents/fraud_agent.py` | transactions (net-banking + e-commerce) | per-customer running mean, beneficiary history, velocity & structuring windows, payee fan-in, decline bursts | amount anomaly, new payee, mule, card testing, drain |
| **Attribution** | `agents/attribution.py` | findings | union-find entity graph, IP enrichment, ATT&CK mapping | incident profile, signals, confidence, pivots |
| **Response** | `agents/response.py` | findings + event | exponentially decayed risk per entity, threshold policy | decision + actions + webhooks |
| **Analyst** | `agents/analyst.py` | incident profile | optional LLM (Claude) with deterministic offline fallback | readable incident report |

### Detection rules (29)

| Source | Rules |
|---|---|
| IDS (12) | `ssh_brute_force`, `password_spraying`, `login_after_failures`, `root_login`, `web_sqli`, `web_xss`, `web_path_traversal`, `web_cmd_injection`, `web_scanner_tool`, `web_sensitive_probe`, `recon_scan`, `request_flood` |
| ATO (9) | `credential_stuffing`, `online_brute_force`, `distributed_bruteforce`, `ato_success_after_failures`, `anonymized_login`, `new_device_login`, `impossible_travel`, `session_hijack`, `profile_change_untrusted` |
| Fraud (7) | `amount_anomaly`, `new_payee_high_value`, `velocity`, `structuring`, `rapid_drain`, `mule_account`, `card_testing` |
| ML (1) | `ml_anomaly` |

Key thresholds (all configurable): SSH 5 failures/60 s · stuffing 8 distinct accounts/300 s · ATO success after ≥5 failures/600 s · impossible travel >500 km **and** >900 km/h · velocity 6 txns/10 min · structuring 3 amounts in [0.9×limit, limit) /24 h · mule 5 distinct senders/1 h · card testing 5 declines or 5 cards/5 min.

---

## Algorithms and working principles <a name="algorithms"></a>

**1. Sliding window (`base.Window`).** Per key, a deque of `(timestamp, value)`; old entries expire on insert. `count()` = events in the last N s; `distinct()` = unique values (e.g. usernames from one IP). Driven by *event time*, so replaying logs gives identical results; periodic `gc()` bounds memory.

**2. Alert cooldown.** `(rule, key)` is suppressed for 300 s so one burst does not create thousands of identical alerts. Persistence is tracked by risk score instead.

**3. Haversine impossible travel.** `a = sin²(Δφ/2) + cosφ₁·cosφ₂·sin²(Δλ/2)`, `d = 2R·asin(√a)`, `R = 6371 km`. Speed = `d / max(hours, 1/60)`. Example: Mumbai → Amsterdam = **6,853 km**; in 20 minutes that is ≈ 20,559 km/h ⇒ alert.

**4. Incremental customer baseline.** `avgₙ = avgₙ₋₁ + (xₙ − avgₙ₋₁)/n` — O(1) memory per customer; `amount > 5×avg` (history ≥ 5) raises `amount_anomaly`.

**5. Mule detection = fan-in.** Window keyed by beneficiary whose values are sender IDs; `distinct ≥ 5` in an hour ⇒ `mule_account`. Risk is charged to the *beneficiary*, not the victims.

**6. Risk scoring with exponential decay.** Each entity holds `(value, last_update)`; reading applies `R = R₀·0.5^(Δt/60 min)`; a finding adds `low 5 · medium 15 · high 35 · critical 70`. One-off noise fades, persistent attackers accumulate. The event's risk is the **maximum over all its entities** (IP, user, device, beneficiary), so changing one identifier does not hide the actor.

**7. Decision policy.**

| Risk | Transaction | Anything else |
|---|---|---|
| ≥ 90 | `block` | `block` |
| ≥ 60 | `hold` (analyst review) | `step_up` |
| ≥ 30 | `step_up` | `step_up` |
| < 30 | `allow` | `allow` |

An active IP block or account lock overrides to `block`. Containment: `block_ip` automatic (24 h expiry, allow-list respected, private ranges never blocked); `lock_account` and `hold_transaction` wait for analyst approval unless `auto_lock=True`.

**8. Union-find incidents.** Findings carry `links` (entities). Edges go to the `links` table; union-find with path halving computes connected components = **incidents** (`INC-` + first 8 hex of `sha1(min entity)`).

**9. Hash-chained audit.** `hᵢ = SHA256(hᵢ₋₁ | tsᵢ | payloadᵢ)`, `h₀ = 64 zeros`. `verify_audit()` recomputes the chain; the first mismatch is `broken_at`.

**10. Profile-poisoning defence.** Profiles (devices, last location, spend, beneficiaries) learn only from events with no medium+ finding; a legitimate new device is trusted after step-up via `POST /api/v1/verify`.

---

## Models <a name="models"></a>

### Machine-learning model: Isolation Forest (optional)
* Unsupervised anomaly detector: random trees isolate outliers in few splits; score `s = 2^(−E[h]/c(n))`, `c(n) = 2H(n−1) − 2(n−1)/n`. scikit-learn `decision_function < 0` ⇒ anomaly.
* **Pipeline:** `StandardScaler → IsolationForest(200 trees, contamination 0.02)`, saved with joblib.
* **7 features per IP per 60-s window:** event count · fraction SSH failures · distinct usernames · distinct URL paths · share of 4xx · share of 5xx · mean response size.
* **Train:** `python app/agents/ids_agent.py train --log access.log --out model.joblib` (needs ≥ 30 clean windows); enable with `SHIELD_ML_MODEL=model.joblib`. Train only on clean traffic.

### LLM model: Analyst agent (optional, advisory only)
* Input: a trimmed structured incident profile (never raw logs) in a prompt that marks it untrusted. **No tools, cannot act.** Falls back to a deterministic template when `ANTHROPIC_API_KEY` is unset. Model name via `ANALYST_MODEL`.

### Behavioural profile model (per customer)
`{devices[≤20], last{ts,lat,lon,country}, txn{n, avg, payees[≤200]}}` – stored in `profiles`, cached in memory, written behind.

### Data model (SQLite tables)

| Table | Columns | Purpose |
|---|---|---|
| `findings` | id, ts, agent, rule, severity, ip, user_id, device_id, message, evidence(JSON), entities(JSON) | every detection |
| `links` | a, b, ts (UNIQUE a,b) | incident graph edges |
| `sightings` | entity PK, first, last, n | first/last seen per entity |
| `actions` | id, ts, kind, target, reason, status, expires | `block_ip`, `lock_account`, `hold_transaction` queue |
| `profiles` | user_id PK, data(JSON) | behavioural baselines |
| `audit` | seq, ts, payload, prev, hash | hash-chained decision log |

Action statuses: `pending_approval → active (approve) | released (release)`; duplicate open actions for the same `(kind, target)` are refused.

### Event schema (input)

| `type` | key fields |
|---|---|
| `login` | `ip, user_id, device_id, success, session_id, ua` |
| `profile_change` | `ip, user_id, device_id, field` (`password`, `email`, `phone`, `mfa_device`…) |
| `transaction` | `ip, user_id, device_id, amount, payee, status, channel, card_fp, txn_id, balance_before` |
| `api_request` | `ip, session_id, ua, user_id` |
| `web` | `ip, path, status_code, ua` |
| `log` | `line` (raw sshd / nginx / apache) |
| *(any)* | optional `event_id` for idempotent retries, `ts` |

### Finding (output of agents)
`agent, rule, severity, message, ip, user_id, device_id, evidence[], ts, charge[]` (entities that accrue risk), `links[]` (entities joined in the graph).

---

## Source tracing / attribution <a name="source-tracing"></a>

Attackers hide behind VPNs and Tor, so one IP rarely names anyone. BankShield pivots across several weaker handles at once:

| Handle | Strength | Notes |
|---|---|---|
| Beneficiary / mule account | Very strong | money must land somewhere; receiving bank can freeze/identify under legal process |
| Device fingerprint across accounts | Strong | same device attacking many accounts = same actor/tooling |
| Tooling / behaviour (UA, timing) | Medium | reveals bots |
| ASN / hosting provider | Medium | abuse contact can act |
| IP + geolocation | Weak alone | VPN/Tor, shared NAT, compromised hosts |

`GET /api/v1/trace/{ip:…|user:…|dev:…|acct:…|INC-…}` returns **sources** (geo, ASN, type, Tor, first/last seen), **entities**, **techniques** (rule → MITRE ID → stage), **kill_chain**, **origin** (top country/ASN, masked?), **signals**, **confidence** (`high` = device **and** beneficiary links; `medium` = one of them or several IPs; else `low`), **pivots** (next steps) and a **timeline**. `…/evidence` adds all findings, the audit-chain status and a SHA-256 digest of the bundle.

---

## Performance and scaling upgrade <a name="performance"></a>

Goal: turn a working prototype into something you can defend in a system-design interview — with **measured** numbers, not guesses.

### What we changed and why

| Change | Where | Effect |
|---|---|---|
| **Transaction batching** – one commit per event/batch instead of one per statement | `Store.tx()`, `Engine.ingest`, `ingest_many` | removes repeated fsync/commit cost |
| **`PRAGMA synchronous=NORMAL`** (WAL mode) | `db.py` | fewer fsyncs, safe against corruption |
| **Write-behind profiles** (flush every 1 s or 200 users, and on shutdown) | `Store.save_profile/flush_profiles` | no DB write per transaction; ≤1 s of re-learnable data at risk on crash |
| **Cache-aside blocklist/lock lookups** with invalidate-on-write + TTL 5–30 s | `Store.is_active` | removes 2 SQL queries from every event's hot path |
| **IP-intel LRU cache** (200k entries) | `intel.py` | repeated IPs cost a dict lookup |
| **Incident/trace view cache** keyed by findings *version* | `attribution.py` | repeat dashboard reads are O(1), always exact |
| **Cache layer** – Redis if `REDIS_URL` set, in-process TTL map otherwise; fail-open on errors | `cache.py` | shared invalidation across workers |
| **Idempotency keys** (`event_id`, 10 min) | `engine.py` | safe client retries |
| **Rate limiting** per API key (Redis-shared fixed window) → HTTP 429 + `Retry-After` | `ratelimit.py`, `main.py` | protects the decision path |
| **Batch endpoint** `POST /api/v1/events/batch` (≤500 events, one commit) | `main.py` | cuts HTTP + commit overhead |
| **Observability** – Prometheus `/metrics`, rolling p50/p95/p99 at `/api/v1/latency`, `/ready` | `metrics.py`, `main.py` | measurable SLOs |
| **Load-test harness** – in-process A/B benchmark + HTTP load tester (N concurrent users) | `loadtest/` | reproducible evidence |
| **docker-compose** with Redis | `docker-compose.yml` | one-command stack |
| **System design document** | `docs/SYSTEM_DESIGN.md` | requirements, capacity, sharding, failure modes, trade-offs |

Every optimisation can be switched off (`SHIELD_FAST=0 SHIELD_CACHE=0`) to reproduce the original behaviour, and a test proves **the optimised and baseline engines make identical decisions** on the full attack scenario.

### Measured results (in-process benchmark, 20,000 mixed events, on-disk SQLite, single process, build sandbox)

| Metric | Baseline | Optimised | Optimised + batch(100) |
|---|---|---|---|
| Throughput (events/s) | 1,279 | **6,129** (≈4.8×) | **8,406** (≈6.6×) |
| p50 latency | 0.77 ms | 0.13 ms | 0.11 ms |
| p99 latency | 3.12 ms | **0.55 ms** | 0.31 ms |
| Incident view, repeat read | ~45 ms | **~0.001 ms** (cache hit) | ~0.001 ms |
| Incident view, cold rebuild | ~48 ms | ~49 ms (unchanged) | – |

Two earlier runs gave 1,282→6,353 and 1,282→6,129 events/s, so the ≈5× figure is stable. **Be precise when you quote it:** it is an *in-process* benchmark on one machine, it excludes HTTP/network, and the cold rebuild of the incident graph is still O(findings) — the planned fix is an incrementally maintained graph.

### Reproduce on your machine
```bash
python loadtest/bench_engine.py --compare --events 20000        # A/B table, writes bench_results.json
uvicorn app.main:app --port 8000 &                              # then, HTTP load:
python loadtest/loadtest.py --url http://localhost:8000 --key "$SHIELD_API_KEY" --users 500 --seconds 60
python loadtest/loadtest.py ... --batch 50                      # batch endpoint
curl -H "X-Admin-Token: $SHIELD_ADMIN_TOKEN" localhost:8000/api/v1/latency   # server-side p50/p95/p99
```
The HTTP tester prints requests, events/s, success rate, p50/p95/p99 and decision mix, and saves `loadtest_results.json`.

### Resume-safe wording
Only write numbers **you** measured and describe what was measured, e.g.
> *Optimised the decision path (transaction batching, write-behind, cache-aside blocklist, LRU IP intel), raising in-process throughput from ~1.3k to ~6k events/s and cutting p99 latency 3.1 ms → 0.6 ms; load-tested the HTTP API with **N** concurrent users at **X** req/s (p99 **Y** ms).*

Do **not** claim "1M+ requests", Redis latency drops, or production traffic unless your own load-test output shows it.

---

## Project layout <a name="project-layout"></a>

```
bankshield/
├── app/
│   ├── main.py            FastAPI routes, auth, rate limit, metrics middleware
│   ├── engine.py          orchestrator: validate → idempotency → agents → attribution → decision
│   ├── db.py              SQLite store: tx batching, write-behind, cache-aside, hash-chained audit
│   ├── cache.py           Redis / in-process cache (fail-open)
│   ├── ratelimit.py       shared fixed-window limiter
│   ├── metrics.py         Prometheus text + rolling percentiles
│   ├── intel.py           IP geo/ASN/Tor enrichment (LRU cached)
│   └── agents/
│       ├── base.py        Agent / Finding / Window / ATT&CK map
│       ├── ids_agent.py   standalone log IDS (also a CLI: monitor / train / demo)
│       ├── log_agent.py   wraps the IDS agent
│       ├── ato_agent.py   account takeover
│       ├── fraud_agent.py transaction fraud
│       ├── attribution.py incident graph + source profile
│       ├── response.py    risk scoring, decisions, containment
│       └── analyst.py     LLM / offline incident report
├── dashboard/index.html   SOC console (single file, dark-mode aware)
├── client/shield_client.py  fail-safe SDK for your backend
├── loadtest/              bench_engine.py, loadtest.py, locustfile.py
├── docs/SYSTEM_DESIGN.md  capacity, sharding, consistency, failure modes, trade-offs
├── data/                  sample IP intel + Tor list (RFC 5737 documentation ranges)
├── tests/                 test_engine.py (5) + test_scale.py (7)
├── simulate.py            synthetic multi-stage attack generator
├── Dockerfile  docker-compose.yml  requirements.txt  .env.example  .gitignore
```

---

## Quick start <a name="quick-start"></a>

```bash
git clone https://github.com/MallickSayan407/bankshield.git && cd bankshield
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt            # numpy, scikit-learn, redis, anthropic, geoip2 are optional

python -m unittest discover -s tests -t .  # 12 tests
python simulate.py --local                 # in-process attack simulation, no server needed

cp .env.example .env                       # set long random SHIELD_API_KEY / SHIELD_ADMIN_TOKEN
set -a; source .env; set +a
uvicorn app.main:app --port 8000           # API + dashboard at http://localhost:8000 (/docs for Swagger)
python simulate.py --url http://localhost:8000 --key "$SHIELD_API_KEY"
```

Docker + Redis: `docker compose up --build`. (One worker per container on purpose — see [docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md) §7.)

---

## Integration and API reference <a name="api"></a>

```python
from client.shield_client import Shield
shield = Shield("https://shield.internal:8000", API_KEY)      # 0.8 s timeout, fails safe to step_up
d = shield.check({"type": "transaction", "event_id": txn_id, "user_id": uid, "ip": ip,
                  "device_id": fp, "amount": 5000, "payee": "ACC123", "channel": "netbanking"})
if   d["decision"] == "block":   deny_and_alert()
elif d["decision"] == "hold":    send_to_manual_review()
elif d["decision"] == "step_up": require_otp()               # then shield.verified(uid, fp, ip)
```

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/v1/events` | API key | analyse one event → decision |
| `POST /api/v1/events/batch` | API key | up to 500 events, one commit |
| `POST /api/v1/logs` | API key | raw log lines (≤5,000) |
| `POST /api/v1/verify` | API key | customer passed step-up → trust device, clear risk |
| `GET /api/v1/blocklist` | API key | active blocked IPs (one per line) for your WAF |
| `GET /api/v1/stats · /findings · /incidents` | admin token | SOC overview |
| `GET /api/v1/trace/{key}` | admin token | full source profile |
| `GET /api/v1/incidents/{id}/report · /evidence` | admin token | AI/offline report · hashed evidence bundle |
| `GET /api/v1/actions` · `POST /api/v1/actions/{id}/approve\|release` | admin token | analyst queue |
| `GET /api/v1/audit/verify` | admin token | verify hash chain |
| `GET /metrics` · `GET /api/v1/latency` | admin token | Prometheus text · rolling p50/p95/p99 + cache stats |
| `GET /health` · `GET /ready` | none | liveness / readiness |

Headers: `X-API-Key` (ingest), `X-Admin-Token` (console). Rate-limited requests return **429** with `Retry-After`.

---

## Configuration <a name="configuration"></a>

| Variable | Meaning |
|---|---|
| `SHIELD_API_KEY`, `SHIELD_ADMIN_TOKEN` | secrets (random ones are generated and printed if unset) |
| `SHIELD_DB` | SQLite path |
| `REDIS_URL` | enable shared Redis cache / rate limits (falls back to in-process if unreachable) |
| `SHIELD_RATE_LIMIT` | requests/second per API key (0 = off) |
| `SHIELD_FAST`, `SHIELD_CACHE` | `0` disables batching/write-behind / all caches (benchmark baseline) |
| `SHIELD_ALLOW_IPS` | never auto-block these |
| `SHIELD_WEBHOOK` | Slack/Teams/SIEM URL for high+critical findings |
| `SHIELD_ML_MODEL` | trained Isolation Forest file |
| `SHIELD_DATA`, `GEOIP_CITY_DB` | custom IP-intel data / MaxMind DB |
| `ANTHROPIC_API_KEY`, `ANALYST_MODEL` | enable LLM incident reports |

Thresholds live in `agents/fraud_agent.py` (`CFG`), `agents/ids_agent.py` (`CFG`) and `agents/response.py` (`POLICY`). **Tune on real traffic in monitor-only mode first.**

---

## Security of the system itself <a name="security"></a>

| Threat | Mitigation in the project |
|---|---|
| Log/field injection, stored XSS | validation + length caps; dashboard `esc()` on every dynamic value; LLM gets data only, no tools |
| Timing attack on secrets | `hmac.compare_digest` |
| Profile poisoning | learn only from clean events; `verify` after step-up |
| Memory exhaustion | deque max-lengths, periodic `gc()`, cache size bounds |
| Fake future timestamps | clamp to now + 300 s |
| Audit tampering | hash chain (`verify_audit`) |
| Overload / retry storms | rate limiting, idempotency keys, batch endpoint, SDK fail-safe |
| Self-inflicted outage | allow-list, private ranges never blocked, 24 h block expiry |
| Command injection (CLI blocker) | `ipaddress` validation + `subprocess` arg list |

Production checklist: TLS/mTLS, strong rotated secrets, SSO/RBAC for the console, PostgreSQL + encrypted disks, PII tokenisation (follow PCI-DSS and your local banking/data-protection rules), live Tor/IP-intel feeds, external anchoring of the audit head hash.

---

## Testing <a name="testing"></a>

`python -m unittest discover -s tests -t .` → **12 tests**

| Test | Proves |
|---|---|
| `test_detections` | 10 expected rules fire across the simulated campaign |
| `test_takeover_transfer_is_blocked` | the 95,000 transfer to a new mule beneficiary is `block` |
| `test_baseline_is_not_flagged` | normal customer behaviour: zero findings, all `allow` |
| `test_attribution` | trace shows beneficiary, victim, masked origin, credential-access stage |
| `test_actions_and_audit` | `block_ip`, `lock_account`, `hold_transaction` created; audit chain valid, then invalid after tampering |
| `test_optimisations_do_not_change_decisions` | **baseline and optimised engines give identical decisions** |
| `test_blocklist_cache_is_invalidated` | cached "not blocked" flips to `block` immediately after a block, and back after release |
| `test_idempotent_retry` | same `event_id` → same decision, processed once |
| `test_cache_ttl_and_counters` | TTL expiry, atomic counters, disabled cache |
| `test_rate_limit` | per-key limits, tenant isolation, 0 = off |
| `test_batch_and_audit` | batch ingest tolerates a bad event; audit chain stays valid |
| `test_profile_write_behind_is_durable_after_flush` | write-behind profiles survive a restart after flush |

`simulate.py` replays a baseline plus three campaigns: credential stuffing → account takeover → transfer to a mule; card testing + SQL injection from a hosting IP; a Tor login.

---

## Modification history: everything we changed <a name="history"></a>

**Phase 1 – standalone IDS agent (`ids_agent.py`)**
Single-file defensive agent: SSH/web log parsing, 12 rules, per-IP sliding windows, optional Isolation Forest, optional LLM triage, JSONL/webhook alerts, optional iptables blocking (off by default; validates IPs; never blocks private ranges).

**Phase 2 – full-stack multi-agent platform (BankShield)**
* Added the framework: `Agent`, `Finding`, `Window`, ATT&CK map.
* Added **ATO**, **Fraud**, **Attribution**, **Response**, **Analyst** agents and wrapped the IDS as the **Log agent**.
* Added the engine (validate → enrich → agents → attribute → decide → audit), SQLite store with hash-chained audit, IP-intel module, FastAPI service (events, logs, verify, blocklist, trace, report, evidence, actions), SOC dashboard, client SDK, simulator and tests.
* Design decisions: findings carry separate `charge` (who gets risk) and `links` (who joins the incident) lists so mule victims are linked but not penalised; learn only from clean events; humans approve locks/holds.

**Fixes during the build**
* Beneficiary IDs were double-prefixed (`acct:acct:MULE-77`) → simulator and test corrected (`MULE-77`).
* RFC 5737 documentation IPs are "private" to Python's `ipaddress`, which would have disabled linking/blocking in the demo → custom `is_public()` that treats TEST-NET as public while still excluding RFC1918, loopback, link-local and CGNAT.
* Audit hash used float timestamps → hash input uses `repr(ts)` so verification round-trips exactly.
* Test list-length assumption in the batch test fixed (`len(evs)+1`).

**Phase 3 – documentation and study material**
README, a 30-page **Study Guide PDF** (architecture, algorithms with worked examples, threat model, Q&A, cheat sheet), and a resume update (BankShield added, summary/skills restructured, one-page A4 PDF + JPG).

**Phase 4 – scaling and system-design upgrade (this version)**
Everything in [Performance and scaling upgrade](#performance): cache layer (Redis/in-process), cache-aside blocklist with invalidation, transaction batching, `synchronous=NORMAL`, write-behind profiles, IP-intel LRU, incident-view cache by version, idempotency, rate limiting, batch endpoint, Prometheus metrics, `/ready`, benchmark + load-test tools, docker-compose with Redis, `docs/SYSTEM_DESIGN.md`, and 7 new tests (12 total) including the baseline-equals-optimised equivalence check. New env vars: `REDIS_URL`, `SHIELD_RATE_LIMIT`, `SHIELD_FAST`, `SHIELD_CACHE`.

---

## Push to GitHub from an Android phone (Termux) <a name="github"></a>

Repository: `https://github.com/MallickSayan407/bankshield`

1. **Install tools** (Termux from F-Droid): `pkg update -y && pkg install -y git unzip`
2. **Storage access:** `termux-setup-storage` → Allow (re-run it if `ls ~/storage/downloads` is empty).
3. **Unzip the project:** `unzip ~/storage/downloads/1DM/bankshield.zip -d ~ && cd ~/bankshield` (adjust the folder/name if 1DM changed it, e.g. `1DM` vs `1dm`).
4. **Identity (once):**
   ```
   git config --global user.name "Your Name"
   git config --global user.email "your-github-email@example.com"
   ```
5. **Token:** GitHub → Settings → Developer settings → Personal access tokens. If the fine-grained form hides permissions, use a **classic token** (`github.com/settings/tokens/new`) with the **repo** checkbox. Copy it (starts with `ghp_`).
6. **First push** — all four setup commands are required (skipping `git init` gives *"not a git repository"*):
   ```
   git init -b main
   git add .
   git commit -m "Initial commit: BankShield multi-agent security platform"
   git remote add origin https://github.com/MallickSayan407/bankshield.git
   git push -u origin main
   ```
   Username `MallickSayan407`, password = the token (nothing shows while pasting).
7. **Pushing later changes** (e.g. this scaling upgrade): replace the project files, then
   ```
   git add . && git commit -m "Add scaling upgrade: cache, batching, load tests, system design" && git push
   ```

Troubleshooting: `remote origin already exists` → `git remote set-url origin https://github.com/MallickSayan407/bankshield.git` · `Authentication failed` → token wrong/expired or lacks **repo** access · `rejected … fetch first` → `git push -u origin main --force` (safe on a brand-new repo) · "dubious ownership" → `git config --global --add safe.directory ~/bankshield`.
**Never commit secrets:** `.gitignore` already excludes `.env`, `*.db`, `model.joblib`, and result files; commit only `.env.example`. Start with a private repo if you want to review first.

---

## Deploy: Vercel (dashboard) + Render (API) <a name="deploy"></a>

Full walkthrough: **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**. Summary:

1. Push to GitHub (section above).
2. **Vercel:** import the repo, set **Root Directory = `dashboard`**, preset **Other**, no build command. The page asks for your API URL and admin token on first load (stored only in that tab's session storage).
3. **Render:** *New → Blueprint* → pick the repo. `render.yaml` runs `uvicorn app.main:app --host 0.0.0.0 --port $PORT --workers 1`, generates `SHIELD_API_KEY` / `SHIELD_ADMIN_TOKEN`, and asks for `SHIELD_CORS_ORIGINS` (your exact Vercel URL).
4. Seed demo data: `python simulate.py --url https://<service>.onrender.com --key <SHIELD_API_KEY>`.

Free-tier reality (per Render's docs): services sleep after 15 min idle (~1 min wake-up) and the filesystem is ephemeral, so **SQLite data resets on restart/redeploy**. Fine for a portfolio demo; use a paid plan + disk (or Postgres) for real data. CORS accepts only the exact origins you list; the API key never goes to the browser.

---

## Honest status, limitations, roadmap <a name="honest-status"></a>

**Verified here:** the engine, all agents, attribution, audit chain, cache layer, rate limiter, batching and write-behind (12 passing tests, simulated campaign, A/B benchmark). **Not run here:** the FastAPI server, dashboard in a browser, Redis backend, Docker build and the HTTP load tester against the real API (the load tester was smoke-tested against a stub server). Run `/docs`, `simulate.py --url …`, and `loadtest.py` in your environment before relying on them.

**Limitations**
* Rules/thresholds are heuristics — expect tuning and some false positives/negatives; keep humans in the loop.
* Sliding windows and risk scores are process-local (so one worker per container); true horizontal scale needs Redis-backed windows and entity sharding (designed in `docs/SYSTEM_DESIGN.md`, not built).
* Single SQLite writer; PostgreSQL is the planned swap.
* Cold incident-graph rebuild is O(findings); it needs an incrementally maintained graph.
* Bundled IP data is sample-only — use MaxMind GeoLite2 or a commercial feed and a live Tor list.
* Attribution is probabilistic: VPNs/Tor, shared NAT and compromised hosts can mislead; treat results as leads, not proof.
* A strong foundation, **not** a substitute for a certified fraud/SIEM platform, penetration testing or regulatory compliance work.

**Roadmap:** Redis-backed windows + Kafka ingestion + PostgreSQL · incremental incident graph · device-fingerprint and behavioural-biometrics agents · threat-intel feed agent (AbuseIPDB, MISP, OTX) · supervised model trained from analyst verdicts · SSO/RBAC and case management · CI via GitHub Actions running the 12 tests on every push.

**Phase 5 – deployment readiness**
Audit found five blockers and fixed them: dashboard used same-origin URLs (now a configurable API base, prompted once on Vercel); no CORS (added exact-origin `SHIELD_CORS_ORIGINS`); secrets regenerated on each restart (Blueprint `generateValue`); heavy optional dependencies (new `requirements-render.txt`); no platform config (added `render.yaml`, `dashboard/vercel.json`, `dashboard/config.js`, `docs/DEPLOYMENT.md`). All API handlers were exercised through a FastAPI stand-in and the dashboard JS was syntax-checked.

---

## License
Add a license of your choice (MIT or Apache-2.0 are common). Use responsibly and lawfully.
