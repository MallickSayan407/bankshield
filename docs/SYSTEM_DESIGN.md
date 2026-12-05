# BankShield - System Design

> Scope: real-time fraud / intrusion decision service for banks and e-commerce.
> **Implemented** = in this repo and covered by tests/benchmarks. **Designed** = the scale-out plan (not built yet).

## 1. Requirements

**Functional**
1. Accept events (login, transaction, profile change, web, log) and return a decision `allow | step_up | hold | block` synchronously.
2. Detect intrusion, account takeover and fraud; correlate findings into incidents with a traceable source.
3. Contain: block IPs, hold payments, recommend account locks (human approval).
4. Give analysts a console, evidence bundles and a tamper-evident audit trail.

**Non-functional (targets)**

| Attribute | Target | Why |
|---|---|---|
| Decision latency | p99 < 50 ms server-side | sits inside a card/bank authorisation budget of 100-200 ms |
| Availability | 99.95 % for the decision path | callers fail-safe to `step_up`, never silent approve |
| Throughput | 2,500 events/s peak (assumed, see 2) | |
| Durability | findings, actions, audit: no loss; profiles: <= 1 s loss | profiles are re-learnable |
| Integrity | audit tamper-evident | regulator / police evidence |
| Security | least privilege, untrusted-input safe | defender is a target |

## 2. Capacity estimate (assumptions, change them for your bank)

* 20 M events/day -> 230 events/s average; peak factor 10 -> **~2,300 events/s**.
* Findings ~0.5 % of events -> 100 k/day x ~1.5 KB = **150 MB/day, ~55 GB/year**. Raw events are *not* stored on the hot path (only findings, actions, audit) - that is what keeps storage small.
* Per-entity state: 1 M active users x ~1 KB profile = ~1 GB; windows ~100 B x events kept -> a few GB. Fits in RAM per shard.
* Single process today (measured, section 8): thousands of events/s on a laptop-class CPU, so the first scale step is vertical + caching, the second is sharding.

## 3. High-level architecture (today, "Phase 0/1")

```mermaid
flowchart LR
  C[Bank / shop backend<br/>+ Shield SDK] -->|POST /events or /events/batch| LB[Reverse proxy / TLS]
  LB --> API[FastAPI<br/>auth, rate limit, metrics]
  API --> ENG[Engine: validate, enrich, agents,<br/>attribution, response]
  ENG <--> CACHE[(Redis or in-process cache<br/>blocklist, locks, views, idempotency, rate limits)]
  ENG --> DB[(SQLite WAL<br/>findings, links, actions, profiles, audit)]
  API --> OBS[/metrics, /latency/]
  UI[SOC dashboard] --> API
```

Decision path = **validate -> enrich (LRU) -> agents (in-memory windows) -> score -> decide -> act -> audit**. Only O(1) work and one batched DB commit per event.

## 4. Scale-out architecture ("Phase 2/3", designed)

```mermaid
flowchart LR
  C[Clients] --> GW[API gateway / L7 LB<br/>consistent hash on user_id]
  GW --> W1[Decision worker shard 1]
  GW --> W2[Decision worker shard N]
  W1 & W2 <--> R[(Redis cluster<br/>risk, blocklist, idempotency, rate limits)]
  W1 & W2 --> K[[Kafka: events, findings]]
  K --> RK[Re-keyed stream by ip / payee<br/>cross-entity rules]
  K --> AN[Async workers:<br/>attribution graph, ML retrain, reports]
  AN --> PG[(PostgreSQL<br/>findings, actions, profiles)]
  AN --> CH[(ClickHouse<br/>analytics, hunting)]
  AN --> S3[(Object store<br/>evidence bundles, model files)]
```

Key ideas
* **Sync/async split (CQRS).** The synchronous path only does what is needed to answer *now*. Graph building, incident views, ML scoring and LLM reports are consumed from Kafka asynchronously.
* **Partition by entity.** Per-customer rules (ATO, amount anomaly) shard by `user_id`; per-IP rules (stuffing, scans) by `ip`; fan-in rules (mule payee) by `payee`. A finding emitted on one shard is re-keyed to the others through Kafka (same pattern as Kafka Streams repartitioning).
* **Externalise hot state.** Sliding windows and risk scores move from process memory to Redis (sorted sets / counters with TTL) so any worker can serve any request after a failover.
* **Single-writer audit per shard.** Each shard owns a hash chain; chain heads are periodically hashed into a Merkle root and anchored in an external write-once store.

## 5. Data model and consistency

| Data | Store | Consistency | Notes |
|---|---|---|---|
| findings, actions, links, audit | SQLite -> PostgreSQL | strong, transactional | audit append-only |
| profiles (devices, spend baseline) | DB + in-memory, **write-behind** | eventual (<= 1 s) | loss only delays learning |
| blocklist / locks lookups | cache-aside, invalidate-on-write, TTL 5-30 s | eventual, bounded by invalidation + TTL | Redis delete is visible to all workers |
| risk scores, windows | process memory (today) -> Redis (designed) | per-shard | decays with 60-min half-life, so small drift is harmless |
| incident views | cache keyed by findings **version** | exact (new finding => new key) | |
| idempotency keys | cache, 10 min TTL | best effort | retries return the same decision |

CAP stance: the decision path is **AP** (answer fast, tolerate stale reads), containment records are **CP** (DB transaction), with a conservative default when unsure (`step_up`).

## 6. Failure modes

| Failure | Behaviour | Mitigation |
|---|---|---|
| Redis down | cache miss -> DB (fail-open), rate limits disabled | short socket timeouts (50 ms), alert on `errors` counter |
| DB slow/locked | latency rises | WAL, batching, write-behind; Postgres + pool in Phase 2 |
| Shield down | SDK times out in 0.8 s | returns `step_up` for money movement |
| Worker crash | in-memory windows lost | windows re-warm in minutes; Phase 2 externalises them |
| Retry storm / duplicate events | idempotent by `event_id` | 600 s dedupe window |
| Traffic spike | queue/CPU saturation | per-key rate limit (429 + Retry-After), batch endpoint, shed to rules-only mode |
| Poisoned input | attacker-controlled strings | validation, escaping, LLM sees data only, no tools |
| Hot key (one huge attacker IP) | one shard overloaded | per-IP deque cap, sampling beyond threshold |

## 7. Trade-offs we chose (be ready to defend these)

* **SQLite + WAL first.** Zero ops, fast for single writer; cost: one node. Postgres is the planned swap.
* **Write-behind profiles.** +throughput, -durability for non-critical data.
* **Cache invalidation on write + short TTL** instead of long TTL alone: correctness of block/unblock matters more than hit ratio.
* **Heuristics + one unsupervised model** instead of a big supervised model: explainable to auditors, no labelled fraud needed day one. Supervised model from analyst verdicts is on the roadmap.
* **Human approval for locks/holds**: false positives hurt real customers.
* **One worker per container** until windows live in Redis; otherwise two workers would each see only half of an attacker's traffic and under-detect.

## 8. Observability and performance evidence

* `/metrics` (Prometheus): request counters, latency histogram per route, cache hit ratio. `/api/v1/latency`: rolling p50/p95/p99.
* Benchmarks in the repo: `loadtest/bench_engine.py` (in-process, A/B baseline vs optimised) and `loadtest/loadtest.py` (HTTP, N concurrent users, batch mode).
* Measured A/B on the build sandbox (20,000 mixed events, on-disk SQLite, single process): baseline **1,282 events/s, p99 3.08 ms** -> optimised **6,353 events/s, p99 0.58 ms** (about 5x), batch API **8,374 events/s**. A repeat read of the incident view dropped from **~56 ms to ~0.001 ms** (cache hit); the *cold* rebuild is unchanged (~47 ms) and is the next thing to fix (incremental graph). Re-run on your hardware and quote your own numbers.

## 9. Security design (summary)

TLS + mTLS between caller and Shield; API key (ingest) and admin token (console) compared in constant time; per-key rate limits; allow-list protects partner IPs; private ranges never blocked; PII minimised (tokens like `card_fp`, not card numbers); dashboard escapes all dynamic text; LLM is advisory only with no tools.

## 10. Interview talking points

1. *Why sync + async split?* Latency budget of the caller vs expensive correlation work.
2. *How would you shard?* By entity key; re-key findings for cross-entity rules; consistent hashing for resharding.
3. *What breaks first at 10x?* Process-local windows and SQLite single writer -> Redis + Postgres.
4. *Cache invalidation?* Cache-aside, delete-on-write, TTL as backstop, version-keyed views.
5. *Exactly-once?* No - at-least-once + idempotency key = effectively once for decisions.
6. *How do you know it works?* A/B benchmark, behavioural-equivalence test (optimised and baseline give identical decisions), simulated attack campaign, audit-chain verification.
7. *What would you not claim?* Production numbers - this is benchmarked, not battle-tested.
