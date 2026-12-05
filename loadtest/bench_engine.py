#!/usr/bin/env python3
"""In-process benchmark of the decision path (no HTTP, real on-disk SQLite).

  python loadtest/bench_engine.py --compare            # baseline vs optimised, prints a table
  python loadtest/bench_engine.py --events 50000       # one run with current env flags

Baseline = SHIELD_FAST=0 SHIELD_CACHE=0 (commit per statement, no caches, synchronous=FULL).
Numbers depend on your CPU/disk: quote only what YOU measure, and say it is an in-process benchmark.
"""
import argparse, json, os, random, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

def events(n, seed=7):
    rnd, now = random.Random(seed), 1_800_000_000.0
    users = [f"u{i}" for i in range(2000)]
    ips = [f"192.0.2.{i % 250 + 1}" for i in range(400)]
    payees = [f"p{i}" for i in range(300)]
    bad = ["203.0.113.50", "203.0.113.60", "198.51.100.7"]
    for i in range(n):
        ts, r, u = now + i * 0.01, rnd.random(), rnd.choice(users)
        if r < 0.62:
            yield dict(type="transaction", ts=ts, ip=rnd.choice(ips), user_id=u, device_id=u + "-d", payee=rnd.choice(payees),
                       amount=round(rnd.lognormvariate(6.5, 0.8), 2), status="approved", channel="netbanking")
        elif r < 0.85:
            ok = rnd.random() > 0.04
            yield dict(type="login", ts=ts, ip=rnd.choice(ips), user_id=u, device_id=u + "-d", success=ok)
        elif r < 0.97:
            yield dict(type="web", ts=ts, ip=rnd.choice(ips), path=f"/acct/{rnd.randint(1, 999)}", status_code=200, ua="Mozilla/5.0")
        else:   # attack traffic
            ip = rnd.choice(bad)
            yield dict(type="login", ts=ts, ip=ip, user_id=f"v{rnd.randint(1, 60)}", device_id="bot", success=False)

def pct(xs, p): return xs[min(int(len(xs) * p), len(xs) - 1)] * 1000

def run(n, batch):
    from app.engine import Engine
    d = tempfile.mkdtemp()
    eng, evs = Engine(os.path.join(d, "bench.db")), list(events(n))
    lat, t0 = [], time.perf_counter()
    if batch:
        for i in range(0, n, batch):
            t = time.perf_counter(); eng.ingest_many(evs[i:i + batch]); lat.append((time.perf_counter() - t) / batch)
    else:
        for ev in evs:
            t = time.perf_counter(); eng.ingest(ev); lat.append(time.perf_counter() - t)
    wall = time.perf_counter() - t0
    eng.store.flush_profiles()
    lat.sort()
    cold = time.perf_counter(); eng.attr.incidents(); cold = time.perf_counter() - cold
    warm = []
    for _ in range(30):
        t = time.perf_counter(); eng.attr.incidents(); warm.append(time.perf_counter() - t)
    return dict(events=n, eps=round(n / wall), p50_ms=round(pct(lat, .5), 3), p95_ms=round(pct(lat, .95), 3),
                p99_ms=round(pct(lat, .99), 3), incidents_cold_ms=round(cold * 1000, 2),
                incidents_repeat_ms=round(sum(warm) / len(warm) * 1000, 3), cache=eng.store.cache.stats()["hit_ratio"],
                findings=eng.stats()["findings"])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=20000); ap.add_argument("--batch", type=int, default=0)
    ap.add_argument("--compare", action="store_true"); ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not a.compare:
        r = run(a.events, a.batch); print(json.dumps(r) if a.json else r); return
    res = {}
    for name, env in [("baseline", {"SHIELD_FAST": "0", "SHIELD_CACHE": "0"}), ("optimised", {}), ("optimised+batch100", {})]:
        cmd = [sys.executable, __file__, "--events", str(a.events), "--json"] + (["--batch", "100"] if "batch" in name else [])
        out = subprocess.run(cmd, env={**os.environ, **env}, capture_output=True, text=True)
        res[name] = json.loads(out.stdout) if out.returncode == 0 else {"error": out.stderr[-300:]}
    keys = ["eps", "p50_ms", "p95_ms", "p99_ms", "incidents_cold_ms", "incidents_repeat_ms"]
    print(f"{'metric':<22}" + "".join(f"{k:>22}" for k in res))
    for k in keys:
        print(f"{k:<22}" + "".join(f"{res[n].get(k, 'ERR'):>22}" for n in res))
    b, o = res["baseline"], res["optimised"]
    print(f"\nthroughput x{o['eps'] / b['eps']:.1f}   p99 {b['p99_ms']} -> {o['p99_ms']} ms   "
          f"incidents view {b['incidents_repeat_ms']} -> {o['incidents_repeat_ms']} ms (repeat read)")
    json.dump(res, open("bench_results.json", "w"), indent=2)

if __name__ == "__main__":
    main()
