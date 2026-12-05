#!/usr/bin/env python3
"""HTTP load test for a running BankShield (stdlib only, keep-alive connections).

  python loadtest/loadtest.py --url http://localhost:8000 --key "$SHIELD_API_KEY" --users 500 --seconds 60
  python loadtest/loadtest.py ... --batch 50        # use /api/v1/events/batch

Writes loadtest_results.json. Only claim numbers that appear in YOUR output (and name the hardware).
Tip: run the load generator on a different machine than the server for honest results.
"""
import argparse, http.client, json, random, statistics, threading, time, urllib.parse

def make_event(rnd, uid):
    r = rnd.random()
    ip = f"192.0.2.{rnd.randint(1, 250)}"
    if r < .6:
        return dict(type="transaction", ip=ip, user_id=uid, device_id=uid + "-d", payee=f"p{rnd.randint(1, 300)}",
                    amount=round(rnd.lognormvariate(6.5, .8), 2), status="approved", channel="netbanking")
    if r < .85:
        return dict(type="login", ip=ip, user_id=uid, device_id=uid + "-d", success=rnd.random() > .04)
    return dict(type="web", ip=ip, path=f"/acct/{rnd.randint(1, 999)}", status_code=200, ua="Mozilla/5.0")

def worker(i, a, stop, out):
    rnd, u = random.Random(i), urllib.parse.urlparse(a.url)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=10)
    hdr = {"Content-Type": "application/json", "X-API-Key": a.key}
    lat, codes, dec, n = [], {}, {}, 0
    while time.time() < stop:
        evs = [make_event(rnd, f"user{rnd.randint(1, a.accounts)}") for _ in range(a.batch or 1)]
        body = json.dumps({"events": evs} if a.batch else evs[0])
        t = time.perf_counter()
        try:
            conn.request("POST", "/api/v1/events/batch" if a.batch else "/api/v1/events", body, hdr)
            r = conn.getresponse(); data = r.read(); code = r.status
            lat.append(time.perf_counter() - t)
            codes[code] = codes.get(code, 0) + 1
            if code == 200:
                js = json.loads(data)
                for x in (js["results"] if a.batch else [js]):
                    dec[x.get("decision", "error")] = dec.get(x.get("decision", "error"), 0) + 1
            n += len(evs)
        except Exception:
            codes["err"] = codes.get("err", 0) + 1
            conn.close(); conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=10)
    out.append((lat, codes, dec, n))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000"); ap.add_argument("--key", required=True)
    ap.add_argument("--users", type=int, default=100, help="concurrent connections")
    ap.add_argument("--seconds", type=int, default=30); ap.add_argument("--batch", type=int, default=0)
    ap.add_argument("--accounts", type=int, default=5000)
    a = ap.parse_args()
    out, stop = [], time.time() + a.seconds
    ts = [threading.Thread(target=worker, args=(i, a, stop, out)) for i in range(a.users)]
    t0 = time.time(); [t.start() for t in ts]; [t.join() for t in ts]; wall = time.time() - t0
    lat = sorted(x for o in out for x in o[0]); events = sum(o[3] for o in out)
    codes, dec = {}, {}
    for o in out:
        for k, v in o[1].items(): codes[k] = codes.get(k, 0) + v
        for k, v in o[2].items(): dec[k] = dec.get(k, 0) + v
    reqs = len(lat); ok = codes.get(200, 0)
    pct = lambda p: round(lat[min(int(len(lat) * p), len(lat) - 1)] * 1000, 2) if lat else None
    res = dict(concurrent_users=a.users, seconds=round(wall, 1), requests=reqs, events=events, rps=round(reqs / wall),
               events_per_sec=round(events / wall), success_rate=round(ok / max(sum(codes.values()), 1) * 100, 2),
               p50_ms=pct(.5), p95_ms=pct(.95), p99_ms=pct(.99), max_ms=round(lat[-1] * 1000, 2) if lat else None,
               status_codes=codes, decisions=dec)
    print(json.dumps(res, indent=2)); json.dump(res, open("loadtest_results.json", "w"), indent=2)

if __name__ == "__main__":
    main()
