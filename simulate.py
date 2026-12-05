#!/usr/bin/env python3
"""Synthetic traffic generator for testing BankShield on YOUR OWN deployment.

  python simulate.py --local                       # run through the engine in-process
  python simulate.py --url http://localhost:8000 --key $SHIELD_API_KEY
Uses RFC 5737 documentation IPs only; nothing leaves your machine except calls to --url.
"""
import argparse, json, time, urllib.request

HOME, VPN, HOST, TOR = "192.0.2.10", "203.0.113.50", "198.51.100.7", "203.0.113.77"

def scenario(now):
    """Yield events in chronological order."""
    t = now - 3 * 86400
    for i in range(8):                                           # baseline: Alice behaves normally
        yield dict(type="login", ts=t + i * 3600, ip=HOME, user_id="alice", device_id="alice-phone", success=True)
        yield dict(type="transaction", ts=t + i * 3600 + 60, ip=HOME, user_id="alice", device_id="alice-phone",
                   amount=900 + 40 * i, payee="rent", status="approved", channel="netbanking")
    yield dict(type="login", ts=now - 1200, ip=HOME, user_id="alice", device_id="alice-phone", success=True)

    t = now - 600                                                # A: credential stuffing from a VPN
    for i in range(12):
        yield dict(type="login", ts=t + i, ip=VPN, user_id=f"victim{i}", device_id="bot-1", success=False)
    for i in range(6):                                           # then Alice is brute-forced and falls
        yield dict(type="login", ts=t + 20 + i, ip=VPN, user_id="alice", device_id="bot-1", success=False)
    yield dict(type="login", ts=t + 30, ip=VPN, user_id="alice", device_id="bot-1", success=True, session_id="s1", ua="curl/8")
    yield dict(type="profile_change", ts=t + 40, ip=VPN, user_id="alice", device_id="bot-1", field="phone")
    yield dict(type="transaction", ts=t + 60, ip=VPN, user_id="alice", device_id="bot-1", amount=95000,
               payee="MULE-77", status="pending", channel="netbanking", txn_id="TX-1001", balance_before=100000)
    for i in range(5):                                           # mule account receives from other victims
        yield dict(type="transaction", ts=t + 100 + i * 30, ip=f"192.0.2.{20 + i}", user_id=f"cust{i}",
                   device_id=f"cust{i}-phone", amount=2500, payee="MULE-77", status="approved")

    for i in range(12):                                          # B: e-commerce card testing from a hosting IP
        yield dict(type="transaction", ts=t + 200 + i, ip=HOST, device_id="bot-9", amount=1.0,
                   card_fp=f"card{i}", status="declined", channel="ecommerce")
    for i, p in enumerate(["/item?id=1%20UNION%20SELECT%20password%20FROM%20users", "/dl?f=../../etc/passwd", "/.env"]):
        yield dict(type="web", ts=t + 220 + i, ip=HOST, path=p, status_code=200, ua="sqlmap/1.7")
    yield dict(type="login", ts=t + 300, ip=TOR, user_id="bob", device_id="tor-browser", success=True)   # C: Tor login

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", action="store_true")
    ap.add_argument("--url"); ap.add_argument("--key", default="")
    a = ap.parse_args()
    if a.local:
        from app.engine import Engine
        eng = Engine(":memory:")
        send = eng.ingest
    else:
        def send(ev):
            req = urllib.request.Request(a.url.rstrip("/") + "/api/v1/events", json.dumps(ev).encode(),
                                         {"Content-Type": "application/json", "X-API-Key": a.key})
            return json.load(urllib.request.urlopen(req, timeout=10))
    counts = {}
    for ev in scenario(time.time()):
        r = send(ev)
        counts[r["decision"]] = counts.get(r["decision"], 0) + 1
        if r["decision"] != "allow":
            print(f"{r['decision'].upper():8} risk={r['risk']:<6} {ev['type']:<14} {ev.get('ip', ''):<15} "
                  f"{ev.get('user_id', ''):<9} {','.join(r['reasons'])[:60]}")
    print("\ndecisions:", counts)
    if a.local:
        for inc in eng.attr.incidents():
            print(f"{inc['id']} {inc['severity']:<8} ips={inc['ips']} users={len(inc['users'])} rules={len(inc['rules'])}")

if __name__ == "__main__":
    main()
