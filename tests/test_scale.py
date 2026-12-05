import os, sys, tempfile, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.cache import Cache
from app.ratelimit import allow
from app.engine import Engine
from simulate import scenario

def run_scenario(env):
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        e = Engine(":memory:")
        now = 1_800_000_000.0                      # fixed clock => deterministic
        return [(r["decision"], tuple(r["reasons"])) for r in (e.ingest(ev) for ev in scenario(now))]
    finally:
        for k, v in old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

class ScaleTest(unittest.TestCase):
    def test_optimisations_do_not_change_decisions(self):
        base = run_scenario({"SHIELD_FAST": "0", "SHIELD_CACHE": "0"})
        fast = run_scenario({"SHIELD_FAST": "1", "SHIELD_CACHE": "1"})
        self.assertEqual(base, fast)
        self.assertTrue(any(d == "block" for d, _ in fast))

    def test_blocklist_cache_is_invalidated(self):
        e, ip, now = Engine(":memory:"), "203.0.113.99", time.time()
        ev = lambda: {"type": "login", "ip": ip, "user_id": "u1", "device_id": "d1", "success": True}
        self.assertEqual(e.ingest(ev())["decision"], "allow")            # caches "not blocked"
        aid = e.store.add_action("block_ip", ip, "test", "active", now, now + 3600)
        self.assertEqual(e.ingest(ev())["decision"], "block")            # invalidation => sees block at once
        e.store.set_action(aid, "released")
        self.assertEqual(e.ingest(ev())["decision"], "allow")            # and the release

    def test_idempotent_retry(self):
        e = Engine(":memory:")
        ev = {"type": "login", "event_id": "evt-1", "ip": "192.0.2.5", "user_id": "u2", "device_id": "d", "success": False}
        first, second = e.ingest(dict(ev)), e.ingest(dict(ev))
        self.assertTrue(second.get("duplicate"))
        self.assertEqual(first["decision"], second["decision"])
        self.assertEqual(e.n, 1)

    def test_cache_ttl_and_counters(self):
        c = Cache(url="")
        c.set("k", {"a": 1}, ttl=0.05); self.assertEqual(c.get("k"), {"a": 1})
        time.sleep(0.08); self.assertIsNone(c.get("k"))
        self.assertEqual(c.incr("n"), 1); self.assertEqual(c.incr("n"), 2)
        off = Cache(url="", enabled=False); off.set("k", 1); self.assertIsNone(off.get("k"))

    def test_rate_limit(self):
        c = Cache(url="")
        res = [allow(c, "key-A", 3) for _ in range(5)]
        self.assertEqual(res[:3], [True] * 3); self.assertEqual(res[3:], [False, False])
        self.assertTrue(allow(c, "key-B", 3))                              # other tenant unaffected
        self.assertTrue(all(allow(c, "x", 0) for _ in range(10)))          # 0 = disabled

    def test_batch_and_audit(self):
        e = Engine(":memory:")
        evs = [dict(ev) for ev in scenario(time.time())][:60]
        out = e.ingest_many(evs + [{"type": "bogus"}])
        self.assertEqual(len(out), len(evs) + 1); self.assertIn("error", out[-1])
        self.assertTrue(e.store.verify_audit()["ok"])

    def test_profile_write_behind_is_durable_after_flush(self):
        path = os.path.join(tempfile.mkdtemp(), "t.db")
        a = Engine(path)
        for ev in list(scenario(time.time()))[:17]:
            a.ingest(ev)
        a.store.flush_profiles()
        b = Engine(path)
        self.assertIn("alice-phone", b.store.profile("alice").get("devices", []))

if __name__ == "__main__":
    unittest.main()
