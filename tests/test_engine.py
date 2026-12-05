import os, sys, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.engine import Engine
from simulate import scenario

class EngineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = Engine(":memory:")
        cls.res = [(ev, cls.e.ingest(ev)) for ev in scenario(time.time())]

    def rules(self):
        return {r for _, res in self.res for r in res["reasons"]}

    def test_detections(self):
        for rule in ("credential_stuffing", "ato_success_after_failures", "impossible_travel", "profile_change_untrusted",
                     "new_payee_high_value", "amount_anomaly", "mule_account", "card_testing", "web_sqli", "anonymized_login"):
            self.assertIn(rule, self.rules())

    def test_takeover_transfer_is_blocked(self):
        tx = next(r for ev, r in self.res if ev.get("txn_id") == "TX-1001")
        self.assertEqual(tx["decision"], "block")

    def test_baseline_is_not_flagged(self):
        base = [r for ev, r in self.res[:17]]
        self.assertTrue(all(r["decision"] == "allow" and not r["findings"] for r in base))

    def test_attribution(self):
        p = self.e.attr.trace("ip:203.0.113.50")
        self.assertIn("MULE-77", p["entities"]["beneficiaries"])
        self.assertIn("alice", p["entities"]["users"])
        self.assertTrue(p["origin"]["masked"])
        self.assertIn("credential_access", p["kill_chain"])

    def test_actions_and_audit(self):
        acts = self.e.store.q("SELECT kind FROM actions")
        kinds = {a["kind"] for a in acts}
        self.assertTrue({"block_ip", "lock_account", "hold_transaction"} <= kinds)
        self.assertTrue(self.e.store.verify_audit()["ok"])
        self.e.store.c.execute("UPDATE audit SET payload='{}' WHERE seq=1"); self.e.store.c.commit()
        self.assertFalse(self.e.store.verify_audit()["ok"])

if __name__ == "__main__":
    unittest.main()
