"""Fraud agent: net-banking transfers and e-commerce payments."""
from .base import Agent, SEV_ORDER, Window

CFG = dict(big_new=50000, high_value=5000, struct_limit=10000, velocity=6, mule_senders=5, card_test=5)

class FraudAgent(Agent):
    name = "fraud"

    def __init__(self, cfg=None):
        super().__init__()
        self.c = {**CFG, **(cfg or {})}
        self.tx, self.dec, self.cards = Window(3600), Window(900), Window(900)
        self.struct, self.payee_in = Window(86400), Window(3600)

    def handle(self, ev, eng):
        if ev["type"] != "transaction":
            return []
        out, c, ts = [], self.c, ev["ts"]
        user, dev, ip = ev.get("user_id", ""), ev.get("device_id", ""), ev.get("ip", "")
        amt, payee = float(ev.get("amount", 0)), ev.get("payee", "")
        prof = eng.store.profile(user) if user else {}
        t = prof.get("txn", {"n": 0, "avg": 0.0, "payees": []})
        devs = prof.get("devices", [])
        untrusted_dev = bool(devs) and dev not in devs

        # --- e-commerce: card testing / enumeration bots
        actor = ip or dev
        if ev.get("status") == "declined":
            self.dec.add(actor, ts, ev.get("card_fp"))
        if amt <= 5:
            self.cards.add(actor, ts, ev.get("card_fp"))
        if self.dec.count(actor, ts, 300) >= c["card_test"] or self.cards.distinct(actor, ts, 300) >= c["card_test"]:
            self.emit(out, ev, "card_testing", "high", "Bursts of declined / micro payments with many cards", key=actor)

        # --- account-level behaviour
        if user:
            self.tx.add(user, ts, amt)
            if self.tx.count(user, ts, 600) >= c["velocity"]:
                self.emit(out, ev, "velocity", "medium", "Unusually many transactions in 10 minutes", key=user)
            if 0.9 * c["struct_limit"] <= amt < c["struct_limit"]:
                self.struct.add(user, ts, amt)
                if self.struct.count(user, ts, 86400) >= 3:
                    self.emit(out, ev, "structuring", "high",
                              "Repeated amounts just under the reporting limit", key=user)
            if t["n"] >= 5 and amt >= 1000 and amt > 5 * t["avg"]:
                self.emit(out, ev, "amount_anomaly", "high",
                          f"Amount {amt:.0f} is {amt / max(t['avg'], 1):.1f}x this customer's average", key=user)
            elif t["n"] < 5 and amt >= c["big_new"]:
                self.emit(out, ev, "amount_anomaly", "medium", "Very large transfer on a thin history", key=user)
            if payee and payee not in t["payees"] and amt >= c["high_value"]:
                self.emit(out, ev, "new_payee_high_value", "high" if untrusted_dev else "medium",
                          "High-value transfer to a new beneficiary" + (" from an untrusted device" if untrusted_dev else ""),
                          key=(user, payee))
            bal = ev.get("balance_before")
            if bal and amt >= 0.8 * bal and amt >= 1000:
                self.emit(out, ev, "rapid_drain", "high", "Transfer drains >=80% of the balance", key=user)

        # --- mule detection: many different senders into one beneficiary
        if payee and user:
            self.payee_in.add(payee, ts, user)
            n = self.payee_in.distinct(payee, ts, 3600)
            if n >= c["mule_senders"]:
                self.emit(out, ev, "mule_account", "high", f"Beneficiary {payee} received from {n} different customers in 1h",
                          key=(payee, user), charge=["acct:" + payee], links=["acct:" + payee, "user:" + user])
        return out

    def learn(self, ev, findings, eng):
        user = ev.get("user_id")
        if ev["type"] != "transaction" or not user or ev.get("status") == "declined":
            return
        if any(SEV_ORDER[f.severity] >= 1 for f in findings if f.user_id == user):
            return
        p = eng.store.profile(user)
        t = p.setdefault("txn", {"n": 0, "avg": 0.0, "payees": []})
        t["n"] += 1
        t["avg"] += (float(ev.get("amount", 0)) - t["avg"]) / t["n"]
        if ev.get("payee") and ev["payee"] not in t["payees"]:
            t["payees"] = (t["payees"] + [ev["payee"]])[-200:]
        eng.store.save_profile(user)
