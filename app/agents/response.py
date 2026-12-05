"""Response agent: turns findings into risk scores, an inline decision and containment actions."""
import json, math, os, urllib.request
from .base import SEV_POINTS
from ..intel import is_public

POLICY = dict(step_up=30, hold=60, block=90, block_hours=24, half_life_min=60,
              auto_lock=False)   # account locks need analyst approval unless auto_lock=True

class ResponseAgent:
    def __init__(self, eng, policy=None):
        self.e, self.p = eng, {**POLICY, **(policy or {})}
        self.risk = {}
        self.webhook = os.getenv("SHIELD_WEBHOOK")
        self.allow = {x.strip() for x in os.getenv("SHIELD_ALLOW_IPS", "").split(",") if x.strip()}

    def score(self, ent, now):
        v, ts = self.risk.get(ent, (0.0, now))
        return v * 0.5 ** (max(now - ts, 0) / 60 / self.p["half_life_min"])

    def add(self, ent, pts, now):
        self.risk[ent] = (self.score(ent, now) + pts, now)

    def reset(self, ent):
        self.risk.pop(ent, None)

    def decide(self, ev, findings, ents):
        now, st = ev["ts"], self.e.store
        for f in findings:
            for ent in f.charge:
                self.add(ent, SEV_POINTS[f.severity], now)
        risk = max([self.score(x, now) for x in ents] + [0])
        reasons = sorted({f.rule for f in findings})
        ip, user = ev.get("ip", ""), ev.get("user_id", "")
        actions, p = [], self.p
        if ip and st.is_active("block_ip", ip, now):
            dec, reasons = "block", reasons + ["ip_blocklisted"]
        elif user and st.is_active("lock_account", user, now):
            dec, reasons = "block", reasons + ["account_locked"]
        elif risk >= p["block"]:
            dec = "block"
        elif risk >= p["hold"]:
            dec = "hold" if ev["type"] == "transaction" else "step_up"
        elif risk >= p["step_up"]:
            dec = "step_up"
        else:
            dec = "allow"
        # ---- containment
        if ip and is_public(ip) and ip not in self.allow and self.score("ip:" + ip, now) >= p["block"]:
            if st.add_action("block_ip", ip, ", ".join(reasons), "active", now, now + p["block_hours"] * 3600):
                actions.append(f"block_ip {ip}")
        if user and any(f.severity == "critical" for f in findings if f.user_id == user) \
                and self.score("user:" + user, now) >= p["block"]:
            if st.add_action("lock_account", user, ", ".join(reasons),
                             "active" if p["auto_lock"] else "pending_approval", now):
                actions.append(f"lock_account {user} ({'applied' if p['auto_lock'] else 'awaiting approval'})")
        if ev["type"] == "transaction" and dec in ("hold", "block"):
            if st.add_action("hold_transaction", ev.get("txn_id") or f"{user}:{now:.0f}",
                             f"{user} -> {ev.get('payee')} {ev.get('amount')}: {', '.join(reasons)}",
                             "pending_approval", now):
                actions.append("hold_transaction (analyst review)")
        for f in findings:
            if f.severity in ("high", "critical"):
                self.notify(f)
        return dict(decision=dec, risk=round(risk, 1), reasons=reasons, actions=actions)

    def notify(self, f):
        if not (self.webhook and self.webhook.startswith(("http://", "https://"))):
            return
        try:
            req = urllib.request.Request(self.webhook, json.dumps(
                {"text": f"[{f.severity.upper()}] {f.rule}: {f.message} ip={f.ip} user={f.user_id}"}).encode(),
                {"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=3)
        except Exception:
            pass
