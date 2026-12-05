"""Account-takeover agent: credential stuffing, risky logins, session hijack, untrusted profile changes."""
from ..intel import haversine
from .base import Agent, SEV_ORDER, Window

SENSITIVE = {"password", "email", "phone", "mfa_device", "payee_limit", "address"}

class ATOAgent(Agent):
    name = "ato"

    def __init__(self):
        super().__init__()
        self.fail_ip, self.fail_user = Window(3600), Window(3600)
        self.sess = {}

    def handle(self, ev, eng):
        t = ev["type"]
        if t not in ("login", "profile_change", "api_request"):
            return []
        out, ts, ip = [], ev["ts"], ev.get("ip", "")
        user, dev, geo = ev.get("user_id", ""), ev.get("device_id", ""), ev.get("geo", {})
        prof = eng.store.profile(user) if user else {}
        known = prof.get("devices", [])

        sid = ev.get("session_id")
        if sid:
            cur = (geo.get("country"), geo.get("asn"), ev.get("ua", "")[:80])
            prev = self.sess.get(sid)
            if prev is None:
                if len(self.sess) > 50000:
                    self.sess.pop(next(iter(self.sess)))
                self.sess[sid] = cur
            elif prev != cur:
                self.emit(out, ev, "session_hijack", "high",
                          "Session reused from a different network/browser fingerprint", key=sid)

        if t == "login" and not ev.get("success", True):
            self.fail_ip.add(ip, ts, user)
            self.fail_user.add(user, ts, ip)
            if self.fail_ip.distinct(ip, ts, 300) >= 8:
                self.emit(out, ev, "credential_stuffing", "high",
                          f"{self.fail_ip.distinct(ip, ts, 300)} different accounts failed from one IP", key=ip)
            elif self.fail_ip.count(ip, ts, 300) >= 15:
                self.emit(out, ev, "online_brute_force", "high", "Many failed logins from one IP", key=ip)
            if self.fail_user.distinct(user, ts, 600) >= 3 and self.fail_user.count(user, ts, 600) >= 5:
                self.emit(out, ev, "distributed_bruteforce", "high",
                          "One account attacked from several IPs", key=user)
        elif t == "login":
            fails = self.fail_user.count(user, ts, 600)
            if fails >= 5:
                self.emit(out, ev, "ato_success_after_failures", "critical",
                          f"Login succeeded after {fails} failures - probable account takeover", key=user)
            if geo.get("tor"):
                self.emit(out, ev, "anonymized_login", "high", "Login through a Tor exit node", key=user)
            elif geo.get("type") in ("vpn", "datacenter", "proxy"):
                self.emit(out, ev, "anonymized_login", "medium",
                          f"Login from {geo['type']} network ({geo.get('org', '?')})", key=user)
            if known and dev and dev not in known:
                self.emit(out, ev, "new_device_login", "medium", "Login from a device never seen before", key=user)
            last = prof.get("last")
            if last and geo.get("lat") is not None:
                km = haversine(last["lat"], last["lon"], geo["lat"], geo["lon"])
                speed = km / max((ts - last["ts"]) / 3600, 1 / 60)
                if km > 500 and speed > 900:
                    self.emit(out, ev, "impossible_travel", "high",
                              f"{km:.0f} km in {(ts - last['ts']) / 60:.0f} min ({last.get('cc')}->{geo.get('country')})",
                              key=user)
        elif t == "profile_change" and ev.get("field") in SENSITIVE:
            risky = (known and dev not in known) or self.fail_user.count(user, ts, 1800) >= 3 \
                or geo.get("tor") or geo.get("type") in ("vpn", "datacenter", "proxy")
            if risky:
                self.emit(out, ev, "profile_change_untrusted", "high",
                          f"Sensitive change '{ev.get('field')}' from an untrusted device/network", key=user)
        return out

    def learn(self, ev, findings, eng):
        """Only trusted logins update the profile, so an attacker cannot 'train' the system."""
        if ev["type"] != "login" or not ev.get("success", True) or not ev.get("user_id"):
            return
        if any(SEV_ORDER[f.severity] >= 1 for f in findings if f.user_id == ev["user_id"]):
            return
        eng.trust(ev["user_id"], ev.get("device_id", ""), ev.get("geo", {}), ev["ts"])
