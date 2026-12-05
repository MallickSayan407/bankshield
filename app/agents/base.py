"""Shared types for all BankShield agents."""
import json
from collections import defaultdict, deque
from dataclasses import dataclass, field

SEV_POINTS = {"low": 5, "medium": 15, "high": 35, "critical": 70}
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
STAGES = ["recon", "credential_access", "initial_access", "defense_evasion", "persistence", "impact"]

# rule -> (MITRE ATT&CK technique, kill-chain stage)
TTP = {
    "ssh_brute_force": ("T1110.001", "credential_access"), "password_spraying": ("T1110.003", "credential_access"),
    "credential_stuffing": ("T1110.004", "credential_access"), "online_brute_force": ("T1110.001", "credential_access"),
    "distributed_bruteforce": ("T1110", "credential_access"), "session_hijack": ("T1539", "credential_access"),
    "login_after_failures": ("T1078", "initial_access"), "ato_success_after_failures": ("T1078", "initial_access"),
    "root_login": ("T1078.003", "initial_access"), "new_device_login": ("T1078", "initial_access"),
    "impossible_travel": ("T1078", "initial_access"), "anonymized_login": ("T1090", "defense_evasion"),
    "profile_change_untrusted": ("T1098", "persistence"),
    "web_sqli": ("T1190", "initial_access"), "web_xss": ("T1190", "initial_access"),
    "web_path_traversal": ("T1190", "initial_access"), "web_cmd_injection": ("T1190", "initial_access"),
    "web_scanner_tool": ("T1595.002", "recon"), "web_sensitive_probe": ("T1595.003", "recon"),
    "recon_scan": ("T1595.003", "recon"), "request_flood": ("T1498", "impact"),
    "amount_anomaly": ("T1657", "impact"), "new_payee_high_value": ("T1657", "impact"),
    "velocity": ("T1657", "impact"), "structuring": ("T1657", "impact"), "card_testing": ("T1657", "impact"),
    "mule_account": ("T1657", "impact"), "rapid_drain": ("T1657", "impact"), "ml_anomaly": ("", "recon"),
}

@dataclass
class Finding:
    agent: str
    rule: str
    severity: str
    message: str
    ip: str = ""
    user_id: str = ""
    device_id: str = ""
    evidence: list = field(default_factory=list)
    ts: float = 0.0
    charge: list = field(default_factory=list)   # entities that accrue risk
    links: list = field(default_factory=list)    # entities joined into one incident graph

    def brief(self):
        return dict(agent=self.agent, rule=self.rule, severity=self.severity, message=self.message)

class Window:
    """Per-key sliding window of (timestamp, value)."""
    def __init__(self, keep=86400):
        self.d, self.keep = defaultdict(deque), keep

    def add(self, key, ts, val=None):
        q = self.d[key]
        q.append((ts, val))
        while q and q[0][0] < ts - self.keep:
            q.popleft()

    def items(self, key, now, secs):
        return [(t, v) for t, v in self.d.get(key, ()) if t >= now - secs]

    def count(self, key, now, secs):
        return len(self.items(key, now, secs))

    def distinct(self, key, now, secs):
        return len({v for _, v in self.items(key, now, secs)})

    def gc(self, now):
        for k in [k for k, q in self.d.items() if not q or q[-1][0] < now - self.keep]:
            del self.d[k]

class Agent:
    name = "agent"

    def __init__(self):
        self._last = {}

    def handle(self, ev, eng):
        return []

    def learn(self, ev, findings, eng):
        pass

    def emit(self, out, ev, rule, sev, msg, key=None, cooldown=300, **kw):
        k = (rule, key if key is not None else (ev.get("ip"), ev.get("user_id")))
        if ev["ts"] - self._last.get(k, -1e18) < cooldown:
            return
        self._last[k] = ev["ts"]
        slim = {a: b for a, b in ev.items() if a not in ("geo", "line")}
        out.append(Finding(self.name, rule, sev, msg, evidence=kw.pop("evidence", [json.dumps(slim, default=str)[:400]]), **kw))

    def gc(self, now):
        for v in vars(self).values():
            if isinstance(v, Window):
                v.gc(now)
        if len(self._last) > 100000:
            self._last.clear()
