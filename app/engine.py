"""Orchestrator: validates events, runs every agent, attributes findings and returns an inline decision."""
import ipaddress, logging, threading, time
from .db import Store
from .intel import IPIntel, is_public
from .agents.base import Finding
from .agents.log_agent import LogAgent
from .agents.ato_agent import ATOAgent
from .agents.fraud_agent import FraudAgent
from .agents.attribution import Attribution
from .agents.response import ResponseAgent
from .agents.analyst import AnalystAgent

log = logging.getLogger("bankshield")
TYPES = {"login", "transaction", "profile_change", "api_request", "web", "log"}
STR = ("event_id", "ip", "user_id", "device_id", "ua", "session_id", "payee", "field", "channel", "status",
       "card_fp", "txn_id", "line", "path", "currency")

def clean(ev):
    if not isinstance(ev, dict) or ev.get("type") not in TYPES:
        raise ValueError("unknown event type")
    now = time.time()
    ts = float(ev.get("ts") or now)
    o = {"type": ev["type"], "ts": min(ts, now + 300)}
    for k in STR:
        if ev.get(k) is not None:
            o[k] = str(ev[k])[:2000 if k == "line" else 300]
    for k in ("amount", "balance_before"):
        if ev.get(k) is not None:
            o[k] = float(ev[k])
    o["success"] = bool(ev.get("success", True))
    o["status_code"] = int(ev.get("status_code") or 0)
    if o.get("ip"):
        ipaddress.ip_address(o["ip"])
    return o

class Engine:
    def __init__(self, db_path="shield.db", policy=None):
        self.store, self.intel = Store(db_path), IPIntel()
        self.agents = [LogAgent(), ATOAgent(), FraudAgent()]
        self.attr, self.resp, self.analyst = Attribution(self), ResponseAgent(self, policy), AnalystAgent()
        self.lock, self.n = threading.RLock(), 0

    def entities(self, ev, ip=None, acct=False):
        ip = ev.get("ip", "") if ip is None else ip
        out = []
        if ip and is_public(ip):
            out.append("ip:" + ip)
        if ev.get("user_id"):
            out.append("user:" + ev["user_id"])
        if ev.get("device_id"):
            out.append("dev:" + ev["device_id"])
        if acct and ev.get("payee"):
            out.append("acct:" + ev["payee"])
        return out

    def trust(self, user, device, geo, ts):
        """Mark a device/location as legitimate (clean login, or verified by step-up auth)."""
        p = self.store.profile(user)
        if device and device not in p.setdefault("devices", []):
            p["devices"] = (p["devices"] + [device])[-20:]
        if geo.get("lat") is not None:
            p["last"] = dict(ts=ts, lat=geo["lat"], lon=geo["lon"], cc=geo.get("country"))
        self.store.save_profile(user)

    def verify(self, user, device, ip, ts=None):
        """Called by the bank after the customer passed step-up auth: learn device, clear risk."""
        ts = ts or time.time()
        with self.lock:
            self.trust(user, device, self.intel.lookup(ip) if ip else {}, ts)
            for ent in ("user:" + user, "dev:" + device):
                self.resp.reset(ent)
            self.store.audit({"verify": user, "device": device})

    def ingest(self, raw):
        ev = clean(raw)
        eid = ev.get("event_id")
        with self.lock, self.store.tx():
            if eid:                                   # idempotent retries: same event_id -> same decision
                prior = self.store.cache.get("idem:" + eid)
                if prior is not None:
                    return {**prior, "duplicate": True}
            ev["geo"] = self.intel.lookup(ev["ip"]) if ev.get("ip") else {}
            findings = []
            for ag in self.agents:
                try:
                    findings += ag.handle(ev, self)
                except Exception:
                    log.exception("agent %s failed", ag.name)
            for f in findings:
                f.ts = f.ts or ev["ts"]
                f.ip = f.ip or ev.get("ip", "")
                f.user_id = f.user_id or ev.get("user_id", "")
                f.device_id = f.device_id or ev.get("device_id", "")
                fev = {**ev, "ip": f.ip}
                f.charge = f.charge or self.entities(fev)
                f.links = f.links or self.entities(fev, acct=True)
                self.store.add_finding(f)
                self.attr.on_finding(f)
            for ag in self.agents:
                ag.learn(ev, findings, self)
            ents = self.entities(ev, acct=True)
            result = self.resp.decide(ev, findings, ents)
            result["findings"] = [f.brief() for f in findings]
            if findings or result["decision"] != "allow":
                self.store.audit({"type": ev["type"], "ip": ev.get("ip"), "user": ev.get("user_id"),
                                  "result": result})
            if eid:
                self.store.cache.set("idem:" + eid, dict(result), 600)
            self.n += 1
            if self.n % 2000 == 0:
                for ag in self.agents:
                    ag.gc(ev["ts"])
            return result

    def ingest_many(self, events):
        """Batch API: many events, one database commit."""
        out = []
        with self.lock, self.store.tx():
            for e in events:
                try:
                    out.append(self.ingest(e))
                except (ValueError, TypeError) as ex:
                    out.append({"error": str(ex)})
        return out

    def stats(self):
        q = self.store.q
        return dict(events=self.n, findings=q("SELECT COUNT(*) c FROM findings")[0]["c"],
                    incidents=len(self.attr.incidents()),
                    pending=q("SELECT COUNT(*) c FROM actions WHERE status='pending_approval'")[0]["c"],
                    blocked_ips=q("SELECT COUNT(*) c FROM actions WHERE kind='block_ip' AND status='active'")[0]["c"],
                    audit=self.store.verify_audit(), cache=self.store.cache.stats())
