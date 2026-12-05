"""Network/host agent: wraps the standalone IDS agent (SSH + web logs + optional ML anomaly model)."""
import os
from . import ids_agent as ids
from .base import Agent, Finding

class LogAgent(Agent):
    name = "log_ids"

    def __init__(self):
        super().__init__()
        self.det, self.tick, self.ml = ids.Detector(), 0, None
        model = os.getenv("SHIELD_ML_MODEL")
        if model and os.path.exists(model):
            self.ml = ids.Anomaly.load(model)

    def handle(self, ev, eng):
        if ev["type"] == "log":
            e = ids.parse_line(ev.get("line", ""))
        elif ev["type"] == "web":   # structured WAF / reverse-proxy event
            e = ids.Event(ev["ts"], ev.get("ip", ""), "http", path=ev.get("path", ""),
                          status=ev.get("status_code", 0), ua=ev.get("ua", ""),
                          raw=f"{ev.get('ip')} {ev.get('path', '')} {ev.get('status_code', 0)} {ev.get('ua', '')}"[:300])
        else:
            return []
        if not e or not e.ip:
            return []
        out = [Finding(self.name, a["rule"], a["severity"], a["message"], ip=a["ip"],
                       evidence=a["evidence"], ts=e.ts) for a in self.det.process(e)]
        if self.ml and e.ts - self.tick >= 60:
            self.tick = e.ts
            for ip, evs in self.det.active(e.ts, 60):
                if len(evs) >= 5 and (s := self.ml.score(evs)) < 0:
                    a = self.det.make_alert(ip, e.ts, "ml_anomaly", "medium",
                                            f"Traffic deviates from baseline (score {s:.2f})", [x.raw for x in evs])
                    if a:
                        out.append(Finding(self.name, "ml_anomaly", "medium", a["message"], ip=ip,
                                           evidence=a["evidence"], ts=e.ts))
        return out
