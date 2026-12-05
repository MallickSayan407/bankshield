"""Drop-in client for your banking / e-commerce backend (stdlib only).

    shield = Shield("https://shield.internal:8000", API_KEY)
    d = shield.check({"type": "transaction", "user_id": uid, "ip": request.ip, "device_id": fp,
                      "amount": 5000, "payee": "ACC123", "channel": "netbanking"})
    if d["decision"] == "block":      deny()
    elif d["decision"] == "hold":     queue_for_manual_review()
    elif d["decision"] == "step_up":  require_otp_or_biometric()
After the customer passes step-up: shield.verified(uid, fp, request.ip)
"""
import json, urllib.request

class Shield:
    def __init__(self, url, key, timeout=0.8, fail="step_up"):
        self.url, self.key, self.timeout, self.fail = url.rstrip("/"), key, timeout, fail

    def _post(self, path, body):
        req = urllib.request.Request(self.url + path, json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "X-API-Key": self.key})
        return json.load(urllib.request.urlopen(req, timeout=self.timeout))

    def check(self, event):
        try:
            return self._post("/api/v1/events", event)
        except Exception:
            # Shield unreachable: never silently approve money movement. Choose your own policy via `fail`.
            return {"decision": self.fail if event.get("type") == "transaction" else "allow",
                    "risk": -1, "reasons": ["shield_unreachable"], "findings": [], "actions": []}

    def verified(self, user_id, device_id, ip):
        return self._post("/api/v1/verify", {"user_id": user_id, "device_id": device_id, "ip": ip})
