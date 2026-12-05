"""BankShield HTTP API.  Run: uvicorn app.main:app --port 8000"""
import hashlib, hmac, json, os, secrets, time
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from .engine import Engine
from .metrics import Metrics
from .ratelimit import allow

app = FastAPI(title="BankShield", version="1.0", docs_url="/docs")
eng = Engine(os.getenv("SHIELD_DB", "shield.db"))
metrics = Metrics()
RATE = int(os.getenv("SHIELD_RATE_LIMIT", "0"))      # requests/second per API key (0 = off)

def _secret(name):
    v = os.getenv(name)
    if not v:
        v = secrets.token_urlsafe(24)
        print(f"[BankShield] {name} not set - generated for this run: {v}")
    return v

API_KEY, ADMIN = _secret("SHIELD_API_KEY"), _secret("SHIELD_ADMIN_TOKEN")

def _eq(a, b):
    return hmac.compare_digest(a.encode(), b.encode())

def ingest_auth(x_api_key: str = Header("")):
    if not _eq(x_api_key, API_KEY):
        raise HTTPException(401, "bad api key")

def rate_limit(x_api_key: str = Header("")):
    if not allow(eng.store.cache, x_api_key, RATE):
        raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": "1"})

def admin_auth(x_admin_token: str = Header("")):
    if not _eq(x_admin_token, ADMIN):
        raise HTTPException(401, "bad admin token")

# ---------- ingestion (called by your bank / shop backend, WAF or log shipper)
@app.middleware("http")
async def timing(request: Request, call_next):
    t = time.perf_counter()
    resp = await call_next(request)
    route = getattr(request.scope.get("route"), "path", "unmatched")
    metrics.observe(route, time.perf_counter() - t, resp.status_code)
    return resp

@app.on_event("shutdown")
def _flush():
    eng.store.flush_profiles()

@app.post("/api/v1/events", dependencies=[Depends(ingest_auth), Depends(rate_limit)])
def event(ev: dict = Body(...)):
    """Returns an inline decision: allow | step_up | hold | block."""
    try:
        return eng.ingest(ev)
    except (ValueError, TypeError) as e:
        raise HTTPException(422, str(e))

@app.post("/api/v1/events/batch", dependencies=[Depends(ingest_auth), Depends(rate_limit)])
def event_batch(body: dict = Body(...)):
    """Up to 500 events per call, one database commit. Cuts HTTP + fsync overhead for high-volume callers."""
    evs = body.get("events") or []
    if len(evs) > 500:
        raise HTTPException(413, "max 500 events per batch")
    return {"results": eng.ingest_many(evs)}

@app.post("/api/v1/logs", dependencies=[Depends(ingest_auth), Depends(rate_limit)])
def logs(body: dict = Body(...)):
    n = f = 0
    for line in (body.get("lines") or [])[:5000]:
        try:
            r = eng.ingest({"type": "log", "line": line})
            n, f = n + 1, f + len(r["findings"])
        except (ValueError, TypeError):
            pass
    return {"lines": n, "findings": f}

@app.post("/api/v1/verify", dependencies=[Depends(ingest_auth)])
def verify(body: dict = Body(...)):
    """Tell BankShield the customer passed step-up auth so the device is trusted."""
    eng.verify(str(body["user_id"]), str(body.get("device_id", "")), str(body.get("ip", "")))
    return {"ok": True}

@app.get("/api/v1/blocklist", dependencies=[Depends(ingest_auth)], response_class=PlainTextResponse)
def blocklist():
    """One IP per line - feed this to your WAF / firewall / CDN."""
    rows = eng.store.q("SELECT target FROM actions WHERE kind='block_ip' AND status='active' AND expires>?", (time.time(),))
    return "\n".join(r["target"] for r in rows)

# ---------- SOC console
@app.get("/api/v1/stats", dependencies=[Depends(admin_auth)])
def stats():
    return eng.stats()

@app.get("/api/v1/findings", dependencies=[Depends(admin_auth)])
def findings(limit: int = 100):
    return eng.store.findings(min(limit, 500))

@app.get("/api/v1/incidents", dependencies=[Depends(admin_auth)])
def incidents():
    return eng.attr.incidents()

@app.get("/api/v1/trace/{key:path}", dependencies=[Depends(admin_auth)])
def trace(key: str):
    p = eng.attr.trace(key)
    if not p:
        raise HTTPException(404, "nothing known about that entity")
    return p

@app.get("/api/v1/incidents/{key}/report", dependencies=[Depends(admin_auth)])
def report(key: str):
    p = eng.attr.trace(key)
    if not p:
        raise HTTPException(404)
    return {"id": p["id"], "report": eng.analyst.report(p)}

@app.get("/api/v1/incidents/{key}/evidence", dependencies=[Depends(admin_auth)])
def evidence(key: str):
    """Tamper-evident bundle for regulators / law enforcement."""
    p = eng.attr.trace(key)
    if not p:
        raise HTTPException(404)
    ents = set(sum(p["entities"].values(), []))
    fs = [f for f in eng.store.findings(3000) if f["ip"] in ents or f["user_id"] in ents or f["device_id"] in ents]
    bundle = {"generated": time.time(), "profile": p, "findings": fs, "audit_chain": eng.store.verify_audit()}
    body = json.dumps(bundle, sort_keys=True, default=str)
    return {"sha256": hashlib.sha256(body.encode()).hexdigest(), "bundle": bundle}

@app.get("/api/v1/actions", dependencies=[Depends(admin_auth)])
def actions():
    return eng.store.q("SELECT * FROM actions ORDER BY id DESC LIMIT 200")

@app.post("/api/v1/actions/{aid}/{op}", dependencies=[Depends(admin_auth)])
def act(aid: int, op: str):
    if op not in ("approve", "release"):
        raise HTTPException(400, "op must be approve or release")
    eng.store.set_action(aid, "active" if op == "approve" else "released")
    eng.store.audit({"analyst_action": op, "action_id": aid})
    return {"ok": True}

@app.get("/api/v1/audit/verify", dependencies=[Depends(admin_auth)])
def audit():
    return eng.store.verify_audit()

@app.get("/health")
def health():
    return {"ok": True}

@app.get("/ready")
def ready():
    eng.store.q("SELECT 1")
    return {"ready": True, "cache": eng.store.cache.backend}

@app.get("/metrics", dependencies=[Depends(admin_auth)], response_class=PlainTextResponse)
def prom():
    c = eng.store.cache.stats()
    return metrics.prometheus({"cache_hit_ratio": c["hit_ratio"], "events_total": eng.n})

@app.get("/api/v1/latency", dependencies=[Depends(admin_auth)])
def latency():
    return {**metrics.percentiles(), "cache": eng.store.cache.stats()}

@app.get("/")
def dashboard():
    return FileResponse(os.path.join(os.path.dirname(__file__), "..", "dashboard", "index.html"))

@app.get("/config.js")
def dashboard_config():
    return FileResponse(os.path.join(os.path.dirname(__file__), "..", "dashboard", "config.js"), media_type="text/javascript")

# CORS: only the exact origins you list (e.g. your Vercel URL). Added last => outermost, so preflight is answered first.
ORIGINS = [o.strip().rstrip("/") for o in os.getenv("SHIELD_CORS_ORIGINS", "").split(",") if o.strip()]
if ORIGINS:
    app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_methods=["GET", "POST"],
                       allow_headers=["Content-Type", "X-Admin-Token", "X-API-Key"], max_age=600)
