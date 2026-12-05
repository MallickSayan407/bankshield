"""SQLite store: findings, entity links, actions, profiles and a hash-chained audit log.

Performance features (all switchable off with SHIELD_FAST=0 for honest before/after benchmarks):
  * one transaction per event/batch instead of one commit per statement   (tx())
  * PRAGMA synchronous=NORMAL in WAL mode                                  (fewer fsyncs)
  * write-behind for customer profiles (flushed every 1 s / 200 users)     (save_profile)
  * cache-aside lookups for blocklist / account locks with invalidation    (is_active)
"""
import atexit, contextlib, hashlib, json, os, sqlite3, threading, time
from .cache import Cache

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, ts REAL, agent TEXT, rule TEXT, severity TEXT,
  ip TEXT, user_id TEXT, device_id TEXT, message TEXT, evidence TEXT, entities TEXT);
CREATE TABLE IF NOT EXISTS links(a TEXT, b TEXT, ts REAL, UNIQUE(a,b));
CREATE TABLE IF NOT EXISTS actions(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, target TEXT, reason TEXT,
  status TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, ts REAL, payload TEXT, prev TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS sightings(entity TEXT PRIMARY KEY, first REAL, last REAL, n INT);
CREATE TABLE IF NOT EXISTS profiles(user_id TEXT PRIMARY KEY, data TEXT);
CREATE INDEX IF NOT EXISTS f_ts ON findings(ts);
CREATE INDEX IF NOT EXISTS a_kt ON actions(kind, target, status);
"""

class Store:
    def __init__(self, path="shield.db", cache=None):
        self.fast = os.getenv("SHIELD_FAST", "1") != "0"
        self.cache = cache or Cache()
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.c.executescript(SCHEMA)
        self.c.execute("PRAGMA synchronous=" + ("NORMAL" if self.fast else "FULL"))
        self.l = threading.RLock()
        self._depth = 0
        self._prof, self._dirty, self._last_flush = {}, set(), time.time()
        atexit.register(self._safe_flush)

    # ---- low level
    def q(self, sql, args=()):
        with self.l:
            return [dict(r) for r in self.c.execute(sql, args).fetchall()]

    def _commit(self):
        if self._depth == 0:
            self.c.commit()

    def x(self, sql, args=()):
        with self.l:
            cur = self.c.execute(sql, args)
            self._commit()
            return cur.lastrowid

    @contextlib.contextmanager
    def tx(self):
        """Group many writes into one commit (no-op when SHIELD_FAST=0)."""
        if not self.fast:
            yield
            return
        with self.l:
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if self._depth == 0:
                    self.c.rollback()
                raise
            else:
                self._depth -= 1
                if self._depth == 0:
                    self.c.commit()

    # ---- findings / graph
    def add_finding(self, f):
        i = self.x("INSERT INTO findings(ts,agent,rule,severity,ip,user_id,device_id,message,evidence,entities)"
                   " VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (f.ts, f.agent, f.rule, f.severity, f.ip, f.user_id, f.device_id, f.message,
                    json.dumps(f.evidence), json.dumps(f.links)))
        self.cache.incr("ver:findings", ttl=86400)   # invalidates cached incident views
        return i

    def version(self):
        return self.cache.get("ver:findings") or 0

    def findings(self, limit=200):
        rows = self.q("SELECT * FROM findings ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["evidence"] = json.loads(r["evidence"] or "[]")
            r["entities"] = json.loads(r["entities"] or "[]")
        return rows

    def link(self, a, b, ts):
        if a != b:
            a, b = sorted((a, b))
            self.x("INSERT OR IGNORE INTO links VALUES(?,?,?)", (a, b, ts))

    def sight(self, entity, ts):
        self.x("INSERT INTO sightings VALUES(?,?,?,1) ON CONFLICT(entity) DO UPDATE SET "
               "last=MAX(last,excluded.last), first=MIN(first,excluded.first), n=n+1", (entity, ts, ts))

    # ---- actions (block_ip / lock_account / hold_transaction)
    def add_action(self, kind, target, reason, status, ts, expires=None):
        if self.q("SELECT 1 FROM actions WHERE kind=? AND target=? AND status IN ('active','pending_approval')",
                  (kind, target)):
            return None
        i = self.x("INSERT INTO actions(ts,kind,target,reason,status,expires) VALUES(?,?,?,?,?,?)",
                   (ts, kind, target, reason, status, expires))
        self.cache.delete(f"act:{kind}:{target}")
        return i

    def is_active(self, kind, target, now):
        """Hot path (called for every event). Cache-aside; invalidated on every write to actions."""
        key = f"act:{kind}:{target}"
        v = self.cache.get(key)
        if v is None:
            r = self.q("SELECT MAX(COALESCE(expires, 9e18)) m FROM actions WHERE kind=? AND target=? AND status='active'",
                       (kind, target))
            v = r[0]["m"] or 0
            self.cache.set(key, v, ttl=30 if v else 5)
        return v > now

    def set_action(self, action_id, status):
        row = self.q("SELECT kind,target FROM actions WHERE id=?", (action_id,))
        self.x("UPDATE actions SET status=? WHERE id=?", (status, action_id))
        if row:
            self.cache.delete(f"act:{row[0]['kind']}:{row[0]['target']}")

    # ---- behavioural profiles (devices, usual locations, spend patterns)
    def profile(self, user):
        if user not in self._prof:
            if len(self._prof) > 50000:
                self.flush_profiles()
                self._prof.clear()
            r = self.q("SELECT data FROM profiles WHERE user_id=?", (user,))
            self._prof[user] = json.loads(r[0]["data"]) if r else {}
        return self._prof[user]

    def save_profile(self, user):
        if not self.fast:
            self.x("INSERT OR REPLACE INTO profiles VALUES(?,?)", (user, json.dumps(self._prof[user])))
            return
        self._dirty.add(user)                       # write-behind
        if len(self._dirty) >= 200 or time.time() - self._last_flush > 1.0:
            self.flush_profiles()

    def flush_profiles(self):
        with self.l:
            rows = [(u, json.dumps(self._prof[u])) for u in self._dirty if u in self._prof]
            self._dirty.clear()
            self._last_flush = time.time()
            if rows:
                self.c.executemany("INSERT OR REPLACE INTO profiles VALUES(?,?)", rows)
                self._commit()

    def _safe_flush(self):
        try:
            self.flush_profiles()
        except Exception:
            pass

    # ---- tamper-evident audit chain (each row hashes the previous one)
    def audit(self, payload):
        with self.l:
            r = self.c.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev, ts = (r[0] if r else "0" * 64), time.time()
            body = json.dumps(payload, sort_keys=True, default=str)
            h = hashlib.sha256(f"{prev}|{ts!r}|{body}".encode()).hexdigest()
            self.c.execute("INSERT INTO audit(ts,payload,prev,hash) VALUES(?,?,?,?)", (ts, body, prev, h))
            self._commit()

    def verify_audit(self):
        prev, n = "0" * 64, 0
        for r in self.q("SELECT * FROM audit ORDER BY seq"):
            h = hashlib.sha256(f"{prev}|{r['ts']!r}|{r['payload']}".encode()).hexdigest()
            if r["prev"] != prev or r["hash"] != h:
                return {"ok": False, "entries": n, "broken_at": r["seq"]}
            prev, n = h, n + 1
        return {"ok": True, "entries": n, "head": prev}
