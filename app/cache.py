"""Cache-aside layer. Redis when REDIS_URL is set and reachable, otherwise an in-process TTL map.

Fail-open by design: any Redis error is treated as a cache miss, so the database stays the source of truth.
Set SHIELD_CACHE=0 to disable caching entirely (used for before/after benchmarks).
"""
import json, os, threading, time

class Cache:
    def __init__(self, url=None, enabled=None):
        self.enabled = (os.getenv("SHIELD_CACHE", "1") != "0") if enabled is None else enabled
        self.hits = self.misses = self.errors = 0
        self._m, self._l, self.r = {}, threading.Lock(), None
        url = os.getenv("REDIS_URL") if url is None else url
        if url and self.enabled:
            try:
                import redis
                self.r = redis.Redis.from_url(url, socket_timeout=0.05, socket_connect_timeout=0.25, decode_responses=True)
                self.r.ping()
            except Exception:
                self.r = None
        self.backend = "redis" if self.r else ("memory" if self.enabled else "off")

    # ---- core ops
    def get(self, key):
        if not self.enabled:
            return None
        v = None
        if self.r:
            try:
                raw = self.r.get("shield:" + key)
                v = json.loads(raw) if raw is not None else None
            except Exception:
                self.errors += 1
        else:
            with self._l:
                item = self._m.get(key)
                if item and item[1] > time.time():
                    v = item[0]
                elif item:
                    del self._m[key]
        if v is None:
            self.misses += 1
        else:
            self.hits += 1
        return v

    def set(self, key, value, ttl=30):
        if not self.enabled:
            return
        if self.r:
            try:
                self.r.set("shield:" + key, json.dumps(value), ex=max(int(ttl), 1))
            except Exception:
                self.errors += 1
        else:
            with self._l:
                if len(self._m) > 200000:
                    now = time.time()
                    self._m = {k: v for k, v in self._m.items() if v[1] > now}
                    if len(self._m) > 150000:
                        self._m.clear()
                self._m[key] = (value, time.time() + ttl)

    def delete(self, key):
        if not self.enabled:
            return
        if self.r:
            try:
                self.r.delete("shield:" + key)
            except Exception:
                self.errors += 1
        else:
            with self._l:
                self._m.pop(key, None)

    def incr(self, key, ttl=2):
        """Atomic counter with expiry (used for rate limiting). Returns 0 if caching is off."""
        if not self.enabled:
            return 0
        if self.r:
            try:
                pipe = self.r.pipeline()
                pipe.incr("shield:" + key)
                pipe.expire("shield:" + key, ttl)
                return int(pipe.execute()[0])
            except Exception:
                self.errors += 1
                return 0
        with self._l:
            v, exp = self._m.get(key, (0, 0))
            if exp <= time.time():
                v = 0
            v += 1
            self._m[key] = (v, time.time() + ttl)
            return v

    def stats(self):
        tot = self.hits + self.misses
        return dict(backend=self.backend, hits=self.hits, misses=self.misses, errors=self.errors,
                    hit_ratio=round(self.hits / tot, 4) if tot else 0.0)
