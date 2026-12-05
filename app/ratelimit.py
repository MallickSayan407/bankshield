"""Fixed-window rate limiter backed by the shared cache (Redis => limits hold across all workers)."""
import hashlib, time

def allow(cache, client, limit, window=1):
    """True if `client` is under `limit` requests per `window` seconds. limit<=0 disables limiting."""
    if limit <= 0:
        return True
    n = cache.incr(f"rl:{hashlib.sha1(client.encode()).hexdigest()[:10]}:{int(time.time() // window)}", ttl=window + 1)
    return n == 0 or n <= limit      # n==0 means cache is off/unavailable -> fail open
