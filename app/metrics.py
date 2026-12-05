"""Tiny Prometheus-style metrics: request counts, latency histogram and rolling percentiles."""
import threading
from collections import defaultdict, deque

BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)

class Metrics:
    def __init__(self):
        self.l = threading.Lock()
        self.count = defaultdict(int)
        self.hist = defaultdict(lambda: [0] * (len(BUCKETS) + 1))
        self.sum = defaultdict(float)
        self.recent = deque(maxlen=20000)

    def observe(self, route, seconds, status):
        with self.l:
            self.count[(route, status)] += 1
            h = self.hist[route]
            for i, b in enumerate(BUCKETS):
                if seconds <= b:
                    h[i] += 1
                    break
            else:
                h[-1] += 1
            self.sum[route] += seconds
            self.recent.append(seconds)

    def percentiles(self):
        with self.l:
            xs = sorted(self.recent)
        if not xs:
            return {}
        pick = lambda p: round(xs[min(int(len(xs) * p), len(xs) - 1)] * 1000, 2)
        return {"p50_ms": pick(.50), "p95_ms": pick(.95), "p99_ms": pick(.99), "samples": len(xs)}

    def prometheus(self, extra=None):
        lines = ["# TYPE shield_requests_total counter"]
        with self.l:
            for (route, status), n in sorted(self.count.items()):
                lines.append(f'shield_requests_total{{route="{route}",status="{status}"}} {n}')
            lines.append("# TYPE shield_request_seconds histogram")
            for route, h in sorted(self.hist.items()):
                cum = 0
                for i, b in enumerate(BUCKETS):
                    cum += h[i]
                    lines.append(f'shield_request_seconds_bucket{{route="{route}",le="{b}"}} {cum}')
                cum += h[-1]
                lines.append(f'shield_request_seconds_bucket{{route="{route}",le="+Inf"}} {cum}')
                lines.append(f'shield_request_seconds_sum{{route="{route}"}} {self.sum[route]:.6f}')
                lines.append(f'shield_request_seconds_count{{route="{route}"}} {cum}')
        for k, v in (extra or {}).items():
            lines.append(f"shield_{k} {v}")
        return "\n".join(lines) + "\n"
