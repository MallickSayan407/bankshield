"""IP intelligence: geo / ASN / anonymiser lookups.

Works offline from data/ip_intel.json (CIDR -> metadata) and data/tor_exits.txt.
For production plug in MaxMind GeoLite2 (set GEOIP_CITY_DB) or a commercial feed.
The bundled sample data only covers RFC 5737 documentation ranges used by the simulator.
"""
import ipaddress, json, math, os
from functools import lru_cache

_NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10")]

def is_public(ip):
    # RFC 5737 TEST-NET ranges count as public here so the demo data behaves like real traffic.
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(a in n for n in _NON_PUBLIC)

def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(h))

class IPIntel:
    def __init__(self, data_dir=None):
        d = data_dir or os.getenv("SHIELD_DATA") or os.path.join(os.path.dirname(__file__), "..", "data")
        self.nets, self.tor, self.mm = [], set(), None
        p = os.path.join(d, "ip_intel.json")
        if os.path.exists(p):
            with open(p) as f:
                self.nets = sorted(((ipaddress.ip_network(k), v) for k, v in json.load(f).items()),
                                   key=lambda x: -x[0].prefixlen)
        p = os.path.join(d, "tor_exits.txt")
        if os.path.exists(p):
            with open(p) as f:
                self.tor = {l.strip() for l in f if l.strip() and not l.startswith("#")}
        self._cached = lru_cache(maxsize=200000)(self._lookup)
        self._on = os.getenv("SHIELD_CACHE", "1") != "0"
        db = os.getenv("GEOIP_CITY_DB")
        if db:
            try:
                import geoip2.database
                self.mm = geoip2.database.Reader(db)
            except Exception:
                pass

    def lookup(self, ip):
        return dict(self._cached(ip)) if self._on else self._lookup(ip)

    def _lookup(self, ip):
        info = dict(ip=ip, country="", city="", lat=None, lon=None, asn="", org="",
                    type="unknown", tor=ip in self.tor)
        if not is_public(ip):
            info["type"] = "private"
            return info
        a = ipaddress.ip_address(ip)
        for net, meta in self.nets:
            if a in net:
                info.update(meta)
                break
        else:
            if self.mm:
                try:
                    r = self.mm.city(ip)
                    info.update(country=r.country.iso_code or "", city=r.city.name or "",
                                lat=r.location.latitude, lon=r.location.longitude)
                except Exception:
                    pass
        if info["tor"]:
            info["type"] = "tor"
        return info
