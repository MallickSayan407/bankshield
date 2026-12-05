"""Attribution agent: links IPs, devices, accounts and beneficiaries into incidents and profiles the source.

It identifies *technical* sources (IP, ASN, geo, device, beneficiary accounts) from your own telemetry.
It never touches third-party systems. Real-world identification is done by law enforcement using the
evidence bundle this produces.
"""
import hashlib
from collections import Counter, defaultdict
from .base import SEV_ORDER, STAGES, TTP

class Attribution:
    def __init__(self, eng):
        self.e = eng

    def on_finding(self, f):
        for ent in f.links:
            self.e.store.sight(ent, f.ts)
        for ent in f.links[1:]:
            self.e.store.link(f.links[0], ent, f.ts)

    # ---- graph
    def _components(self):
        parent = {}
        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for r in self.e.store.q("SELECT a,b FROM links"):
            parent[find(r["a"])] = find(r["b"])
        comps = defaultdict(set)
        for x in list(parent):
            comps[find(x)].add(x)
        return list(comps.values())

    def _group(self, limit=3000):
        comps = self._components()
        owner = {e: i for i, c in enumerate(comps) for e in c}
        groups = defaultdict(list)
        lone = {}
        for f in reversed(self.e.store.findings(limit)):
            ents = f["entities"] or ["ip:" + f["ip"]]
            i = next((owner[e] for e in ents if e in owner), None)
            if i is None:
                key = ents[0]
                lone.setdefault(key, set(ents))
                groups[("L", key)].append(f)
            else:
                groups[("C", i)].append(f)
        res = []
        for (kind, k), fs in groups.items():
            ents = comps[k] if kind == "C" else lone[k]
            res.append((ents, fs))
        return res

    @staticmethod
    def inc_id(ents):
        return "INC-" + hashlib.sha1(min(ents).encode()).hexdigest()[:8]

    def incidents(self):
        c = self.e.store.cache
        key = f"inc:{self.e.store.version()}"
        hit = c.get(key)
        if hit is not None:
            return hit
        out = self._incidents()
        c.set(key, out, 30)
        return out

    def _incidents(self):
        out = []
        for ents, fs in self._group():
            sev = max(fs, key=lambda f: SEV_ORDER[f["severity"]])["severity"]
            out.append(dict(id=self.inc_id(ents), severity=sev, findings=len(fs),
                            first=min(f["ts"] for f in fs), last=max(f["ts"] for f in fs),
                            ips=sorted(e[3:] for e in ents if e.startswith("ip:")),
                            users=sorted(e[5:] for e in ents if e.startswith("user:")),
                            rules=sorted({f["rule"] for f in fs})))
        return sorted(out, key=lambda i: (-SEV_ORDER[i["severity"]], -i["last"]))

    # ---- source profile
    def trace(self, key):
        """key = incident id or an entity such as ip:1.2.3.4 / user:u1 / dev:abc / acct:X"""
        c = self.e.store.cache
        ck = f"trace:{self.e.store.version()}:{key}"
        hit = c.get(ck)
        if hit is not None:
            return hit
        for ents, fs in self._group():
            if key == self.inc_id(ents) or key in ents:
                p = self._profile(ents, fs)
                c.set(ck, p, 30)
                return p
        return None

    def _profile(self, ents, fs):
        st, intel = self.e.store, self.e.intel
        sight = {r["entity"]: r for r in st.q("SELECT * FROM sightings")}
        ips = sorted(e[3:] for e in ents if e.startswith("ip:"))
        sources = []
        for ip in ips:
            info = intel.lookup(ip)
            s = sight.get("ip:" + ip, {})
            info.update(first_seen=s.get("first"), last_seen=s.get("last"),
                        findings=sum(1 for f in fs if f["ip"] == ip))
            sources.append(info)
        tech = {}
        for f in fs:
            m, stage = TTP.get(f["rule"], ("", "recon"))
            t = tech.setdefault(f["rule"], dict(rule=f["rule"], mitre=m, stage=stage, count=0,
                                                severity=f["severity"], first=f["ts"], last=f["ts"]))
            t["count"] += 1
            t["last"] = max(t["last"], f["ts"])
            if SEV_ORDER[f["severity"]] > SEV_ORDER[t["severity"]]:
                t["severity"] = f["severity"]
        stages = [s for s in STAGES if any(t["stage"] == s for t in tech.values())]
        users = sorted(e[5:] for e in ents if e.startswith("user:"))
        devs = sorted(e[4:] for e in ents if e.startswith("dev:"))
        accts = sorted(e[5:] for e in ents if e.startswith("acct:"))
        masked = [s for s in sources if s["tor"] or s["type"] in ("vpn", "datacenter", "proxy")]
        cc = Counter(s["country"] for s in sources if s["country"])
        asn = Counter(f"{s['asn']} {s['org']}".strip() for s in sources if s["asn"])
        signals = []
        for d in devs:
            n = len([f for f in fs if f["device_id"] == d])
            if n > 1:
                signals.append(f"Device {d} appears in {n} findings across the incident (strong link)")
        if len(ips) > 1 and asn:
            top, n = asn.most_common(1)[0]
            signals.append(f"{n} of {len(ips)} source IPs sit in {top}")
        if masked:
            signals.append(f"{len(masked)} source IP(s) are Tor/VPN/hosting - true origin is likely masked")
        if accts:
            signals.append(f"Funds routed to beneficiary account(s): {', '.join(accts[:5])}")
        confidence = "high" if devs and accts else "medium" if devs or accts or len(ips) > 1 else "low"
        pivots = []
        if accts:
            pivots.append("Freeze / trace beneficiary accounts via the receiving banks - the strongest real-world handle")
        if devs:
            pivots.append("Add device fingerprints to the deny list and search other tenants/logs for them")
        if ips:
            pivots.append("Block IPs at the WAF and send abuse reports to the ASN operators")
        pivots.append("Preserve the evidence bundle and file with your regulator / cyber-crime authority")
        timeline = [dict(ts=f["ts"], rule=f["rule"], severity=f["severity"], ip=f["ip"], user=f["user_id"],
                         message=f["message"]) for f in sorted(fs, key=lambda x: x["ts"])]
        return dict(id=self.inc_id(ents), severity=max((f["severity"] for f in fs), key=SEV_ORDER.get),
                    entities=dict(ips=ips, users=users, devices=devs, beneficiaries=accts),
                    sources=sources, techniques=sorted(tech.values(), key=lambda t: t["first"]),
                    kill_chain=stages, origin=dict(top_country=cc.most_common(1)[0][0] if cc else "",
                                                   top_asn=asn.most_common(1)[0][0] if asn else "",
                                                   masked=bool(masked)),
                    confidence=confidence, signals=signals, pivots=pivots, timeline=timeline[-100:])
