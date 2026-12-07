"""Cloudflare DNS-01 provider (REST API v4 with a scoped API token).

Live-verified 2026-12-06: production Let's Encrypt DNS-01 against a real Cloudflare zone, then deploy
to a PAN-OS 12.1 FIPS-CC firewall (ECDSA P-256). Also covered by mocked API tests.
Token setup: Create Custom Token, Start with a Zone policy, permissions DNS: Edit and Zone: Read,
scoped to one specific zone. A short expiry is recommended for tests.
"""
import httpx

API = "https://api.cloudflare.com/client/v4"


class Cloudflare:
    transport = None  # tests inject an httpx.MockTransport

    def __init__(self, settings, secret):
        self.token = (secret or {}).get("api_token") or ""
        if not self.token:
            raise ValueError("Cloudflare API token is not set")
        self.zone_id = settings.get("zone_id") or ""
        self.zone = (settings.get("zone") or "").rstrip(".").lower()
        self.ttl = int(settings.get("ttl", 60))
        self.http = httpx.Client(base_url=settings.get("api_url") or API, timeout=20, transport=self.transport,
                                 headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        self._created = {}

    def _r(self, method, path, **kw):
        r = self.http.request(method, path, **kw)
        try:
            j = r.json()
        except ValueError:
            r.raise_for_status()
            raise
        if r.status_code >= 400 or not j.get("success", False):
            msg = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in j.get("errors") or []) or f"HTTP {r.status_code}"
            raise RuntimeError(f"Cloudflare API error: {msg}")
        return j["result"]

    def _zid(self):
        if not self.zone_id:
            res = self._r("GET", "/zones", params={"name": self.zone})
            if not res:
                raise RuntimeError(f"Cloudflare: zone {self.zone} not found for this token")
            self.zone_id = res[0]["id"]
        return self.zone_id

    def zone_name(self):
        if not self.zone:
            self.zone = self._r("GET", f"/zones/{self._zid()}")["name"]
        return self.zone

    def nameservers(self):
        return [n.lower().rstrip(".") for n in self._r("GET", f"/zones/{self._zid()}").get("name_servers", [])]

    def get_records(self, name, rtype):
        res = self._r("GET", f"/zones/{self._zid()}/dns_records", params={"type": rtype, "name": name.rstrip(".")})
        out = []
        for x in res:
            if rtype == "CAA" and x.get("data"):
                d = x["data"]
                out.append(f'{d.get("flags", 0)} {d.get("tag")} "{d.get("value")}"')
            else:
                out.append(x.get("content", ""))
        return out

    def add_values(self, name, rtype, values, ttl=300, log=print):
        have = self.get_records(name, rtype)
        n = 0
        for v in values:
            if v in have:
                continue
            body = {"type": rtype, "name": name.rstrip("."), "ttl": ttl}
            if rtype == "CAA":
                flags, tag, val = v.split(" ", 2)
                body["data"] = {"flags": int(flags), "tag": tag, "value": val.strip('"')}
            else:
                body["content"] = v
            self._r("POST", f"/zones/{self._zid()}/dns_records", json=body)
            n += 1
        log(f"cloudflare: added {n} {rtype} value(s) at {name}")

    def set_txt(self, records, log=print):
        for name, val in records:
            rec = self._r("POST", f"/zones/{self._zid()}/dns_records", json={"type": "TXT", "name": name.rstrip("."), "content": val, "ttl": self.ttl})
            self._created[(name.rstrip("."), val)] = rec["id"]
        log(f"cloudflare: created {len(records)} TXT record(s)")

    def clear_txt(self, records, log=print):
        for name, val in records:
            rid = self._created.pop((name.rstrip("."), val), None)
            try:
                if not rid:
                    found = self._r("GET", f"/zones/{self._zid()}/dns_records", params={"type": "TXT", "name": name.rstrip("."), "content": val})
                    rid = found[0]["id"] if found else None
                if rid:
                    self._r("DELETE", f"/zones/{self._zid()}/dns_records/{rid}")
            except Exception as e:  # never fail an issuance on cleanup
                log(f"cloudflare: cleanup warning: {e}")
        log("cloudflare: removed challenge TXT records")

    def check(self):
        tok = self._r("GET", "/user/tokens/verify")
        return {"ok": tok.get("status") == "active", "token": tok.get("status"), "zone": self.zone_name()}
