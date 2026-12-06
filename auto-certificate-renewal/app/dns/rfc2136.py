"""RFC 2136 dynamic update with TSIG (BIND, PowerDNS, Knot, Windows DNS with secure updates off).

UNTESTED: built from RFC 2136 / RFC 8945 and the dnspython docs; not run against a lab server.
"""
import dns.query
import dns.rcode
import dns.tsigkeyring
import dns.update


class RFC2136:
    def __init__(self, settings, secret):
        self.server = settings.get("server") or ""
        self.port = int(settings.get("port") or 53)
        self.zone = (settings.get("zone") or "").rstrip(".")
        if not (self.server and self.zone):
            raise ValueError("RFC 2136 needs the DNS server and the zone")
        key, sec = settings.get("tsig_key_name"), (secret or {}).get("tsig_secret")
        self.keyring = dns.tsigkeyring.from_text({key: sec}) if key and sec else None
        self.algo = settings.get("tsig_algorithm") or "hmac-sha256"
        self.ttl = int(settings.get("ttl", 60))

    def _send(self, upd):
        r = dns.query.tcp(upd, self.server, port=self.port, timeout=15)
        if r.rcode() != dns.rcode.NOERROR:
            raise RuntimeError(f"RFC 2136 update refused: {dns.rcode.to_text(r.rcode())}")

    def _upd(self):
        return dns.update.Update(self.zone, keyring=self.keyring, keyalgorithm=self.algo) if self.keyring else dns.update.Update(self.zone)

    def _rel(self, name):
        n = name.rstrip(".")
        return n[: -len(self.zone) - 1] if n.lower().endswith("." + self.zone.lower()) else (n if n.lower() != self.zone.lower() else "@")

    def zone_name(self):
        return self.zone

    def nameservers(self):
        import dns.resolver
        r = dns.resolver.Resolver()
        r.nameservers = [self.server]
        return [str(x.target).rstrip(".").lower() for x in r.resolve(self.zone, "NS")]

    def get_records(self, name, rtype):
        import dns.resolver
        r = dns.resolver.Resolver()
        r.nameservers = [self.server]
        try:
            return [x.to_text() for x in r.resolve(name.rstrip("."), rtype)]
        except Exception:
            return []

    def add_values(self, name, rtype, values, ttl=300, log=print):
        u = self._upd()
        for v in values:
            u.add(self._rel(name), ttl, rtype, v)  # "add" never deletes existing values
        self._send(u)
        log(f"rfc2136: added {len(values)} {rtype} value(s) at {name}")

    def set_txt(self, records, log=print):
        u = self._upd()
        for name, val in records:
            u.add(self._rel(name), self.ttl, "TXT", f'"{val}"')
        self._send(u)
        log(f"rfc2136: added {len(records)} TXT value(s)")

    def clear_txt(self, records, log=print):
        try:
            u = self._upd()
            for name, val in records:
                u.delete(self._rel(name), "TXT", f'"{val}"')
            self._send(u)
        except Exception as e:
            log(f"rfc2136: cleanup warning: {e}")

    def check(self):
        return {"ok": True, "zone": self.zone, "nameservers": self.nameservers()}
