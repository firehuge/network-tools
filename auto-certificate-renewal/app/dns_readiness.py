"""Domain readiness for DNS-01: CAA allows the CA, the zone is served by the configured DNS provider (NS match),
ACR can create + delete a test _acme-challenge TXT record and it reaches every authoritative server, and any
_acme-challenge CNAME delegation. "Fix it" only ever ADDS records (shown first, admin confirms, audited).
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

OK, WARN, FAIL, INFO, SKIP = "ok", "warn", "fail", "info", "skip"

# CAA "issuer domain names" of public ACME CAs (each CA publishes its own; see the CA's CPS)
CA_IDS = {"letsencrypt": "letsencrypt.org", "letsencrypt-staging": "letsencrypt.org", "zerossl": "sectigo.com",
          "google": "pki.goog", "buypass": "buypass.com", "digicert": "digicert.com"}


def ca_identifier(issuer_kind: str, settings: dict) -> str | None:
    if issuer_kind == "acme":
        d = (settings.get("directory") or "letsencrypt-staging").strip().lower()
        if d in CA_IDS:
            return CA_IDS[d]
        # a directory URL: match the CA by host name (private ACME servers such as step-ca do not check CAA)
        for host, ident in (("letsencrypt.org", "letsencrypt.org"), ("zerossl.com", "sectigo.com"), ("sectigo.com", "sectigo.com"),
                            ("pki.goog", "pki.goog"), ("buypass", "buypass.com"), ("digicert.com", "digicert.com")):
            if host in d:
                return ident
        return None
    if issuer_kind in ("digicert",):
        return "digicert.com"
    if issuer_kind in ("sectigo",):
        return "sectigo.com"
    return None  # private CAs (AD CS, lab, Vault ...) do not check CAA


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    help: str = ""


@dataclass
class Record:
    name: str
    type: str
    value: str
    why: str

    def zone_line(self):
        return f"{self.name}. 300 IN {self.type} {self.value}"


@dataclass
class Result:
    domain: str
    zone: str = ""
    checks: list = field(default_factory=list)
    plan: list = field(default_factory=list)       # records "Add required records" would create
    manual: list = field(default_factory=list)     # instructions that cannot be automated (registrar NS, etc.)

    @property
    def ready(self):
        return not any(c.status == FAIL for c in self.checks)


class Lookup:
    """DNS lookups (dnspython). Tests replace this with a fake."""

    def __init__(self, nameservers: list[str] | None = None, timeout=5.0):
        import dns.resolver
        self.r = dns.resolver.Resolver(configure=not nameservers)
        if nameservers:
            self.r.nameservers = nameservers
        self.r.lifetime = timeout

    def query(self, name: str, rtype: str, server_ip: str | None = None) -> list[str]:
        import dns.resolver
        r = self.r
        if server_ip:
            r = dns.resolver.Resolver(configure=False)
            r.nameservers = [server_ip]
            r.lifetime = self.r.lifetime
        try:
            ans = r.resolve(name.rstrip(".") + ".", rtype, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout):
            return []
        if ans.rrset is None:
            return []
        if rtype == "TXT":
            return [b"".join(x.strings).decode() for x in ans.rrset]
        if rtype == "CAA":
            return [f'{x.flags} {x.tag.decode()} "{x.value.decode()}"' for x in ans.rrset]
        if rtype in ("NS", "CNAME"):
            return [str(x.target).rstrip(".").lower() for x in ans.rrset]
        return [x.to_text() for x in ans.rrset]

    def zone_of(self, name: str) -> str:
        import dns.resolver
        return str(dns.resolver.zone_for_name(name.rstrip(".") + ".", resolver=self.r)).rstrip(".")


class DohLookup(Lookup):
    """DNS-over-HTTPS (JSON API, e.g. https://dns.google/resolve) for networks that intercept or block port 53.
    Opt-in with ACR_DNS_DOH. Propagation is then checked through the DoH resolver (a random, never-cached name, so the
    resolver asks the authoritative servers) instead of querying each authoritative server directly."""
    can_query_servers = False

    def __init__(self, url: str, transport=None, timeout=8.0):
        import httpx
        self.url = url
        self.http = httpx.Client(timeout=timeout, transport=transport, headers={"Accept": "application/dns-json"})

    def query(self, name, rtype, server_ip=None):
        j = self.http.get(self.url, params={"name": name.rstrip("."), "type": rtype}).json()
        code = {"TXT": 16, "CAA": 257, "NS": 2, "CNAME": 5, "A": 1}.get(rtype)
        out = []
        for a in j.get("Answer") or []:
            if code and a.get("type") != code:
                continue
            d = a.get("data", "")
            if rtype == "TXT":
                d = "".join(part for part in d.split('"') if part.strip() and part != " ") if d.startswith('"') else d
            elif rtype in ("NS", "CNAME"):
                d = d.rstrip(".").lower()
            out.append(d)
        return out

    def zone_of(self, name):
        labels = name.rstrip(".").lstrip("*.").split(".")
        for i in range(len(labels) - 1):
            n = ".".join(labels[i:])
            j = self.http.get(self.url, params={"name": n, "type": "SOA"}).json()
            if any(a.get("type") == 6 and a.get("name", "").rstrip(".").lower() == n for a in j.get("Answer") or []):
                return n
        return ".".join(labels[-2:])


def default_lookup() -> Lookup:
    import os
    url = os.environ.get("ACR_DNS_DOH", "").strip()
    return DohLookup(url) if url else Lookup()


def parse_caa(v: str) -> tuple[int, str, str]:
    flags, tag, val = v.split(" ", 2)
    return int(flags), tag.lower(), val.strip().strip('"')


def find_caa(name: str, lk: Lookup) -> tuple[str, list[str]]:
    """RFC 8659 tree climbing: the closest name (itself, then each parent) that has CAA records."""
    labels = name.rstrip(".").lstrip("*.").split(".")
    for i in range(len(labels) - 1):
        n = ".".join(labels[i:])
        recs = lk.query(n, "CAA")
        if recs:
            return n, recs
    return "", []


class _AuthCAA:
    """CAA for names inside the connected provider's zone comes from the provider API (authoritative, no cache lag);
    parents outside the zone still use public DNS."""
    def __init__(self, lk, provider, zone):
        self.lk, self.p, self.zone = lk, provider, zone

    def inside(self, n):
        return n == self.zone or n.endswith("." + self.zone)

    def query(self, n, rtype):
        if rtype == "CAA" and self.inside(n):
            return self.p.get_records(n, "CAA")
        return self.lk.query(n, rtype)


def caa_allows(recs: list[str], ca: str, wildcard: bool) -> tuple[bool, str]:
    parsed = [parse_caa(r) for r in recs]
    issue = [v for _, t, v in parsed if t == "issue"]
    wild = [v for _, t, v in parsed if t == "issuewild"]
    critical_unknown = [t for f, t, _ in parsed if f & 128 and t not in ("issue", "issuewild", "iodef", "issuemail", "issuevmc")]
    if critical_unknown:
        return False, f"a critical CAA tag ACR does not know ({critical_unknown[0]}) blocks every CA"
    def ok(vals):
        return any(v.split(";")[0].strip().lower() == ca for v in vals)
    if wildcard and wild:
        return ok(wild), "issuewild " + ("allows " if ok(wild) else "does not allow ") + ca
    if not issue:
        return True, "no issue tag, so any CA may issue"
    return ok(issue), "issue " + ("allows " if ok(issue) else "does not allow ") + ca


def run(domain: str, ca: str | None, wildcard: bool = False, provider=None, provider_kind: str = "", lk: Lookup | None = None,
        test_txt: bool = True, propagation_timeout: int = 120, log=lambda m: None, sleep=time.sleep) -> Result:
    domain = domain.strip().rstrip(".").lower()
    wildcard = wildcard or domain.startswith("*.")
    domain = domain.lstrip("*.")
    lk = lk or default_lookup()
    res = Result(domain)

    # 1. CAA
    if not ca:
        res.checks.append(Check("caa", "CAA records", INFO, "A private CA (AD CS, lab CA) does not check CAA records."))
    else:
        pzone = ""
        if provider is not None and hasattr(provider, "zone_name") and hasattr(provider, "get_records"):
            try:
                pzone = provider.zone_name()
            except Exception:
                pzone = ""
        owner, recs = find_caa(domain, _AuthCAA(lk, provider, pzone) if pzone else lk)
        src = " (read from your DNS account)" if pzone and (domain == pzone or domain.endswith("." + pzone)) else ""
        if not recs:
            res.checks.append(Check("caa", "CAA records", OK, f"No CAA records for {domain} or its parents{src}, so any public CA (including {ca}) may issue.",
                                    "Optional hardening: a CAA record that lists only the CAs you use. ACR does not add one for you because it would block other CAs."))
        else:
            allowed, why = caa_allows(recs, ca, wildcard)
            shown = "; ".join(recs)
            if allowed:
                res.checks.append(Check("caa", "CAA records", OK, f"CAA at {owner}{src}: {shown}. {why}."))
            else:
                res.checks.append(Check("caa", "CAA records", FAIL, f"CAA at {owner}{src}: {shown}. {why}, so the CA will refuse to issue."))
                parsed = [parse_caa(r) for r in recs]
                if not any(t == "issue" and v.split(";")[0].strip().lower() == ca for _, t, v in parsed):
                    res.plan.append(Record(owner, "CAA", f'0 issue "{ca}"', f"allow {ca} to issue (existing CAA values are kept)"))
                if wildcard and any(t == "issuewild" for _, t, _ in parsed):
                    res.plan.append(Record(owner, "CAA", f'0 issuewild "{ca}"', f"allow {ca} to issue wildcards (existing values kept)"))

    # 2. NS: is the zone served by the configured provider?
    try:
        res.zone = (provider.zone_name() if provider is not None and hasattr(provider, "zone_name") else "") or lk.zone_of(domain)
    except Exception as e:
        res.zone = ""
        res.checks.append(Check("ns", "DNS provider is authoritative", FAIL, f"Could not read the zone from the DNS provider: {type(e).__name__}: {str(e)[:160]}"))
    if res.zone:
        if not (domain == res.zone or domain.endswith("." + res.zone)):
            res.checks.append(Check("ns", "DNS provider is authoritative", FAIL, f"{domain} is not inside the provider's zone {res.zone}."))
        else:
            public = sorted(lk.query(res.zone, "NS"))
            have = None
            if provider is not None and hasattr(provider, "nameservers"):
                try:
                    have = sorted(provider.nameservers())
                except Exception as e:
                    res.checks.append(Check("ns", "DNS provider is authoritative", WARN, f"Could not read the provider's name servers: {type(e).__name__}"))
            if have is None:
                if not any(c.id == "ns" for c in res.checks):
                    res.checks.append(Check("ns", "DNS provider is authoritative", INFO, f"Public name servers for {res.zone}: {', '.join(public) or 'none found'}. No DNS account connected to compare."))
            elif not public:
                res.checks.append(Check("ns", "DNS provider is authoritative", FAIL, f"No public NS records found for {res.zone}."))
            elif set(public) == set(have):
                res.checks.append(Check("ns", "DNS provider is authoritative", OK, f"{res.zone} is delegated to the provider's name servers ({', '.join(public)})."))
            else:
                res.checks.append(Check("ns", "DNS provider is authoritative", FAIL,
                                        f"The registrar points {res.zone} at {', '.join(public)}, but the provider serves it on {', '.join(have)}. Changes ACR makes would not be seen."))
                res.manual.append(f"At your domain registrar, set the name servers of {res.zone} to: {', '.join(have)}. (ACR cannot change registrar settings.)")

    # 3. CNAME delegation of _acme-challenge
    ch = f"_acme-challenge.{domain}"
    cn = lk.query(ch, "CNAME")
    if cn:
        res.checks.append(Check("cname", "_acme-challenge delegation", INFO if provider_kind != "acme-dns" else OK,
                                f"{ch} is a CNAME to {cn[0]}. The challenge record must be written there" +
                                (" (acme-dns)." if provider_kind == "acme-dns" else "; make sure the DNS account can write that name.")))
    elif provider_kind == "acme-dns" and provider is not None:
        full = getattr(provider, "fulldomain", "")
        res.checks.append(Check("cname", "_acme-challenge delegation", FAIL, f"{ch} has no CNAME to the acme-dns name {full or '(fulldomain)'}."))
        if full:
            res.plan.append(Record(ch, "CNAME", full.rstrip(".") + ".", "delegate the challenge to acme-dns (add this at your DNS host)"))
    else:
        res.checks.append(Check("cname", "_acme-challenge delegation", INFO, f"No CNAME on {ch} (normal unless you use acme-dns / CNAME delegation)."))

    # 4. create / propagate / delete a test TXT record
    if provider is None:
        res.checks.append(Check("txt", "Test challenge record", SKIP, "No DNS account connected: ACR cannot write records. Use the copy-paste records below, or connect a DNS account."))
    elif not test_txt:
        res.checks.append(Check("txt", "Test challenge record", SKIP, "Not run (quick check)."))
    elif cn and provider_kind != "acme-dns":
        res.checks.append(Check("txt", "Test challenge record", SKIP, f"Skipped: {ch} is delegated by CNAME, so a test in this zone would not prove anything."))
    else:
        label = f"acr-check-{secrets.token_hex(3)}"
        name = f"_acme-challenge.{label}.{domain}" if provider_kind != "acme-dns" else ch
        val = secrets.token_urlsafe(16)
        t0 = time.time()
        try:
            provider.set_txt([(name, val)], log=log)
        except Exception as e:
            res.checks.append(Check("txt", "Test challenge record", FAIL, f"Could not create {name}: {type(e).__name__}: {str(e)[:200]}",
                                    "Check the DNS account's permissions (see the provider guide)."))
        else:
            seen, missing = _propagated(name, val, res.zone, lk, propagation_timeout, sleep) if provider_kind != "acme-dns" else (True, [])
            took = int(time.time() - t0)
            try:
                provider.clear_txt([(name, val)], log=log)
                cleaned = True
            except Exception:
                cleaned = False
            if seen:
                where = "every authoritative server" if getattr(lk, "can_query_servers", True) else f"the DNS-over-HTTPS resolver ({getattr(lk, 'url', '')})"
                res.checks.append(Check("txt", "Test challenge record", OK, f"Created {name}, saw it on {where} after {took} s, then deleted it" +
                                        ("." if cleaned else " (cleanup failed: remove it by hand)."), ))
            else:
                res.checks.append(Check("txt", "Test challenge record", FAIL, f"Created {name} but these servers did not show it within {propagation_timeout} s: {', '.join(missing)}. " +
                                        ("Deleted it again." if cleaned else "Cleanup failed: remove it by hand.")))
    return res


def _propagated(name, val, zone, lk, timeout, sleep):
    import socket
    if not getattr(lk, "can_query_servers", True):  # DoH: poll the resolver for the random name
        deadline = time.time() + timeout
        while time.time() <= deadline:
            if val in lk.query(name, "TXT"):
                return True, []
            sleep(5)
        return False, [f"DNS-over-HTTPS resolver {getattr(lk, 'url', '')}"]
    servers = lk.query(zone, "NS") if zone else []
    ips = {}
    for s in servers:
        try:
            ips[s] = socket.gethostbyname(s)
        except OSError:
            pass
    if not ips:
        return False, ["(no authoritative servers found)"]
    deadline = time.time() + timeout
    todo = dict(ips)
    while todo:
        for s, ip in list(todo.items()):
            if val in lk.query(name, "TXT", server_ip=ip):
                todo.pop(s)
        if not todo or time.time() > deadline:
            break
        sleep(5)
    return not todo, sorted(todo)


def apply(provider, plan: list[Record], log=lambda m: None) -> list[str]:
    """Add the planned records. Never removes or replaces existing values."""
    if provider is None or not hasattr(provider, "add_values"):
        raise ValueError("This DNS account cannot add records automatically; use the copy-paste records.")
    done = []
    for r in plan:
        if r.type == "CNAME":
            raise ValueError("CNAME delegation records are added at your DNS host by hand (ACR never replaces a name with a CNAME).")
        provider.add_values(r.name, r.type, [r.value], log=log)
        done.append(f"{r.name} {r.type} {r.value}")
    return done
