"""Network certificate discovery: TLS handshakes to an allow-listed set of subnets/ports at a fixed, low rate.

Read-only: one TCP connect + TLS ClientHello per host:port(:SNI), the peer certificate is read and the
connection closed; nothing is sent after the handshake. Scope is enforced: every target must fall inside
ACR_SCAN_ALLOW (comma-separated CIDRs; default: none, so scanning is off until you set it). Results go to
discovered_endpoints; `managed` is set when the served certificate is one ACR issued.
"""
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

DEFAULT_PORTS = [443, 8443, 4443, 5986, 636, 993, 995, 465, 3389]
MAX_HOSTS = 4096


class ScanRefused(Exception):
    pass


def allowed_networks(env=None):
    raw = (env if env is not None else os.environ.get("ACR_SCAN_ALLOW", "")).strip()
    return [ipaddress.ip_network(x.strip(), strict=False) for x in raw.split(",") if x.strip()]


def expand(targets, allow):
    """targets: CIDRs or single IPs. Every address must sit inside one of the allowed networks."""
    if not allow:
        raise ScanRefused("network scanning is off: set ACR_SCAN_ALLOW to the subnets you own (e.g. 10.50.0.0/24)")
    hosts = []
    for t in targets:
        net = ipaddress.ip_network(t.strip(), strict=False)
        if not any(net.subnet_of(a) for a in allow if a.version == net.version):
            raise ScanRefused(f"{t} is outside ACR_SCAN_ALLOW ({', '.join(map(str, allow))})")
        hosts += [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    if len(hosts) > MAX_HOSTS:
        raise ScanRefused(f"{len(hosts)} hosts is more than the {MAX_HOSTS} limit per scan")
    return hosts


def _name(n):
    try:
        return n.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except Exception:
        return n.rfc4514_string()


def grab(host, port, sni=None, timeout=3.0):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=sni or None) as t:
            der = t.getpeercert(binary_form=True)
    c = x509.load_der_x509_certificate(der)
    try:
        sans = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except Exception:
        sans = []
    na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=timezone.utc)
    return {"sha256": hashlib.sha256(der).hexdigest(), "subject": _name(c.subject), "issuer": _name(c.issuer),
            "sans": sans, "not_after": na.isoformat(), "self_signed": c.subject == c.issuer}


class RateLimiter:
    def __init__(self, per_s: float):
        self.gap, self.next, self.lock = 1.0 / max(per_s, 0.1), time.monotonic(), threading.Lock()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            t = max(now, self.next)
            self.next = t + self.gap
        time.sleep(max(0.0, t - now))


def scan(db, targets, ports=None, snis=(), rate=10.0, timeout=3.0, workers=8, allow=None, grabber=grab, log=lambda m: None):
    hosts = expand(targets, allow if allow is not None else allowed_networks())
    ports = ports or DEFAULT_PORTS
    known = {r["sha256"]: r["name"] for r in db.q("SELECT v.sha256, c.name FROM cert_versions v JOIN certificates c ON c.id=v.cert_id")}
    rl = RateLimiter(rate)
    jobs = [(h, p, s) for h in hosts for p in ports for s in ([None] + list(snis))]
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    found = []

    def one(j):
        h, p, s = j
        rl.wait()
        try:
            return j, grabber(h, p, s, timeout)
        except Exception:
            return j, None

    workers = max(workers, min(64, int(rate * timeout) + 1))  # keep the rate even when many hosts time out
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for (h, p, s), r in ex.map(one, jobs):
            if not r:
                continue
            mc = known.get(r["sha256"])
            db.ex("""INSERT INTO discovered_endpoints(host,port,sni,sha256,subject,issuer,sans,not_after,self_signed,managed,managed_cert,first_seen,last_seen)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(host,port,sni) DO UPDATE SET sha256=excluded.sha256, subject=excluded.subject,
                     issuer=excluded.issuer, sans=excluded.sans, not_after=excluded.not_after, self_signed=excluded.self_signed,
                     managed=excluded.managed, managed_cert=excluded.managed_cert, last_seen=excluded.last_seen""",
                  (h, p, s or "", r["sha256"], r["subject"], r["issuer"], json.dumps(r["sans"]), r["not_after"], int(r["self_signed"]),
                   1 if mc else 0, mc, now, now))
            found.append({"host": h, "port": p, "sni": s or "", **r, "managed": bool(mc), "managed_cert": mc})
            log(f"scan: {h}:{p}{' sni ' + s if s else ''} {r['subject']} exp {r['not_after'][:10]} {'ACR:' + mc if mc else 'unmanaged'}")
    return {"probed": len(jobs), "found": len(found), "unmanaged": sum(1 for f in found if not f["managed"]), "endpoints": found}
