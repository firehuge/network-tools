"""IPAM add-ons. VRFs: subnets carry a VRF (default 'global'); overlap / duplicate checks are per VRF (schema here, logic in main_p2).
DNS: audit every allocation's forward (A/AAAA) and reverse (PTR) records against IPAM, and export authoritative zone data from IPAM as
BIND forward + reverse zone files or a Windows DNS PowerShell script. DHCP: import leases from ISC dhcpd.leases, Kea lease CSV or Windows
(Get-DhcpServerv4Lease | Export-Csv); define scopes per subnet; show scope utilization, lease-vs-IPAM conflicts (lease on a static IP held by
another host, lease outside any scope) and export reservations for ISC / Kea / Windows from allocations that have a MAC."""
import os, re, io, csv, json, socket, ipaddress, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File
from fastapi.responses import HTMLResponse, PlainTextResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
from .. import security as sec
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS ipam_dhcp_scopes(id INTEGER PRIMARY KEY, subnet_id INTEGER, start_ip TEXT, end_ip TEXT, server TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS ipam_dhcp_leases(ip TEXT, vrf TEXT DEFAULT 'global', mac TEXT, hostname TEXT, starts TEXT, ends TEXT, state TEXT, source TEXT, imported TEXT, PRIMARY KEY(ip, vrf));
CREATE TABLE IF NOT EXISTS ipam_dns_audit(ip_id INTEGER PRIMARY KEY, fqdn TEXT, a_result TEXT, ptr_result TEXT, status TEXT, checked TEXT);
"""
def migrate():
    for t, c in (("subnets", "vrf TEXT DEFAULT 'global'"), ("ip_addrs", "mac TEXT")):
        try: ex(f"ALTER TABLE {t} ADD COLUMN {c}")
        except Exception: pass
NET = ("Network", "Server"); VIEW = NET + ("ISSO", "Help Desk", "Auditor")
def _ip(x):
    try: return ipaddress.ip_address(x)
    except ValueError: return None
def _mac(m): m = re.sub(r"[^0-9a-f]", "", (m or "").lower()); return ":".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else ""

# ---------------- DNS ----------------
def fqdn(h):
    h = (h or "").strip().rstrip(".")
    if not h: return ""
    d = (setting("ipam_dns_domain", "") or "").strip().strip(".")
    return h if "." in h or not d else f"{h}.{d}"
def _resolver():
    fx = os.environ.get("ITOPS_DNS_FIXTURE")   # test hook: {"A": {name: [ips]}, "PTR": {ip: name}}
    if fx and os.path.exists(fx):
        d = json.load(open(fx)); return (lambda n: d["A"].get(n.lower(), [])), (lambda ip: d["PTR"].get(ip, ""))
    def a(n):
        try: return sorted({i[4][0] for i in socket.getaddrinfo(n, None)})
        except OSError: return []
    def ptr(ip):
        try: return socket.gethostbyaddr(ip)[0]
        except OSError: return ""
    return a, ptr
def dns_audit(subnet_id=0):
    A, P = _resolver(); out = {"ok": 0, "bad": 0}
    rows = q("SELECT i.*, COALESCE(s.vrf,'global') vrf FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id WHERE COALESCE(s.vrf,'global')='global' AND (?=0 OR i.subnet_id=?) AND COALESCE(i.hostname,'')<>''", (subnet_id, subnet_id))
    for r in rows:
        f = fqdn(r["hostname"]); a = A(f); p = (P(r["ip"]) or "").rstrip(".")
        fwd = r["ip"] in a; rev = p.lower() == f.lower()
        st = "OK" if fwd and rev else "Missing A + PTR" if not a and not p else "Missing A" if not a else "A points elsewhere" if not fwd else "Missing PTR" if not p else "PTR mismatch"
        ex("INSERT OR REPLACE INTO ipam_dns_audit VALUES(?,?,?,?,?,?)", (r["id"], f, ", ".join(a), p, st, now())); out["ok" if st == "OK" else "bad"] += 1
    return out
def _records(vrf="global"):
    return [r for r in q("SELECT i.ip, i.hostname FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id WHERE COALESCE(s.vrf,'global')=? AND COALESCE(i.hostname,'')<>'' AND i.status<>'DHCP' ORDER BY i.ip", (vrf,)) if _ip(r["ip"])]
def bind_forward(domain):
    serial = dt.datetime.now().strftime("%Y%m%d%H"); lines = [f"$ORIGIN {domain}.", "$TTL 3600", f"@ IN SOA ns1.{domain}. hostmaster.{domain}. ( {serial} 3600 600 1209600 3600 )", f"@ IN NS ns1.{domain}."]
    for r in _records():
        f = fqdn(r["hostname"])
        if f == domain or not f.endswith("." + domain): continue
        lines.append(f"{f[:-len(domain) - 1]:<32} IN {'AAAA' if _ip(r['ip']).version == 6 else 'A'} {r['ip']}")
    return "\n".join(lines) + "\n"
def bind_reverse(cidr, domain):
    n = ipaddress.ip_network(cidr, strict=False); serial = dt.datetime.now().strftime("%Y%m%d%H")
    if n.version == 4: octs = max(1, n.prefixlen // 8); zone = ".".join(str(n.network_address).split(".")[:octs][::-1]) + ".in-addr.arpa"
    else: zone = ".".join(n.network_address.exploded.replace(":", "")[: n.prefixlen // 4][::-1]) + ".ip6.arpa"
    lines = [f"$ORIGIN {zone}.", "$TTL 3600", f"@ IN SOA ns1.{domain}. hostmaster.{domain}. ( {serial} 3600 600 1209600 3600 )", f"@ IN NS ns1.{domain}."]
    for r in _records():
        ip = _ip(r["ip"])
        if ip in n: lines.append(f"{ip.reverse_pointer[:-len(zone) - 1]:<20} IN PTR {fqdn(r['hostname'])}.")
    return zone, "\n".join(lines) + "\n"
def windows_dns(domain, server):
    out = [f"# MMIT IPAM -> Windows DNS ({now()}). Run in an elevated PowerShell with the DnsServer module.", f"$Zone = '{domain}'; $Server = '{server or 'localhost'}'"]
    for r in _records():
        f = fqdn(r["hostname"])
        if not f.endswith("." + domain): continue
        out.append(f"Add-DnsServerResourceRecord{'AAAA' if _ip(r['ip']).version == 6 else 'A'} -ComputerName $Server -ZoneName $Zone -Name '{f[:-len(domain) - 1]}' -{'IPv6Address' if _ip(r['ip']).version == 6 else 'IPv4Address'} '{r['ip']}' -CreatePtr -AllowUpdateAny -ErrorAction Continue")
    return "\n".join(out) + "\n"

@router.get("/ipam/dns", response_class=HTMLResponse)
def dns_page(request: Request, u=Depends(user), msg: str = "", subnet: int = 0):
    require(u, *VIEW)
    rows = q("""SELECT i.id, i.ip, i.hostname, i.subnet_id, s.cidr, d.fqdn, d.a_result, d.ptr_result, d.status, d.checked FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id
                LEFT JOIN ipam_dns_audit d ON d.ip_id=i.id WHERE COALESCE(s.vrf,'global')='global' AND COALESCE(i.hostname,'')<>'' AND (?=0 OR i.subnet_id=?) ORDER BY (d.status='OK'), i.ip""", (subnet, subnet))
    subs = q("SELECT id, cidr FROM subnets WHERE COALESCE(vrf,'global')='global' ORDER BY cidr")
    return render(request, "ipam_dns.html", u, rows=rows, subs=subs, subnet=subnet, msg=msg, domain=setting("ipam_dns_domain", ""), server=setting("ipam_dns_server", ""))
@router.post("/ipam/dns/audit")
def dns_run(u=Depends(user), subnet: int = Form(0), domain: str = Form(None), server: str = Form(None)):
    require(u, *NET)
    if domain is not None: setset("ipam_dns_domain", domain.strip().strip("."))
    if server is not None: setset("ipam_dns_server", server.strip())
    r = dns_audit(subnet); audit(u, f"IPAM DNS audit: {r}"); return go(f"/ipam/dns?subnet={subnet}", f"DNS audit: {r['ok']} OK, {r['bad']} need attention")
@router.get("/ipam/dns/export", response_class=PlainTextResponse)
def dns_export(u=Depends(user), fmt: str = "bind-forward", cidr: str = ""):
    require(u, *VIEW); d = setting("ipam_dns_domain", "") or "example.local"
    if fmt == "windows": body, name = windows_dns(d, setting("ipam_dns_server", "")), f"mmit-dns-{d}.ps1"
    elif fmt == "bind-reverse":
        try: zone, body = bind_reverse(cidr, d)
        except ValueError: return PlainTextResponse("bad cidr", 400)
        name = f"db.{zone}"
    else: body, name = bind_forward(d), f"db.{d}"
    return PlainTextResponse(body, headers={"Content-Disposition": f"attachment; filename={name}"})

# ---------------- DHCP ----------------
def parse_leases(text):
    """-> list of {ip, mac, hostname, starts, ends, state}, auto-detecting ISC dhcpd.leases, Kea CSV or Windows Export-Csv."""
    out = []
    if re.search(r"^\s*lease\s+[\d.]+\s*\{", text, re.M):
        for m in re.finditer(r"lease\s+([\d.]+)\s*\{(.*?)\}", text, re.S):
            b = m.group(2); g = lambda rx: (re.search(rx, b) or [None, ""])[1]
            out.append({"ip": m.group(1), "mac": _mac(g(r"hardware ethernet ([0-9a-fA-F:]+)")), "hostname": g(r'client-hostname "([^"]*)"'),
                        "starts": g(r"starts \d (\S+ \S+);").replace("/", "-"), "ends": g(r"ends \d (\S+ \S+);").replace("/", "-"), "state": g(r"binding state (\w+);") or "active"})
        last = {}
        for l in out: last[l["ip"]] = l   # dhcpd.leases is append-only: last entry wins
        return list(last.values())
    lines = [l for l in text.splitlines() if l.strip() and not l.startswith("#TYPE")]
    rd = csv.DictReader(io.StringIO("\n".join(lines)))
    for r in rd:
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items()}
        ip = r.get("address") or r.get("ipaddress") or r.get("ip")
        if not ip or not _ip(ip): continue
        if "hwaddr" in r:   # Kea
            exp = r.get("expire", ""); exp = dt.datetime.fromtimestamp(int(exp)).isoformat(sep=" ") if exp.isdigit() else exp
            out.append({"ip": ip, "mac": _mac(r["hwaddr"]), "hostname": r.get("hostname", ""), "starts": "", "ends": exp, "state": {"0": "active", "1": "declined", "2": "expired-reclaimed"}.get(r.get("state", "0"), "active")})
        else:               # Windows
            out.append({"ip": ip, "mac": _mac(r.get("clientid", "")), "hostname": r.get("hostname", ""), "starts": "", "ends": r.get("leaseexpirytime", ""),
                        "state": (r.get("addressstate") or "active").lower()})
    return out
def _scope_of(ip, vrf="global"):
    a = _ip(ip)
    for s in q("SELECT c.*, COALESCE(n.vrf,'global') vrf FROM ipam_dhcp_scopes c JOIN subnets n ON n.id=c.subnet_id"):
        if s["vrf"] == vrf and _ip(s["start_ip"]) and _ip(s["end_ip"]) and _ip(s["start_ip"]) <= a <= _ip(s["end_ip"]): return s
    return None
def dhcp_view(subnet_id=0):
    scopes = q("SELECT c.*, n.cidr, COALESCE(n.vrf,'global') vrf FROM ipam_dhcp_scopes c JOIN subnets n ON n.id=c.subnet_id WHERE (?=0 OR c.subnet_id=?) ORDER BY n.cidr", (subnet_id, subnet_id))
    leases = q("SELECT * FROM ipam_dhcp_leases ORDER BY ip")
    for s in scopes:
        a, b = _ip(s["start_ip"]), _ip(s["end_ip"]); size = int(b) - int(a) + 1 if a and b and b >= a else 0
        n = sum(1 for l in leases if l["vrf"] == s["vrf"] and l["state"] in ("active", "activereservation", "active reservation") and a <= _ip(l["ip"]) <= b)
        s.update(size=size, leased=n, pct=round(100 * n / size) if size else 0)
    static = {(r["ip"], r["vrf"]): r for r in q("SELECT i.ip, i.hostname, i.mac, i.status, COALESCE(s.vrf,'global') vrf FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id")}
    conflicts = []
    for l in leases:
        if l["state"] not in ("active", "activereservation", "active reservation"): continue
        st = static.get((l["ip"], l["vrf"]))
        if st and st["status"] != "DHCP" and (st["mac"] and l["mac"] and st["mac"] != l["mac"] or (not st["mac"] and (st["hostname"] or "").split(".")[0].lower() != (l["hostname"] or "").split(".")[0].lower())):
            conflicts.append(("red", "Lease on a static IP", l["ip"], f"IPAM: {st['hostname']} {st['mac'] or ''} · lease: {l['hostname']} {l['mac']}"))
        elif not _scope_of(l["ip"], l["vrf"]) and scopes is not None and q("SELECT 1 FROM ipam_dhcp_scopes LIMIT 1"):
            conflicts.append(("yellow", "Lease outside any defined scope", l["ip"], f"{l['hostname']} {l['mac']} (source {l['source']})"))
    for s in scopes:
        for t in scopes:
            if s["id"] < t["id"] and s["vrf"] == t["vrf"] and _ip(s["start_ip"]) <= _ip(t["end_ip"]) and _ip(t["start_ip"]) <= _ip(s["end_ip"]):
                conflicts.append(("red", "Overlapping DHCP scopes", f"{s['start_ip']}-{s['end_ip']} ↔ {t['start_ip']}-{t['end_ip']}", f"{s['server'] or ''} / {t['server'] or ''}"))
    return scopes, leases, conflicts
def reservations(fmt):
    rows = q("SELECT i.ip, i.hostname, i.mac, s.cidr FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id WHERE COALESCE(i.mac,'')<>'' AND COALESCE(s.vrf,'global')='global' ORDER BY i.ip")
    if fmt == "kea": return json.dumps({"reservations": [{"hw-address": r["mac"], "ip-address": r["ip"], "hostname": r["hostname"] or ""} for r in rows]}, indent=2)
    if fmt == "windows":
        out = ["# MMIT IPAM -> Windows DHCP reservations. Run on the DHCP server (DhcpServer module)."]
        for r in rows:
            sid = str(ipaddress.ip_network(r["cidr"], strict=False).network_address)   # Windows ScopeId = subnet network address
            out.append(f"Add-DhcpServerv4Reservation -ScopeId {sid} -IPAddress {r['ip']} -ClientId '{r['mac'].replace(':', '-')}' -Name '{r['hostname'] or ''}' -ErrorAction Continue")
        return "\n".join(out) + "\n"
    return "".join(f"host {re.sub(r'[^A-Za-z0-9_-]', '-', (r['hostname'] or r['ip']).split('.')[0])} {{ hardware ethernet {r['mac']}; fixed-address {r['ip']}; }}\n" for r in rows)

@router.get("/ipam/dhcp", response_class=HTMLResponse)
def dhcp_page(request: Request, u=Depends(user), msg: str = "", subnet: int = 0):
    require(u, *VIEW); scopes, leases, conflicts = dhcp_view(subnet)
    return render(request, "ipam_dhcp.html", u, scopes=scopes, leases=leases[:2000], nleases=len(leases), conflicts=conflicts, subnet=subnet, msg=msg,
                  subs=q("SELECT id, cidr, COALESCE(vrf,'global') vrf FROM subnets ORDER BY vrf, cidr"))
@router.post("/ipam/dhcp/scopes")
def scope_add(u=Depends(user), subnet_id: int = Form(...), start_ip: str = Form(...), end_ip: str = Form(...), server: str = Form(""), name: str = Form("")):
    require(u, *NET); s = q("SELECT * FROM subnets WHERE id=?", (subnet_id,), one=True); a, b = _ip(start_ip.strip()), _ip(end_ip.strip())
    n = ipaddress.ip_network(s["cidr"], strict=False) if s else None
    if not n or not a or not b or a not in n or b not in n or b < a: return go("/ipam/dhcp", "Scope range must be inside the subnet, start ≤ end")
    ex("INSERT INTO ipam_dhcp_scopes(subnet_id,start_ip,end_ip,server,name) VALUES(?,?,?,?,?)", (subnet_id, str(a), str(b), server.strip(), name.strip())); audit(u, f"DHCP scope {a}-{b}")
    return go("/ipam/dhcp", "Scope added")
@router.post("/ipam/dhcp/scopes/{sid}/delete")
def scope_del(sid: int, u=Depends(user)): require(u, *NET); ex("DELETE FROM ipam_dhcp_scopes WHERE id=?", (sid,)); return go("/ipam/dhcp", "Scope removed")
@router.post("/ipam/dhcp/import")
async def lease_import(u=Depends(user), file: UploadFile = File(...), vrf: str = Form("global"), replace: str = Form(""), source: str = Form("")):
    require(u, *NET); ls = parse_leases((await sec.read_upload_limited(file, allow_ext={".csv", ".txt", ".leases", ".json"})).decode("utf-8-sig", "replace")); vrf = vrf.strip() or "global"; src = source.strip() or file.filename
    if replace: ex("DELETE FROM ipam_dhcp_leases WHERE source=? AND vrf=?", (src, vrf))
    for l in ls: ex("INSERT OR REPLACE INTO ipam_dhcp_leases VALUES(?,?,?,?,?,?,?,?,?)", (l["ip"], vrf, l["mac"], l["hostname"], l["starts"], l["ends"], l["state"], src, now()))
    audit(u, f"DHCP leases imported: {len(ls)} from {src}"); return go("/ipam/dhcp", f"Imported {len(ls)} leases")
@router.get("/ipam/dhcp/reservations", response_class=PlainTextResponse)
def res_export(u=Depends(user), fmt: str = "isc"):
    require(u, *VIEW); fn = {"kea": "kea-reservations.json", "windows": "mmit-dhcp-reservations.ps1"}.get(fmt, "dhcpd-hosts.conf")
    return PlainTextResponse(reservations(fmt), headers={"Content-Disposition": f"attachment; filename={fn}"})
JINJA = {}


# ── Pillar 119: Enterprise IPAM DHCP Scope & DNS Audit Hygiene ────────────────

def audit_ipam_dhcp_dns_hygiene(*, top_n: int = 25) -> dict:
    """Audit ipam_dhcp_scopes and ipam_dns_audit for scopes missing authoritative server and DNS A/PTR mismatches or failures."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        scopes = [dict(r) for r in q("SELECT id, subnet_id, start_ip, end_ip, server, name FROM ipam_dhcp_scopes LIMIT 500")]
    except Exception:
        scopes = []
    try:
        dns_bad = [dict(r) for r in q("SELECT ip_id, fqdn, a_result, ptr_result, status FROM ipam_dns_audit WHERE lower(COALESCE(status,'')) NOT IN ('ok','pass','matched','') LIMIT 500")]
    except Exception:
        dns_bad = []
    no_server = [sc for sc in scopes if not (sc.get("server") or "").strip()]
    findings = []
    for sc in no_server[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "dhcp_scope_missing_server",
            "scope_id": sc.get("id"),
            "detail": f"DHCP scope '{sc.get('name') or sc.get('id')}' ({sc.get('start_ip')}-{sc.get('end_ip')}) has no authoritative server recorded.",
        })
    for d in dns_bad[:top_n]:
        findings.append({
            "severity": "high",
            "category": "ipam_dns_record_mismatch",
            "ip_id": d.get("ip_id"),
            "detail": f"DNS audit for '{d.get('fqdn')}' (ip_id={d.get('ip_id')}) returned status '{d.get('status')}' (A={d.get('a_result')}, PTR={d.get('ptr_result')}).",
        })
    score = 100
    score -= min(40, len(no_server) * 15)
    score -= min(50, len(dns_bad) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.ipam_dhcp_dns_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_dhcp_scopes": len(scopes),
            "scopes_missing_server": len(no_server),
            "dns_audit_failures": len(dns_bad),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/ipam-dhcp-dns-hygiene-audit")
def api_ipam_dhcp_dns_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_ipam_dhcp_dns_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Enterprise IPAM DHCP Scope & DNS Audit Hygiene ({data['grade']} / {data['score']})",
            f"- DHCP Scopes: {sm['total_dhcp_scopes']} (missing server {sm['scopes_missing_server']}) | DNS Audit Failures: {sm['dns_audit_failures']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
