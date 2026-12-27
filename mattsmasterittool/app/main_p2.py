"""Phase 2 routes: CVE verify, IPAM, certificates, cloud/FinOps, finance, projects, scan import, switch ports, Ansible jobs,
circuits, vendors & vendor cases, SLA trends."""
import os, io, csv, json, ipaddress, datetime as dt, html, hashlib, re
import xml.etree.ElementTree as ET
from .safe_xml import safe_fromstring as _safe_xml_fromstring
from fastapi import APIRouter, Request, Form, UploadFile, File, HTTPException, Depends
from starlette.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse, PlainTextResponse, JSONResponse, Response
from .db import q, ex, now, GROUPS, DATA_DIR
from . import cve, certs, cloud, runner, alerts, exports
from .main import user, require, render, audit, _add_approvals, SLA_HOURS, eol_color
from . import security as sec

router = APIRouter()
def go(url, msg=None):
    from urllib.parse import quote
    return RedirectResponse(url + (("&" if "?" in url else "?") + "msg=" + quote(msg) if msg else ""), 303)
def setting(k, default=""): return (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v") or default
def setset(k, v): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

# ---------- SVG helpers ----------
def svg_lines(labels, series, h=160, w=640, ylab=""):
    """series: list of (name, color, values). Server-rendered line chart, no JS."""
    vals = [v for _, _, s in series for v in s if v is not None] or [0]; n = max(len(labels) - 1, 1)
    if not any(vals):  # nothing happened yet: say so instead of drawing a flat line with made-up axis labels
        return (f'<div class="muted chart-empty" data-h="{h // 2}px">'
                f'No data in this period yet.</div><div class="legend">' + " &nbsp; ".join(f'<span data-color="{c}">■</span> {html.escape(nm)}' for nm, c, _ in series) + (f" · {ylab}" if ylab else "") + "</div>")
    mx = max(vals)
    if mx < 4 and all(float(v).is_integer() for v in vals): mx = 4  # small counts: whole-number axis 0..4 (no repeated 1 1 0 0 labels)
    out = [f'<svg viewBox="0 0 {w} {h + 30}" class="chart chart-svg">']
    for i in range(5):
        y = 10 + h * i / 4; out.append(f'<line x1="40" x2="{w}" y1="{y}" y2="{y}" stroke="#e2e8f0"/><text x="2" y="{y + 4}" font-size="10" fill="#64748b">{mx * (4 - i) / 4:,.0f}</text>')
    for name, col, s in series:
        pts = " ".join(f"{40 + (w - 50) * i / n:.1f},{10 + h - h * (v or 0) / mx:.1f}" for i, v in enumerate(s))
        out.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.5" points="{pts}"/>')
    step = max(1, len(labels) // 8)
    for i, l in enumerate(labels):
        if i % step == 0: out.append(f'<text x="{40 + (w - 50) * i / n:.1f}" y="{h + 26}" font-size="10" fill="#64748b" text-anchor="middle">{html.escape(str(l))}</text>')
    out.append('</svg><div class="legend">' + " &nbsp; ".join(f'<span data-color="{c}">■</span> {html.escape(nm)}' for nm, c, _ in series) + (f" · {ylab}" if ylab else "") + "</div>")
    return "".join(out)

def sla_trends(days=30):
    labels, created, closed, breached, age = [], [], [], [], []
    for i in range(days - 1, -1, -1):
        d = (dt.date.today() - dt.timedelta(days=i)).isoformat(); labels.append(d[5:])
        created.append(q("SELECT COUNT(*) n FROM tickets WHERE substr(created,1,10)=?", (d,), one=True)["n"])
        closed.append(q("SELECT COUNT(*) n FROM tickets WHERE substr(closed,1,10)=?", (d,), one=True)["n"])
        eod = d + " 23:59:59"
        breached.append(q("SELECT COUNT(*) n FROM tickets WHERE created<=? AND (closed IS NULL OR closed>?) AND due<?", (eod, eod, eod), one=True)["n"])
        age.append(round(q("SELECT AVG((julianday(?)-julianday(created))*24) a FROM tickets WHERE created<=? AND (closed IS NULL OR closed>?)", (eod, eod, eod), one=True)["a"] or 0, 1))
    return {"volume": svg_lines(labels, [("Opened", "#2563eb", created), ("Closed", "#16a34a", closed), ("Past SLA (open)", "#dc2626", breached)], ylab="tickets/day"),
            "age": svg_lines(labels, [("Avg age of open tickets (h)", "#eab308", age)], ylab="hours")}

# ---------- 1. CVE version verify ----------
@router.post("/vulns/verify/{aid}")
def vuln_verify(aid: int, u=Depends(user)):
    try: r = cve.verify_asset(aid, setting("nvd_api_key") or None); msg = f"Version check: {r['fetched']} CVEs pulled from NVD. Confirmed {r['confirmed']}, possible {r['possible']}, not affected {r['not affected']} (marked False Positive)"
    except Exception as e: msg = f"Version check failed: {type(e).__name__} {str(e)[:80]}"
    audit(u, msg); return go("/vulns", msg)

# ---------- 2. IPAM ----------
def _net(c):
    try: return ipaddress.ip_network(c, strict=False)
    except ValueError: return None
def _isip(x):
    try: ipaddress.ip_address(x); return True
    except ValueError: return False

def ipam_sync_cmdb():
    """Link every CMDB asset IP to its subnet (creates allocation if missing)."""
    subs = [(s, _net(s["cidr"])) for s in q("SELECT * FROM subnets ORDER BY COALESCE(vrf,'global')<>'global'")]; n = 0   # assets map to the global VRF first
    for a in q("SELECT id,name,ip FROM assets WHERE ip IS NOT NULL AND ip!=''"):
        if not _isip(a["ip"]): continue
        ip = ipaddress.ip_address(a["ip"]); s = next((s for s, net in subs if net and ip in net), None)
        if not s: continue
        rows = q("SELECT * FROM ip_addrs WHERE ip=? AND subnet_id=?", (a["ip"], s["id"]))
        if not rows: ex("INSERT INTO ip_addrs(subnet_id,ip,hostname,asset_id,status,note) VALUES(?,?,?,?,?,?)", (s["id"], a["ip"], a["name"], a["id"], "Allocated", "from CMDB")); n += 1
        elif not any(r["asset_id"] == a["id"] for r in rows):
            free = next((r for r in rows if not r["asset_id"] and (r["hostname"] or "").lower() == a["name"].lower()), None)
            if free: ex("UPDATE ip_addrs SET asset_id=? WHERE id=?", (a["id"], free["id"]))
            elif not any(r["asset_id"] for r in rows): ex("UPDATE ip_addrs SET asset_id=? WHERE id=?", (a["id"], rows[0]["id"]))
    return n

def ipam_conflicts():
    out = []
    for r in q("SELECT i.ip, COALESCE(s.vrf,'global') vrf, COUNT(*) n, GROUP_CONCAT(COALESCE(i.hostname,'?'),' / ') h FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id GROUP BY i.ip, COALESCE(s.vrf,'global') HAVING n>1"):
        out.append(("red", "Duplicate IP", r["ip"] + (f" (VRF {r['vrf']})" if r["vrf"] != "global" else ""), f"Allocated {r['n']} times: {r['h']}"))
    subs = q("SELECT * FROM subnets")
    for i, a in enumerate(subs):
        for b in subs[i + 1:]:
            na, nb = _net(a["cidr"]), _net(b["cidr"])
            if na and nb and (a["vrf"] or "global") == (b["vrf"] or "global") and na.overlaps(nb): out.append(("red", "Overlapping subnets", f"{a['cidr']} ↔ {b['cidr']}", f"{a['site']} / {b['site']}"))
    for r in q("SELECT i.*, s.cidr FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id"):
        n = _net(r["cidr"])
        if not _isip(r["ip"]): out.append(("red", "Invalid IP", r["ip"], ""))
        elif n and ipaddress.ip_address(r["ip"]) not in n: out.append(("red", "IP outside its subnet", r["ip"], r["cidr"]))
    nets = [_net(s["cidr"]) for s in subs if (s["vrf"] or "global") == "global"]
    for a in q("SELECT id,name,ip FROM assets WHERE ip IS NOT NULL AND ip!='' AND ip!='127.0.0.1'"):
        if _isip(a["ip"]) and not any(n and ipaddress.ip_address(a["ip"]) in n for n in nets): out.append(("yellow", "CMDB IP not in any subnet", a["ip"], a["name"]))
    return out

def subnet_stats(s):
    n = _net(s["cidr"]); size = max((n.num_addresses - 2) if n and n.prefixlen < 31 else (n.num_addresses if n else 0), 1)
    used = q("SELECT COUNT(DISTINCT ip) c FROM ip_addrs WHERE subnet_id=?", (s["id"],), one=True)["c"] + (1 if s["gateway"] else 0)
    pct = round(100 * used / size); return dict(s, size=size, used=used, pct=pct, color="red" if pct >= 90 else "yellow" if pct >= 75 else "green")

def next_free(s):
    n = _net(s["cidr"]); taken = {r["ip"] for r in q("SELECT ip FROM ip_addrs WHERE subnet_id=?", (s["id"],))} | {s["gateway"]}
    return next((str(h) for h in n.hosts() if str(h) not in taken), None)

@router.get("/ipam", response_class=HTMLResponse)
def ipam(request: Request, msg: str = "", u=Depends(user)):
    from .p4 import tenancy as ten
    orgs = q("SELECT id, name FROM orgs ORDER BY name") if u.get("is_platform_admin") else (
        [{"id": i, "name": (ten.q_raw("SELECT name FROM orgs WHERE id=?", (i,)) or [{"name": str(i)}])[0]["name"]}
         for i in (u.get("tenant_orgs") or [])]
    )
    rows = q("SELECT * FROM subnets ORDER BY site, vlan_id")
    return render(request, "ipam.html", u, subnets=[subnet_stats(s) for s in rows], conflicts=ipam_conflicts(), msg=msg, orgs=orgs)

@router.post("/ipam/subnet")
def ipam_subnet(u=Depends(user), vrf: str = Form("global"), site: str = Form(""), vlan_id: str = Form(""), vlan_name: str = Form(""), cidr: str = Form(...), gateway: str = Form(""), description: str = Form(""), org_id: str = Form(""), shared: str = Form("")):
    """Tenant-owned subnet requires org_id. Shared/facility (org_id NULL) is global-admin only."""
    require(u, "Network")
    if not _net(cidr): return go("/ipam", f"'{cidr}' is not a valid subnet (example 10.1.2.0/24)")
    from .p4 import tenancy as ten
    oid = None
    if shared and u.get("is_platform_admin"):
        oid = None  # intentional shared facility subnet
    elif u.get("is_platform_admin"):
        oid = int(org_id) if org_id else None
    else:
        oid = ten.require_create_org(u, org_id)
    if not u.get("is_platform_admin") and not ten.can_write_tenant(u, oid):
        raise HTTPException(403, "Read-only tenant role")
    sid = ex("INSERT INTO subnets(site,vlan_id,vlan_name,cidr,gateway,description,vrf,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (site, int(vlan_id) if vlan_id.isdigit() else None, vlan_name, str(_net(cidr)), gateway, description, vrf.strip() or "global", oid))
    ipam_sync_cmdb(); audit(u, f"subnet {cidr} org={oid}"); return go(f"/ipam/{sid}")

@router.get("/ipam/{sid:int}", response_class=HTMLResponse)
def ipam_subnet_view(request: Request, sid: int, msg: str = "", u=Depends(user)):
    row = q("SELECT * FROM subnets WHERE id=?", (sid,), one=True)
    if not row: raise HTTPException(404, "Subnet not found")
    s = subnet_stats(row)
    ips = q("SELECT i.*, a.name aname FROM ip_addrs i LEFT JOIN assets a ON a.id=i.asset_id WHERE subnet_id=?", (sid,))
    dup = {r["ip"] for r in q("SELECT i.ip FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id WHERE COALESCE(s.vrf,'global')=? GROUP BY i.ip HAVING COUNT(*)>1", (s["vrf"] or "global",))}
    ips.sort(key=lambda r: ipaddress.ip_address(r["ip"]) if _isip(r["ip"]) else ipaddress.IPv4Address(0))
    return render(request, "ipam_subnet.html", u, s=s, ips=ips, dup=dup, nxt=next_free(s), assets=q("SELECT id,name,ip FROM assets ORDER BY name"), msg=msg)

@router.post("/ipam/{sid}/allocate")
def ipam_alloc(sid: int, u=Depends(user), ip: str = Form(""), hostname: str = Form(""), asset_id: str = Form(""), status: str = Form("Allocated"), note: str = Form(""), mac: str = Form("")):
    require(u, "Network", "Server"); s = q("SELECT * FROM subnets WHERE id=?", (sid,), one=True)
    ip = ip.strip() or next_free(s)
    if not ip or not _isip(ip): return go(f"/ipam/{sid}", "Subnet is full or IP invalid")
    if ipaddress.ip_address(ip) not in _net(s["cidr"]): return go(f"/ipam/{sid}", f"{ip} is not inside {s['cidr']}")
    clash = q("SELECT i.hostname FROM ip_addrs i JOIN subnets t ON t.id=i.subnet_id WHERE i.ip=? AND COALESCE(t.vrf,'global')=?", (ip, s["vrf"] or "global"), one=True)
    ex("INSERT INTO ip_addrs(subnet_id,ip,hostname,asset_id,status,note,mac) VALUES(?,?,?,?,?,?,?)", (sid, ip, hostname, int(asset_id) if asset_id else None, status, note, mac.strip().lower().replace("-", ":") or None))
    if asset_id: ex("UPDATE assets SET ip=COALESCE(NULLIF(ip,''),?) WHERE id=?", (ip, int(asset_id)))
    audit(u, f"allocated {ip}"); return go(f"/ipam/{sid}", f"⚠️ CONFLICT: {ip} was already used by {clash['hostname']}" if clash else f"Allocated {ip}")

@router.post("/ipam/ip/{iid}/delete")
def ipam_release(iid: int, u=Depends(user)):
    require(u, "Network", "Server"); r = q("SELECT * FROM ip_addrs WHERE id=?", (iid,), one=True); ex("DELETE FROM ip_addrs WHERE id=?", (iid,)); audit(u, f"released {r['ip']}")
    return go(f"/ipam/{r['subnet_id']}", f"Released {r['ip']}")

@router.post("/ipam/sync")
def ipam_sync(u=Depends(user)): n = ipam_sync_cmdb(); return go("/ipam", f"Linked CMDB assets: {n} new allocations")

@router.post("/ipam/import")
async def ipam_import(file: UploadFile = File(...), u=Depends(user)):
    """One CSV: rows with 'cidr' create subnets, rows with 'ip' create allocations (subnet found automatically).
    Tenant imports stamp the caller's required org_id (CSV cannot create shared/NULL facility rows)."""
    require(u, "Network"); text = (await sec.read_upload_limited(file, allow_ext={".csv", ".txt"})).decode("utf-8-sig"); ns = ni = 0; bad = []
    from .p4 import tenancy as ten
    import_oid = None
    if not u.get("is_platform_admin"):
        # Prefer single-org tenants; multi-org must use the form with explicit org (import has no org column yet).
        orgs = list(u.get("tenant_orgs") or [])
        if len(orgs) != 1:
            raise HTTPException(400, "IPAM CSV import for multi-org tenants is not supported yet — add subnets via the form with an explicit org")
        import_oid = ten.require_create_org(u, orgs[0])
    rows = [{k.strip().lower(): (v or "").strip() for k, v in r.items() if k} for r in csv.DictReader(io.StringIO(text))]
    for r in rows:
        if r.get("cidr") and _net(r["cidr"]):
            ex("INSERT INTO subnets(site,vlan_id,vlan_name,cidr,gateway,description,vrf,org_id) VALUES(?,?,?,?,?,?,?,?)", (r.get("site"), int(r["vlan_id"]) if r.get("vlan_id", "").isdigit() else None, r.get("vlan_name"), str(_net(r["cidr"])), r.get("gateway"), r.get("description"), r.get("vrf") or "global", import_oid)); ns += 1
    subs = [(s, _net(s["cidr"])) for s in q("SELECT * FROM subnets")]
    for r in rows:
        if r.get("ip") and not r.get("cidr"):
            if not _isip(r["ip"]): bad.append(r["ip"]); continue
            s = next((s for s, n in subs if n and ipaddress.ip_address(r["ip"]) in n and (s["vrf"] or "global") == (r.get("vrf") or "global")), None)
            if not s: bad.append(r["ip"]); continue
            a = q("SELECT id FROM assets WHERE name=?", (r.get("hostname"),), one=True)
            ex("INSERT INTO ip_addrs(subnet_id,ip,hostname,asset_id,status,note,mac) VALUES(?,?,?,?,?,?,?)", (s["id"], r["ip"], r.get("hostname"), a["id"] if a else None, r.get("status") or "Allocated", r.get("note"), (r.get("mac") or "").lower().replace("-", ":") or None)); ni += 1
    audit(u, f"ipam import {ns} subnets {ni} ips"); return go("/ipam", f"Imported {ns} subnets and {ni} IPs" + (f"; skipped (no matching subnet/invalid): {', '.join(bad[:10])}" if bad else ""))

# ---------- 3. Certificates ----------
def cert_rows(org_filter=0, expiring=False):
    rows = q("SELECT c.*, a.name aname FROM certs c LEFT JOIN assets a ON a.id=c.asset_id ORDER BY c.not_after IS NULL, c.not_after")
    if org_filter:
        rows = [r for r in rows if r.get("org_id") == org_filter]
    for r in rows:
        r["days"] = certs.days_left(r["not_after"]); r["color"] = certs.color(r["not_after"]); r["weak"] = certs.weak(r)
    if expiring:
        rows = [r for r in rows if r["color"] in ("red", "yellow")]
    return rows

def _cert_orgs_for(u):
    from .p4 import tenancy as ten
    if u.get("is_platform_admin"):
        return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict): return []
    allowed = sc.get("allowed") or set()
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in allowed]

def _require_cert(u, cid, write=False):
    from .p4 import tenancy as ten
    c = q("SELECT * FROM certs WHERE id=?", (cid,), one=True)
    ten.object_or_404(c)
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, c.get("org_id"), write=write)
    return c

@router.get("/certs", response_class=HTMLResponse)
def certs_page(request: Request, msg: str = "", org: int = 0, expiring: int = 0, u=Depends(user)):
    from .p4 import tenancy as ten
    org_f = org if (org and u.get("is_platform_admin")) else 0
    all_rows = cert_rows(org_filter=org_f)
    rows = [r for r in all_rows if r["color"] in ("red", "yellow")] if expiring else all_rows
    cnt = {c: sum(1 for r in all_rows if r["color"] == c) for c in ("green", "yellow", "red", "grey")}
    ca = certs.info(certs.ca_load()[1]) if certs.ca_exists() else None
    assets = q("SELECT id,name,ip,org_id FROM assets ORDER BY name")
    return render(request, "certs.html", u, rows=rows, all_rows=all_rows, cnt=cnt,
                  weak=sum(1 for r in all_rows if r["weak"]), ca=ca, msg=msg, assets=assets,
                  orgs=_cert_orgs_for(u), filter_org=org or 0, expiring=bool(expiring),
                  acme_prod=setting("acme_production") == "on", acme_email=setting("acme_email"), acme_hook=setting("acme_dns_hook"),
                  known_ports=sorted(certs.TLS_KNOWN_PORTS))

@router.get("/certs/{cid}", response_class=HTMLResponse)
def cert_view(request: Request, cid: int, msg: str = "", u=Depends(user)):
    from .p4 import tenancy as ten
    _require_cert(u, cid, write=False)
    c = next((r for r in cert_rows() if r["id"] == cid), None)
    if not c: raise HTTPException(404, "Not found")
    return render(request, "cert.html", u, c=c, msg=msg, assets=q("SELECT id,name FROM assets ORDER BY name"))

@router.post("/certs/upload")
async def cert_upload(file: UploadFile = File(None), pem: str = Form(""), owner_group: str = Form(""),
                      asset_id: str = Form(""), org_id: str = Form(""), u=Depends(user)):
    from .p4 import tenancy as ten
    data = (await sec.read_upload_limited(file, allow_ext={".pem", ".crt", ".cer", ".key", ".csr", ".txt"})) if file and file.filename else pem.encode()
    try: ch = certs.parse(data)
    except Exception as e: return go("/certs", f"Could not read certificate: {type(e).__name__}")
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id else None
    else:
        oid = ten.require_create_org(u, org_id)
        if oid is None: raise HTTPException(400, "org_id is required")
    aid = int(asset_id) if asset_id else None
    if aid:
        a = q("SELECT id, org_id FROM assets WHERE id=?", (aid,), one=True)
        ten.object_or_404(a)
        if not u.get("is_platform_admin"):
            ten.require_org_access(u, a.get("org_id"), write=True)
        if oid is None: oid = a.get("org_id")
    cid = certs.upsert(ch[0], ch, source="manual", owner_group=owner_group or None, asset_id=aid, org_id=oid)
    audit(u, f"cert upload {cid} org={oid}")
    return go(f"/certs/{cid}", "Certificate added")

@router.post("/certs/discover")
def cert_discover(u=Depends(user), org_id: str = Form("")):
    from .p4 import tenancy as ten
    """Read-only TLS handshake on ports already in asset_ports — never port-scans."""
    if u.get("is_platform_admin") and org_id:
        aids = [a["id"] for a in ten.q_raw("SELECT id FROM assets WHERE org_id=?", (int(org_id),))]
    else:
        aids = [a["id"] for a in q("SELECT id FROM assets")]
    targets = certs.known_tls_targets(aids)
    if not targets:
        return go("/certs", "No known TLS ports on monitored assets yet — run a discovery/scan job first so asset_ports is populated. MMIT will not invent or scan ports.")
    ok, errs = certs.scan_targets(targets)
    audit(u, f"tls discover known-ports ok={ok} targets={len(targets)}")
    msg = f"Discovered {ok}/{len(targets)} certificates from known ports (read-only handshake; nothing pushed)"
    if errs: msg += f"; failed: {', '.join(errs[:8])}"
    return go("/certs", msg)

@router.post("/certs/scan")
def cert_scan(u=Depends(user), targets: str = Form(""), cmdb: str = Form("")):
    from .p4 import tenancy as ten
    # Free-form only against CMDB assets; ports must be TLS-known and preferably already in asset_ports.
    # cmdb=1 (scan every asset on 443) is ignored — that invented ports.
    t = []
    for line in targets.replace(",", "\n").splitlines():
        line = line.strip()
        if not line: continue
        h, p = (line.rsplit(":", 1) + ["443"])[:2] if ":" in line else (line, "443")
        try: port = int(p or 443)
        except ValueError: continue
        a = q("SELECT id, org_id, ip FROM assets WHERE ip=? OR name=?", (h, h), one=True)
        if not a: continue
        if not u.get("is_platform_admin"):
            try: ten.require_org_access(u, a.get("org_id"), write=False)
            except HTTPException: continue
        known = {r["port"] for r in q("SELECT port FROM asset_ports WHERE asset_id=? AND proto='tcp'", (a["id"],))}
        if port not in certs.TLS_KNOWN_PORTS: continue
        if known and port not in known: continue
        if not known and port != 443: continue
        t.append((a["ip"] or h, port, a["id"], a.get("org_id")))
    if not t:
        return go("/certs", "No eligible targets — use Discover from known ports, or enter a CMDB asset host:port already in asset_ports")
    ok, errs = certs.scan_targets(t); audit(u, f"tls scan {ok} ok")
    return go("/certs", f"TLS scan: {ok} certificates read" + (f"; failed: {', '.join(errs[:8])}" if errs else ""))

@router.post("/certs/ca/create")
def ca_create(u=Depends(user), name: str = Form("MMIT Internal Root CA")):
    require(u, "Admin", "ISSO")
    if certs.ca_exists(): return go("/certs", "Internal CA already exists")
    certs.ca_create(name); audit(u, "internal CA created"); return go("/certs", "Internal CA created. Download ca.pem and push it to trust stores (GPO / Ansible).")

@router.get("/certs-ca.pem")
def ca_pem(u=Depends(user)): return PlainTextResponse(open(os.path.join(certs.CA_DIR, "ca.pem")).read(), headers={"Content-Disposition": "attachment; filename=mmit_internal_ca.pem"})

@router.post("/certs/ca/issue")
def ca_issue(u=Depends(user), cn: str = Form(...), sans: str = Form(""), days: int = Form(397), owner_group: str = Form(""), asset_id: str = Form(""), renew_days: int = Form(30), deploy_hook: str = Form(""), org_id: str = Form("")):
    from .p4 import tenancy as ten
    require(u, "Network", "Server", "ISSO")
    if not certs.ca_exists(): return go("/certs", "Create the internal CA first")
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id else None
    else:
        oid = ten.require_create_org(u, org_id)
        if oid is None: raise HTTPException(400, "org_id is required")
    cid = certs.ca_issue(cn.strip(), sans, days, owner_group or None, int(asset_id) if asset_id else None, 0, renew_days, "")
    if oid is not None: ex("UPDATE certs SET org_id=?, auto_renew=0, deploy_hook='' WHERE id=?", (oid, cid))
    audit(u, f"issued internal cert {cn} org={oid} (no auto-renew)")
    return go(f"/certs/{cid}", "Issued by internal CA. Auto-renew is OFF — renew explicitly when ready (nothing was pushed).")

@router.post("/certs/csr")
def cert_csr(u=Depends(user), cn: str = Form(...), sans: str = Form(""), org: str = Form(""), owner_group: str = Form(""), asset_id: str = Form(""), org_id: str = Form("")):
    from .p4 import tenancy as ten
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id else None
    else:
        oid = ten.require_create_org(u, org_id)
        if oid is None: raise HTTPException(400, "org_id is required")
    cid = certs.new_csr_record(cn.strip(), sans, org, owner_group or None, int(asset_id) if asset_id else None)
    if oid is not None: ex("UPDATE certs SET org_id=? WHERE id=?", (oid, cid))
    audit(u, f"CSR {cn} org={oid}")
    return go(f"/certs/{cid}", "CSR generated. Download it, send it to your CA (DoD PKI, DigiCert, Entrust…), then upload the signed cert here.")

@router.post("/certs/{cid}/signed")
async def cert_signed(cid: int, file: UploadFile = File(None), pem: str = Form(""), u=Depends(user)):
    from .p4 import tenancy as ten
    _require_cert(u, cid, write=True)
    data = (await sec.read_upload_limited(file, allow_ext={".pem", ".crt", ".cer", ".key", ".csr", ".txt"})) if file and file.filename else pem.encode()
    try: certs.attach_signed(cid, data); msg = "Signed certificate attached and matches the CSR key"
    except Exception as e: msg = f"Rejected: {e}"
    return go(f"/certs/{cid}", msg)

@router.get("/certs/{cid}/download")
def cert_download(cid: int, what: str = "cert", u=Depends(user)):
    from .p4 import tenancy as ten
    c = _require_cert(u, cid, write=False)
    body = {"cert": c["pem"], "csr": c["csr_pem"]}.get(what)
    if what == "key":
        require(u, "Admin"); body = open(c["key_pem"]).read() if c["key_pem"] and os.path.exists(c["key_pem"]) else None; audit(u, f"downloaded private key cert {cid}")
    if not body: raise HTTPException(404, "not available")
    return PlainTextResponse(body, headers={"Content-Disposition": f"attachment; filename={(c['name'] or 'cert').replace(' ', '_')}.{what}.pem"})

@router.post("/certs/{cid}/settings")
def cert_settings(cid: int, u=Depends(user), owner_group: str = Form(""), asset_id: str = Form(""), auto_renew: str = Form(""), renew_days: int = Form(30), deploy_hook: str = Form(""), org_id: str = Form("")):
    from .p4 import tenancy as ten
    c = _require_cert(u, cid, write=True)
    oid = c.get("org_id")
    if u.get("is_platform_admin") and org_id != "":
        oid = int(org_id) if org_id else None
    ex("UPDATE certs SET owner_group=?, asset_id=?, auto_renew=0, renew_days=?, deploy_hook='', org_id=? WHERE id=?",
       (owner_group or None, int(asset_id) if asset_id else None, renew_days, oid, cid))
    return go(f"/certs/{cid}", "Saved (auto-renew and deploy hooks stay off for inventory)")

@router.post("/certs/{cid}/renew")
def cert_renew(cid: int, u=Depends(user)):
    from .p4 import tenancy as ten
    c = _require_cert(u, cid, write=True)
    require(u, "Admin", "ISSO", "Network")
    try: chg = certs.renew(c, u["username"]); return go(f"/certs/{cid}", f"Renewed. Deploy change #{chg} opened — review before any push.")
    except Exception as e: return go(f"/certs/{cid}", f"Renew failed: {type(e).__name__}: {str(e)[:200]}")

@router.post("/certs/acme")
def cert_acme(u=Depends(user), cn: str = Form(...), sans: str = Form(""), challenge: str = Form("http-01"), owner_group: str = Form(""), deploy_hook: str = Form(""), org_id: str = Form("")):
    from .p4 import tenancy as ten
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id else None
    else:
        oid = ten.require_create_org(u, org_id)
        if oid is None: raise HTTPException(400, "org_id is required")
    cid = ex("INSERT INTO certs(name,subject,sans,source,status,owner_group,auto_renew,renew_days,deploy_hook,org_id) VALUES(?,?,?,?,?,?,0,30,'',?)",
             (cn, "CN=" + cn, sans, "acme", "ACME pending", owner_group or None, oid))
    prod = setting("acme_production") == "on"
    try:
        certs.acme_issue(cid, cn, sans, challenge, certs.LE_PROD if prod else certs.LE_STAGING, setting("acme_email"), setting("acme_dns_hook"))
        msg = f"Issued by Let's Encrypt {'PRODUCTION' if prod else 'STAGING (not browser-trusted)'} (auto-renew off)"
    except Exception as e:
        ex("UPDATE certs SET status=?, note=? WHERE id=?", ("ACME failed", f"{type(e).__name__}: {str(e)[:300]}", cid))
        msg = f"ACME failed: {type(e).__name__}: {str(e)[:160]}. HTTP-01 needs port 80 of {cn} reachable from the internet to THIS server; DNS-01 needs a DNS hook."
    audit(u, f"acme {cn} org={oid}"); return go(f"/certs/{cid}", msg)

@router.get("/.well-known/acme-challenge/{token}")
def acme_challenge(token: str):
    pth = os.path.join(certs.CHALLENGE_DIR, os.path.basename(token))
    if not os.path.exists(pth): raise HTTPException(404)
    return PlainTextResponse(open(pth).read())

@router.post("/certs/acme-settings")
def acme_settings(u=Depends(user), acme_email: str = Form(""), acme_production: str = Form(""), acme_dns_hook: str = Form(""), acme_challenge: str = Form("http-01")):
    require(u, "Admin")
    for k, v in [("acme_email", acme_email), ("acme_production", acme_production), ("acme_dns_hook", acme_dns_hook), ("acme_challenge", acme_challenge)]: setset(k, v)
    return go("/certs", "ACME settings saved")

@router.post("/certs/check-now")
def certs_check(u=Depends(user)):
    # Inventory refresh only — no auto-renew, no email/alerts from this button (standing rules).
    n = len(cert_rows())
    return go("/certs?expiring=1", f"Expiry status refreshed for {n} certificates (no auto-renew, no email)")

# ---------- 4. Cloud / FinOps ----------
def cloud_summary():
    accs = q("SELECT * FROM cloud_accounts ORDER BY name")
    res = q("SELECT r.*, a.name acct, a.provider FROM cloud_resources r JOIN cloud_accounts a ON a.id=r.account_id ORDER BY est_monthly DESC")
    since = (dt.date.today() - dt.timedelta(days=29)).isoformat()
    _grp_sql = {
        "a.name": "SELECT COALESCE(a.name,'(untagged)') k, SUM(c.cost) v FROM cloud_costs c LEFT JOIN cloud_accounts a ON a.id=c.account_id WHERE day>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 10",
        "c.team": "SELECT COALESCE(c.team,'(untagged)') k, SUM(c.cost) v FROM cloud_costs c LEFT JOIN cloud_accounts a ON a.id=c.account_id WHERE day>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 10",
        "c.project": "SELECT COALESCE(c.project,'(untagged)') k, SUM(c.cost) v FROM cloud_costs c LEFT JOIN cloud_accounts a ON a.id=c.account_id WHERE day>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 10",
        "c.service": "SELECT COALESCE(c.service,'(untagged)') k, SUM(c.cost) v FROM cloud_costs c LEFT JOIN cloud_accounts a ON a.id=c.account_id WHERE day>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 10",
    }
    grp = lambda col: q(_grp_sql[col], (since,))
    days = [(dt.date.today() - dt.timedelta(days=i)).isoformat() for i in range(59, -1, -1)]
    daily = {(r["day"], r["n"]): r["v"] for r in q("SELECT c.day, a.name n, SUM(c.cost) v FROM cloud_costs c LEFT JOIN cloud_accounts a ON a.id=c.account_id WHERE day>=? GROUP BY 1,2", (days[0],))}
    names = sorted({k[1] for k in daily if k[1]}); colors = ["#2563eb", "#16a34a", "#eab308", "#dc2626", "#7c3aed", "#0891b2"]
    trend = svg_lines([d[5:] for d in days], [("Total", "#0ea5e9", [sum(daily.get((d, n), 0) for n in names) for d in days])] +
                      [(n, colors[i % 6], [daily.get((d, n), 0) for d in days]) for i, n in enumerate(names)], ylab="$/day (60 days)")
    by_acct = grp("a.name")
    # Costs/resources/budgets already SCOPE_HOOK-filtered (Finance unlock).
    bud = cloud.budget_check(fire=False)
    if bud and not bud.get("budget"): bud = None
    return dict(accs=accs, res=res, by_acct=by_acct, by_team=grp("c.team"), by_proj=grp("c.project"), by_svc=grp("c.service"), trend=trend, recs=cloud.recommendations(),
                last30=sum(r["v"] or 0 for r in by_acct), est=sum(r["est_monthly"] or 0 for r in res), budget=bud)

def _cloud_guard(u, aid, write=True):
    from .p4 import tenancy as ten
    a = q("SELECT * FROM cloud_accounts WHERE id=?", (aid,), one=True)  # SCOPE_HOOK
    if not a: raise HTTPException(404, "Cloud account not found")
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, a.get("org_id"))
        else: ten.require_org_access(u, a.get("org_id"), write=False)
    return a

@router.get("/cloud", response_class=HTMLResponse)
def cloud_page(request: Request, msg: str = "", u=Depends(user)):
    from .p4 import tenancy as ten
    return render(request, "cloud.html", u, msg=msg, iam=cloud.IAM_DOCS, **cloud_summary(),
                  orgs=ten.writable_orgs(u), can_write=bool(ten.writable_orgs(u)) or u.get("is_platform_admin"))

@router.post("/cloud/account")
def cloud_account(u=Depends(user), provider: str = Form(...), partition: str = Form("commercial"), name: str = Form(...), account_ref: str = Form(""), owner_group: str = Form(""), project: str = Form(""),
                  access_key: str = Form(""), secret_key: str = Form(""), regions: str = Form(""), tenant_id: str = Form(""), client_id: str = Form(""), client_secret: str = Form(""),
                  service_account_json: str = Form(""), billing_table: str = Form(""), org_id: str = Form("")):
    require(u, "Admin", "Finance", "Network", "ISSO")
    from .p4 import tenancy as ten
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id.strip().isdigit() else None
    else:
        oid = ten.require_create_org(u, org_id)
    creds = {k: v for k, v in dict(access_key=access_key, secret_key=secret_key, regions=regions, tenant_id=tenant_id, client_id=client_id, client_secret=client_secret,
                                   service_account_json=service_account_json, billing_table=billing_table).items() if v}
    aid = ex("INSERT INTO cloud_accounts(provider,partition,name,account_ref,owner_group,project,creds_enc,status,org_id) VALUES(?,?,?,?,?,?,?,?,?)",
             (provider, partition, name, account_ref, owner_group, project, cloud.enc(creds) if creds else None, "Not synced", oid))
    audit(u, f"cloud account #{aid} {name} added org={oid} (creds encrypted)"); return go("/cloud", f"Account {name} saved. Credentials are encrypted at rest. Click Sync.")

@router.post("/cloud/{aid}/sync")
def cloud_sync(aid: int, u=Depends(user)):
    require(u, "Admin", "Finance", "Network", "ISSO")
    a = _cloud_guard(u, aid, write=True)
    st = cloud.sync(aid, expect_org=a.get("org_id")); audit(u, f"cloud sync {aid}: {st}"); return go("/cloud", st)

@router.post("/cloud/{aid}/delete")
def cloud_delete(request: Request, aid: int, u=Depends(user), confirm: str = Form("")):
    require(u, "Admin", "Finance", "Network", "ISSO")
    from .p4 import fwretrieve
    fwretrieve._same_origin(request)
    a = _cloud_guard(u, aid, write=True)
    if confirm != "yes": return go("/cloud", "Not deleted — confirm to remove the account (resources/costs for it are removed; CMDB assets kept)")
    ex("DELETE FROM cloud_costs WHERE account_id=?", (aid,))
    ex("DELETE FROM cloud_resources WHERE account_id=?", (aid,))
    ex("DELETE FROM cloud_accounts WHERE id=?", (aid,))
    audit(u, f"cloud account #{aid} deleted"); return go("/cloud", f"Account {a['name']} removed")

@router.post("/cloud/focus")
async def cloud_focus(file: UploadFile = File(...), u=Depends(user), org_id: str = Form("")):
    require(u, "Admin", "Finance", "Network", "ISSO")
    from .p4 import tenancy as ten
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id.strip().isdigit() else None
    else:
        oid = ten.require_create_org(u, org_id)
    n, tot = cloud.import_focus((await sec.read_upload_limited(file, allow_ext={".csv", ".txt"})).decode("utf-8-sig"), org_id=oid)
    audit(u, f"FOCUS import {n} org={oid}"); return go("/cloud", f"FOCUS import: {n} cost rows, ${tot:,.2f}")

@router.get("/cloud/price")
def cloud_price(provider: str = "azure", sku: str = "Standard_D2s_v5", region: str = "usgovarizona", account_id: int = 0, u=Depends(user)):
    """Azure Retail Prices is public (no account). AWS Pricing needs a connected account the caller can read — never ambient host creds."""
    if provider == "azure":
        try: p, src = cloud.azure_price(sku, region)
        except Exception as e: p, src = None, f"{type(e).__name__}: {str(e)[:120]}"
    else:
        if not account_id:
            return {"provider": provider, "sku": sku, "region": region, "hourly_usd": None, "monthly_usd": None, "source": "Pass account_id for AWS price (uses that account's keys)"}
        a = _cloud_guard(u, account_id, write=False)  # propagate 404/403
        creds = cloud.dec(a["creds_enc"]) if a.get("creds_enc") else {}
        try: p, src = cloud.aws_price(sku, region, creds=creds)
        except Exception as e: p, src = None, f"{type(e).__name__}: {str(e)[:120]}"
    return {"provider": provider, "sku": sku, "region": region, "hourly_usd": p, "monthly_usd": round(p * 730, 2) if p else None, "source": src}

@router.get("/sam")
def sam_redirect():
    """Placeholder path: Software Asset Management lives at /licenses (already tenant-scoped)."""
    return RedirectResponse("/licenses", 302)

# ---------- 5. Finance (tenant-scoped via contracts.org_id / budgets.org_id) ----------
def fy_of(d):
    try: return cloud.fiscal_year(d)
    except Exception: return None

def _contract_guard(u, cid, write=True):
    from .p4 import tenancy as ten
    c = q("SELECT * FROM contracts WHERE id=?", (cid,), one=True)
    if not c: raise HTTPException(404, "Contract not found")
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, c.get("org_id"))
        else: ten.require_org_access(u, c.get("org_id"), write=False)
    return c

def finance_data(fy):
    """All queries go through SCOPE_HOOK. Circuits without a tenant-owned asset are excluded for tenants
    (circuits.asset_id IS NULL → not in scoped asset set); they still appear for global admins."""
    contracts = q("SELECT c.*, a.name aname FROM contracts c LEFT JOIN assets a ON a.id=c.asset_id ORDER BY renewal_date")
    for c in contracts:
        dl = (dt.date.fromisoformat(c["renewal_date"]) - dt.date.today()).days if c["renewal_date"] else None
        c["days"] = dl; c["color"] = "grey" if dl is None else "red" if dl < 30 else "yellow" if dl <= 90 else "green"
    # Only circuits linked to an in-scope asset (NULL asset_id circuits omitted for tenants)
    circ = q("SELECT monthly_cost FROM circuits WHERE contract_id IS NULL AND asset_id IS NOT NULL")
    budgets = {r["category"]: r["amount"] for r in q("SELECT * FROM budgets WHERE fy=?", (fy,))}
    actual = {}
    for c in contracts:
        if fy_of(c["renewal_date"]) == fy: actual[c["category"]] = actual.get(c["category"], 0) + (c["cost"] or 0)
    actual["Network"] = actual.get("Network", 0) + sum((c["monthly_cost"] or 0) * 12 for c in circ)
    actual["Cloud"] = q("SELECT COALESCE(SUM(cost),0) s FROM cloud_costs WHERE day>=? AND day<?", (f"{fy-1}-10-01", f"{fy}-10-01"), one=True)["s"]
    forecast = {}; cur = fy_of(dt.date.today().isoformat())
    for a in q("SELECT eol_date, cost FROM assets WHERE eol_date IS NOT NULL AND eol_date!=''"):
        f = max(fy_of(a["eol_date"]) or cur, cur); forecast[f] = forecast.get(f, 0) + (a["cost"] or 0)
    actual["Hardware refresh"] = forecast.get(fy, 0)
    rows = []
    for k in sorted(set(budgets) | set(actual)):
        b, a = budgets.get(k, 0), actual.get(k, 0); pct = round(100 * a / b) if b else (100 if a else 0)
        rows.append(dict(cat=k, budget=b, actual=a, pct=pct, color="red" if pct > 100 else "yellow" if pct > 85 else "green"))
    return contracts, rows, sorted(forecast.items())

@router.get("/finance", response_class=HTMLResponse)
def finance(request: Request, fy: int = 0, msg: str = "", u=Depends(user)):
    from .p4 import tenancy as ten
    fy = fy or cloud.fiscal_year(dt.date.today()); contracts, bva, fc = finance_data(fy)
    from .p4.custdir import charge_codes_for
    worgs = ten.writable_orgs(u)
    codes_by_org = {o["id"]: charge_codes_for(o["id"], active_only=True) for o in worgs}
    ids = [c.get("charge_code_id") for c in contracts if c.get("charge_code_id")]
    cmap = {}
    if ids:
        cmap = {r["id"]: r["code"] for r in ten.q_raw("SELECT id, code FROM charge_codes WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps(list(ids)),))}
    for c in contracts:
        c["charge_code"] = cmap.get(c.get("charge_code_id") or 0, "")
    return render(request, "finance.html", u, fy=fy, contracts=contracts, bva=bva, fc=fc, mx=max([v for _, v in fc] or [1]) or 1, msg=msg,
                  assets=q("SELECT id,name FROM assets ORDER BY name"), orgs=worgs,
                  can_write=bool(worgs) or u.get("is_platform_admin"),
                  codes_by_org=codes_by_org,
                  circuits_note="Unassigned circuits (no CMDB asset) are omitted from tenant Network totals.")

@router.post("/finance/contract")
def fin_contract(u=Depends(user), name: str = Form(...), vendor: str = Form(""), kind: str = Form("Support"), category: str = Form("Network"), cost: str = Form("0"),
                 start: str = Form(""), renewal_date: str = Form(""), owner: str = Form(""), asset_id: str = Form(""), notes: str = Form(""), org_id: str = Form(""),
                 charge_code_id: str = Form("")):
    require(u, "Finance", "Network", "Server")
    from .p4 import tenancy as ten
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id.strip().isdigit() else None
    else:
        oid = ten.require_create_org(u, org_id)
    from .p4.custdir import resolve_charge_code
    cc = resolve_charge_code(oid, charge_code_id)
    aid = int(asset_id) if asset_id.strip().isdigit() else None
    if aid:
        a = q("SELECT id, org_id FROM assets WHERE id=?", (aid,), one=True)
        if not a: raise HTTPException(404, "Asset not found")
        if oid is not None and a.get("org_id") != oid: raise HTTPException(400, "Asset must belong to the same organization as the contract")
    ex("INSERT INTO contracts(name,vendor,kind,category,cost,start,renewal_date,owner,asset_id,notes,org_id,charge_code_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
       (name, vendor, kind, category, float(cost.replace("$", "").replace(",", "") or 0), start, renewal_date, owner, aid, notes, oid, cc))
    runner.finance_alerts(); audit(u, f"contract {name} org={oid}"); return go("/finance", "Contract saved")

@router.post("/finance/contract/{cid}/delete")
def fin_del(cid: int, u=Depends(user)):
    require(u, "Finance", "Network", "Server"); _contract_guard(u, cid, write=True)
    ex("DELETE FROM contracts WHERE id=?", (cid,)); audit(u, f"contract {cid} deleted"); return go("/finance", "Deleted")

@router.post("/finance/budget")
def fin_budget(u=Depends(user), fy: int = Form(...), category: str = Form(...), amount: str = Form(...), org_id: str = Form(""), charge_code_id: str = Form("")):
    require(u, "Finance", "Network", "Server")
    from .p4 import tenancy as ten
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id.strip().isdigit() else None
    else:
        oid = ten.require_create_org(u, org_id)
    from .p4.custdir import resolve_charge_code
    cc = resolve_charge_code(oid, charge_code_id)
    amt = float(amount.replace(",", "").replace("$", ""))
    if oid is None: ex("DELETE FROM budgets WHERE fy=? AND category=? AND org_id IS NULL", (fy, category))
    else: ex("DELETE FROM budgets WHERE fy=? AND category=? AND org_id=?", (fy, category, oid))
    ex("INSERT INTO budgets(fy,category,amount,org_id,charge_code_id) VALUES(?,?,?,?,?)", (fy, category, amt, oid, cc))
    cloud.budget_check(fire=bool(u.get("is_platform_admin")))
    audit(u, f"budget FY{fy} {category}={amt} org={oid}"); return go(f"/finance?fy={fy}", "Budget saved")

# ---------- 6. Projects (tenant-scoped via projects.org_id; tasks/raci/time_entries through project_id) ----------
def _project_guard(u, pid, write=True):
    """Visible project (404) + Network/PM-style role already checked by caller; org write/read via tenancy helpers."""
    from .p4 import tenancy as ten
    p = q("SELECT * FROM projects WHERE id=?", (pid,), one=True)  # SCOPE_HOOK
    if not p: raise HTTPException(404, "Project not found")
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, p.get("org_id"))
        else: ten.require_org_access(u, p.get("org_id"), write=False)
    return p

def gantt(tasks):
    ds = [dt.date.fromisoformat(t[k]) for t in tasks for k in ("start", "finish") if t[k]]
    if not ds: return ""
    lo, hi = min(ds), max(ds); span = max((hi - lo).days, 1); W, L, rh = 900, 260, 26; H = rh * len(tasks) + 30; X = lambda d: L + (W - L - 10) * (d - lo).days / span
    out = [f'<svg viewBox="0 0 {W} {H}" class="chart chart-svg">']
    m = dt.date(lo.year, lo.month, 1)
    while m <= hi:
        x = max(X(m), L); out.append(f'<line x1="{x:.0f}" x2="{x:.0f}" y1="0" y2="{H}" stroke="#e2e8f0"/><text x="{x + 3:.0f}" y="12" font-size="10" fill="#64748b">{m:%b %Y}</text>')
        m = dt.date(m.year + (m.month == 12), m.month % 12 + 1, 1)
    tx = X(dt.date.today())
    if L <= tx <= W: out.append(f'<line x1="{tx:.0f}" x2="{tx:.0f}" y1="14" y2="{H}" stroke="#dc2626" stroke-dasharray="4"/><text x="{tx + 2:.0f}" y="{H - 2}" font-size="10" fill="#dc2626">today</text>')
    for i, t in enumerate(tasks):
        y = 20 + i * rh
        if not (t["start"] and t["finish"]): continue
        s, f = dt.date.fromisoformat(t["start"]), dt.date.fromisoformat(t["finish"]); x1 = X(s); w = max(X(f) - x1, 4)
        col = "#16a34a" if t["pct"] >= 100 else "#dc2626" if (f < dt.date.today() and t["pct"] < 100) else "#2563eb"
        out.append(f'<text x="4" y="{y + 15}" font-size="12" font-weight="{700 if "." not in t["wbs"] else 400}">{html.escape("  " * t["wbs"].count(".") + t["wbs"] + " " + t["name"])[:42]}</text>'
                   f'<rect x="{x1:.0f}" y="{y + 4}" width="{w:.0f}" height="16" rx="4" fill="{col}" opacity=".3"/><rect x="{x1:.0f}" y="{y + 4}" width="{w * t["pct"] / 100:.0f}" height="16" rx="4" fill="{col}"/>'
                   f'<text x="{x1 + w + 4:.0f}" y="{y + 16}" font-size="10" class="cl">{t["pct"]}% {html.escape(t["owner"] or "")}</text>')
    return "".join(out) + '</svg><div class="legend">🟦 on track · 🟩 done · 🟥 late (past finish, not 100%) · red dashed line = today</div>'

def _wbs_key(w): return [int(x) if x.isdigit() else 0 for x in (w or "0").split(".")]
def proj_tasks(pid):
    return sorted(q("SELECT t.*, COALESCE((SELECT SUM(hours) FROM time_entries WHERE task_id=t.id),0) actual FROM tasks t WHERE project_id=?", (pid,)), key=lambda x: _wbs_key(x["wbs"]))

@router.get("/projects", response_class=HTMLResponse)
def projects(request: Request, u=Depends(user)):
    from .p4 import tenancy as ten
    ps = q("SELECT * FROM projects ORDER BY start")
    for p in ps:
        t = proj_tasks(p["id"]); est = sum(x["est_hours"] or 0 for x in t) or 1
        p["pct"] = round(sum((x["pct"] or 0) * (x["est_hours"] or 0) for x in t) / est); p["hours"] = sum(x["actual"] for x in t); p["est"] = est
        p["late"] = sum(1 for x in t if x["finish"] and x["finish"] < dt.date.today().isoformat() and x["pct"] < 100)
    from .p4.custdir import charge_codes_for
    worgs = ten.writable_orgs(u)
    codes_by_org = {o["id"]: charge_codes_for(o["id"], active_only=True) for o in worgs}
    ids = [p.get("charge_code_id") for p in ps if p.get("charge_code_id")]
    cmap = {}
    if ids:
        cmap = {r["id"]: r["code"] for r in ten.q_raw("SELECT id, code FROM charge_codes WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps(list(ids)),))}
    for p in ps:
        p["charge_code"] = cmap.get(p.get("charge_code_id") or 0, "")
    from .p4 import pm as _pm
    from . import listview
    _pm.portfolio_extra(ps)
    PROJECT_COLS = [("name", "Project"), ("rag", "RAG", "enum", ("Green", "Amber", "Red")), ("owner", "Owner"),
                    ("start", "Start", "date"), ("finish", "Finish", "date"), ("pct", "Done %", "int"),
                    ("hours", "Hours", "num"), ("late", "Late", "int"), ("status", "Status"), ("charge_code", "Charge code")]
    L = listview.build_py(request, ps, PROJECT_COLS, "name", "asc", me=u["username"])
    return render(request, "projects.html", u, L=L, ps=L["rows"], orgs=worgs, can_create=bool(worgs) or u.get("is_platform_admin"),
                  codes_by_org=codes_by_org)

@router.post("/projects/new")
def project_new(u=Depends(user), name: str = Form(...), owner: str = Form(""), start: str = Form(...), finish: str = Form(...), description: str = Form(""), org_id: str = Form(""), charge_code_id: str = Form("")):
    require(u, "PM", "Network", "Server", "ISSO")
    from .p4 import tenancy as ten
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id.strip().isdigit() else None
    else:
        oid = ten.require_create_org(u, org_id)
    from .p4.custdir import resolve_charge_code
    cc = resolve_charge_code(oid, charge_code_id)
    pid = ex("INSERT INTO projects(name,owner,start,finish,status,description,org_id,charge_code_id) VALUES(?,?,?,?,?,?,?,?)",
             (name, owner or u["username"], start, finish, "Active", description, oid, cc))
    audit(u, f"project #{pid} created org={oid}"); return go(f"/projects/{pid}")

@router.get("/projects/{pid:int}", response_class=HTMLResponse)
def project(request: Request, pid: int, msg: str = "", tab: str = "wbs", u=Depends(user)):
    from .p4 import pm
    return pm.project_page(request, pid, u, tab, msg)

@router.post("/projects/{pid:int}/task")
def task_add(pid: int, u=Depends(user), wbs: str = Form(""), name: str = Form(...), owner: str = Form(""), start: str = Form(...), finish: str = Form(...), est_hours: str = Form("0"),
             parent_id: str = Form(""), type: str = Form("task"), status: str = Form("To Do"), back: str = Form("")):
    require(u, "PM", "Network", "Server", "ISSO"); _project_guard(u, pid, write=True)
    from .p4 import pm
    par = int(parent_id) if parent_id.strip().isdigit() and q("SELECT 1 FROM tasks WHERE id=? AND project_id=?", (int(parent_id), pid), one=True) else None
    if finish < start: return go(f"/projects/{pid}", "Finish must be on or after start")
    tid = ex("INSERT INTO tasks(project_id,wbs,name,owner,start,finish,pct,est_hours,parent_id,type,status,sort) VALUES(?,?,?,?,?,?,0,?,?,?,?,?)",
             (pid, wbs.strip() or "999", name, owner, start, finish, float(est_hours or 0), par, type if type in pm.TYPES else "task", status if status in pm.STATUSES else "To Do", None if wbs.strip() else 10**5))
    if type == "gate": ex("INSERT OR IGNORE INTO pm_gates(task_id, project_id, criteria) VALUES(?,?,'[]')", (tid, pid))
    if par or not wbs.strip(): pm.renumber(pid)
    pm.log(u, pid, "task added", name[:80]); return go(f"/projects/{pid}" + (f"?tab={back}" if back else ""), "Task added")

def _pid(tid):
    t = q("SELECT project_id FROM tasks WHERE id=?", (tid,), one=True)
    if not t: raise HTTPException(404, "Task not found")
    return t["project_id"]
@router.post("/tasks/{tid:int}/update")
def task_update(tid: int, u=Depends(user), pct: int = Form(...)):
    require(u, "PM", "Network", "Server", "ISSO"); pid = _pid(tid); _project_guard(u, pid, write=True)
    ex("UPDATE tasks SET pct=? WHERE id=?", (max(0, min(100, pct)), tid)); return go(f"/projects/{pid}")

@router.post("/tasks/{tid:int}/time")
def task_time(tid: int, u=Depends(user), hours: float = Form(...), day: str = Form(""), note: str = Form("")):
    require(u, "PM", "Network", "Server", "ISSO"); pid = _pid(tid); _project_guard(u, pid, write=True)
    ex("INSERT INTO time_entries(task_id,who,day,hours,note) VALUES(?,?,?,?,?)", (tid, u["username"], day or dt.date.today().isoformat(), hours, note))
    return go(f"/projects/{pid}", f"Logged {hours}h")

@router.post("/projects/{pid:int}/raci")
async def raci_save(request: Request, pid: int, u=Depends(user)):
    require(u, "PM", "Network", "Server", "ISSO"); _project_guard(u, pid, write=True)
    f = await request.form(); ex("DELETE FROM raci WHERE project_id=?", (pid,)); bad = []
    for k, v in f.items():
        if k.startswith("r_") and v:
            _, tid, g = k.split("_", 2); ex("INSERT INTO raci(project_id,task_id,grp,val) VALUES(?,?,?,?)", (pid, int(tid), g, v))
    for t in q("SELECT id, wbs FROM tasks WHERE project_id=?", (pid,)):
        if q("SELECT COUNT(*) n FROM raci WHERE task_id=? AND val='A'", (t["id"],), one=True)["n"] != 1: bad.append(t["wbs"])
    return go(f"/projects/{pid}", "RACI saved" + (f". ⚠️ Each task needs exactly one A (Accountable): check WBS {', '.join(bad)}" if bad else ". Every task has exactly one Accountable ✔"))

@router.get("/projects/{pid:int}/export")
def project_export(pid: int, fmt: str = "xml", u=Depends(user)):
    p = _project_guard(u, pid, write=False); t = proj_tasks(pid); fn = "".join(c if c.isalnum() else "_" for c in p["name"])[:40]
    if fmt == "xml":  # Microsoft Project XML (MSPDI) - File > Open in MS Project
        root = ET.Element("Project", xmlns="http://schemas.microsoft.com/project")
        for k, v in [("Name", p["name"]), ("Title", p["name"]), ("StartDate", p["start"] + "T08:00:00"), ("FinishDate", p["finish"] + "T17:00:00")]: ET.SubElement(root, k).text = v
        ts = ET.SubElement(root, "Tasks"); rs = ET.SubElement(root, "Resources"); asg = ET.SubElement(root, "Assignments"); res = {}
        for i, x in enumerate(t, 1):
            e = ET.SubElement(ts, "Task")
            for k, v in [("UID", i), ("ID", i), ("Name", x["name"]), ("WBS", x["wbs"]), ("OutlineNumber", x["wbs"]), ("OutlineLevel", x["wbs"].count(".") + 1),
                         ("Start", (x["start"] or p["start"]) + "T08:00:00"), ("Finish", (x["finish"] or p["finish"]) + "T17:00:00"), ("PercentComplete", x["pct"]),
                         ("Work", f"PT{int(x['est_hours'] or 0)}H0M0S"), ("ActualWork", f"PT{int(x['actual'])}H0M0S"), ("Summary", int(any(y["wbs"].startswith(x["wbs"] + ".") for y in t)))]:
                ET.SubElement(e, k).text = str(v)
            if x["owner"]:
                if x["owner"] not in res:
                    res[x["owner"]] = len(res) + 1; r = ET.SubElement(rs, "Resource"); ET.SubElement(r, "UID").text = str(res[x["owner"]]); ET.SubElement(r, "Name").text = x["owner"]
                a = ET.SubElement(asg, "Assignment"); ET.SubElement(a, "TaskUID").text = str(i); ET.SubElement(a, "ResourceUID").text = str(res[x["owner"]])
        return StreamingResponse(iter([b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root)]), media_type="application/xml", headers={"Content-Disposition": f"attachment; filename={fn}.xml"})
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    wb = Workbook(); ws = wb.active; ws.title = "Tasks"; ws.append(["WBS", "Task", "Owner", "Start", "Finish", "% Complete", "Est hours", "Actual hours"])
    for x in t: ws.append([x["wbs"], x["name"], x["owner"], x["start"], x["finish"], x["pct"], x["est_hours"], x["actual"]])
    r = wb.create_sheet("RACI"); groups = [g for g in GROUPS if g not in ("Customer", "HR")]; r.append(["WBS", "Task"] + groups)
    raci = {(z["task_id"], z["grp"]): z["val"] for z in q("SELECT * FROM raci WHERE project_id=?", (pid,))}
    for x in t: r.append([x["wbs"], x["name"]] + [raci.get((x["id"], g), "") for g in groups])
    tm = wb.create_sheet("Time"); tm.append(["Date", "Who", "WBS", "Task", "Hours", "Note"])
    for e in q("SELECT e.*, t.wbs, t.name FROM time_entries e JOIN tasks t ON t.id=e.task_id WHERE t.project_id=? ORDER BY day", (pid,)): tm.append([e["day"], e["who"], e["wbs"], e["name"], e["hours"], e["note"]])
    for s in wb.worksheets:
        for c in s[1]: c.font = Font(bold=True, color="FFFFFF"); c.fill = PatternFill("solid", fgColor="1F3A5F")
    b = io.BytesIO(); wb.save(b)
    return StreamingResponse(iter([b.getvalue()]), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": f"attachment; filename={fn}.xlsx"})

# ---------- 7. Scan import ----------
SEV = {"0": "Info", "1": "Low", "2": "Medium", "3": "High", "4": "Critical", "high": "CAT I", "medium": "CAT II", "low": "CAT III"}
def _asset_for(name, ip, u=None, create=True):
    """Resolve host to an in-scope asset. Tenants never auto-create foreign hosts; missing → 404-style error."""
    a = q("SELECT * FROM assets WHERE (ip=? AND ?!='') OR lower(name)=lower(?) OR lower(name)=lower(?)", (ip or "", ip or "", name or "", (name or "").split(".")[0]), one=True)
    if a:
        if u and not u.get("is_platform_admin"):
            from .p4 import tenancy as ten
            ten.require_org_access(u, a.get("org_id"), write=True)
        return a
    if not create or (u and not u.get("is_platform_admin")):
        raise HTTPException(404, f"No matching asset for host {name or ip!r} — create/assign it in CMDB first")
    aid = ex("INSERT INTO assets(name,type,ip,owner_group,agent_token) VALUES(?,?,?,?,?)", ((name or ip).split(".")[0].upper(), "Server", ip, "Server", os.urandom(16).hex()))
    return q("SELECT * FROM assets WHERE id=?", (aid,), one=True)

def import_nessus(data, fname):
    root = _safe_xml_fromstring(data); n = cvs = hosts = 0
    for h in root.iter("ReportHost"):
        props = {t.get("name"): t.text for t in h.iter("tag")}; hosts += 1
        a = _asset_for(props.get("host-fqdn") or props.get("netbios-name") or h.get("name"), props.get("host-ip") or h.get("name"))
        if props.get("operating-system") and not a.get("os_version"): ex("UPDATE assets SET os_version=? WHERE id=?", (props["operating-system"][:80], a["id"]))
        ex("DELETE FROM findings WHERE asset_id=? AND source='nessus'", (a["id"],))
        for it in h.iter("ReportItem"):
            sev = it.get("severity", "0")
            if sev == "0": continue
            cl = [c.text for c in it.findall("cve")]; title = it.get("pluginName")
            ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,cve,solution,scan_file,ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
               (a["id"], "nessus", "Plugin " + it.get("pluginID", ""), title, SEV.get(sev, sev), "Open", ",".join(cl), (it.findtext("solution") or "")[:500], fname, now())); n += 1
            score = it.findtext("cvss3_base_score") or it.findtext("cvss_base_score")
            for c in cl:
                ex("INSERT INTO cves(cve_id,summary,cvss,severity,kev,source) VALUES(?,?,?,?,0,'scanner') ON CONFLICT(cve_id) DO UPDATE SET cvss=COALESCE(cvss,excluded.cvss)",
                   (c, title, float(score) if score else None, SEV.get(sev, "").upper()))
                ex("INSERT INTO asset_cves(asset_id,cve_id,confidence) VALUES(?,?,'scanner') ON CONFLICT(asset_id,cve_id) DO UPDATE SET confidence='scanner'", (a["id"], c)); cvs += 1
    return f"Nessus/ACAS: {hosts} hosts, {n} findings, {cvs} CVE links (scanner-confirmed)"

CKL_STATUS = {"Open": "Fail", "NotAFinding": "Pass", "Not_Applicable": "N/A", "Not_Reviewed": "Not Reviewed",
              "open": "Fail", "not_a_finding": "Pass", "not_applicable": "N/A", "not_reviewed": "Not Reviewed"}
def _stig_rule(asset, stig, vid, title, sev, status, fname, fix=""):
    c = q("SELECT id FROM controls WHERE framework=? AND control_id=?", (stig, vid), one=True)
    pk = c["id"] if c else ex("INSERT INTO controls(framework,control_id,title,device_type,severity,check_text,ansible_hook) VALUES(?,?,?,?,?,?,?)",
                              (stig, vid, title, asset["type"] or "Any", SEV.get(sev, sev), fix[:500], "stig_" + "".join(ch for ch in stig.lower() if ch.isalnum())[:30]))
    st = CKL_STATUS.get(status, "Not Reviewed")
    ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?) ON CONFLICT(asset_id,control_pk) DO UPDATE SET status=excluded.status, ts=excluded.ts, who=excluded.who",
       (asset["id"], pk, st, now(), "ckl:" + fname))
    if st == "Fail":
        ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,solution,scan_file,ts) VALUES(?,?,?,?,?,?,?,?,?)", (asset["id"], "stig", vid, f"[{stig}] {title}", SEV.get(sev, sev), "Open", fix[:500], fname, now()))

def import_ckl(data, fname, u=None):
    from . import content
    root = _safe_xml_fromstring(data)
    a = _asset_for(root.findtext(".//ASSET/HOST_NAME"), root.findtext(".//ASSET/HOST_IP"), u=u, create=not u or u.get("is_platform_admin"))
    ex("DELETE FROM findings WHERE asset_id=? AND source='stig' AND scan_file=?", (a["id"], fname))
    n = 0
    for istig in root.iter("iSTIG"):
        info = {s.findtext("SID_NAME"): s.findtext("SID_DATA") for s in istig.iter("SI_DATA")}
        stig = "DISA STIG: " + (info.get("title") or info.get("stigid") or "imported")[:80]
        for v in istig.iter("VULN"):
            d = {s.findtext("VULN_ATTRIBUTE"): s.findtext("ATTRIBUTE_DATA") for s in v.iter("STIG_DATA")}
            _stig_rule(a, stig, d.get("Vuln_Num") or d.get("Rule_ID"), d.get("Rule_Title") or "", d.get("Severity") or "", v.findtext("STATUS"), fname, d.get("Fix_Text") or ""); n += 1
    who = (u or {}).get("username") or ("ckl:" + fname)
    n2, matched = content.import_ckl_to_checklist(a, data, fname, who=who)
    return f"STIG checklist (.ckl): {n} rules for {a['name']} ({matched} matched to library controls; reviews keyed by Rule_Ver+check digest)"

def import_cklb(data, fname, u=None):
    from . import content
    j = json.loads(data); t = j.get("target_data", {})
    a = _asset_for(t.get("host_name"), t.get("ip_address"), u=u, create=not u or u.get("is_platform_admin"))
    ex("DELETE FROM findings WHERE asset_id=? AND source='stig' AND scan_file=?", (a["id"], fname))
    n = 0
    for s in j.get("stigs", []):
        stig = "DISA STIG: " + (s.get("display_name") or s.get("stig_name") or "imported")[:80]
        for r in s.get("rules", []):
            _stig_rule(a, stig, r.get("group_id") or r.get("rule_id"), r.get("rule_title") or "", r.get("severity") or "", r.get("status"), fname, r.get("fix_text") or ""); n += 1
    who = (u or {}).get("username") or ("cklb:" + fname)
    n2, matched = content.import_cklb_to_checklist(a, data, fname, who=who)
    return f"STIG checklist (.cklb): {n} rules for {a['name']} ({matched} matched to library controls; reviews keyed by Rule_Ver+check digest)"

@router.get("/scans/imports", response_class=HTMLResponse)
def scans(request: Request, msg: str = "", u=Depends(user)):
    f = q("""SELECT f.*, a.name aname FROM findings f JOIN assets a ON a.id=f.asset_id ORDER BY f.status!='Open', CASE severity WHEN 'Critical' THEN 0 WHEN 'CAT I' THEN 0 WHEN 'High' THEN 1
             WHEN 'CAT II' THEN 2 WHEN 'Medium' THEN 2 ELSE 3 END, a.name LIMIT 2000""")
    return render(request, "scans.html", u, rows=f, by={r["severity"]: r["n"] for r in q("SELECT severity, COUNT(*) n FROM findings WHERE status='Open' GROUP BY severity")}, msg=msg)

@router.post("/scans/import")
async def scan_import(file: UploadFile = File(...), u=Depends(user)):
    require(u, "ISSO", "Server", "Network"); data = await sec.read_upload_limited(file); fn = os.path.basename(file.filename or "upload")
    try:
        if fn.lower().endswith(".nessus"): msg = import_nessus(data, fn)
        elif fn.lower().endswith(".cklb"): msg = import_cklb(data, fn, u=u)
        elif fn.lower().endswith(".ckl"): msg = import_ckl(data, fn, u=u)
        elif fn.lower().endswith(".xml") and b"Benchmark" in data[:8000]:
            from . import content
            fid, cnt, title = content.import_xccdf_bytes(data, fn, "stig")
            msg = f"STIG XCCDF: {title} — {cnt} rules (digests stored for review carry-forward)"
        else: msg = "Unknown file type. Upload .nessus (ACAS/Nessus), .ckl/.cklb (STIG Viewer), or STIG XCCDF .xml."
    except HTTPException:
        raise
    except Exception as e: msg = f"Import failed: {type(e).__name__}: {str(e)[:150]}"
    audit(u, msg); return go("/scans/imports", msg)


# ---------- 8. Switch ports ----------
def vendor_key(a):
    v = (a["vendor"] or "").lower()
    return "juniper" if "juniper" in v else "arista" if "arista" in v else "cisco"

def port_config(vendor, ports, vlan, desc, action):
    L = []
    for p in ports:
        if vendor == "juniper":
            if desc: L.append(f'set interfaces {p} description "{desc}"')
            if vlan: L += [f"delete interfaces {p} unit 0 family ethernet-switching vlan", f"set interfaces {p} unit 0 family ethernet-switching interface-mode access", f"set interfaces {p} unit 0 family ethernet-switching vlan members {vlan}"]
            if action == "shut": L.append(f"set interfaces {p} disable")
            if action == "enable": L.append(f"delete interfaces {p} disable")
        else:  # Cisco IOS/IOS-XE and Arista EOS share interface syntax
            L.append(f"interface {p}")
            if desc: L.append(f" description {desc}")
            if vlan: L += [" switchport mode access", f" switchport access vlan {vlan}"]
            if action == "shut": L.append(" shutdown")
            if action == "enable": L.append(" no shutdown")
    L += ["commit confirmed 5"] if vendor == "juniper" else ["end", "copy running-config startup-config"] if vendor == "arista" else ["end", "write memory"]
    return L

@router.get("/ports", response_class=HTMLResponse)
def ports_home(request: Request, u=Depends(user)):
    devs = q("""SELECT a.*, (SELECT COUNT(*) FROM switch_ports p WHERE p.asset_id=a.id) n, (SELECT COUNT(*) FROM switch_ports p WHERE p.asset_id=a.id AND p.status='up') up,
                (SELECT COUNT(*) FROM switch_ports p WHERE p.asset_id=a.id AND p.status='down') down FROM assets a WHERE a.type IN ('Switch','Router') ORDER BY a.name""")
    return render(request, "ports.html", u, devs=devs)

@router.get("/ports/{aid}", response_class=HTMLResponse)
def ports_dev(request: Request, aid: int, msg: str = "", u=Depends(user)):
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    return render(request, "ports_dev.html", u, a=a, ports=q("SELECT * FROM switch_ports WHERE asset_id=? ORDER BY id", (aid,)), msg=msg, vendor=vendor_key(a),
                  vlans=q("SELECT DISTINCT vlan_id, vlan_name FROM subnets WHERE vlan_id IS NOT NULL ORDER BY vlan_id"))

async def snmp_ports(ip, auth):
    from pysnmp.hlapi.v3arch.asyncio import walk_cmd, SnmpEngine, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity
    if auth is None:
        raise RuntimeError("SNMPv3 credentials required")
    eng = SnmpEngine(); tgt = await UdpTransportTarget.create((ip, 161), timeout=2, retries=0); out = {}
    for col, oid in [("name", "1.3.6.1.2.1.31.1.1.1.1"), ("admin", "1.3.6.1.2.1.2.2.1.7"), ("oper", "1.3.6.1.2.1.2.2.1.8"), ("alias", "1.3.6.1.2.1.31.1.1.1.18")]:
        async for e, s, i, bs in walk_cmd(eng, auth, tgt, ContextData(), ObjectType(ObjectIdentity(oid)), lexicographicMode=False):
            if e or s: raise RuntimeError(str(e or s))
            for b in bs: out.setdefault(str(b[0]).split(".")[-1], {})[col] = str(b[1])
    return out

@router.post("/ports/{aid}/discover")
def ports_discover(aid: int, u=Depends(user)):
    import asyncio
    from . import snmpv3 as _v3
    from .agents import snmp_auth_obj
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    cfg = _v3.asset_cfg(a) if a else None
    if not cfg: return go(f"/ports/{aid}", "Configure SNMPv3 on the asset first (v2c is not supported)")
    try: data = asyncio.run(snmp_ports(a["ip"], snmp_auth_obj(cfg)))
    except Exception as e: return go(f"/ports/{aid}", f"SNMP port discovery failed: {type(e).__name__} {str(e)[:100]}")
    if not data: return go(f"/ports/{aid}", "SNMP answered but returned no interfaces")
    ex("DELETE FROM switch_ports WHERE asset_id=?", (aid,))
    for idx, d in data.items():
        ex("INSERT INTO switch_ports(asset_id,ifname,status,description) VALUES(?,?,?,?)", (aid, d.get("name") or idx, "disabled" if d.get("admin") == "2" else "up" if d.get("oper") == "1" else "down", d.get("alias")))
    return go(f"/ports/{aid}", f"Discovered {len(data)} interfaces via SNMP (VLAN needs Q-BRIDGE-MIB; set it on change)")

@router.post("/ports/{aid}/change")
async def ports_change(request: Request, aid: int, u=Depends(user)):
    f = await request.form(); ids = [int(x) for x in f.getlist("port")]
    if not ids: return go(f"/ports/{aid}", "Pick at least one port (click the squares)")
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True); vendor = vendor_key(a)
    ports = [q("SELECT * FROM switch_ports WHERE id=? AND asset_id=?", (i, aid), one=True) for i in ids]
    vlan, desc, action = (f.get("vlan") or "").strip(), (f.get("description") or "").strip().replace('"', "").replace("\n", " "), f.get("action") or "none"
    if vlan and not vlan.isdigit(): return go(f"/ports/{aid}", "VLAN must be a number")
    cfg = port_config(vendor, [p["ifname"] for p in ports], vlan, desc, action)
    title = f"Switch port change on {a['name']}: {', '.join(p['ifname'] for p in ports)}" + (f" → VLAN {vlan}" if vlan else "") + (f" ({action})" if action != "none" else "")
    created = dt.datetime.now().replace(microsecond=0)
    tid = ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,due,asset_id) VALUES(?,?,?,?,?,?,?,?,?)",
             (title, "\n".join(cfg), u["username"], "Network", "P4", "New", str(created), str(created + dt.timedelta(hours=SLA_HOURS["P4"])), aid))
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout,ticket_id) VALUES(?,?,?,?,?,?,?,?)",
             (title, f"Generated config ({vendor}):\n" + "\n".join(cfg), "Standard", "Low", u["username"], "Pending Approval",
              "Revert: " + "; ".join(f"{p['ifname']} vlan {p['vlan']} desc '{p['description'] or ''}' {p['status']}" for p in ports), tid))
    ex("UPDATE tickets SET change_id=? WHERE id=?", (cid, tid)); _add_approvals(cid, "Network")
    jid = runner.queue_job(cid, "switchport.yml", {"asset": a["name"], "ip": a["ip"], "vendor": vendor, "lines": cfg, "port_ids": ids, "vlan": vlan, "description": desc, "action": action,
                                                  "network_os": {"cisco": "cisco.ios.ios", "arista": "arista.eos.eos", "juniper": "junipernetworks.junos.junos"}[vendor]})
    audit(u, f"port change {title} change {cid} job {jid}"); return go(f"/changes/{cid}", f"Change #{cid} created with config + Ansible job #{jid} (runs after approval)")

# ---------- 9. Ansible jobs ----------
@router.get("/jobs", response_class=HTMLResponse)
def jobs(request: Request, msg: str = "", u=Depends(user)):
    j = q("SELECT j.*, c.title, c.status cstatus FROM ansible_jobs j LEFT JOIN changes c ON c.id=j.change_id ORDER BY j.id DESC")
    return render(request, "jobs.html", u, jobs=j, msg=msg, exe=runner.ansible_bin(), live=setting("ansible_live") == "on", path=setting("ansible_path"))

@router.post("/jobs/{jid}/run")
def job_run(jid: int, u=Depends(user)):
    require(u, "Network", "Server"); ex("UPDATE ansible_jobs SET status='Queued' WHERE id=?", (jid,)); st = runner.run_job(jid); return go("/jobs", f"Job #{jid}: {st}")

@router.post("/jobs/settings")
def job_settings(u=Depends(user), ansible_live: str = Form(""), ansible_path: str = Form("")):
    require(u, "Admin"); setset("ansible_live", "on" if ansible_live else ""); setset("ansible_path", ansible_path.strip())
    audit(u, f"ansible live={bool(ansible_live)} path={ansible_path}"); return go("/jobs", "LIVE mode: approved changes WILL push config" if ansible_live else "Dry-run mode (--check --diff): nothing is changed on devices")

# ---------- 11. Circuits ----------
def circuit_status(c):
    """Status from the linked device interface: device down => red; port in switch_ports => that; else device status."""
    if not c["asset_id"]: return "grey", "No device linked"
    a = q("SELECT status, name FROM assets WHERE id=?", (c["asset_id"],), one=True)
    if not a: return "grey", "Device missing"
    if a["status"] == "down": return "red", f"{a['name']} is DOWN"
    p = q("SELECT status FROM switch_ports WHERE asset_id=? AND ifname=?", (c["asset_id"], c["ifname"]), one=True) if c["ifname"] else None
    if p: return {"up": ("green", f"{c['ifname']} up"), "down": ("red", f"{c['ifname']} DOWN"), "disabled": ("yellow", f"{c['ifname']} admin-down")}.get(p["status"], ("grey", "unknown"))
    return {"up": ("green", f"{a['name']} up"), "warn": ("yellow", f"{a['name']} warning")}.get(a["status"], ("grey", "Not polled yet"))

def circuits_all():
    rows = q("SELECT c.*, a.name aname FROM circuits c LEFT JOIN assets a ON a.id=c.asset_id ORDER BY carrier, circuit_id")
    for c in rows:
        c["color"], c["why"] = circuit_status(c)
        dl = (dt.date.fromisoformat(c["renewal_date"]) - dt.date.today()).days if c["renewal_date"] else None
        c["rdays"] = dl; c["rcolor"] = "grey" if dl is None else "red" if dl < 30 else "yellow" if dl <= 90 else "green"
    return rows

def timeline(asset_id=None, circuit_id=None):
    ev = []
    if asset_id:
        a = q("SELECT name FROM assets WHERE id=?", (asset_id,), one=True)
        for r in q("SELECT ts, kind, severity, message FROM alerts WHERE message LIKE ? ORDER BY id DESC LIMIT 20", (f"%{a['name']}%",)): ev.append((r["ts"], "Alert", f"[{r['severity']}] {r['message']}", None))
        for r in q("SELECT id, created, title, priority, status FROM tickets WHERE asset_id=? ORDER BY id DESC LIMIT 20", (asset_id,)): ev.append((r["created"], "Ticket", f"#{r['id']} {r['priority']} {r['title']} ({r['status']})", f"/tickets/{r['id']}"))
    if circuit_id:
        for r in q("SELECT id, created, title, priority, status FROM tickets WHERE circuit_id=? ORDER BY id DESC LIMIT 20", (circuit_id,)): ev.append((r["created"], "Ticket", f"#{r['id']} {r['priority']} {r['title']} ({r['status']})", f"/tickets/{r['id']}"))
    _vc_sql = ("SELECT c.*, v.name vname FROM vendor_cases c LEFT JOIN vendors v ON v.id=c.vendor_id WHERE c.asset_id=? ORDER BY id DESC"
               if asset_id else "SELECT c.*, v.name vname FROM vendor_cases c LEFT JOIN vendors v ON v.id=c.vendor_id WHERE c.circuit_id=? ORDER BY id DESC")
    for r in q(_vc_sql, (asset_id if asset_id else circuit_id,)):
        ev.append((r["updated"] or r["created"], "Vendor case", f"{r['vname']} case {r['case_no'] or '(not yet submitted)'} · {r['status']}" + (f" · RMA {r['rma_no']}" if r["rma_no"] else ""), f"/cases/{r['id']}"))
    return sorted(ev, key=lambda e: e[0] or "", reverse=True)

@router.get("/circuits", response_class=HTMLResponse)
def circuits(request: Request, msg: str = "", u=Depends(user)):
    rows = circuits_all()
    return render(request, "circuits.html", u, rows=rows, msg=msg, total=sum(c["monthly_cost"] or 0 for c in rows), assets=q("SELECT id,name FROM assets ORDER BY name"),
                  contracts=q("SELECT id,name FROM contracts ORDER BY name"))

@router.post("/circuits/save")
def circuit_save(u=Depends(user), cid: str = Form(""), carrier: str = Form(...), circuit_id: str = Form(...), ctype: str = Form("DIA"), bandwidth: str = Form(""), a_site: str = Form(""), z_site: str = Form(""),
                 asset_id: str = Form(""), ifname: str = Form(""), monthly_cost: str = Form("0"), contract_id: str = Form(""), renewal_date: str = Form(""), support_phone: str = Form(""), support_email: str = Form(""), notes: str = Form("")):
    require(u, "Network", "Finance")
    vals = (carrier, circuit_id, ctype, bandwidth, a_site, z_site, int(asset_id) if asset_id else None, ifname, float((monthly_cost or "0").replace(",", "").replace("$", "")),
            int(contract_id) if contract_id else None, renewal_date, support_phone, support_email, notes)
    if cid:
        ex("UPDATE circuits SET carrier=?,circuit_id=?,ctype=?,bandwidth=?,a_site=?,z_site=?,asset_id=?,ifname=?,monthly_cost=?,contract_id=?,renewal_date=?,support_phone=?,support_email=?,notes=? WHERE id=?", vals + (int(cid),))
        i = int(cid)
    else:
        i = ex("INSERT INTO circuits(carrier,circuit_id,ctype,bandwidth,a_site,z_site,asset_id,ifname,monthly_cost,contract_id,renewal_date,support_phone,support_email,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", vals)
    ex("INSERT OR IGNORE INTO vendors(name) VALUES(?)", (carrier,)); audit(u, f"circuit {circuit_id}"); return go(f"/circuits/{i}", "Circuit saved")

@router.get("/circuits/{cid}", response_class=HTMLResponse)
def circuit_view(request: Request, cid: int, msg: str = "", u=Depends(user)):
    c = [r for r in circuits_all() if r["id"] == cid][0]
    return render(request, "circuit.html", u, c=c, msg=msg, tl=timeline(circuit_id=cid), vendor=q("SELECT * FROM vendors WHERE name=?", (c["carrier"],), one=True),
                  assets=q("SELECT id,name FROM assets ORDER BY name"), contracts=q("SELECT id,name FROM contracts ORDER BY name"))

# ---------- 12. Vendors & vendor cases ----------
VEDIT = ("Network", "Server", "Finance", "ISSO")
def _vendor_row(vid):
    """Vendor visible to this user (SCOPE_HOOK: tenant sees own-org rows only; NULL legacy = global admin) or 404."""
    v = q("SELECT * FROM vendors WHERE id=?", (int(vid),), one=True)
    if not v: raise HTTPException(404, "Vendor not found")
    return v

@router.get("/vendors", response_class=HTMLResponse)
def vendors(request: Request, msg: str = "", org: int = 0, u=Depends(user)):
    from .p4 import tenancy as ten
    view = ten.view_orgs(u, org)  # None = global admin all; else explicit set (tenant union or filter)
    if view is None:
        v = q("SELECT v.*, (SELECT COUNT(*) FROM entitlements e WHERE e.vendor_id=v.id) ents, (SELECT COUNT(*) FROM vendor_cases c WHERE c.vendor_id=v.id AND c.status NOT LIKE 'Closed%') open FROM vendors v ORDER BY name")
        ents = q("SELECT e.*, v.name vname, a.name aname FROM entitlements e JOIN vendors v ON v.id=e.vendor_id LEFT JOIN assets a ON a.id=e.asset_id ORDER BY e.expires")
        cases = q("SELECT c.*, v.name vname, a.name aname FROM vendor_cases c LEFT JOIN vendors v ON v.id=c.vendor_id LEFT JOIN assets a ON a.id=c.asset_id ORDER BY c.id DESC")
        assets_v = q("SELECT id,name,serial,org_id FROM assets ORDER BY name")
    else:
        vj = (json.dumps(sorted(int(o) for o in view)),)
        v = q("SELECT v.*, (SELECT COUNT(*) FROM entitlements e WHERE e.vendor_id=v.id) ents, (SELECT COUNT(*) FROM vendor_cases c WHERE c.vendor_id=v.id AND c.status NOT LIKE 'Closed%') open FROM vendors v WHERE v.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY name", vj)
        ents = q("SELECT e.*, v.name vname, a.name aname FROM entitlements e JOIN vendors v ON v.id=e.vendor_id LEFT JOIN assets a ON a.id=e.asset_id WHERE a.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY e.expires", vj)
        cases = q("SELECT c.*, v.name vname, a.name aname FROM vendor_cases c LEFT JOIN vendors v ON v.id=c.vendor_id LEFT JOIN assets a ON a.id=c.asset_id WHERE a.org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY c.id DESC", vj)
        assets_v = q("SELECT id,name,serial,org_id FROM assets WHERE org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY name", vj)
    for e in ents:
        dl = (dt.date.fromisoformat(e["expires"]) - dt.date.today()).days if e["expires"] else None
        e["color"] = "grey" if dl is None else "red" if dl < 30 else "yellow" if dl <= 90 else "green"
    return render(request, "vendors.html", u, vendors=v, ents=ents, cases=cases, msg=msg, org=org, orgs=ten.writable_orgs(u), assets=assets_v)

@router.post("/vendors/save")
def vendor_save(u=Depends(user), vid: str = Form(""), name: str = Form(...), portal_url: str = Form(""), phone: str = Form(""), email: str = Form(""), account_id: str = Form(""), notes: str = Form(""), api_hook: str = Form(""), org_id: str = Form("")):
    """Vendor records are org-owned. Tenants create in a writable org and edit only their own rows; NULL legacy/catalog
    rows are global-admin-only. api_hook is an outbound destination -> global admin only."""
    from .p4 import tenancy as ten
    require(u, *VEDIT); name = name.strip()
    if not name: return go("/vendors", "Name required")
    pa = u.get("is_platform_admin")
    if api_hook and not pa: raise HTTPException(403, "Vendor API hooks are a global-administrator setting")
    if vid:
        cur = _vendor_row(vid); ten.owned_write(u, cur["org_id"]); oid = cur["org_id"]
    else:
        oid = ten.target_org(u, org_id)
        cur = q("SELECT * FROM vendors WHERE IFNULL(org_id,0)=? AND name=?", (oid or 0, name), one=True)
    hook = api_hook if pa else (cur["api_hook"] if cur else "")
    if cur:
        dup = q("SELECT id FROM vendors WHERE IFNULL(org_id,0)=? AND name=? AND id!=?", (oid or 0, name, cur["id"]), one=True)
        if dup: raise HTTPException(409, "A vendor with that name already exists in this org")
        ex("UPDATE vendors SET name=?,portal_url=?,phone=?,email=?,account_id=?,notes=?,api_hook=? WHERE id=?", (name, portal_url, phone, email, account_id, notes, hook, cur["id"]))
    else:
        ex("INSERT INTO vendors(name,portal_url,phone,email,account_id,notes,api_hook,org_id) VALUES(?,?,?,?,?,?,?,?)", (name, portal_url, phone, email, account_id, notes, hook, oid))
    audit(u, f"vendor saved {name} org={oid}"); return go("/vendors", f"Vendor {name} saved")

def _same_org_or_404(u, vendor, asset):
    """Tenants may only link a vendor record and an asset of the same org (no cross-tenant references)."""
    if u.get("is_platform_admin"): return
    if vendor["org_id"] is None or asset is None or vendor["org_id"] != asset["org_id"]: raise HTTPException(404, "Vendor not found for this asset's org")

@router.post("/vendors/entitlement")
def vendor_ent(u=Depends(user), vendor_id: int = Form(...), asset_id: int = Form(...), serial: str = Form(""), contract_id: str = Form(""), level: str = Form(""), expires: str = Form("")):
    from .p4 import tenancy as ten
    require(u, *VEDIT)
    a = q("SELECT id, serial, org_id FROM assets WHERE id=?", (asset_id,), one=True)
    if not a: raise HTTPException(404, "Asset not found")
    v = _vendor_row(vendor_id); _same_org_or_404(u, v, a)
    if not u.get("is_platform_admin"): ten.owned_write(u, a["org_id"])
    ex("INSERT INTO entitlements(vendor_id,asset_id,serial,contract_id,level,expires) VALUES(?,?,?,?,?,?)", (vendor_id, asset_id, serial or a["serial"], contract_id, level, expires)); return go("/vendors", "Entitlement saved")

def _vendor_for_asset(a):
    if not a: return None
    e = q("SELECT vendor_id FROM entitlements WHERE asset_id=? ORDER BY expires DESC", (a["id"],), one=True)
    if e: return e["vendor_id"]
    for v in q("SELECT id, name FROM vendors"):
        first = v["name"].split()[0].lower()
        if a["vendor"] and (first in a["vendor"].lower() or a["vendor"].lower().split()[0] in v["name"].lower()): return v["id"]
    return None

def case_ctx(asset_id=None, circuit_id=None, alert_id=None, ticket_id=None, vendor_id=None):
    t = q("SELECT * FROM tickets WHERE id=?", (ticket_id,), one=True) if ticket_id else None
    if t: asset_id = asset_id or t.get("asset_id"); circuit_id = circuit_id or t.get("circuit_id")
    al = q("SELECT * FROM alerts WHERE id=?", (alert_id,), one=True) if alert_id else None
    c = q("SELECT * FROM circuits WHERE id=?", (circuit_id,), one=True) if circuit_id else None
    if c and not asset_id: asset_id = c["asset_id"]
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True) if asset_id else None
    if al and not a:
        for x in q("SELECT * FROM assets"):
            if x["name"] and x["name"] in al["message"]: a = x; break
    if not vendor_id:
        if c: vendor_id = (q("SELECT id FROM vendors WHERE name=?", (c["carrier"],), one=True) or {}).get("id")
        vendor_id = vendor_id or _vendor_for_asset(a)
    v = q("SELECT * FROM vendors WHERE id=?", (vendor_id,), one=True) if vendor_id else None
    ent = q("SELECT * FROM entitlements WHERE asset_id=? AND vendor_id=? ORDER BY expires DESC", (a["id"], v["id"]), one=True) if (a and v) else None
    ev = q("SELECT ts, severity, message FROM alerts WHERE message LIKE ? ORDER BY id DESC LIMIT 5", (f"%{a['name']}%",)) if a else []
    if al and not any(e["message"] == al["message"] for e in ev): ev.insert(0, al)
    sev = "P1" if (al and al["severity"] in ("critical", "red")) or (a and a["status"] == "down") else t["priority"] if t else "P3"
    return dict(t=t, a=a, c=c, v=v, ent=ent, ev=ev, al=al, sev=sev)

def case_draft(ctx, symptoms=""):
    a, c, v, ent, t = ctx["a"], ctx["c"], ctx["v"], ctx["ent"], ctx["t"]
    vsev = {"P1": "Severity 1 - Network/production down", "P2": "Severity 2 - Degraded", "P3": "Severity 3 - Minor", "P4": "Severity 4 - Question"}.get(ctx["sev"], ctx["sev"])
    L = [f"Vendor: {v['name'] if v else '(choose vendor)'}" + (f"   Account/Support ID: {v['account_id']}" if v and v["account_id"] else ""), f"Severity requested: {vsev}"]
    if a: L += [f"Device: {a['name']}   Model: {a['vendor'] or ''} {a['model'] or ''}   Software: {a['os_version'] or 'unknown'}", f"Serial: {(ent or {}).get('serial') or a['serial'] or 'unknown'}   Mgmt IP: {a['ip'] or ''}   Site: {a['site'] or ''}"]
    if ent: L.append(f"Support contract: {ent['contract_id']}   Level: {ent['level']}   Expires: {ent['expires']}")
    if c: L.append(f"Circuit: {c['carrier']} {c['circuit_id']} ({c['ctype']} {c['bandwidth']})  A: {c['a_site']}  Z: {c['z_site']}  Handoff: {c['ifname'] or ''}")
    if t: L.append(f"Our internal ticket: #{t['id']} {t['title']}")
    L += ["", "Symptoms:", symptoms or (t["description"] if t and t["description"] else "(describe what is broken, when it started, what changed)"), "", "Recent monitoring events:"]
    L += [f"  {e['ts']}  [{e['severity']}] {e['message']}" for e in ctx["ev"]] or ["  (none)"]
    L += ["", "Troubleshooting done so far:", "  - ", "", "Contact: (name / phone / email)", "Attachments to add: tech-support file / show tech / logs"]
    return "\n".join(L)

def _new_ticket(title, desc, priority, group, requester, asset_id=None, circuit_id=None, org_id=None):
    created = dt.datetime.now().replace(microsecond=0)
    return ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,due,asset_id,circuit_id,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
              (title, desc, requester, group, priority, "New", str(created), str(created + dt.timedelta(hours=SLA_HOURS.get(priority, 72))), asset_id, circuit_id, org_id))

@router.post("/tickets/quick")
def ticket_quick(u=Depends(user), asset_id: str = Form(""), circuit_id: str = Form(""), alert_id: str = Form(""), priority: str = Form(""), title: str = Form(""), org_id: str = Form("")):
    ctx = case_ctx(int(asset_id) if asset_id else None, int(circuit_id) if circuit_id else None, int(alert_id) if alert_id else None)
    a, c, al = ctx["a"], ctx["c"], ctx["al"]
    what = (al["message"] if al else f"{a['name']} issue" if a else f"Circuit {c['circuit_id']} issue" if c else "Issue")
    pr = priority or ctx["sev"]; grp = (a["owner_group"] if a and a["owner_group"] else "Network")
    desc = "\n".join(["Opened from " + ("alert" if al else "asset" if a else "circuit")] + [f"{e['ts']} [{e['severity']}] {e['message']}" for e in ctx["ev"]])
    if asset_id and not a: raise HTTPException(404, "Asset not found")
    from .main_p3 import _order_org
    oid = _order_org(u, [a["id"]] if a else [], org_id)
    tid = _new_ticket(title or what[:150], desc, pr, grp, u["username"], a["id"] if a else None, c["id"] if c else None, org_id=oid)
    try:
        from .p4 import itsm; itsm.after_create(tid, alert_id=al["id"] if al else None, source="alert" if al else "asset" if a else "circuit", who=u["username"])
    except Exception: pass
    if al:
        try:
            from .p4 import opsloop; opsloop.link_alert_ticket(al["id"], tid)
        except Exception: pass
    if pr == "P1": alerts.fire("P1", "critical", f"P1 ticket #{tid}: {what[:120]}", org_id=oid)
    audit(u, f"quick ticket {tid}"); return go(f"/tickets/{tid}", f"Ticket #{tid} ({pr}) opened")

@router.get("/cases/new", response_class=HTMLResponse)
def case_new(request: Request, asset_id: int = 0, circuit_id: int = 0, alert_id: int = 0, ticket_id: int = 0, vendor_id: int = 0, u=Depends(user)):
    ctx = case_ctx(asset_id or None, circuit_id or None, alert_id or None, ticket_id or None, vendor_id or None)
    return render(request, "case_new.html", u, ctx=ctx, draft=case_draft(ctx), vendors=q("SELECT * FROM vendors ORDER BY name"), asset_id=asset_id, circuit_id=circuit_id, alert_id=alert_id, ticket_id=ticket_id)

@router.post("/cases/new")
def case_create(u=Depends(user), vendor_id: int = Form(...), asset_id: str = Form(""), circuit_id: str = Form(""), alert_id: str = Form(""), ticket_id: str = Form(""), severity: str = Form("P3"), summary: str = Form(...), contact: str = Form("")):
    ctx = case_ctx(int(asset_id) if asset_id else None, int(circuit_id) if circuit_id else None, int(alert_id) if alert_id else None, int(ticket_id) if ticket_id else None, vendor_id)
    a, c, v = ctx["a"], ctx["c"], ctx["v"]
    from .p4 import tenancy as ten
    if not v or v["id"] != int(vendor_id): raise HTTPException(404, "Vendor not found")
    if asset_id and not a: raise HTTPException(404, "Asset not found")
    if ticket_id and not q("SELECT id FROM tickets WHERE id=?", (int(ticket_id),), one=True): raise HTTPException(404, "Ticket not found")
    if not u.get("is_platform_admin"):
        # Tenant cases are owned through their asset (vendor_cases scoped by asset_id); an asset-less case would be
        # invisible to its creator and is refused rather than silently created as global-admin-only.
        if not a: raise HTTPException(400, "Choose one of your assets for this vendor case")
        _same_org_or_404(u, v, a); ten.owned_write(u, a["org_id"])
    tid = int(ticket_id) if ticket_id else _new_ticket(f"{v['name']} vendor case: " + (a["name"] if a else c["circuit_id"] if c else "issue"), summary, severity,
                                                       (a["owner_group"] if a and a["owner_group"] else "Network"), u["username"], a["id"] if a else None, c["id"] if c else None, org_id=a.get("org_id") if a else None)
    cid = ex("INSERT INTO vendor_cases(vendor_id,ticket_id,asset_id,circuit_id,alert_id,severity,status,summary,contact,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
             (vendor_id, tid, a["id"] if a else None, c["id"] if c else None, int(alert_id) if alert_id else None, severity, "Draft - not yet submitted to vendor", summary, contact or u["username"], now(), now()))
    ex("INSERT INTO ticket_notes(ticket_id,ts,author,note) VALUES(?,?,?,?)", (tid, now(), u["username"], f"Vendor case draft #{cid} prepared for {v['name']}. Submit via portal/phone/email, then record the vendor case number."))
    msg = f"Vendor case draft #{cid} ready. Nothing was sent to {v['name']}: copy the summary into their portal or email it, then enter their case number."
    if v["api_hook"] and v["org_id"] is None:  # hooks are set by global admins only (vendor_save)
        import httpx, urllib.parse
        try:
            if urllib.parse.urlparse(v["api_hook"]).scheme not in ("http", "https"):
                raise ValueError("unsupported scheme")
            httpx.post(v["api_hook"], json={"case": cid, "vendor": v["name"], "severity": severity, "summary": summary, "dry_run": True}, timeout=5).raise_for_status()
            msg += " API hook notified (dry_run=true)."
        except Exception as e: msg += f" API hook failed: {type(e).__name__}"
    audit(u, f"vendor case draft {cid} ticket {tid}"); return go(f"/cases/{cid}", msg)

@router.get("/cases/{cid}", response_class=HTMLResponse)
def case_view(request: Request, cid: int, msg: str = "", u=Depends(user)):
    from urllib.parse import quote
    c = q("SELECT c.*, v.name vname, v.portal_url, v.phone, v.email vemail, v.account_id FROM vendor_cases c LEFT JOIN vendors v ON v.id=c.vendor_id WHERE c.id=?", (cid,), one=True)
    if not c: raise HTTPException(404, "Not found")
    subj = f"[{c['severity']}] Support request" + (f" - case {c['case_no']}" if c["case_no"] else "") + (f" - account {c['account_id']}" if c["account_id"] else "")
    mailto = f"mailto:{c['vemail'] or ''}?subject={quote(subj)}&body={quote(c['summary'] or '')}"
    from .p4 import vendor_diag as VD
    return render(request, "case.html", u, c=c, mailto=mailto, msg=msg, diags=VD.list_case_diags(cid), notes=q("SELECT * FROM ticket_notes WHERE ticket_id=? ORDER BY id DESC", (c["ticket_id"],)),
                  t=q("SELECT * FROM tickets WHERE id=?", (c["ticket_id"],), one=True), a=q("SELECT * FROM assets WHERE id=?", (c["asset_id"],), one=True) if c["asset_id"] else None)

@router.post("/cases/{cid}/update")
def case_update(cid: int, u=Depends(user), case_no: str = Form(""), status: str = Form(""), rma_no: str = Form(""), contact: str = Form(""), note: str = Form("")):
    from .p4 import tenancy as ten
    require(u, *VEDIT)
    c = q("SELECT c.*, a.org_id aorg FROM vendor_cases c LEFT JOIN assets a ON a.id=c.asset_id WHERE c.id=?", (cid,), one=True)
    if not c: raise HTTPException(404, "Not found")
    if not u.get("is_platform_admin"): ten.owned_write(u, c["aorg"])
    new = dict(case_no=case_no or c["case_no"], status=status or c["status"], rma_no=rma_no or c["rma_no"], contact=contact or c["contact"])
    ex("UPDATE vendor_cases SET case_no=?, status=?, rma_no=?, contact=?, updated=? WHERE id=?", (new["case_no"], new["status"], new["rma_no"], new["contact"], now(), cid))
    diff = [f"{k}: {c[k] or '-'} → {new[k]}" for k in new if (c[k] or "") != (new[k] or "")]
    if diff or note: ex("INSERT INTO ticket_notes(ticket_id,ts,author,note) VALUES(?,?,?,?)", (c["ticket_id"], now(), u["username"], f"Vendor case #{cid} update: " + "; ".join(diff) + (f" — {note}" if note else "")))
    audit(u, f"vendor case {cid} update"); return go(f"/cases/{cid}", "Case updated and noted on ticket")

# ---------- Exports ----------
def _poam():
    from .p4 import remedpolicy as RP   # due dates from the RMF system's remediation policy (BOD 26-04 when not in a system)
    systems = {r["asset_id"]: r for r in q("SELECT x.asset_id, s.* FROM grc_sys_assets x JOIN grc_systems s ON s.id=x.system_id ORDER BY s.id DESC")}
    rows = q("SELECT f.*, a.name aname, a.owner_group FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.status!='Closed' ORDER BY f.id")
    cols = ["POA&M Item ID", "Weakness Name", "Weakness Description", "Weakness Source Identifier", "Security Control", "Asset Identifier", "Point of Contact", "Resources Required",
            "Raw Severity", "Scheduled Completion Date", "Milestone", "Status", "Source", "Recommended Fix"]
    out = []
    for i, f in enumerate(rows, 1):
        due = (RP.due(systems.get(f["asset_id"]) or {}, f)[0] or "Next system upgrade") if (f.get("first_seen") or f["ts"]) else ""
        out.append([i, f["title"], f["title"] + (f" ({f['cve']})" if f["cve"] else ""), f["ref"], "RA-5" if f["source"] == "nessus" else "CM-6", f["aname"], f["owner_group"], "Staff time",
                    f["severity"], due, "Remediate and rescan", "Ongoing" if f["status"] == "Open" else f["status"], f["scan_file"], f["solution"]])
    return cols, out

def _ex(sql): return lambda: exports._t(sql)
exports.REPORTS.update({
    "ipam_subnets": _ex("SELECT site,vlan_id,vlan_name,cidr,gateway,description FROM subnets ORDER BY site,vlan_id"),
    "ipam_ips": _ex("SELECT s.cidr subnet,i.ip,i.hostname,a.name asset,i.status,i.note FROM ip_addrs i JOIN subnets s ON s.id=i.subnet_id LEFT JOIN assets a ON a.id=i.asset_id ORDER BY s.cidr,i.ip"),
    "certs": _ex("SELECT c.name,c.host,c.port,c.subject,c.sans,c.issuer,c.serial,c.key_type,c.key_size,c.sig_alg,c.not_before,c.not_after,CAST(julianday(c.not_after)-julianday('now') AS INT) days_left,c.source,a.name asset,c.owner_group,c.auto_renew,c.status FROM certs c LEFT JOIN assets a ON a.id=c.asset_id ORDER BY c.not_after"),
    "contracts": _ex("SELECT c.name,c.vendor,c.kind,c.category,c.cost,c.start,c.renewal_date,CAST(julianday(c.renewal_date)-julianday('now') AS INT) days_left,c.owner,c.notes,cc.code charge_code FROM contracts c LEFT JOIN charge_codes cc ON cc.id=c.charge_code_id ORDER BY c.renewal_date"),
    "budget": lambda: (["Category", "Budget", "Actual", "% used"], [[r["cat"], r["budget"], round(r["actual"], 2), r["pct"]] for r in finance_data(cloud.fiscal_year(dt.date.today()))[1]]),
    "eol_forecast": lambda: (["Fiscal year", "Replacement cost"], [[f"FY{k}", v] for k, v in finance_data(cloud.fiscal_year(dt.date.today()))[2]]),
    "poam": _poam,
    "findings": _ex("SELECT a.name asset,f.source,f.ref,f.title,f.severity,f.status,f.cve,f.scan_file,f.ts FROM findings f JOIN assets a ON a.id=f.asset_id ORDER BY f.id"),
    "ansible_jobs": _ex("SELECT id,change_id,playbook,status,check_mode,ts,finished FROM ansible_jobs ORDER BY id DESC"),
    "cloud_resources": _ex("SELECT a.name account,a.provider,r.kind,r.name,r.region,r.sku,r.state,r.owner,r.project,r.cpu_avg,r.unit_price,r.price_source,r.est_monthly FROM cloud_resources r JOIN cloud_accounts a ON a.id=r.account_id ORDER BY est_monthly DESC"),
    "cloud_costs": _ex("SELECT c.day,a.name account,c.service,c.team,c.project,c.cost,c.source FROM cloud_costs c LEFT JOIN cloud_accounts a ON a.id=c.account_id ORDER BY day"),
    "cloud_recs": lambda: (["Color", "Account", "Resource", "Recommendation", "Monthly saving"], [[c, r["acct"], r["name"], t, s] for c, r, t, s in cloud.recommendations()]),
    "circuits": _ex("SELECT carrier,circuit_id,ctype,bandwidth,a_site,z_site,ifname,monthly_cost,renewal_date,support_phone,status FROM circuits ORDER BY carrier"),
    "vendor_cases": _ex("SELECT c.id,v.name vendor,c.ticket_id,c.case_no,c.rma_no,c.severity,c.status,c.contact,c.created,c.updated FROM vendor_cases c LEFT JOIN vendors v ON v.id=c.vendor_id ORDER BY c.id DESC"),
    "projects": _ex("SELECT p.name project,cc.code charge_code,t.wbs,t.name task,t.owner,t.start,t.finish,t.pct,t.est_hours FROM tasks t JOIN projects p ON p.id=t.project_id LEFT JOIN charge_codes cc ON cc.id=p.charge_code_id ORDER BY p.name,t.wbs"),
})
exports.REPORT_INFO += [("ipam_subnets", "IPAM subnets / VLANs", "Network"), ("ipam_ips", "IP allocations", "Network"), ("certs", "Certificate inventory & expiry", "Everyone"),
    ("contracts", "Contracts & license renewals", "Finance"), ("budget", "Budget vs actual (current FY)", "Finance"), ("eol_forecast", "EOL replacement forecast by FY", "Finance"),
    ("poam", "POA&M (eMASS-style)", "ISSO"), ("findings", "Scan & STIG findings", "ISSO"), ("ansible_jobs", "Ansible job history", "Ops"),
    ("cloud_resources", "Cloud resources & est. cost", "Finance, Ops"), ("cloud_costs", "Cloud daily cost", "Finance"), ("cloud_recs", "Cloud savings recommendations", "Finance, Ops"),
    ("circuits", "Circuits", "Network, Finance"), ("vendor_cases", "Vendor cases / RMAs", "Ops"), ("projects", "Project tasks", "PM")]

# ---------- Agents & SNMP onboarding ----------
from . import agents as ag
AGENT_DIR = os.path.join(os.path.dirname(__file__), "..", "agent")
def base_url(request): return (setting("base_url") or str(request.base_url)).rstrip("/")

TLS_MODES = ("system", "pin", "skip")
def install_cmds(base, tok, plat, insecure=False, tls=None, ca_sha=""):
    """Install commands shown by Add Agent. tls: system (verify with the OS CA store) | pin (trust MMIT's certificate: the bootstrap
    installer is SHA-256 verified, then the agent pins the CA whose fingerprint is ca_sha) | skip (lab only, -k). insecure=True == skip."""
    tls = tls if tls in TLS_MODES else ("skip" if insecure else "system")
    if tls == "pin" and not ca_sha: tls = "system"
    insecure = tls == "skip"
    k, kf, envk = (" -k", " MMIT_INSECURE=1", "$env:MMIT_INSECURE='1'; ") if insecure else ("", "", "")
    # Compiled certificate policy, not a scriptblock callback: a scriptblock fails with "The underlying connection was closed"
    # ("no Runspace") when the command is run through WinRM, an RMM tool or a scheduled task. Verified live on Windows Server 2025.
    trust_all = ("Add-Type 'using System.Net; using System.Security.Cryptography.X509Certificates; public class MmitTrustAll : ICertificatePolicy "
                 "{ public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }' -ErrorAction SilentlyContinue; "
                 "[Net.ServicePointManager]::CertificatePolicy = New-Object MmitTrustAll; ")
    trust_reset = "[Net.ServicePointManager]::CertificatePolicy = $null; "
    ps_trust = trust_all if insecure else ""
    def sh_pin(platfile, sha_cmd):
        sha = ag.file_sha(AGENT_FILES[platfile][0])
        return (f"f=$(mktemp) && curl -fsS -k {base}/agent/download/{platfile} -o \"$f\" && echo \"{sha}  $f\" | {sha_cmd} && "
                f"sudo MMIT_SERVER={base} MMIT_TOKEN={tok} MMIT_CA_SHA256={ca_sha} bash \"$f\"; rm -f \"$f\"")
    if tls == "pin":
        linux = sh_pin("linux", "sha256sum -c --quiet"); mac = sh_pin("macos", "shasum -a 256 -c -s")
        wsha = ag.file_sha("install-windows.ps1").upper()
        win = ("[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; " + trust_all +
               f"iwr -UseBasicParsing {base}/agent/download/windows -OutFile $env:TEMP\\mmit-install.ps1; " + trust_reset +
               f"if((Get-FileHash $env:TEMP\\mmit-install.ps1 -Algorithm SHA256).Hash -ne '{wsha}'){{throw 'MMIT installer SHA-256 mismatch: not run'}}; "
               f"$env:MMIT_SERVER='{base}'; $env:MMIT_TOKEN='{tok}'; $env:MMIT_CA_SHA256='{ca_sha}'; powershell -ExecutionPolicy Bypass -File $env:TEMP\\mmit-install.ps1")
    else:
        linux = f"curl -fsSL{k} {base}/agent/download/linux | sudo MMIT_SERVER={base} MMIT_TOKEN={tok}{kf} bash"
        mac = f"curl -fsSL{k} {base}/agent/download/macos | sudo MMIT_SERVER={base} MMIT_TOKEN={tok}{kf} bash"
        win = (f"{ps_trust}$env:MMIT_SERVER='{base}'; $env:MMIT_TOKEN='{tok}'; {envk}iwr -UseBasicParsing {base}/agent/download/windows -OutFile $env:TEMP\\mmit-install.ps1; "
               "powershell -ExecutionPolicy Bypass -File $env:TEMP\\mmit-install.ps1")
    pinv = f" MMIT_CA_SHA256={ca_sha}" if tls == "pin" else kf
    c = {"ubuntu": [("Linux DEB: Ubuntu / Debian (installs systemd service mmit-agent)", linux),
                    ("Offline bundle (after copying mmit-agent-linux.tar.gz to the host)", f"tar xzf mmit-agent-linux.tar.gz && cd mmit-agent && sudo MMIT_SERVER={base} MMIT_TOKEN={tok}{pinv} bash install-linux.sh")],
         "rhel": [("Linux RPM: RHEL / Rocky / Alma / Fedora (installs python3 via dnf if missing, systemd service)", linux),
                  ("Offline bundle (after copying mmit-agent-linux.tar.gz to the host)", f"tar xzf mmit-agent-linux.tar.gz && cd mmit-agent && sudo MMIT_SERVER={base} MMIT_TOKEN={tok}{pinv} bash install-linux.sh"),
                  ("If SELinux/FIPS: verify afterwards", "systemctl status mmit-agent --no-pager; journalctl -u mmit-agent -n 20")],
         "macos": [("macOS (launchd daemon)", mac)],
         "windows": [("Windows - elevated PowerShell (pure PowerShell agent, scheduled task as SYSTEM every minute)", win)],
         "api": [("1) Enroll once (returns agent_key - store it securely)",
                  f"curl -s{k} -X POST {base}/api/agent/enroll -H 'Content-Type: application/json' -d '{{\"token\":\"{tok}\",\"hostname\":\"myhost\",\"ip\":\"10.0.0.5\",\"platform\":\"api\",\"os\":\"custom\"}}'"),
                 ("2) Push metrics every 1-5 min (missing values are fine)",
                  f"curl -s{k} -X POST {base}/api/agent/ingest -H 'X-Agent-Token: <agent_key>' -H 'Content-Type: application/json' -d '{{\"cpu\":12.5,\"mem\":40,\"disk\":55,\"uptime\":\"3d 2h\",\"down\":false}}'"),
                 ("Response", '{"status": "up"}  (+ "new_agent_key" once if an admin rotated the key - save it)')]}
    if plat == "windows":
        c["windows"].append(("Offline bundle (after copying mmit-agent-windows.zip to the host, elevated PowerShell)",
            f"Expand-Archive mmit-agent-windows.zip -DestinationPath $env:TEMP\\mmit-agent -Force; $env:MMIT_SERVER='{base}'; $env:MMIT_TOKEN='{tok}'; "
            + (f"$env:MMIT_CA_SHA256='{ca_sha}'; " if tls == "pin" else envk) + "powershell -ExecutionPolicy Bypass -File $env:TEMP\\mmit-agent\\install-windows.ps1"))
    if plat == "macos":
        c["macos"].append(("Offline bundle (after copying mmit-agent-macos.tar.gz to the host)", f"tar xzf mmit-agent-macos.tar.gz && cd mmit-agent && sudo MMIT_SERVER={base} MMIT_TOKEN={tok}{pinv} bash install-macos.sh"))
    return c[plat if plat != "any" else "ubuntu"]

def tls_default(base, ca):
    if not base.startswith("https://"): return "system"
    if ca and (ca["self_signed"] or ag.is_private_host(base)): return "pin"
    return "skip" if ag.is_private_host(base) and not ca else "system"

def _wizard_ctx(request, base):
    ca = ag.ca_info(base)
    PH = "enr_•••••••• (created when you click Generate)"
    tpl = {}
    for p in ag.PLATFORM_ORDER:
        for t in TLS_MODES:
            if t == "pin" and not ca: continue
            tpl[f"{p}|{t}"] = install_cmds("__BASE__", "__TOKEN__", p, tls=t, ca_sha=ca["sha256"] if ca else "")
    return ca, tpl, PH

@router.get("/monitoring/agents", response_class=HTMLResponse)
def agents_page(request: Request, msg: str = "", u=Depends(user)):
    rows = q("SELECT g.*, a.name aname, a.status astatus FROM agents g LEFT JOIN assets a ON a.id=g.asset_id ORDER BY g.revoked, g.last_seen DESC")
    for g in rows:
        age = (dt.datetime.now() - dt.datetime.fromisoformat(g["last_seen"])).total_seconds() if g["last_seen"] else None
        g["color"] = "grey" if g["revoked"] else "green" if age is not None and age < 300 else "yellow" if age is not None and age < 3600 else "red"
    from .p4 import agentupdate
    agentupdate.annotate(rows)
    ens = q("SELECT * FROM agent_enrollments ORDER BY id DESC LIMIT 50")
    for e in ens: e["color"], e["state"] = ag.enrollment_state(e)
    can_update = bool(u.get("is_platform_admin") or u.get("is_admin"))
    base = base_url(request); ca, tpl, ph = _wizard_ctx(request, base); unused = ag.unused_active()
    return render(request, "agents.html", u, rows=rows, ens=ens, msg=msg, platforms=ag.PLATFORMS, base=base, version=ag.AGENT_VERSION,
                  order=ag.PLATFORM_ORDER, labels=ag.LABELS, ca=ca, cmd_tpl=tpl, tls_def=tls_default(base, ca), private=ag.is_private_host(base),
                  n_unused=len(unused), can_enroll=bool(u.get("is_platform_admin") or u.get("is_admin") or set(u["group_list"]) & {"Server", "Network", "ISSO"}),
                  can_update=can_update, n_ready=sum(1 for g in rows if g["upd_state"] == "ready"), n_outdated=sum(1 for g in rows if g["upd_state"] in ("ready", "reinstall", "pending")))

def _mint(u, request, f):
    """Shared by the JS wizard (JSON) and the no-JS form: validate, mint a token, build commands. Returns (ctx dict) or raises HTTPException."""
    require(u, "Server", "Network", "ISSO")
    platform = (f.get("platform") or "").strip()
    if platform not in ag.PLATFORMS and platform != "any": raise HTTPException(400, "platform")
    base = base_url(request)
    ov = (f.get("base_override") or "").strip()
    if ov:
        base = ag.valid_url(ov)
        if not base: raise HTTPException(400, "Server URL override must be an http:// or https:// URL (host, optional port and path; no spaces or quotes)")
    elif not ag.valid_url(base): raise HTTPException(400, "The saved Server URL is not a valid http(s) URL: fix it in Settings or use the override")
    def num(k, d):
        try: return int(f.get(k) or d)
        except (TypeError, ValueError): return d
    hours = max(1, min(num("hours", 24), 24 * 30)); max_uses = max(1, min(num("max_uses", 1), 500))
    tls = f.get("tls") or ("skip" if f.get("insecure") else "")
    ca = ag.ca_info(base) if base.startswith("https://") else None
    if tls not in TLS_MODES: tls = tls_default(base, ca)
    if tls == "pin" and not ca: raise HTTPException(400, "Trust MMIT's certificate needs a certificate: none found (paste one under TLS trust, or pick another option)")
    if not base.startswith("https://"): tls = "system"
    name = (f.get("name") or "").strip()[:80]
    eid, tok = ag.new_enrollment(name or ag.LABELS.get(platform, platform), platform, u["username"], hours, max_uses, (f.get("owner_group") or None), (f.get("site") or "").strip()[:80] or None)
    audit(u, f"agent enrollment #{eid} {platform} uses={max_uses} {hours}h tls={tls}")
    plat_cmd = platform if platform != "any" else "ubuntu"
    return dict(eid=eid, token=tok, hours=hours, max_uses=max_uses, base=base, platform=platform, tls=tls, plat=ag.LABELS.get(platform, platform),
                cmds=install_cmds(base, tok, plat_cmd, tls=tls, ca_sha=ca["sha256"] if (ca and tls == "pin") else ""), ca=ca if tls == "pin" else None)

@router.post("/monitoring/agents/new", response_class=HTMLResponse)
async def agents_new(request: Request, u=Depends(user)):
    """No-JS fallback (and API-compatible with earlier releases): renders the command page."""
    f = dict(await request.form())
    c = await run_in_threadpool(_mint, u, request, f)   # _mint may fetch this server's own certificate over HTTPS: never block the event loop with that
    return render(request, "agent_cmds.html", u, **c)

@router.post("/monitoring/agents/generate")
async def agents_generate(request: Request, u=Depends(user)):
    """JS wizard: mint on the click of Generate install command; returns the real commands (token shown once)."""
    try: f = await request.json()
    except Exception: raise HTTPException(400, "JSON body")
    if not isinstance(f, dict): raise HTTPException(400, "JSON body")
    c = await run_in_threadpool(_mint, u, request, {k: (str(v) if v is not None else "") for k, v in f.items()})   # off the event loop (self-fetch of the certificate)
    return JSONResponse({"eid": c["eid"], "token": c["token"], "platform": c["platform"], "tls": c["tls"], "hours": c["hours"], "max_uses": c["max_uses"],
                         "base": c["base"], "commands": [{"title": t, "cmd": x} for t, x in c["cmds"]],
                         "status_url": f"/monitoring/agents/enrollments/{c['eid']}/status"}, headers={"Cache-Control": "no-store"})

@router.post("/monitoring/agents/token-check")
async def agents_token_check(request: Request, u=Depends(user)):
    """Use an existing token: look a pasted token up by hash (never listed back). Returns its state so the wizard can reuse it."""
    require(u, "Server", "Network", "ISSO")
    try: tok = ((await request.json()) or {}).get("token") or ""
    except Exception: tok = ""
    tok = str(tok).strip()
    if not re.fullmatch(r"enr_[A-Za-z0-9_\-]{16,64}", tok): return JSONResponse({"ok": False, "error": "That is not an MMIT enrollment token (enr_…)."}, headers={"Cache-Control": "no-store"})
    e = ag.lookup_token(tok)
    if not e: return JSONResponse({"ok": False, "error": "Token not found on this MMIT (revoked and purged, or from another server)."}, headers={"Cache-Control": "no-store"})
    st = ag.token_state(e)
    return JSONResponse({"ok": st == "active", "eid": e["id"], "state": st, "platform": e["platform"], "uses": e["uses"], "max_uses": e["max_uses"], "expires": e["expires"],
                         "error": "" if st == "active" else f"This token is {st}: generate a new one.", "status_url": f"/monitoring/agents/enrollments/{e['id']}/status"},
                        headers={"Cache-Control": "no-store"})

@router.get("/monitoring/agents/enrollments/{eid}/status")
def agents_enroll_status(eid: int, u=Depends(user)):
    require(u, "Server", "Network", "ISSO")
    st = ag.enrollment_status(eid)
    if not st: raise HTTPException(404)
    return JSONResponse(st, headers={"Cache-Control": "no-store"})

@router.post("/monitoring/agents/enrollments/revoke-unused")
def agents_revoke_unused(u=Depends(user)):
    require(u, "Server", "Network", "ISSO")
    ids = [e["id"] for e in ag.unused_active()]
    for i in ids: ex("UPDATE agent_enrollments SET revoked=1 WHERE id=?", (i,))
    audit(u, f"revoked {len(ids)} unused enrollment token(s): {','.join(map(str, ids))[:200]}")
    return go("/monitoring/agents", f"Revoked {len(ids)} unused enrollment token(s)")

@router.post("/settings/agent-ca")
def set_agent_ca(u=Depends(user), pem: str = Form(""), clear: str = Form("")):
    require(u, "Admin")
    if clear: setset("agent_ca_pem", ""); audit(u, "agent CA cleared"); return go("/monitoring/agents", "Agent trust certificate cleared")
    p = ag._first_pem(pem)
    try: info = ag.ca_describe(p, "Settings") if p else None
    except Exception: info = None
    if not info: return go("/monitoring/agents", "That is not a PEM certificate (-----BEGIN CERTIFICATE-----)")
    setset("agent_ca_pem", p); audit(u, f"agent CA set sha256={info['sha256'][:16]}"); return go("/monitoring/agents", f"Agent trust certificate saved: {info['subject']}")

@router.post("/agents/{gid}/revoke")
def agent_revoke(gid: int, u=Depends(user)): require(u, "Server", "Network", "ISSO"); ex("UPDATE agents SET revoked=1 WHERE id=?", (gid,)); audit(u, f"agent {gid} revoked"); return go("/monitoring/agents", "Agent key revoked - its next check-in will be rejected")
@router.post("/agents/{gid}/rotate")
def agent_rotate(gid: int, u=Depends(user)): require(u, "Server", "Network", "ISSO"); ex("UPDATE agents SET rotate_pending=1 WHERE id=?", (gid,)); audit(u, f"agent {gid} rotate"); return go("/monitoring/agents", "Rotation queued: the agent receives a new key on its next check-in")
@router.post("/enrollments/{eid}/revoke")
def enr_revoke(eid: int, u=Depends(user)): require(u, "Server", "Network", "ISSO"); ex("UPDATE agent_enrollments SET revoked=1 WHERE id=?", (eid,)); audit(u, f"enrollment {eid} revoked"); return go("/monitoring/agents", "Enrollment token revoked")

@router.post("/api/agent/enroll")
async def api_enroll(request: Request):
    ip = request.client.host if request.client else None
    wait = ag.enroll_blocked(ip)
    if wait: return JSONResponse({"detail": f"too many failed enrollment attempts from {ip}; retry in {wait} s"}, status_code=429, headers={"Retry-After": str(wait)})
    try: body = await request.json()
    except Exception: body = None
    if not isinstance(body, dict): ag.enroll_failed(ip, "bad JSON"); raise HTTPException(400, "JSON body")
    r, err = ag.enroll(body.get("token"), body, ip)
    if err:
        ag.enroll_failed(ip, err)
        raise HTTPException(403 if err.startswith("platform mismatch") else 401, err)
    return r

AGENT_FILES = {"linux": ("install-linux.sh", "text/x-shellscript"), "ubuntu": ("install-linux.sh", "text/x-shellscript"), "rhel": ("install-linux.sh", "text/x-shellscript"),
               "macos": ("install-macos.sh", "text/x-shellscript"), "windows": ("install-windows.ps1", "text/plain"), "windows-agent": ("mmit-agent.ps1", "text/plain"), "py": ("mmit_agent.py", "text/x-python")}
@router.get("/agent/download/ca.pem")
def agent_ca(request: Request):
    """Public on purpose: a certificate is not a secret. Agents verify it against the SHA-256 in their install command before trusting it."""
    ca = ag.ca_info(base_url(request))
    if not ca: raise HTTPException(404, "no certificate configured for agents")
    return Response(ca["pem"].encode(), media_type="application/x-pem-file", headers={"X-MMIT-CA-SHA256": ca["sha256"], "Cache-Control": "no-store"})

@router.get("/agent/download/{plat}")
def agent_file(plat: str):
    """Public on purpose: these files contain no secrets; enrollment needs a token from the wizard. Served byte-for-byte (the pinned
    install command checks their SHA-256)."""
    if plat not in AGENT_FILES: raise HTTPException(404)
    f, mime = AGENT_FILES[plat]
    with open(os.path.join(AGENT_DIR, f), "rb") as fh: data = fh.read()
    return Response(data, media_type=mime + "; charset=utf-8", headers={"X-MMIT-SHA256": hashlib.sha256(data).hexdigest()})

BUNDLES = {"linux": ("mmit-agent-linux.tar.gz", ["install-linux.sh", "mmit_agent.py"]), "macos": ("mmit-agent-macos.tar.gz", ["install-macos.sh", "mmit_agent.py"]),
           "windows": ("mmit-agent-windows.zip", ["install-windows.ps1", "mmit-agent.ps1"])}
@router.get("/monitoring/agents/bundle/{kind}")
def agent_bundle(kind: str, request: Request, ca: int = 1, u=Depends(user)):
    """Offline bundle: installer + agent script (+ ca.pem) + SHA256SUMS + README. No token inside: the token comes from the wizard."""
    require(u, "Server", "Network", "ISSO")
    if kind not in BUNDLES: raise HTTPException(404)
    import tarfile, zipfile, time as _t
    name, files = BUNDLES[kind]
    blobs = {}
    for fn in files:
        with open(os.path.join(AGENT_DIR, fn), "rb") as fh: blobs[fn] = fh.read()
    cinfo = ag.ca_info(base_url(request)) if ca else None
    if cinfo: blobs["ca.pem"] = cinfo["pem"].encode()
    inst = files[0]
    run = (f"Expand-Archive {name} -DestinationPath $env:TEMP\\mmit-agent -Force; $env:MMIT_SERVER='<server>'; $env:MMIT_TOKEN='<enr_ token>'; "
           f"powershell -ExecutionPolicy Bypass -File $env:TEMP\\mmit-agent\\{inst}") if kind == "windows" else           f"tar xzf {name} && cd mmit-agent && sudo MMIT_SERVER=<server> MMIT_TOKEN=<enr_ token> bash {inst}"
    blobs["README.txt"] = (f"MMIT agent {ag.AGENT_VERSION} offline bundle ({kind}).\n\nNo download is needed on the host: the installer uses the files next to it.\n"
        f"The host still needs outbound HTTPS to MMIT to enroll and check in.\n\n1. Verify: sha256sum -c SHA256SUMS (Windows: Get-FileHash)\n"
        f"2. Run the 'Offline bundle' command from MMIT > Monitoring > Add Agent (it carries the one-time token), for example:\n   {run}\n"
        + ("\nca.pem is the certificate the agent pins. Its SHA-256 is " + cinfo["sha256"] + "; add MMIT_CA_SHA256=<that value> to pin it.\n" if cinfo else "")).encode()
    blobs["SHA256SUMS"] = "".join(f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k, v in sorted(blobs.items()) if k != "README.txt").encode()
    buf = io.BytesIO()
    if kind == "windows":
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for k, v in blobs.items(): z.writestr(k, v)
    else:
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for k, v in blobs.items():
                ti = tarfile.TarInfo(f"mmit-agent/{k}"); ti.size = len(v); ti.mtime = int(_t.time()); ti.mode = 0o755 if k.endswith(".sh") else 0o644
                t.addfile(ti, io.BytesIO(v))
    audit(u, f"agent offline bundle {kind} downloaded")
    return Response(buf.getvalue(), media_type="application/zip" if kind == "windows" else "application/gzip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

@router.post("/settings/base-url")
def set_base(u=Depends(user), base_url_v: str = Form("")):
    require(u, "Admin"); v = base_url_v.strip().rstrip("/")
    if v and not ag.valid_url(v): return go("/monitoring/agents", "Server URL not saved: use an http:// or https:// URL (host, optional port and path; no spaces or quotes)")
    setset("base_url", v); audit(u, f"base url {v}"); return go("/monitoring/agents", "Server URL saved")

def _snmp_cfg(f):
    from . import snmpv3
    return snmpv3.form_cfg_from_wizard(f)

@router.get("/monitoring/snmp", response_class=HTMLResponse)
def snmp_wizard(request: Request, u=Depends(user)):
    host = base_url(request).split("//")[-1].split(":")[0].split("/")[0]
    return render(request, "snmp_wizard.html", u, results=None, snip=ag.snippets(host, {"version": "3"}), f={}, msg="")

@router.post("/monitoring/snmp", response_class=HTMLResponse)
async def snmp_wizard_run(request: Request, u=Depends(user)):
    require(u, "Network", "Server"); f = dict(await request.form()); msg = ""
    host = base_url(request).split("//")[-1].split(":")[0].split("/")[0]
    try:
        cfg = _snmp_cfg(f)
    except ValueError as e:
        return render(request, "snmp_wizard.html", u, results=None, snip=ag.snippets(host, {"version": "3"}), f={k: v for k, v in f.items() if k not in ("auth_key","priv_key","community","snmp_auth_pass","snmp_priv_pass")}, msg=str(e))
    try: ips = ag.expand(f.get("target", ""))
    except Exception: ips = []; msg = "Enter an IP, a range like 10.1.1.10-20, or a CIDR like 10.1.1.0/28"
    if f.get("action") == "test": ips = ips[:1]
    res = await ag.sweep_targets(ips, cfg) if ips else []
    added = 0
    if f.get("action") == "discover":
        for ip, d, err in res:
            if d: aid, new = ag.save_device(ip, d, cfg, f.get("owner_group") or None, f.get("site") or None); added += new
        audit(u, f"snmp discovery {f.get('target')} v{cfg['version']}: {sum(1 for r in res if r[1])} found, {added} new")
        msg = f"Discovery done: {sum(1 for r in res if r[1])} devices answered, {added} new CMDB assets (SNMPv3 credentials stored encrypted)."
    elif f.get("action") == "test":
        msg = ("✅ SNMP works: " + (res[0][1].get("sysDescr", "")[:120])) if res and res[0][1] else f"❌ No answer from {ips[0] if ips else '?'}: {res[0][2] if res else ''}. Check the device config below, ACL/firewall (UDP 161), and credentials."
    f.pop("auth_key", None); f.pop("priv_key", None)
    return render(request, "snmp_wizard.html", u, results=res, snip=ag.snippets(host, cfg), f=f, msg=msg)

# ---------- Report viewer ----------
from . import reportview as rv
RV_KEYS = ("q", "sort", "dir", "cols", "group", "sum", "from", "to", "days", "datecol", "max_days_left", "page", "size")
def _rv_params(request):
    return {k: v for k, v in request.query_params.items() if (k in RV_KEYS or k.startswith("f_")) and v != ""}

def _views_for(u, name=None):
    roles = u["group_list"] + (["Admin"] if u["is_admin"] else [])
    vs = q("SELECT * FROM report_views ORDER BY role IS NULL, role, name")
    return [v for v in vs if (v["owner"] == u["username"] or v["role"] in roles or "Admin" in roles or v["role"] == "Everyone") and (name is None or v["report"] == name)]

@router.get("/reports/view/{name}", response_class=HTMLResponse)
def report_view(request: Request, name: str, u=Depends(user)):
    if name not in exports.REPORTS: raise HTTPException(404, "unknown report")
    exports.authorize(name, u)
    p = _rv_params(request); d = rv.apply(name, p)
    size = max(10, min(int(p.get("size", 50)), 1000)); pages = max(1, -(-len(d["rows"]) // size)); page = max(1, min(int(p.get("page", 1)), pages))
    shown, rows = rv.view_rows(d); rows = rows[(page - 1) * size: page * size]
    label = dict((n, l) for n, l, _ in exports.REPORT_INFO).get(name, name)
    from urllib.parse import urlencode
    qs = lambda **kw: urlencode({k: v for k, v in dict(p, **kw).items() if v not in (None, "")})
    return render(request, "report_view.html", u, name=name, label=label, d=d, shown=shown, rows=rows, p=p, page=page, pages=pages, size=size, qs=qs, cc=rv.cell_color, rp=p,
                  bar=rv.svg_bar(d["groups"], bool(d["sumcol"])), pie=rv.svg_pie(d["colors"]), trend=rv.svg_trend(d["trend"]), views=_views_for(u, name),
                  print_mode=request.query_params.get("print") == "1", qsall=qs(), schedules=__import__("app.p4.repsched", fromlist=["x"]).for_report(u, name))

@router.get("/reports/view/{name}/export")
def report_view_export(request: Request, name: str, fmt: str = "csv", u=Depends(user)):
    if name not in exports.REPORTS: raise HTTPException(404)
    exports.authorize(name, u)
    d = rv.apply(name, _rv_params(request)); audit(u, f"export view {name} {fmt} {len(d['rows'])} rows")
    return exports.export(name, fmt, data=rv.view_rows(d), title=dict((n, l) for n, l, _ in exports.REPORT_INFO).get(name, name) + " (filtered view)")

@router.post("/reports/views/save")
def report_view_save(u=Depends(user), report: str = Form(...), name: str = Form(...), params: str = Form(""), share_role: str = Form("")):
    from urllib.parse import parse_qsl
    if share_role and share_role != "Everyone": require(u, share_role, "Admin")
    p = dict(parse_qsl(params)); p = {k: v for k, v in p.items() if k in RV_KEYS or k.startswith("f_")}; p.pop("page", None)
    vid = ex("INSERT INTO report_views(name,report,params,owner,role,created) VALUES(?,?,?,?,?,?)", (name, report, json.dumps(p), u["username"], share_role or None, now()))
    audit(u, f"saved report view {vid} {report}"); return go(f"/reports/view/{report}?{params}", "View saved" + (f" and shared with {share_role}" if share_role else ""))

@router.get("/reports/views/{vid}")
def report_view_open(vid: int, u=Depends(user)):
    from urllib.parse import urlencode
    v = q("SELECT * FROM report_views WHERE id=?", (vid,), one=True); p = json.loads(v["params"] or "{}"); p.pop("r", None)
    return RedirectResponse(f"/reports/view/{v['report']}?{urlencode(p)}", 303)

@router.post("/reports/views/{vid}/delete")
def report_view_del(vid: int, u=Depends(user)):
    v = q("SELECT * FROM report_views WHERE id=?", (vid,), one=True)
    if v["owner"] != u["username"]: require(u, "Admin")
    ex("DELETE FROM report_schedules WHERE view_id=?", (vid,)); ex("DELETE FROM report_views WHERE id=?", (vid,)); return go(f"/reports/view/{v['report']}", "View deleted")

@router.post("/reports/schedule")
def report_schedule(u=Depends(user), view_id: int = Form(...), freq: str = Form("weekly"), fmt: str = Form("xlsx"), emails: str = Form("")):
    """Retired: the old report email schedule. Sends the user to the scheduled-reports form with the saved view's filter, where the owner, organisation and recipients are checked."""
    from urllib.parse import urlencode
    v = q("SELECT * FROM report_views WHERE id=?", (view_id,), one=True)
    if not v: raise HTTPException(404)
    p = json.loads(v["params"] or "{}"); p.pop("r", None)
    return go(f"/reports/schedules/new?report={v['report']}&legacy=1&{urlencode(p)}", "Email schedules moved to Scheduled reports: they run as you, in your customer scope, and only to allowed recipients")

@router.post("/reports/schedule/{sid}/send")
def report_schedule_send(sid: int, u=Depends(user)):
    """Retired: nothing is sent from here any more."""
    s = q("SELECT migrated_to FROM report_schedules WHERE id=?", (sid,), one=True)
    return go(f"/reports/schedules/{s['migrated_to']}" if s and (s.get("migrated_to") or 0) > 0 else "/reports/schedules", "Send now moved to Scheduled reports (Run now). Nothing was sent.")

@router.post("/reports/schedule/{sid}/delete")
def report_schedule_del(sid: int, u=Depends(user)):
    s = q("SELECT * FROM report_schedules WHERE id=?", (sid,), one=True)
    if not s: raise HTTPException(404)
    if s["owner"] != u["username"]: require(u, "Admin")
    ex("DELETE FROM report_schedules WHERE id=?", (sid,)); audit(u, f"old report schedule {sid} removed")
    return go("/reports/schedules", "Old schedule record removed")

# ---------- Theme ----------
@router.get("/theme/{mode}")
def theme(mode: str, request: Request, back: str = "/"):
    if mode not in ("light", "dark", "system"): raise HTTPException(400)
    uid = request.session.get("uid"); u = q("SELECT username FROM users WHERE id=?", (uid,), one=True) if uid else None
    if u: setset(f"theme:{u['username']}", mode)
    r = RedirectResponse(back if back.startswith("/") and not back.startswith("//") else "/", 303)
    r.set_cookie("theme", mode, max_age=3600 * 24 * 365, samesite="lax"); return r

# ---------- Add Device (agentless) ----------
from . import agentless as al
@router.get("/monitoring/add", response_class=HTMLResponse)
def add_device(request: Request, vendor: str = "", method: str = "", asset_id: int = 0, msg: str = "", u=Depends(user)):
    host = base_url(request).split("//")[-1].split(":")[0].split("/")[0]
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True) if asset_id else None
    if a and not vendor:
        s = " ".join(str(a.get(k) or "") for k in ("vendor", "model")).lower()
        vendor = next((k for k, w in [("paloalto", "palo"), ("fortinet", "forti"), ("f5", "f5"), ("gigamon", "gigamon"), ("extrahop", "extrahop"), ("juniper", "juniper"), ("pfsense", "pfsense"), ("vyos", "vyos"), ("mikrotik", "mikrotik"), ("mikrotik", "routeros"), ("cisco", "cisco")] if w in s), "")
    creds = q("SELECT d.*, a.name aname FROM device_creds d JOIN assets a ON a.id=d.asset_id ORDER BY a.name")
    return render(request, "add_device.html", u, vendors=al.VENDORS, vendor=vendor, method=method or (al.VENDORS[vendor]["methods"][0] if vendor in al.VENDORS else ""), a=a, msg=msg, creds=creds,
                  snip=ag.snippets(host, {"version": "3"}), server=host, assets=q("SELECT id,name,ip FROM assets ORDER BY name"))

@router.post("/monitoring/paloalto/keygen")
async def pan_keygen_post(request: Request, u=Depends(user)):
    require(u, "Network", "Server", "ISSO")
    f = await request.form()
    try: return JSONResponse({"ok": True, "key": al.pan_keygen(f.get("host"), f.get("user"), f.get("password"))})
    except ValueError as e: return JSONResponse({"ok": False, "error": str(e)})

@router.post("/monitoring/add", response_class=HTMLResponse)
async def add_device_post(request: Request, u=Depends(user)):
    require(u, "Network", "Server", "ISSO")
    f = dict(await request.form()); vendor, method = f.get("vendor"), f.get("method")
    if vendor not in al.VENDORS or method not in al.VENDORS[vendor]["methods"]: raise HTTPException(400, "vendor/method")
    v = al.VENDORS[vendor]; host = f.get("host", "").strip(); port = int(f.get("port") or (161 if method == "snmp" else v["port"] if method == "api" else 22)); verify = bool(f.get("verify_tls"))
    cr = _snmp_cfg(f) if method == "snmp" else {k: f.get(k, "") for k, _, _ in (v["fields"] if method == "api" else [("username", "", ""), ("password", "", "")])}
    try:
        info = await asyncio_run_thread(al.test, vendor, method, host, port, cr, verify); ok = True
    except Exception as e: info, ok = f"{type(e).__name__}: {str(e)[:200]}", False
    if f.get("action") == "save" and ok:
        aid = int(f["asset_id"]) if f.get("asset_id") else None
        if not aid:
            aid = (q("SELECT id FROM assets WHERE ip=?", (host,), one=True) or {}).get("id") or ex(
                "INSERT INTO assets(name,type,vendor,model,os_version,serial,ip,owner_group,agent_token,status) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ((info.get("hostname") or f.get("name") or host).split(".")[0].upper(), v["type"], v["label"].split(" (")[0], info.get("model"), info.get("version"), info.get("serial"), host, "Network", os.urandom(16).hex(), "unknown"))
        else:
            ex("UPDATE assets SET model=COALESCE(?,model), serial=COALESCE(?,serial), os_version=COALESCE(?,os_version) WHERE id=?", (info.get("model"), info.get("serial"), info.get("version"), aid))
        if method == "snmp":
            from . import snmpv3 as _v3
            ex("UPDATE assets SET snmp_community=NULL, snmp_v3=?, snmp_needs_v3=0 WHERE id=?", (_v3.encrypt(cr), aid))
        al.save(aid, vendor, method, host, port, cr, verify)
        ex("UPDATE device_creds SET last_test=?, last_result=?, last_ok=1 WHERE asset_id=? AND method=?", (now(), json.dumps(info)[:500], aid, method))
        audit(u, f"agentless {vendor}/{method} saved for asset {aid} (creds encrypted)")
        if method == "api" and not verify: audit(u, f"SECURITY: TLS certificate verification DISABLED for {vendor} API monitoring of asset {aid} (per-device opt-out)")
        return go(f"/assets/{aid}", f"Agentless {method.upper()} monitoring saved. Credentials encrypted at rest.")
    audit(u, f"agentless test {vendor}/{method} {host}: {'ok' if ok else 'fail'}")
    msg = ("✅ Connected: " + ", ".join(f"{k}={v}" for k, v in info.items() if v)[:300]) if ok else f"❌ Test failed: {info}"
    return RedirectResponse(f"/monitoring/add?vendor={vendor}&method={method}&asset_id={f.get('asset_id') or 0}&msg={__import__('urllib.parse').parse.quote(msg)}", 303)

async def asyncio_run_thread(fn, *a):
    import asyncio
    return await asyncio.to_thread(fn, *a)

@router.post("/monitoring/creds/{did}/delete")
def cred_delete(did: int, u=Depends(user)):
    require(u, "Network", "Server", "ISSO"); ex("DELETE FROM device_creds WHERE id=?", (did,)); audit(u, f"device creds {did} deleted"); return go("/monitoring/add", "Credentials deleted")
