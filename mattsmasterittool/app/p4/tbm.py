"""TBM Taxonomy 5.0.1 tags and showback per customer and service (solution).

Cost pool = what was bought; tower = what it is used for; solution = the service a person would recognize.
Sources for one federal FY (Oct 1 - Sep 30): contracts renewing in the FY (same rule as /finance), circuits without a
contract (monthly x 12), device purchase cost spread straight-line over HW_YEARS, and cloud costs in the FY.
Default tags come from contract kind/category, device type and cloud service name; a saved tag always wins.
Showback only (no billing). Tenant-scoped through q()."""
from __future__ import annotations
import csv, io, re, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from .. import cloud
from . import tenancy as ten

router = APIRouter()
POOLS = ("Staffing", "Software & SaaS", "Cloud Services", "Outside Services", "Hardware", "Telecom",
         "Data Center Facilities", "Cross Charges", "Misc Costs")
TOWERS = ("Data Center", "Compute", "Storage", "Network", "Application", "Data", "Delivery", "Tech Management",
          "Security", "Risk & Compliance", "End User", "Smart Devices")
UNASSIGNED = "Not yet assigned"
HW_YEARS = 5
VIEW = ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")
EDIT = ("Finance", "Network", "Server")

def _cols(c, t): return {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
def migrate():
    with conn() as c:
        for t, cols in (("contracts", ("tbm_pool", "tbm_tower", "tbm_solution")), ("assets", ("tbm_tower", "tbm_solution")),
                        ("cloud_accounts", ("tbm_solution",)), ("circuits", ("tbm_solution",))):
            have = _cols(c, t)
            for col in cols:
                if col not in have: c.execute(f"ALTER TABLE {t} ADD COLUMN {col} TEXT")
def tick(): pass

def _has(s, *words): s = (s or "").lower(); return any(w in s for w in words)

def contract_pool(kind, category):
    if _has(kind, "license", "subscription", "saas", "software"): return "Software & SaaS"
    if _has(kind, "circuit", "telecom", "voice", "mobile", "internet"): return "Telecom"
    if _has(kind, "cloud", "iaas", "paas"): return "Cloud Services"
    if _has(kind, "consult", "managed", "service", "professional"): return "Outside Services"
    if _has(kind, "support", "maintenance", "hardware", "lease", "warranty"): return "Hardware"
    if _has(kind, "colo", "facilit", "power"): return "Data Center Facilities"
    if _has(kind, "staff", "labor", "contractor"): return "Staffing"
    return "Misc Costs"

def tower_for(text):
    t = (text or "").lower()
    for words, tower in ((("firewall", "router", "switch", "load balancer", "network", "wireless", "access point", "vpn", "sd-wan", "circuit", "wan", "lan"), "Network"),
                         (("security", "siem", "edr", "antivirus", "waf", "ids", "ips", "pam", "backup", "disaster"), "Security"),
                         (("compliance", "audit", "grc", "identity", "iam"), "Risk & Compliance"),
                         (("server", "hypervisor", "vm", "compute", "ec2", "virtual machine", "kubernetes", "container", "lambda", "function"), "Compute"),
                         (("storage", "nas", "san", "s3", "blob", "disk", "archive"), "Storage"),
                         (("database", "sql", "rds", "data", "analytics", "warehouse"), "Data"),
                         (("laptop", "desktop", "workstation", "phone", "mobile", "printer", "end user", "help desk", "m365", "office"), "End User"),
                         (("camera", "sensor", "iot", "plc", "scada", "ics"), "Smart Devices"),
                         (("application", "app", "software", "erp", "crm"), "Application"),
                         (("monitor", "itsm", "service desk", "ticket", "noc"), "Delivery"),
                         (("colo", "data center", "rack", "power", "cooling"), "Data Center")):
        if any(re.search(r"\b" + re.escape(w) + r"\b", t) for w in words): return tower
    return UNASSIGNED

def _ok(v, allowed): return v if v in allowed else None

def lines(fy: int):
    """One row per cost item: org_id, source, ref_id, name, pool, tower, solution, amount, auto (bool)."""
    out = []
    for c in q("SELECT id, name, kind, category, cost, renewal_date, org_id, tbm_pool, tbm_tower, tbm_solution FROM contracts WHERE COALESCE(demo,0)=0"):
        try: cfy = cloud.fiscal_year(c["renewal_date"]) if c["renewal_date"] else None
        except Exception: cfy = None
        if cfy != fy: continue
        pool = _ok(c["tbm_pool"], POOLS) or contract_pool(c["kind"], c["category"])
        tower = _ok(c["tbm_tower"], TOWERS) or tower_for(f"{c['category']} {c['name']}")
        out.append(dict(org_id=c["org_id"], source="contract", ref_id=c["id"], name=c["name"], pool=pool, tower=tower, solution=c["tbm_solution"] or "",
                        amount=float(c["cost"] or 0), auto=not (c["tbm_pool"] or c["tbm_tower"])))
    for ci in q("SELECT ci.id, ci.carrier, ci.circuit_id, ci.monthly_cost, ci.tbm_solution, a.org_id FROM circuits ci JOIN assets a ON a.id=ci.asset_id WHERE ci.contract_id IS NULL AND COALESCE(ci.demo,0)=0"):
        out.append(dict(org_id=ci["org_id"], source="circuit", ref_id=ci["id"], name=f"{ci['carrier'] or ''} {ci['circuit_id'] or ''}".strip(), pool="Telecom", tower="Network",
                        solution=ci["tbm_solution"] or "", amount=float(ci["monthly_cost"] or 0) * 12, auto=True))
    start, end = dt.date(fy - 1, 10, 1), dt.date(fy, 9, 30)
    for a in q("SELECT id, name, type, cost, status, eol_date, org_id, is_virtual, tbm_tower, tbm_solution FROM assets WHERE COALESCE(demo,0)=0 AND COALESCE(cost,0)>0"):
        if (a["status"] or "").lower() in ("retired", "decommissioned", "disposed"): continue
        cloudy = bool(a["is_virtual"]) or _has(a["type"], "cloud")
        tower = _ok(a["tbm_tower"], TOWERS) or tower_for(a["type"])
        out.append(dict(org_id=a["org_id"], source="device", ref_id=a["id"], name=a["name"], pool="Cloud Services" if cloudy else "Hardware", tower=tower,
                        solution=a["tbm_solution"] or "", amount=round(float(a["cost"]) / HW_YEARS, 2), auto=not a["tbm_tower"]))
    for r in q("""SELECT c.account_id, c.service, SUM(c.cost) s, ca.org_id, ca.name acct, ca.tbm_solution FROM cloud_costs c JOIN cloud_accounts ca ON ca.id=c.account_id
                  WHERE c.day>=? AND c.day<=? AND COALESCE(c.demo,0)=0 GROUP BY c.account_id, c.service""", (start.isoformat(), end.isoformat())):
        out.append(dict(org_id=r["org_id"], source="cloud", ref_id=r["account_id"], name=f"{r['acct']}: {r['service']}", pool="Cloud Services",
                        tower=tower_for(r["service"]), solution=r["tbm_solution"] or "", amount=float(r["s"] or 0), auto=True))
    return out

def summarize(rows):
    orgs = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    by = {}
    for r in rows:
        k = r["org_id"]; d = by.setdefault(k, {"org": orgs.get(k, "(platform)"), "total": 0.0, "pools": {}, "towers": {}, "solutions": {}, "unassigned": 0.0})
        d["total"] += r["amount"]; d["pools"][r["pool"]] = d["pools"].get(r["pool"], 0) + r["amount"]
        d["towers"][r["tower"]] = d["towers"].get(r["tower"], 0) + r["amount"]
        s = r["solution"] or UNASSIGNED; d["solutions"][s] = d["solutions"].get(s, 0) + r["amount"]
        if r["tower"] == UNASSIGNED: d["unassigned"] += r["amount"]
    return sorted(by.values(), key=lambda d: d["org"])

def _fy(fy):
    try: return int(fy) if str(fy).strip() else cloud.fiscal_year(dt.date.today())
    except ValueError: raise HTTPException(400, "Bad fiscal year")

@router.get("/finance/tbm", response_class=HTMLResponse)
def page(request: Request, fy: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW); y = _fy(fy); rows = lines(y)
    worgs = {o["id"] for o in ten.writable_orgs(u)}
    can = bool(set(EDIT) & set(u.get("group_list") or [])) or u.get("is_platform_admin")
    for r in rows: r["can_edit"] = can and r["source"] in ("contract", "device") and (u.get("is_platform_admin") or r["org_id"] in worgs)
    return render(request, "tbm.html", u, fy=y, rows=sorted(rows, key=lambda r: (-r["amount"])), sums=summarize(rows), POOLS=POOLS, TOWERS=TOWERS,
                  HW_YEARS=HW_YEARS, UNASSIGNED=UNASSIGNED, msg=msg)

@router.get("/finance/tbm.csv")
def csv_out(fy: str = "", u=Depends(user)):
    require(u, *VIEW); y = _fy(fy); orgs = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    b = io.StringIO(); w = csv.writer(b)
    w.writerow(["fiscal_year", "customer", "source", "item", "tbm_cost_pool", "tbm_tower", "solution", "annual_amount", "tag"])
    for r in lines(y):
        w.writerow([y, orgs.get(r["org_id"], "(platform)"), r["source"], r["name"], r["pool"], r["tower"], r["solution"], f"{r['amount']:.2f}", "default" if r["auto"] else "set"])
    audit(u, f"TBM showback CSV FY{y}")
    return StreamingResponse(iter([b.getvalue()]), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=tbm-showback-FY{y}.csv"})

@router.post("/finance/tbm/tag")
def tag(u=Depends(user), source: str = Form(...), ref_id: int = Form(...), pool: str = Form(""), tower: str = Form(""), solution: str = Form(""), fy: str = Form("")):
    require(u, *EDIT)
    if pool and pool not in POOLS: raise HTTPException(400, "Unknown cost pool")
    if tower and tower not in TOWERS: raise HTTPException(400, "Unknown tower")
    sol = solution.strip()[:120]
    if source == "contract":
        row = q("SELECT id, org_id FROM contracts WHERE id=?", (ref_id,), one=True)
    elif source == "device":
        row = q("SELECT id, org_id FROM assets WHERE id=?", (ref_id,), one=True)
    else: raise HTTPException(400, "Only contracts and devices can be tagged here")
    if not row: raise HTTPException(404)
    if not u.get("is_platform_admin") and not ten.can_write_tenant(u, row["org_id"]): raise HTTPException(403, "Read-only for this customer")
    if source == "contract":
        ex("UPDATE contracts SET tbm_pool=?, tbm_tower=?, tbm_solution=? WHERE id=?", (pool or None, tower or None, sol or None, ref_id))
    else:
        ex("UPDATE assets SET tbm_tower=?, tbm_solution=? WHERE id=?", (tower or None, sol or None, ref_id))
    audit(u, f"TBM tag {source} #{ref_id}: pool={pool or 'default'} tower={tower or 'default'} solution={sol or '-'}")
    return go(f"/finance/tbm?fy={_fy(fy)}", "Tag saved")
