"""Asset property and funding fields for property accountability audits.

One row per device: property tag, acquisition date/cost, funding source and fund code, PO and contract, custodian
(hand-receipt holder), location, capitalized flag and useful life, disposition, and the last physical inventory
(who/when). Register page with gaps (no tag, no custodian, not inventoried in INVENTORY_DAYS), totals by funding
source, CSV. Tenant-scoped through q() (asset_property has asset_id)."""
from __future__ import annotations
import csv, io, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
INVENTORY_DAYS = 365
VIEW = ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")
EDIT = ("Finance", "Network", "Server")
FUNDING = ("", "Operations & Maintenance", "Procurement / Capital", "Research & Development", "Grant", "Customer funded", "Lease", "Donated / Transferred", "Other")
DISPOSITION = ("", "In use", "In storage", "Loaned", "Missing", "Excess", "Transferred", "Sold", "Destroyed / Recycled")
FIELDS = ("property_tag", "acq_date", "acq_cost", "funding_source", "fund_code", "po_number", "contract_ref", "custodian", "location",
          "capitalized", "useful_life_years", "disposition", "disposition_date", "notes")
SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_property(asset_id INTEGER PRIMARY KEY, property_tag TEXT, acq_date TEXT, acq_cost REAL,
  funding_source TEXT, fund_code TEXT, po_number TEXT, contract_ref TEXT, custodian TEXT, location TEXT, capitalized INTEGER DEFAULT 0,
  useful_life_years INTEGER, disposition TEXT, disposition_date TEXT, notes TEXT, last_inventory TEXT, inventoried_by TEXT,
  updated_by TEXT, updated_ts TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS asset_property_tag ON asset_property(property_tag) WHERE property_tag IS NOT NULL AND property_tag!='';
"""
def migrate():
    with conn() as c: c.executescript(SCHEMA)
def tick(): pass

def _day(s):
    try: return dt.date.fromisoformat(str(s)[:10]) if s else None
    except Exception: return None

def rows():
    out = []
    today = dt.date.today()
    for r in q("""SELECT a.id, a.name, a.type, a.vendor, a.model, a.serial, a.site, a.cost, a.status, a.org_id, p.*
                  FROM assets a LEFT JOIN asset_property p ON p.asset_id=a.id WHERE COALESCE(a.demo,0)=0 ORDER BY a.name"""):
        r = dict(r); r["id"] = r.get("id") or r.get("asset_id")
        li = _day(r.get("last_inventory")); gone = (r.get("disposition") or "") in ("Transferred", "Sold", "Destroyed / Recycled")
        r["gone"] = gone
        r["gaps"] = [] if gone else [g for g, bad in (("no property tag", not r.get("property_tag")), ("no custodian", not r.get("custodian")),
                                                       ("no funding source", not r.get("funding_source")),
                                                       (f"not inventoried in {INVENTORY_DAYS} days", not li or (today - li).days > INVENTORY_DAYS),
                                                       ("marked missing", r.get("disposition") == "Missing")) if bad]
        cost = r.get("acq_cost") if r.get("acq_cost") is not None else r.get("cost")
        r["value"] = float(cost or 0)
        life = r.get("useful_life_years"); ad = _day(r.get("acq_date"))
        r["book"] = round(max(0.0, r["value"] * (1 - ((today - ad).days / 365.25) / life)), 2) if life and ad and r["value"] else None
        out.append(r)
    return out

def summary(rs):
    live = [r for r in rs if not r["gone"]]
    fund = {}
    for r in live: k = r.get("funding_source") or "(not set)"; fund[k] = fund.get(k, 0) + r["value"]
    return {"devices": len(live), "tagged": sum(1 for r in live if r.get("property_tag")), "gaps": sum(1 for r in live if r["gaps"]),
            "missing": sum(1 for r in live if r.get("disposition") == "Missing"),
            "stale": sum(1 for r in live if any(g.startswith("not inventoried") for g in r["gaps"])),
            "capitalized": sum(1 for r in live if r.get("capitalized")), "value": sum(r["value"] for r in live), "by_fund": sorted(fund.items())}

def _can_edit(u, org_id):
    if u.get("is_platform_admin"): return True
    return bool(set(EDIT) & set(u.get("group_list") or [])) and ten.can_write_tenant(u, org_id)

@router.get("/assets/lifecycle/property", response_class=HTMLResponse)
def page(request: Request, show: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW); rs = rows(); s = summary(rs)
    if show == "gaps": rs = [r for r in rs if r["gaps"]]
    elif show == "missing": rs = [r for r in rs if r.get("disposition") == "Missing"]
    for r in rs: r["can_edit"] = _can_edit(u, r["org_id"])
    return render(request, "asset_property.html", u, rows=rs, s=s, show=show, msg=msg, INVENTORY_DAYS=INVENTORY_DAYS)

def _asset(aid):
    a = q("SELECT id, name, type, serial, cost, org_id FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    return a

@router.get("/assets/lifecycle/property/{aid}", response_class=HTMLResponse)
def form(aid: int, request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW); a = _asset(aid); p = q("SELECT * FROM asset_property WHERE asset_id=?", (aid,), one=True) or {}
    return render(request, "asset_property_edit.html", u, a=a, p=p, FUNDING=FUNDING, DISPOSITION=DISPOSITION, can_edit=_can_edit(u, a["org_id"]), msg=msg)

@router.post("/assets/lifecycle/property/{aid}")
def save(aid: int, u=Depends(user), property_tag: str = Form(""), acq_date: str = Form(""), acq_cost: str = Form(""), funding_source: str = Form(""),
         fund_code: str = Form(""), po_number: str = Form(""), contract_ref: str = Form(""), custodian: str = Form(""), location: str = Form(""),
         capitalized: str = Form(""), useful_life_years: str = Form(""), disposition: str = Form(""), disposition_date: str = Form(""), notes: str = Form("")):
    require(u, *EDIT); a = _asset(aid)
    if not _can_edit(u, a["org_id"]): raise HTTPException(403, "Read-only for this customer")
    if funding_source not in FUNDING or disposition not in DISPOSITION: raise HTTPException(400, "Unknown choice")
    for d in (acq_date, disposition_date):
        if d and not _day(d): raise HTTPException(400, "Dates must be YYYY-MM-DD")
    try:
        cost = float(acq_cost.replace("$", "").replace(",", "")) if acq_cost.strip() else None
        life = int(useful_life_years) if useful_life_years.strip() else None
    except ValueError: raise HTTPException(400, "Cost and useful life must be numbers")
    tag = property_tag.strip()[:64]
    if tag:
        other = q("SELECT asset_id FROM asset_property WHERE property_tag=? AND asset_id!=?", (tag, aid), one=True) or ten.q_raw("SELECT asset_id FROM asset_property WHERE property_tag=? AND asset_id!=?", (tag, aid))
        if other: return go(f"/assets/lifecycle/property/{aid}", "That property tag is already used by another device")
    vals = (tag or None, acq_date or None, cost, funding_source or None, fund_code.strip()[:64] or None, po_number.strip()[:64] or None,
            contract_ref.strip()[:64] or None, custodian.strip()[:120] or None, location.strip()[:120] or None, 1 if capitalized in ("1", "on", "yes") else 0,
            life, disposition or None, disposition_date or None, notes.strip()[:1000] or None)
    old = q("SELECT * FROM asset_property WHERE asset_id=?", (aid,), one=True) or {}
    ex("""INSERT INTO asset_property(asset_id, property_tag, acq_date, acq_cost, funding_source, fund_code, po_number, contract_ref, custodian, location, capitalized, useful_life_years, disposition, disposition_date, notes, updated_by, updated_ts)
          VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(asset_id) DO UPDATE SET property_tag=excluded.property_tag, acq_date=excluded.acq_date, acq_cost=excluded.acq_cost, funding_source=excluded.funding_source, fund_code=excluded.fund_code, po_number=excluded.po_number, contract_ref=excluded.contract_ref, custodian=excluded.custodian, location=excluded.location, capitalized=excluded.capitalized, useful_life_years=excluded.useful_life_years, disposition=excluded.disposition, disposition_date=excluded.disposition_date, notes=excluded.notes, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts""",
       (aid, *vals, u["username"], now()))
    changed = [f for f, v in zip(FIELDS, vals) if (old.get(f) if old else None) != v]
    audit(u, f"property record {a['name']} (#{aid}) changed: {', '.join(changed) or 'nothing'}")
    return go(f"/assets/lifecycle/property/{aid}", "Saved")

@router.post("/assets/lifecycle/property/{aid}/inventory")
def inventory(aid: int, u=Depends(user), location: str = Form(""), found: str = Form("1")):
    require(u, *EDIT); a = _asset(aid)
    if not _can_edit(u, a["org_id"]): raise HTTPException(403, "Read-only for this customer")
    seen = found not in ("0", "no")
    ex("INSERT INTO asset_property(asset_id, last_inventory, inventoried_by, location, disposition, updated_by, updated_ts) VALUES(?,?,?,?,?,?,?) "
       "ON CONFLICT(asset_id) DO UPDATE SET last_inventory=COALESCE(excluded.last_inventory, asset_property.last_inventory), inventoried_by=COALESCE(excluded.inventoried_by, asset_property.inventoried_by), "
       "location=COALESCE(excluded.location, asset_property.location), disposition=excluded.disposition, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts",
       (aid, dt.date.today().isoformat() if seen else None, u["username"] if seen else None, location.strip()[:120] or None, "In use" if seen else "Missing", u["username"], now()))
    audit(u, f"property inventory {a['name']} (#{aid}): {'seen' + (' at ' + location.strip() if location.strip() else '') if seen else 'NOT FOUND (marked missing)'}")
    return go("/assets/lifecycle/property", f"{a['name']}: {'inventory recorded' if seen else 'marked missing'}")

@router.get("/assets/lifecycle/property.csv")
def csv_out(u=Depends(user)):
    require(u, *VIEW); orgs = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    b = io.StringIO(); w = csv.writer(b)
    w.writerow(["customer", "device", "type", "serial", "property_tag", "acquired", "acquisition_cost", "funding_source", "fund_code", "po_number", "contract",
                "custodian", "location", "capitalized", "useful_life_years", "book_value", "disposition", "disposition_date", "last_inventory", "inventoried_by", "gaps"])
    for r in rows():
        w.writerow([orgs.get(r["org_id"], ""), r["name"], r["type"], r.get("serial") or "", r.get("property_tag") or "", r.get("acq_date") or "", f"{r['value']:.2f}",
                    r.get("funding_source") or "", r.get("fund_code") or "", r.get("po_number") or "", r.get("contract_ref") or "", r.get("custodian") or "",
                    r.get("location") or "", "yes" if r.get("capitalized") else "no", r.get("useful_life_years") or "", "" if r["book"] is None else f"{r['book']:.2f}",
                    r.get("disposition") or "", r.get("disposition_date") or "", r.get("last_inventory") or "", r.get("inventoried_by") or "", "; ".join(r["gaps"])])
    audit(u, "property register CSV")
    return StreamingResponse(iter([b.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=property-register.csv"})


# ── Pillar 117: Asset Property Custody & Hardware Accountability Hygiene ──────

def audit_asset_property_custody(*, top_n: int = 25) -> dict:
    """Audit asset_property for missing property tags, unassigned custodians, and overdue physical inventory (>365d)."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    cutoff = (now - timedelta(days=365)).date().isoformat()
    try:
        rows = [dict(r) for r in q("SELECT asset_id, property_tag, custodian, location, disposition, last_inventory FROM asset_property LIMIT 500")]
    except Exception:
        rows = []
    active = [r for r in rows if (r.get("disposition") or "").lower() not in ("disposed", "retired", "surplused")]
    no_tag = [r for r in active if not (r.get("property_tag") or "").strip()]
    no_custodian = [r for r in active if not (r.get("custodian") or "").strip()]
    stale_inv = [r for r in active if not (r.get("last_inventory") or "").strip() or (r.get("last_inventory") or "")[:10] < cutoff]
    findings = []
    for r in no_tag[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "asset_missing_property_tag",
            "asset_id": r.get("asset_id"),
            "detail": f"Active property record for asset #{r.get('asset_id')} has no property_tag assigned.",
        })
    for r in no_custodian[:top_n]:
        findings.append({
            "severity": "high",
            "category": "asset_missing_custodian",
            "asset_id": r.get("asset_id"),
            "detail": f"Active property record for asset #{r.get('asset_id')} has no assigned custodian.",
        })
    for r in stale_inv[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "asset_overdue_physical_inventory",
            "asset_id": r.get("asset_id"),
            "detail": f"Asset #{r.get('asset_id')} physical inventory date ('{r.get('last_inventory') or 'never'}') exceeds 365 days.",
        })
    score = 100
    score -= min(40, len(no_custodian) * 15)
    score -= min(30, len(no_tag) * 10)
    score -= min(30, len(stale_inv) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.asset_property_custody.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "active_property_records": len(active),
            "missing_property_tag": len(no_tag),
            "missing_custodian": len(no_custodian),
            "overdue_inventory": len(stale_inv),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/asset-property-custody-audit")
def api_asset_property_custody_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_asset_property_custody(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Asset Property Custody & Hardware Accountability Hygiene ({data['grade']} / {data['score']})",
            f"- Active Records: {sm['active_property_records']} | Missing Tag: {sm['missing_property_tag']} | Missing Custodian: {sm['missing_custodian']} | Overdue Inventory: {sm['overdue_inventory']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
