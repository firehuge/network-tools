"""CISA BOD 26-02 (Feb 5, 2026): end-of-support (EOS) edge devices.

An edge device sits on the network boundary and can be reached from the internet (firewalls, routers, switches,
load balancers, VPN and wireless gear, other network appliances, physical or virtual). Uses the EOL data MMIT already
keeps (hardware EOL, OS EOL, vendor lifecycle milestones). Deadlines from the directive (counted from Feb 5, 2026):
  now        update vendor-supported devices that run EOS software (action 1)
  May 5 2026 inventory devices on the CISA EOS Edge Device List (action 2)
  Feb 5 2027 remove devices on the CISA list whose EOS date is on or before Feb 5 2027; inventory edge devices EOS within
             12 months (actions 3-5)
  Aug 5 2027 remove all EOS edge devices (actions 6-7)
  Feb 5 2028 continuous discovery; remove each device on or before its EOS date (actions 8-9)
Tenant-scoped through q() (assets / bod2602_plan have asset_id or org_id)."""
from __future__ import annotations
import csv, io, re, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from . import lifecycle as LC
from . import tenancy as ten

router = APIRouter()
ISSUED = dt.date(2026, 2, 5)
D_INVENTORY = dt.date(2026, 5, 5)
D_CISA_LIST = dt.date(2027, 2, 5)
D_ALL = dt.date(2027, 8, 5)
D_PROCESS = dt.date(2028, 2, 5)
EDGE_TYPES = ("firewall", "router", "switch", "load balancer", "vpn", "wireless", "access point", "network", "gateway", "sd-wan", "waf", "proxy")
VIEW = ("Network", "Server", "ISSO", "Admin", "Auditor", "PM", "Finance")
EDIT = ("Network", "Server", "ISSO")
PLAN_STATUS = {"": "No plan yet", "planned": "Replacement planned", "updating": "Software update planned",
               "replaced": "Replaced", "decommissioned": "Removed from network", "not_edge": "Not an edge device (reviewed)"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS bod2602_list(id INTEGER PRIMARY KEY, vendor TEXT, product TEXT, version TEXT, eos_date TEXT,
  src TEXT, imported_ts TEXT, imported_by TEXT);
CREATE TABLE IF NOT EXISTS bod2602_plan(asset_id INTEGER PRIMARY KEY, status TEXT, plan_date TEXT, note TEXT,
  done_date TEXT, reported_ts TEXT, updated_by TEXT, updated_ts TEXT);
"""

def _cols(c, t): return {r[1] for r in c.execute(f"PRAGMA table_info({t})")}

def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        if "edge_device" not in _cols(c, "assets"):
            c.execute("ALTER TABLE assets ADD COLUMN edge_device INTEGER")  # NULL = decide from type + exposure

def _day(s):
    try: return dt.date.fromisoformat(str(s)[:10]) if s else None
    except Exception: return None

def edge_type(t) -> bool:
    t = (t or "").lower()
    return any(k in t for k in EDGE_TYPES)

def is_edge(a) -> tuple[bool, str]:
    """(counts as edge, why). Manual setting wins; otherwise a network type that is (or may be) reachable from the internet."""
    if a.get("edge_device") == 1: return True, "Set by hand"
    if a.get("edge_device") == 0: return False, "Set by hand: not an edge device"
    if not edge_type(a.get("type")): return False, "Not a network device type"
    pe = a.get("public_exposed")
    if pe == 1: return True, "Network device reachable from the internet"
    if pe == 0: return False, "Network device, internal only"
    return True, "Network device; internet exposure not set (counted to be safe)"

def _norm(s): return re.sub(r"[^A-Z0-9]+", "", (s or "").upper())

def cisa_match(a, lst):
    """Row from the imported CISA EOS Edge Device List that matches this asset (vendor + product [+ version]), else None."""
    v, m, os_v = _norm(a.get("vendor")), _norm(a.get("model")), (a.get("os_version") or "").strip()
    for r in lst:
        rv, rp = _norm(r["vendor"]), _norm(r["product"])
        if not rp or not m: continue
        if rv and v and rv not in v and v not in rv: continue
        if rp != m and not (len(rp) >= 4 and (rp in m or m in rp)): continue
        if r.get("version") and os_v and not os_v.startswith(str(r["version"]).strip()): continue
        return r
    return None

def eos_date(a, dates):
    """Earliest end-of-support style date: vendor end of support / end of life milestones, hardware EOL, OS EOL."""
    c = [dates.get(k) for k in ("eosupport", "eol") if dates.get(k)]
    for k in ("hw_eol_date", "os_eol_date"):
        if k == "hw_eol_date" and LC.detect_virtual(a): continue
        d = _day(a.get(k))
        if d: c.append(d)
    if not c:
        d = _day(a.get("eol_date"))
        if d: c.append(d)
    return min(c) if c else None

def deadline(eos, on_list) -> tuple[dt.date | None, str]:
    if not eos: return None, "Find the end-of-support date"
    if on_list and eos <= D_CISA_LIST: return D_CISA_LIST, "On CISA list: remove by Feb 5, 2027"
    if eos <= D_ALL: return D_ALL, "End of support by Aug 5, 2027: remove by Aug 5, 2027"
    return eos, "Remove on or before its end-of-support date"

def rows(today=None, include_not_edge=False):
    today = today or dt.date.today()
    lst = q("SELECT * FROM bod2602_list")
    plans = {p["asset_id"]: p for p in q("SELECT * FROM bod2602_plan")}
    assets = q("""SELECT id,name,type,vendor,model,os_version,serial,ip,site,org_id,status,public_exposed,edge_device,eol_date,
                  hw_eol_date,os_eol_date,is_virtual FROM assets WHERE COALESCE(demo,0)=0 ORDER BY name""")
    out = []
    for a in assets:
        if str(a.get("status") or "").lower() in ("retired", "disposed", "decommissioned"): continue
        edge, why = is_edge(a)
        if not edge and not include_not_edge: continue
        dates = LC._life_dates_for(a["id"])
        eos = eos_date(a, dates)
        m = cisa_match(a, lst) if lst else None
        if m and _day(m.get("eos_date")) and (not eos or _day(m["eos_date"]) < eos): eos = _day(m["eos_date"])
        dl, rule = deadline(eos, bool(m))
        p = plans.get(a["id"]) or {}
        if not eos: state = "unknown"
        elif eos < today: state = "past"
        elif eos <= today + dt.timedelta(days=365): state = "soon"
        else: state = "ok"
        hw_ok = not _day(a.get("hw_eol_date")) or _day(a.get("hw_eol_date")) >= today or LC.detect_virtual(a)
        os_eos = _day(a.get("os_eol_date"))
        upd_now = bool(hw_ok and os_eos and os_eos < today)
        done = p.get("status") in ("replaced", "decommissioned", "not_edge")
        r = dict(a, edge=edge, edge_why=why, eos=eos.isoformat() if eos else "", state=state, on_list=bool(m),
                 list_row=m, deadline=dl.isoformat() if dl else "", rule=rule, plan=p, done=done, update_now=upd_now,
                 late=bool(dl and dl < today and state == "past" and not done),
                 days_left=(dl - today).days if dl else None)
        out.append(r)
    order = {"past": 0, "soon": 1, "unknown": 2, "ok": 3}
    out.sort(key=lambda r: (r["done"], order[r["state"]], r["deadline"] or "9999", r["name"] or ""))
    return out

def summary(rs, today=None):
    today = today or dt.date.today()
    act = [r for r in rs if r["edge"] and not r["done"]]
    return {"edge": sum(1 for r in rs if r["edge"]), "past": sum(1 for r in act if r["state"] == "past"),
            "soon": sum(1 for r in act if r["state"] == "soon"), "unknown": sum(1 for r in act if r["state"] == "unknown"),
            "cisa_feb27": sum(1 for r in act if r["on_list"] and r["deadline"] == D_CISA_LIST.isoformat()),
            "update_now": sum(1 for r in act if r["update_now"]), "no_plan": sum(1 for r in act if r["state"] in ("past", "soon") and not r["plan"].get("status")),
            "late": sum(1 for r in act if r["late"]), "done": sum(1 for r in rs if r["done"]),
            "exposure_unset": sum(1 for r in act if r.get("public_exposed") is None and r.get("edge_device") is None),
            "days_feb27": (D_CISA_LIST - today).days, "days_aug27": (D_ALL - today).days}

def save_edge(u, aid, val):
    """Asset form hook: '' auto | '1' | '0'."""
    v = {"1": 1, "0": 0}.get(str(val or "").strip())
    a = q("SELECT id, edge_device FROM assets WHERE id=?", (aid,), one=True)
    if not a or a["edge_device"] == v: return
    ex("UPDATE assets SET edge_device=? WHERE id=?", (v, aid))
    audit(u, f"BOD 26-02: asset {aid} edge device set to {'Yes' if v == 1 else 'No' if v == 0 else 'Auto'}")

def _can_edit(u):
    try: require(u, *EDIT); return True
    except HTTPException: return False

# ---------------- routes ----------------
@router.get("/assets/lifecycle/edge", response_class=HTMLResponse)
def page(request: Request, show: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    rs = rows(include_not_edge=(show == "all"))
    s = summary(rs)
    view = rs
    if show in ("past", "soon", "unknown"): view = [r for r in rs if r["state"] == show and not r["done"]]
    ce = _can_edit(u)
    for r in view: r["can_edit"] = ce and (u.get("is_platform_admin") or ten.can_write_tenant(u, r.get("org_id")))
    nlist = q("SELECT COUNT(*) n, MAX(imported_ts) ts FROM bod2602_list", one=True)
    return render(request, "edge_eos.html", u, rows=view, s=s, show=show, msg=msg, can_edit=ce, PLAN_STATUS=PLAN_STATUS,
                  nlist=nlist, d={"inv": D_INVENTORY, "feb27": D_CISA_LIST, "aug27": D_ALL, "feb28": D_PROCESS})

@router.post("/assets/lifecycle/edge/{aid:int}/plan")
def save_plan(aid: int, status: str = Form(""), plan_date: str = Form(""), note: str = Form(""), done_date: str = Form(""), u=Depends(user)):
    require(u, *EDIT)
    a = q("SELECT id, name, org_id FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    if not u.get("is_platform_admin") and not ten.can_write_tenant(u, a["org_id"]): raise HTTPException(403, "Read-only tenant role")
    if status not in PLAN_STATUS: raise HTTPException(400, "Unknown status")
    for x in (plan_date, done_date):
        if x and not _day(x): raise HTTPException(400, "Dates must be YYYY-MM-DD")
    if status in ("replaced", "decommissioned") and not done_date: done_date = dt.date.today().isoformat()
    ex("""INSERT INTO bod2602_plan(asset_id,status,plan_date,note,done_date,updated_by,updated_ts) VALUES(?,?,?,?,?,?,?)
          ON CONFLICT(asset_id) DO UPDATE SET status=excluded.status, plan_date=excluded.plan_date, note=excluded.note,
          done_date=excluded.done_date, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts""",
       (aid, status, plan_date or None, note[:500], done_date or None, u["username"], now()))
    audit(u, f"BOD 26-02: asset {aid} {a['name']} plan {status or 'none'} {plan_date or ''} done {done_date or ''}")
    return go("/assets/lifecycle/edge", f"Saved plan for {a['name']}")

@router.post("/assets/lifecycle/edge/cisa-list")
async def import_list(file: UploadFile = File(...), replace: str = Form(""), u=Depends(user)):
    """Import CISA's EOS Edge Device List (CSV: vendor, product/model, version, end-of-support date). Public data, all customers."""
    require(u, "ISSO")
    from .. import security as sec
    raw = (await sec.read_upload_limited(file, max_bytes=5_000_000, allow_ext={".csv", ".txt"})).decode("utf-8-sig", "replace")
    rd = csv.DictReader(io.StringIO(raw))
    def pick(r, *names):
        for k, v in r.items():
            kk = re.sub(r"[^a-z]", "", (k or "").lower())
            if any(n in kk for n in names): return (v or "").strip()
        return ""
    items = []
    for r in rd:
        vendor, prod = pick(r, "vendor", "manufacturer"), pick(r, "product", "model", "device")
        ver, eos = pick(r, "version"), pick(r, "endofsupport", "eos", "date")
        if not prod: continue
        d = None
        for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%m/%d/%y", "%B %d, %Y", "%b %d, %Y"):
            try: d = dt.datetime.strptime(eos, fmt).date(); break
            except Exception: pass
        items.append((vendor[:100], prod[:200], ver[:50], d.isoformat() if d else None))
    if not items: return go("/assets/lifecycle/edge", "No rows found. The CSV needs vendor, product and end-of-support date columns.")
    if replace == "1": ex("DELETE FROM bod2602_list")
    ts = now()
    for it in items:
        ex("INSERT INTO bod2602_list(vendor,product,version,eos_date,src,imported_ts,imported_by) VALUES(?,?,?,?,?,?,?)",
           (*it, (file.filename or "upload")[:100], ts, u["username"]))
    audit(u, f"BOD 26-02: imported CISA EOS edge device list ({len(items)} rows)")
    return go("/assets/lifecycle/edge", f"Imported {len(items)} rows from the CISA list")

@router.get("/assets/lifecycle/edge.csv")
def export(kind: str = "inventory", u=Depends(user)):
    """inventory = edge devices EOS or EOS within 12 months (actions 2/5); removed = decommission report (actions 4/7/9)."""
    require(u, *VIEW)
    rs = rows()
    if kind == "removed": rs = [r for r in rs if r["plan"].get("status") in ("replaced", "decommissioned")]
    else: rs = [r for r in rs if r["state"] in ("past", "soon", "unknown") and not r["done"]]
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["Device", "Type", "Vendor", "Product / model", "Software version", "Serial", "IP", "Site", "Customer org id",
                "Reachable from internet", "Why edge", "On CISA EOS list", "End-of-support date", "Status", "BOD 26-02 deadline",
                "Rule", "Plan", "Planned date", "Done date", "Note"])
    for r in rs:
        w.writerow([r["name"], r.get("type"), r.get("vendor"), r.get("model"), r.get("os_version"), r.get("serial"), r.get("ip"),
                    r.get("site"), r.get("org_id"), {1: "Yes", 0: "No"}.get(r.get("public_exposed"), "Not set"), r["edge_why"],
                    "Yes" if r["on_list"] else "No", r["eos"], {"past": "Past end of support", "soon": "Within 12 months",
                    "unknown": "Date unknown", "ok": "Supported"}[r["state"]], r["deadline"], r["rule"],
                    PLAN_STATUS.get(r["plan"].get("status") or "", ""), r["plan"].get("plan_date") or "", r["plan"].get("done_date") or "",
                    r["plan"].get("note") or ""])
    audit(u, f"BOD 26-02 {kind} CSV export n={len(rs)}")
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f"attachment; filename=mmit_bod2602_{kind}.csv"})

def tick():
    pass
