"""CIS checklist extras (plan steps 5-7).

5. POA&M from a check: one click on a failed (Open) or manual (needs a person) check creates a POA&M item for the device's customer,
   linked to the device and control. A second click opens the same item instead of making a duplicate.
6. Evidence hashes: every checklist artifact (file or pasted text) gets a SHA-256 and size when it is saved. Downloads and the
   evidence page re-check the hash and show "changed" or "missing" when the file on disk no longer matches.
7. Manual-check view: the CIS items a device cannot decide (Palo Alto and FortiGate registry semi/human items, and CIS Manual items),
   with what evidence to attach, the read-only evidence plan, attestation state and evidence count, on one page per device and a
   summary across devices."""
from __future__ import annotations
import hashlib, os, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
EDIT = ("ISSO", "Admin", "Network", "Server")
VIEW = ("ISSO", "Admin", "Network", "Server", "Auditor", "PM")
VENDORS = ("paloalto", "fortinet")

def _cols(c, t): return {r[1] for r in c.execute(f"PRAGMA table_info({t})")}

def migrate():
    with conn() as c:
        if "sha256" not in _cols(c, "stv_artifacts"):
            c.execute("ALTER TABLE stv_artifacts ADD COLUMN sha256 TEXT")
            c.execute("ALTER TABLE stv_artifacts ADD COLUMN size INTEGER")
            c.execute("ALTER TABLE stv_artifacts ADD COLUMN hashed_ts TEXT")
        if "control_pk" not in _cols(c, "poam_items"):
            c.execute("ALTER TABLE poam_items ADD COLUMN control_pk INTEGER")
    backfill(limit=100000)

def digest(row) -> tuple[str | None, int | None]:
    """(sha256, size) of an artifact as it is now; (None, None) when its file is missing."""
    if row.get("path"):
        try:
            h = hashlib.sha256(); n = 0
            with open(row["path"], "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""): h.update(b); n += len(b)
            return h.hexdigest(), n
        except OSError: return None, None
    data = (row.get("text") or "").encode()
    return hashlib.sha256(data).hexdigest(), len(data)

def backfill(limit=2000):
    """Hash artifacts saved without one (older rows, collectors). Uses the raw connection: runs at startup and in tick."""
    n = 0
    with conn() as c:
        rows = [dict(zip([d[0] for d in cur.description], r)) for cur in [c.execute(
            "SELECT id, path, text FROM stv_artifacts WHERE sha256 IS NULL ORDER BY id LIMIT ?", (limit,))] for r in cur.fetchall()]
        for r in rows:
            sha, size = digest(r)
            c.execute("UPDATE stv_artifacts SET sha256=?, size=?, hashed_ts=? WHERE id=?", (sha or "missing", size, now(), r["id"])); n += 1
    return n

def check(row) -> str:
    """ok | changed | missing | unhashed"""
    if not row.get("sha256"): return "unhashed"
    sha, _ = digest(row)
    if sha is None: return "missing"
    if row["sha256"] == "missing": return "changed"
    return "ok" if sha == row["sha256"] else "changed"

def verify_asset(aid):
    rows = [dict(r) for r in q("""SELECT a.id, a.control_pk, a.kind, a.fname, a.path, a.text, a.who, a.ts, a.sha256, a.size, c.ctrl_id
                                    FROM stv_artifacts a LEFT JOIN fw_controls c ON c.id=a.control_pk
                                    WHERE a.asset_id=? AND a.kind NOT LIKE 'config:raw' ORDER BY a.id DESC LIMIT 2000""", (aid,))]
    for r in rows:
        r["state"] = check(r); r.pop("text", None); r.pop("path", None)
    return rows

_last = [0.0]
def tick():
    import time
    if time.time() - _last[0] < 30: return
    _last[0] = time.time(); backfill()

# ---------------- POA&M from a check
def _asset(u, aid, write=False):
    from .stigview import _asset as g
    return g(u, aid, write)

def _row(aid, pk):
    from .stigview import rows
    from . import cisattest
    fws, allr = rows(aid)
    fwby = {x["id"]: dict(x) for x in fws}
    r = next((x for x in allr if x["id"] == pk), None)
    if not r: return None
    ck = cisattest.row_check(fwby.get(r["fw_id"], {}), r) if r["kind"] == "cis" else None
    r["att_need"] = cisattest.needs_attestation(r, ck) if r["kind"] == "cis" else bool(r.get("manual"))
    r["chk"] = ck
    return r

def poam_eligible(r) -> bool:
    return r["status"] == "Open" or (r["status"] == "Not_Reviewed" and (r.get("att_need") or r.get("manual")))

def existing_item(aid, pk):
    return q("SELECT id, plan_id, item_key FROM poam_items WHERE asset_id=? AND control_pk=? AND status NOT IN ('Completed','Risk Accepted') ORDER BY id DESC LIMIT 1", (aid, pk), one=True)

def create_poam(u, asset, r, plan_id=None, scheduled=""):
    from . import poam as P
    old = existing_item(asset["id"], r["id"])
    if old: return old, False
    oid = asset.get("org_id")
    if oid is None: raise HTTPException(400, "Put this device under a customer first; a POA&M belongs to one customer")
    plans = q("SELECT id, system_name FROM poam_plans WHERE org_id=? ORDER BY id", (oid,))
    plan = next((p for p in plans if p["id"] == plan_id), None) if plan_id else (plans[0] if plans else None)
    if plan_id and not plan: raise HTTPException(404, "POA&M not found for this customer")
    if not plan:
        org = q("SELECT name FROM orgs WHERE id=?", (oid,), one=True) or {"name": f"Customer {oid}"}
        pid = ex("INSERT INTO poam_plans(org_id,system_name,org_display,date_this,date_original,created,updated,created_by) VALUES(?,?,?,?,?,?,?,?)",
                 (oid, f"{org['name']} devices", org["name"], dt.date.today().isoformat(), dt.date.today().isoformat(), now(), now(), u["username"]))
        audit(u, f"poam plan {pid} created for checklist items (org {oid})")
        plan = {"id": pid}
    if scheduled and not _day(scheduled): raise HTTPException(400, "Scheduled date must be YYYY-MM-DD")
    manual = r["status"] != "Open"
    weak = f"{asset['name']}: {r['fw']} {r['ctrl_id']} {r['title']}" + (" (manual check not done yet)" if manual else " (failed)")
    risk = "High" if (r.get("lvl") == "L1" and not manual) or str(r.get("severity") or "").lower() in ("high", "cat i") else ("Low" if manual else "Med")
    nist = (r.get("nist") or "").split(",")[0].strip() if r.get("nist") else ""
    ctl = f"{r['ctrl_id']}" + (f" / {nist}" if nist else "")
    ms = "Collect evidence and attest" if manual else "Fix the setting and re-run the check"
    key = P._next_item_key(plan["id"])
    iid = ex("""INSERT INTO poam_items(plan_id,org_id,item_key,weakness,security_control,poc,resources,scheduled_completion,milestones,
             milestone_changes,identified_by,risk_level,status,comments,asset_id,control_pk,created,updated,created_by)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
             (plan["id"], oid, key, weak[:500], ctl, u["username"], "", scheduled or None, ms, "", "MMIT device checklist", risk,
              "Ongoing", (r.get("finding_details") or "")[:2000], asset["id"], r["id"], now(), now(), u["username"]))
    P._hist(iid, oid, u["username"], "milestone", ms); P._touch_plan(plan["id"])
    audit(u, f"poam item {iid} ({key}) from checklist asset #{asset['id']} control {r['ctrl_id']}")
    return {"id": iid, "plan_id": plan["id"], "item_key": key}, True

def _day(s):
    try: return dt.date.fromisoformat(str(s)[:10])
    except Exception: return None

@router.post("/devices/{aid:int}/checklist/{pk:int}/poam")
def r_poam(aid: int, pk: int, plan_id: str = Form(""), scheduled: str = Form(""), u=Depends(user)):
    require(u, *EDIT); asset = dict(_asset(u, aid, True))
    r = _row(aid, pk)
    if not r: raise HTTPException(404)
    if not poam_eligible(r): return go(f"/devices/{aid}/checklist?pk={pk}&fwk={r['kind']}", "Only failed checks or manual checks not done yet can go on the POA&M")
    it, new = create_poam(u, asset, r, int(plan_id) if plan_id.isdigit() else None, scheduled.strip())
    return go(f"/poam/{it['plan_id']}", f"{'Added' if new else 'Already on the POA&M as'} {it['item_key']}")

# ---------------- evidence hashes
@router.get("/devices/{aid:int}/checklist/evidence")
def r_evidence(request: Request, aid: int, fmt: str = "", u=Depends(user)):
    require(u, *VIEW); asset = _asset(u, aid, False)
    rows = verify_asset(aid)
    bad = [r for r in rows if r["state"] in ("changed", "missing")]
    audit(u, f"checklist evidence hash check asset #{aid}: {len(rows)} items, {len(bad)} problems")
    if fmt == "json":
        return JSONResponse({"asset_id": aid, "checked": len(rows), "problems": len(bad), "ok": not bad,
                             "items": [{k: r[k] for k in ("id", "ctrl_id", "kind", "fname", "who", "ts", "sha256", "size", "state")} for r in rows]})
    return render(request, "cis_evidence.html", u, asset=asset, rows=rows, bad=bad)

# ---------------- manual-check view
def manual_items(aid):
    from .stigview import rows
    from . import cisattest
    from .. import scanner
    from ..compliance.catalog import plan_for_control
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    vendor = scanner.device_vendor(dict(a)) if a else None
    fws, allr = rows(aid)
    fwby = {x["id"]: dict(x) for x in fws}; flags = cisattest.flags(aid)
    ev = {}
    for x in q("SELECT control_pk, COUNT(*) n FROM stv_artifacts WHERE asset_id=? GROUP BY control_pk", (aid,)): ev[x["control_pk"]] = x["n"]
    pitems = {x["control_pk"]: x for x in q("SELECT id, plan_id, item_key, control_pk, status FROM poam_items WHERE asset_id=? AND control_pk IS NOT NULL", (aid,))}
    _cc = {(x["framework_key"], x["ctrl_id"]): x for x in q("SELECT framework_key, ctrl_id, class, basis, recipe_id FROM control_class")}
    out = []
    for r in allr:
        if r["kind"] != "cis": continue
        ck = cisattest.row_check(fwby.get(r["fw_id"], {}), r)
        if not cisattest.needs_attestation(r, ck): continue
        att = flags.get(r["id"])
        pl = plan_for_control(vendor, r.get("title") or "") if vendor in VENDORS else None
        out.append(dict(id=r["id"], ctrl_id=r["ctrl_id"], title=r["title"], lvl=r["lvl"], fw=r["fw"], status=r["status"],
                        cls=(_cc.get((r.get("fw_key"), r["ctrl_id"])) or {}).get("class"), basis=(_cc.get((r.get("fw_key"), r["ctrl_id"])) or {}).get("basis"), recipe=(_cc.get((r.get("fw_key"), r["ctrl_id"])) or {}).get("recipe_id"), mode=ck.mode if ck else "manual", evidence=(ck.evidence if ck else "") or "", expiry=ck.expiry_days if ck else 365,
                        att=att, aq=cisattest.queue_state(att, True), n_ev=ev.get(r["id"], 0), plan=pl, poam=pitems.get(r["id"])))
    order = {"needs": 0, "rereview": 1, "expired": 2, "proposed": 3, "expiring": 4, "signed": 5, None: 6}
    out.sort(key=lambda x: (x["cls"] or "Z", order.get(x["aq"], 6), x["ctrl_id"]))
    return a, vendor, out

@router.get("/devices/{aid:int}/checklist/manual", response_class=HTMLResponse)
def r_manual(request: Request, aid: int, msg: str = "", u=Depends(user)):
    require(u, *VIEW); asset = _asset(u, aid, False)
    a, vendor, items = manual_items(aid)
    can = bool(u.get("is_platform_admin") or (any(g in u["group_list"] for g in EDIT) and (asset.get("org_id") is None or ten.can_write_tenant(u, asset.get("org_id")))))
    return render(request, "cis_manual.html", u, asset=asset, vendor=vendor, items=items, can_edit=can, msg=msg,
                  cnt={k: sum(1 for i in items if i["aq"] == k) for k in ("needs", "proposed", "rereview", "expired", "expiring", "signed")})

@router.get("/checklists/manual", response_class=HTMLResponse)
def r_manual_all(request: Request, u=Depends(user)):
    """Palo Alto and FortiGate devices with CIS benchmarks: how many manual checks each still needs."""
    require(u, *VIEW)
    from .. import scanner
    devs = q("""SELECT DISTINCT a.id, a.name, a.vendor, a.model, a.org_id, a.type FROM assets a JOIN asset_frameworks x ON x.asset_id=a.id
                JOIN frameworks f ON f.id=x.framework_id WHERE f.kind='cis' AND COALESCE(a.demo,0)=0 ORDER BY a.name""")
    out = []
    for d in devs:
        v = scanner.device_vendor(dict(d))
        if v not in VENDORS: continue
        _, _, items = manual_items(d["id"])
        c = {k: sum(1 for i in items if i["aq"] == k) for k in ("needs", "proposed", "rereview", "expired", "expiring", "signed")}
        out.append(dict(d, vendor_key=v, total=len(items), c=c, no_ev=sum(1 for i in items if not i["n_ev"] and i["aq"] in ("needs", "rereview", "expired"))))
    return render(request, "cis_manual_all.html", u, devs=out)
