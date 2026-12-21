"""ISSO compliance roll-up (B-72): the Overview page of Security & Compliance (/compliance/hub).

Org -> device type -> device. Every number comes from tables that already exist; this module adds no tables and writes nothing:
  - check results: checklist (STIG/CIS content, via asset_frameworks) and compliance (the built-in control set in app/compliance_data.py, grouped on its device_type)
  - open vulnerabilities: findings
  - evidence age: evidence.stale_rows()
  - Linux vs Windows servers: the asset's os_version
Access: ISSO (and platform admins) get the working view, Auditor gets the same numbers read-only, every other role gets 403.
Tenancy: assets are read through the tenancy-scoped q(); every other table is only used for asset ids that scoped read returned.
There is no POST here, so nothing needs a CSRF token; the edit links open the existing device checks page, which has its own role check and CSRF."""
import importlib
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse
from ..db import q
from ..main import user, render, require
from .. import nav as _nav

router = APIRouter()
EDIT = ("ISSO",)
READ = ("ISSO", "Auditor")
CRIT = ("Critical", "CAT I")
LINUX_WORDS = ("linux", "ubuntu", "debian", "rhel", "red hat", "redhat", "centos", "rocky", "alma", "suse", "fedora", "oracle linux", "amazon linux", "kali")
SERVERS_UNSET = "Servers (OS not set)"
PLURAL = {"Firewall": "Firewalls", "Router": "Routers", "Switch": "Switches", "Load Balancer": "Load balancers", "Hypervisor": "Hypervisors"}

def type_label(atype, os_version):
    """Plain-English device group for one asset. Servers split by the asset's OS."""
    t = (atype or "").strip()
    if t.lower() == "server":
        os_ = (os_version or "").lower()
        if "windows" in os_: return "Windows servers"
        if any(w in os_ for w in LINUX_WORDS): return "Linux servers"
        return SERVERS_UNSET
    return PLURAL.get(t, t or "Other devices")

def fw_group(text):
    t = (text or "").lower()
    return "stig" if "stig" in t else "cis" if "cis" in t else "other"

def _blank():
    return dict(pass_=0, fail=0, review=0, stig=dict(p=0, f=0, r=0), cis=dict(p=0, f=0, r=0), vulns=0, crit=0, stale=0, devices=0)

def score(pass_, fail):
    done = pass_ + fail
    return round(100 * pass_ / done) if done else None

def add(into, d):
    for k in ("pass_", "fail", "review", "vulns", "crit", "stale", "devices"): into[k] += d[k]
    for g in ("stig", "cis"):
        for k in ("p", "f", "r"): into[g][k] += d[g][k]

def sort_key(r):
    """Worst first: lowest score, then most failing, then name. Rows with no scored checks come after scored ones."""
    return (r["score"] is None, r["score"] if r["score"] is not None else 0, -r["fail"], -r["crit"], (r["name"] or "").lower())

def top_to_fix(devs, n=5):
    """Devices that most need work: failing checks, then critical vulnerabilities, then stale evidence."""
    cand = [d for d in devs if d["fail"] or d["crit"] or d["stale"]]
    cand.sort(key=lambda d: (-d["fail"], -d["crit"], -d["stale"], (d["name"] or "").lower()))
    out = []
    for d in cand[:n]:
        why = [s for s in (f"{d['fail']} failing check{'s' if d['fail'] != 1 else ''}" if d["fail"] else "", f"{d['crit']} critical vulnerabilit{'ies' if d['crit'] != 1 else 'y'}" if d["crit"] else "", f"{d['stale']} out-of-date evidence" if d["stale"] else "") if s]
        out.append(dict(d, why=", ".join(why)))
    return out

def collect(visible_ids=None):
    """One dict per visible asset with its counts. Pure reads."""
    assets = [a for a in q("SELECT id, name, type, os_version, COALESCE(demo,0) demo FROM assets ORDER BY name COLLATE NOCASE") if not a["demo"]]
    if visible_ids is not None: assets = [a for a in assets if a["id"] in visible_ids]
    ids = {a["id"] for a in assets}
    D = {a["id"]: dict(_blank(), id=a["id"], name=a["name"], group=type_label(a["type"], a["os_version"]), score=None) for a in assets}
    stmap = {"NotAFinding": "p", "Open": "f", "Not_Reviewed": "r"}
    for r in q("""SELECT af.asset_id aid, f.kind kind, f.key fkey, COALESCE(k.status,'Not_Reviewed') st, COUNT(*) n FROM asset_frameworks af JOIN frameworks f ON f.id=af.framework_id
                  JOIN fw_controls c ON c.framework_id=af.framework_id LEFT JOIN checklist k ON k.asset_id=af.asset_id AND k.control_pk=c.id GROUP BY af.asset_id, f.id, st"""):
        d = D.get(r["aid"]); s = stmap.get(r["st"])
        if d is None or s is None: continue
        d["pass_" if s == "p" else "fail" if s == "f" else "review"] += r["n"]
        g = fw_group((r["kind"] or "") + " " + (r["fkey"] or ""))
        if g in ("stig", "cis"): d[g][s] += r["n"]
    cmap = {"Pass": "p", "Fail": "f", "Not Reviewed": "r"}
    for r in q("SELECT c.asset_id aid, k.framework fw, c.status st, COUNT(*) n FROM compliance c JOIN controls k ON k.id=c.control_pk GROUP BY c.asset_id, k.framework, c.status"):
        d = D.get(r["aid"]); s = cmap.get(r["st"])
        if d is None or s is None: continue
        d["pass_" if s == "p" else "fail" if s == "f" else "review"] += r["n"]
        g = fw_group(r["fw"])
        if g in ("stig", "cis"): d[g][s] += r["n"]
    for r in q("SELECT asset_id aid, severity sev, COUNT(*) n FROM findings WHERE status='Open' AND COALESCE(kind,'vuln')='vuln' GROUP BY asset_id, severity"):
        d = D.get(r["aid"])
        if d is None: continue
        d["vulns"] += r["n"]
        if r["sev"] in CRIT: d["crit"] += r["n"]
    try:
        from . import evidence
        for r in evidence.stale_rows():
            d = D.get(r["asset_id"])
            if d is not None: d["stale"] += 1
    except Exception: pass
    for d in D.values():
        d["devices"] = 1; d["score"] = score(d["pass_"], d["fail"])
    return list(D.values())

def apply_cstatus(devs, rowmap):
    """Replace each device's pass / fail / needs-review counts (and the STIG / CIS split) with the rows the one status rule
    (cstatus, via devicecomp.rows_for_assets) gives the status cards, Devices tab and Controls report: evidence-backed control
    results included, exceptions applied. Vulnerabilities and stale evidence are unchanged. Mutates and returns devs."""
    for d in devs:
        rows = rowmap.get(d["id"], [])
        d["pass_"] = d["fail"] = d["review"] = 0
        d["stig"] = dict(p=0, f=0, r=0); d["cis"] = dict(p=0, f=0, r=0)
        for r in rows:
            s = {"pass": "p", "fail": "f", "review": "r"}.get(r["state"])
            if s is None: continue   # Exception and N/A are not scored, as on the status cards
            d["pass_" if s == "p" else "fail" if s == "f" else "review"] += 1
            g = fw_group(r.get("standard"))
            if g in ("stig", "cis"): d[g][s] += 1
        d["results"] = len(rows)
        d["score"] = score(d["pass_"], d["fail"])
    return devs

def rollup(devs):
    """Org totals and one row per device group, worst first."""
    org = _blank(); groups = {}
    for d in devs:
        add(org, d); g = groups.setdefault(d["group"], dict(_blank(), name=d["group"], score=None)); add(g, d)
    org["score"] = score(org["pass_"], org["fail"])
    rows = list(groups.values())
    for g in rows: g["score"] = score(g["pass_"], g["fail"])
    rows.sort(key=sort_key)
    return org, rows

def state(devs):
    """empty = no devices; nodata = devices but no check results yet; ok."""
    if not devs: return "empty"
    return "ok" if any(d.get("results", d["pass_"] + d["fail"] + d["review"]) for d in devs) else "nodata"

def _can_edit(u):
    try: require(u, *EDIT)
    except HTTPException: return False
    return True

@router.get("/compliance/hub", response_class=HTMLResponse)
def hub(request: Request, u=Depends(user)):
    # Admin ruling: everyone who could open the old Compliance Hub keeps a read-only view (the old page refused only
    # portal/customer users; business-only users are stopped by the business gate). ISSO alone sees the edit links.
    if _nav.is_customer_only(u): raise HTTPException(403, "The security and compliance overview is for staff.")
    can_edit = _can_edit(u)
    devs = collect()
    from ..compliance import devicecomp as _DC0   # Admin ruling: Overview counts come from the same status rule (cstatus) as the status cards
    rowmap = _DC0.rows_for_assets([d["id"] for d in devs])
    apply_cstatus(devs, rowmap)
    st = state(devs); org, rows = rollup(devs)
    typ = request.query_params.get("type", ""); by_fw = request.query_params.get("by") == "framework"
    names = {r["name"] for r in rows}; typ = typ if typ in names else ""
    mine = sorted([d for d in devs if d["group"] == typ], key=sort_key) if typ else []
    can = lambda href: _nav.can_open(u, href)
    from .. import nav_registry as _R
    purpose = getattr(_R.PAGE_BY_HREF.get("/compliance/hub"), "help", "") or ""
    try:   # "policies due" notice, as the old Compliance Hub showed it
        cp = importlib.import_module("app.p4.cmppack")
        pols = q("SELECT * FROM cmp_policies WHERE active=1"); due = [p["name"] for p in pols if u["username"] in (s_ := cp.policy_status(p))["pop"] and u["username"] not in s_["current"]]
    except Exception: due = []
    from ..compliance import devicecomp as _DC   # Compliance phase 2: status breakdown from the one status rule (cstatus)
    from .comphub import can_export as _can_export
    try:
        _rm = rowmap
        breakdown = _DC.summary([r for rows in _rm.values() for r in rows])
    except Exception: breakdown = {}
    from .comphub import _links as _more
    more = _more(u, [("/compliance/workspace", "Workspace"), ("/compliance/vendor-risk", "Vendor risk & TPRM"), ("/evidence/stale", "Out-of-date evidence")])
    return render(request, "cmp_rollup.html", u, breakdown=breakdown, can_export=_can_export(u), more=more, purpose=purpose, state=st, org=org, rows=rows, typ=typ, mine=mine, by_fw=by_fw, can_edit=can_edit, top=top_to_fix(devs), due=due,
                  links=dict(policies=can("/compliance/policies"), assets=can("/assets"), library=can("/library"), checks=can("/compliance"), findings=can("/findings"), stale=can("/evidence/stale")))
