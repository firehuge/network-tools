"""GRC / RMF: information systems, NIST 800-53 control implementation with inheritance (Common / Hybrid / System-Specific,
from common-control-provider systems), and SSP / POA&M / assessment-results export as OSCAL 1.2.3 JSON (validated against NIST's JSON schemas) and as eMASS bulk-import
workbooks (Control Information + POA&M)."""
import io, json, re, uuid, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import StreamingResponse, JSONResponse
# Defined before the app imports below: importing this module first loads app.main, which loads conmon,
# which reads grc.VIEW while this module is still partially initialized.
VIEW = ("ISSO", "Auditor")
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS grc_systems(id INTEGER PRIMARY KEY, name TEXT, acronym TEXT, kind TEXT DEFAULT 'system', impact_c TEXT DEFAULT 'moderate',
  impact_i TEXT DEFAULT 'moderate', impact_a TEXT DEFAULT 'moderate', baseline TEXT DEFAULT 'MODERATE', description TEXT, boundary TEXT, owner TEXT, isso TEXT, ao TEXT,
  emass_id TEXT, ato_date TEXT, ato_exp TEXT, state TEXT DEFAULT 'operational', org_id INTEGER, created TEXT);
CREATE TABLE IF NOT EXISTS grc_impl(system_id INTEGER, control_id TEXT, designation TEXT DEFAULT 'System-Specific', provider_id INTEGER, status TEXT DEFAULT 'Planned',
  narrative TEXT, responsible TEXT, na_just TEXT, updated TEXT, by TEXT, PRIMARY KEY(system_id, control_id));
CREATE TABLE IF NOT EXISTS grc_sys_assets(system_id INTEGER, asset_id INTEGER, PRIMARY KEY(system_id, asset_id));
"""
DESIG = ("System-Specific", "Hybrid", "Common")
STATUS = ("Implemented", "Partially Implemented", "Planned", "Alternative Implementation", "Not Applicable")
OSCAL_ST = {"Implemented": "implemented", "Partially Implemented": "partial", "Planned": "planned", "Alternative Implementation": "alternative", "Not Applicable": "not-applicable"}
NS = uuid.UUID("6b1c1f2e-6d6e-4f1a-9a57-6d6d69740001")
def U(*k): return str(uuid.uuid5(NS, "/".join(map(str, k))))
def migrate(): pass
def ts(v=None):
    if v:
        try: return dt.datetime.fromisoformat(str(v).replace("Z", "")).replace(tzinfo=dt.timezone.utc).isoformat()
        except Exception: pass
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
def oscal_id(c): return re.sub(r"\((\d+)\)", r".\1", c).lower()
def fw80053(): return (q("SELECT id FROM frameworks WHERE name LIKE 'NIST SP 800-53%' ORDER BY id LIMIT 1", one=True) or {}).get("id")

def baseline_controls(s):
    fid = fw80053()
    if not fid: return []
    return q("SELECT ctrl_id, title, family FROM fw_controls WHERE framework_id=? AND (','||baselines||',') LIKE ? ORDER BY id", (fid, f"%,{s['baseline']},%"))

def impl(sid):
    """Effective implementation per control: Common pulls status + narrative from the provider; Hybrid shows both parts."""
    s = q("SELECT * FROM grc_systems WHERE id=?", (sid,), one=True)
    rows = {r["control_id"]: r for r in q("SELECT * FROM grc_impl WHERE system_id=?", (sid,))}
    provs = {}
    out = []
    for c in baseline_controls(s):
        r = dict(rows.get(c["ctrl_id"]) or {"designation": "System-Specific", "status": "Planned", "narrative": "", "provider_id": None, "responsible": "", "na_just": ""})
        r.update(control_id=c["ctrl_id"], title=c["title"], family=c["family"]); r["provider"] = None; r["prov_narr"] = ""
        if r["designation"] in ("Common", "Hybrid") and r["provider_id"]:
            pid = r["provider_id"]
            if pid not in provs: provs[pid] = ({x["control_id"]: x for x in q("SELECT * FROM grc_impl WHERE system_id=?", (pid,))}, q("SELECT * FROM grc_systems WHERE id=?", (pid,), one=True))
            pr, ps = provs[pid]; p = pr.get(c["ctrl_id"]); r["provider"] = ps
            r["prov_narr"] = (p or {}).get("narrative") or ""
            if r["designation"] == "Common": r["status"] = (p or {}).get("status") or "Planned"
        out.append(r)
    return s, out

def sys_assets(sid):
    return q("SELECT a.* FROM assets a JOIN grc_sys_assets x ON x.asset_id=a.id WHERE x.system_id=? ORDER BY a.name", (sid,))

KIND_CTRL = {"vuln": "RA-5", "cve": "SI-2", "port": "CM-7", "config": "CM-6", "stig": "CM-6", "cert": "SC-12", "fips": "SC-13"}
def ctrl_for(f):
    if f.get("ref"):
        r = q("SELECT nist FROM fw_controls WHERE (vuln_id=? OR rule_id=? OR ctrl_id=?) AND nist IS NOT NULL AND nist!='' LIMIT 1", (f["ref"], f["ref"], f["ref"]), one=True)
        if r: return re.split(r"[,\s]+", r["nist"])[0]
    return KIND_CTRL.get((f.get("kind") or "").lower(), "SI-2" if f.get("cve") else "RA-5")

def poam(sid):
    ids = [a["id"] for a in sys_assets(sid)]
    if not ids: return []
    rows = q(f"""SELECT f.*, a.name asset, a.ip FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.asset_id IN ({','.join('?' * len(ids))})
                AND (f.status IN ('Open','Pending Verification') OR f.disposition IN ('POA&M','Risk Acceptance')) ORDER BY f.id""", ids)
    from . import remedpolicy as RP
    S = q("SELECT * FROM grc_systems WHERE id=?", (sid,), one=True) or {}
    for r in rows:
        r["control"] = ctrl_for(r)
        d, r["sched_why"] = RP.due(S, r)   # the system's remediation policy (BOD 26-04, FedRAMP 2026, old windows or custom)
        r["sched"] = d or "Next system upgrade"
        r["poam_status"] = "Risk Accepted" if r["disposition"] == "Risk Acceptance" else "Completed" if r["status"] == "Fixed" else "Ongoing"
        r["cat"] = {"Critical": "CAT I", "High": "CAT I", "Medium": "CAT II", "Moderate": "CAT II"}.get(r["severity"], "CAT III")
    return rows

# ---------------- OSCAL ----------------
OSCAL_VERSION = "1.2.3"
SCHEMA_DIR = __import__("os").path.join(__import__("os").path.dirname(__file__), "data", f"oscal-{OSCAL_VERSION}")
MODELS = {"system-security-plan": "ssp", "plan-of-action-and-milestones": "poam", "assessment-results": "assessment-results"}
_SCH = {}
def _schema(model):
    """NIST OSCAL JSON schema (draft-07). Unicode classes \\p{L} / \\p{N} are rewritten for Python's re module."""
    if model not in _SCH:
        import os
        raw = open(os.path.join(SCHEMA_DIR, f"oscal_{model}_schema.json"), encoding="utf-8").read()
        raw = raw.replace(r"\\p{L}", r"[^\\W\\d_]").replace(r"\\p{N}", r"\\d")
        _SCH[model] = json.loads(raw)
    return _SCH[model]

def validate_oscal(doc) -> list[str]:
    """Schema errors (path: message), empty list when valid. Checks the document against the OSCAL release it is stamped with."""
    from jsonschema import Draft7Validator, FormatChecker
    root = next(iter(doc))
    model = MODELS.get(root)
    if not model: return [f"unknown OSCAL model {root}"]
    ver = (doc[root].get("metadata") or {}).get("oscal-version")
    if ver != OSCAL_VERSION: return [f"metadata.oscal-version is {ver}, expected {OSCAL_VERSION}"]
    v = Draft7Validator(_schema(model), format_checker=FormatChecker())
    return [f"{'/'.join(str(x) for x in e.absolute_path) or '(root)'}: {e.message[:300]}" for e in list(v.iter_errors(doc))[:50]]

def catalog_release():
    """Release of the loaded NIST SP 800-53 Rev 5 catalog (from the OSCAL catalog metadata), e.g. '5.2.0'; '' if not loaded."""
    r = q("SELECT version FROM frameworks WHERE key='nist:800-53r5'", one=True)
    return (r or {}).get("version") or ""

def catalog_label():
    rel = catalog_release()
    return f"NIST SP 800-53 Rev 5 (Release {rel})" if rel else "NIST SP 800-53 Rev 5"

def _meta(s, kind):
    org = setting("org_name", "Organization")
    return {"title": f"{s['name']} {kind}", "last-modified": ts(), "version": dt.date.today().isoformat(), "oscal-version": OSCAL_VERSION,
            "roles": [{"id": "system-owner", "title": "System Owner"}, {"id": "isso", "title": "Information System Security Officer"}, {"id": "authorizing-official", "title": "Authorizing Official"}],
            "parties": [{"uuid": U("party", "org"), "type": "organization", "name": org}] + [{"uuid": U("party", p["id"]), "type": "organization", "name": p["name"]} for p in q("SELECT id,name FROM grc_systems WHERE kind='common'")],
            "responsible-parties": [{"role-id": r, "party-uuids": [U("party", "org")]} for r in ("system-owner", "isso", "authorizing-official")]}

def oscal_ssp(sid):
    s, rows = impl(sid); sysc = U("comp", sid, "this")
    comps = [{"uuid": sysc, "type": "this-system", "title": s["name"], "description": s["description"] or s["name"], "status": {"state": "operational"}}]
    provs = {r["provider"]["id"]: r["provider"] for r in rows if r.get("provider")}
    for p in provs.values(): comps.append({"uuid": U("comp", p["id"]), "type": "service", "title": f"{p['name']} (common control provider)", "description": p["description"] or p["name"], "status": {"state": "operational"}})
    inv = [{"uuid": U("inv", a["id"]), "description": a["name"], "props": [x for x in ([{"name": "asset-id", "value": str(a["id"])}] + ([{"name": "ipv4-address", "value": a["ip"]}] if a.get("ip") and re.match(r"^\d+\.\d+\.\d+\.\d+$", a["ip"]) else []) + ([{"name": "asset-type", "value": "physical"}]))],
            "implemented-components": [{"component-uuid": sysc}]} for a in sys_assets(sid)]
    origin = {"System-Specific": "sp-system", "Hybrid": "shared", "Common": "inherited"}
    reqs = []
    for r in rows:
        bc = [{"component-uuid": sysc, "uuid": U("bc", sid, r["control_id"], "sys"), "description": (r["narrative"] or "").strip() or ("Inherited from " + r["provider"]["name"] if r["designation"] == "Common" and r.get("provider") else "Not yet documented."),
               "implementation-status": {"state": OSCAL_ST.get(r["status"], "planned"), **({"remarks": r["na_just"]} if r["status"] == "Not Applicable" and r.get("na_just") else {})}}]
        if r.get("provider"):
            bc[0]["inherited"] = [{"uuid": U("inh", sid, r["control_id"]), "provided-uuid": U("prov", r["provider"]["id"], r["control_id"]), "description": r["prov_narr"] or f"Provided by {r['provider']['name']}"}]
            bc.append({"component-uuid": U("comp", r["provider"]["id"]), "uuid": U("bc", sid, r["control_id"], "prov"), "description": r["prov_narr"] or f"Provided by {r['provider']['name']}",
                       "export": {"provided": [{"uuid": U("prov", r["provider"]["id"], r["control_id"]), "description": r["prov_narr"] or "Common control"}]}})
        reqs.append({"uuid": U("req", sid, r["control_id"]), "control-id": oscal_id(r["control_id"]), "props": [{"name": "control-origination", "ns": "https://fedramp.gov/ns/oscal", "value": origin[r["designation"]]},
                     {"name": "control-designation", "ns": "https://mmit.local/ns/oscal", "value": r["designation"]}], "by-components": bc})
    lvl = {"low": "fips-199-low", "moderate": "fips-199-moderate", "high": "fips-199-high"}
    hi = max((s["impact_c"], s["impact_i"], s["impact_a"]), key=["low", "moderate", "high"].index)
    doc = {"uuid": U("ssp", sid), "metadata": _meta(s, "System Security Plan"),
           "import-profile": {"href": f"https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_{s['baseline'].upper()}-baseline_profile.json"},
           "system-characteristics": {"system-ids": [{"identifier-type": "https://ietf.org/rfc/rfc4122", "id": U("ssp", sid)}] + ([{"identifier-type": "https://emass.apps.mil", "id": s["emass_id"]}] if s["emass_id"] else []),
               "system-name": s["name"], **({"system-name-short": s["acronym"]} if s["acronym"] else {}), "description": s["description"] or s["name"], "security-sensitivity-level": lvl[hi],
               "system-information": {"information-types": [{"uuid": U("it", sid), "title": "System information", "description": "Information processed by the system.",
                    "confidentiality-impact": {"base": lvl[s["impact_c"]]}, "integrity-impact": {"base": lvl[s["impact_i"]]}, "availability-impact": {"base": lvl[s["impact_a"]]}}]},
               "security-impact-level": {"security-objective-confidentiality": lvl[s["impact_c"]], "security-objective-integrity": lvl[s["impact_i"]], "security-objective-availability": lvl[s["impact_a"]]},
               "status": {"state": s["state"] or "operational"}, "authorization-boundary": {"description": s["boundary"] or "See inventory."}},
           "system-implementation": {**({"leveraged-authorizations": [{"uuid": U("lev", p["id"]), "title": p["name"], "party-uuid": U("party", p["id"]), "date-authorized": (p["ato_date"] or now())[:10]} for p in provs.values()]} if provs else {}),
               "users": [{"uuid": U("user", "admin"), "title": "System administrator", "role-ids": ["system-owner"]}], "components": comps, **({"inventory-items": inv} if inv else {})},
           "control-implementation": {"description": f"{catalog_label()} {s['baseline']} baseline", "implemented-requirements": reqs or [{"uuid": U("req", sid, "none"), "control-id": "ac-1"}]}}
    return {"system-security-plan": doc}

RISK_ST = {"Ongoing": "open", "Risk Accepted": "deviation-approved", "Completed": "closed"}
def oscal_poam(sid):
    s = q("SELECT * FROM grc_systems WHERE id=?", (sid,), one=True); obs, risks, items = [], [], []
    for r in poam(sid):
        o, k = U("obs", r["id"]), U("risk", r["id"])
        obs.append({"uuid": o, "title": r["title"][:200], "description": (r["evidence"] or r["title"])[:4000], "methods": ["TEST"], "types": ["finding"],
                    "subjects": [{"subject-uuid": U("inv", r["asset_id"]), "type": "inventory-item", "title": r["asset"]}], "collected": ts(r["first_seen"])})
        rk = {"uuid": k, "title": r["title"][:200], "description": r["title"], "statement": (r["solution"] or "See remediation.")[:4000], "status": RISK_ST[r["poam_status"]],
              "props": [{"name": "control-id", "ns": "https://mmit.local/ns/oscal", "value": oscal_id(r["control"])}, {"name": "raw-severity", "ns": "https://mmit.local/ns/oscal", "value": r["severity"] or "Low"}],
              "related-observations": [{"observation-uuid": o}], **({"deadline": ts(r["sched"])} if re.match(r"\d{4}-\d{2}-\d{2}$", r["sched"] or "") else {})}
        if r["disposition"] == "Risk Acceptance":
            rk["risk-log"] = {"entries": [{"uuid": U("rlog", r["id"]), "title": "Risk accepted", "description": r["disp_just"] or "Risk accepted", "start": ts(r["disp_ts"]), "status-change": "deviation-approved"}]}
        risks.append(rk)
        items.append({"uuid": U("poam", r["id"]), "title": f"F-{r['id']}: {r['title'][:180]}", "description": r["title"], "props": [{"name": "POAM-ID", "ns": "https://fedramp.gov/ns/oscal", "value": f"F-{r['id']}"}],
                      "related-observations": [{"observation-uuid": o}], "related-risks": [{"risk-uuid": k}]})
    doc = {"uuid": U("poam", "doc", sid, now()), "metadata": _meta(s, "Plan of Action and Milestones"), "import-ssp": {"href": f"./{(s['acronym'] or 'system')}-ssp.json"}, "system-id": {"identifier-type": "https://ietf.org/rfc/rfc4122", "id": U("ssp", sid)},
           **({"observations": obs, "risks": risks} if obs else {}), "poam-items": items or [{"uuid": U("poam", "none", sid), "title": "No open items", "description": "No open weaknesses at export time."}]}
    return {"plan-of-action-and-milestones": doc}

def oscal_ar(sid):
    s, rows = impl(sid); pm = poam(sid); byc = {}
    for r in pm: byc.setdefault(oscal_id(r["control"]), []).append(r)
    obs = [{"uuid": U("obs", r["id"]), "title": r["title"][:200], "description": (r["evidence"] or r["title"])[:4000], "methods": ["TEST"], "collected": ts(r["first_seen"])} for r in pm]
    finds = []
    for r in rows:
        cid = oscal_id(r["control_id"]); bad = byc.get(cid, [])
        state = "not-satisfied" if bad or r["status"] in ("Planned", "Partially Implemented") else "satisfied"
        finds.append({"uuid": U("arf", sid, cid), "title": f"{r['control_id']} {r['title']}", "description": f"Implementation status: {r['status']}; open weaknesses: {len(bad)}",
                      "target": {"type": "objective-id", "target-id": cid, "status": {"state": state}}, **({"related-observations": [{"observation-uuid": U("obs", b["id"])} for b in bad]} if bad else {})})
    doc = {"uuid": U("ar", sid, now()), "metadata": _meta(s, "Assessment Results"), "import-ap": {"href": f"./{(s['acronym'] or 'system')}-ap.json"},
           "results": [{"uuid": U("res", sid, now()), "title": "Continuous assessment (MMIT scans + control status)", "description": "Automated scan findings mapped to controls, plus documented implementation status.",
                        "start": ts(), "reviewed-controls": {"control-selections": [{"include-all": {}}]}, **({"observations": obs} if obs else {}), **({"findings": finds} if finds else {})}]}
    return {"assessment-results": doc}

# ---------------- eMASS workbooks ----------------
EMASS_CTRL = ["System ID", "Control Acronym", "Control Title", "Security Control Designation", "Common Control Provider", "Implementation Status", "Implementation Narrative",
              "Responsible Entities", "N/A Justification", "Estimated Completion Date"]
EMASS_POAM = ["POA&M Item ID", "Control Vulnerability Description", "Security Control Number (NC/NA controls only)", "Office/Org", "Security Checks", "Resources Required",
              "Scheduled Completion Date", "Milestone with Completion Dates", "Milestone Changes", "Source Identifying Control Vulnerability", "Status", "Comments", "Raw Severity",
              "Devices Affected", "Mitigations", "Predisposing Conditions", "Severity", "Relevance of Threat", "Threat Description", "Likelihood", "Impact", "Impact Description",
              "Residual Risk Level", "Recommendations"]
def _xlsx(sheets):
    from openpyxl import Workbook
    from openpyxl.styles import Font
    wb = Workbook(); wb.remove(wb.active)
    for name, hdr, data in sheets:
        ws = wb.create_sheet(name); ws.append(hdr)
        for c in ws[1]: c.font = Font(bold=True)
        for d in data: ws.append(d)
        for col in ws.columns: ws.column_dimensions[col[0].column_letter].width = 24
    b = io.BytesIO(); wb.save(b); return b.getvalue()
def emass_controls(sid):
    s, rows = impl(sid)
    return _xlsx([("Control Information", EMASS_CTRL, [[s["emass_id"] or "", r["control_id"], r["title"], r["designation"], (r["provider"] or {}).get("name", ""), r["status"],
        "\n\n".join(x for x in (("Inherited: " + r["prov_narr"]) if r["prov_narr"] else "", r["narrative"] or "") if x)[:32000], r["responsible"] or "", r["na_just"] or "",
        "" if r["status"] in ("Implemented", "Not Applicable") else (dt.date.today() + dt.timedelta(days=90)).isoformat()] for r in rows])])
def emass_poam(sid):
    org = setting("org_name", "")
    return _xlsx([("POA&M", EMASS_POAM, [[f"F-{r['id']}", r["title"][:2000], r["control"], org, r["ref"] or r["cve"] or "", "Staff time", r["sched"],
        f"Remediate and verify by rescan — {r['sched']}", "", f"{r['source']} scan", r["poam_status"], (r["disp_just"] or r["status_note"] or "")[:2000], r["cat"], f"{r['asset']} {r['ip'] or ''}".strip(),
        "", "", {"CAT I": "High", "CAT II": "Moderate"}.get(r["cat"], "Low"), "", "", "", "", "", "", (r["solution"] or "")[:2000]] for r in poam(sid)])])

# ---------------- pages ----------------
def _sys(sid):
    s = q("SELECT * FROM grc_systems WHERE id=?", (sid,), one=True)
    if not s: raise HTTPException(404)
    return s

@router.get("/grc")
def grc_home(request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW); out = []
    for s in q("SELECT * FROM grc_systems ORDER BY kind DESC, name"):
        _, rows = impl(s["id"]); n = len(rows)
        s["n"] = n; s["impl"] = sum(r["status"] in ("Implemented", "Not Applicable", "Alternative Implementation") for r in rows)
        s["inh"] = sum(r["designation"] != "System-Specific" for r in rows); s["assets"] = len(sys_assets(s["id"])); s["poam"] = len(poam(s["id"])) if s["kind"] == "system" else 0
        out.append(s)
    return render(request, "grc.html", u, systems=out, msg=msg)

@router.post("/grc/systems")
def grc_add(u=Depends(user), name: str = Form(...), acronym: str = Form(""), kind: str = Form("system"), baseline: str = Form("MODERATE"), impact_c: str = Form("moderate"),
            impact_i: str = Form("moderate"), impact_a: str = Form("moderate"), emass_id: str = Form(""), description: str = Form("")):
    require(u, "ISSO")
    if baseline not in ("LOW", "MODERATE", "HIGH") or kind not in ("system", "common") or not {impact_c, impact_i, impact_a} <= {"low", "moderate", "high"}: raise HTTPException(400)
    sid = ex("INSERT INTO grc_systems(name,acronym,kind,baseline,impact_c,impact_i,impact_a,emass_id,description,created) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (name, acronym, kind, baseline, impact_c, impact_i, impact_a, emass_id, description, now()))
    audit(u, f"GRC: system '{name}' created"); return go(f"/grc/{sid}", "System created")

@router.get("/grc/{sid}")
def grc_sys(request: Request, sid: int, msg: str = "", fam: str = "", u=Depends(user)):
    require(u, *VIEW); s, rows = impl(sid)
    fams = sorted({r["family"] for r in rows})
    return render(request, "grc_system.html", u, s=s, rows=[r for r in rows if not fam or r["family"] == fam], fams=fams, fam=fam, all_rows=rows,
                  providers=q("SELECT id,name FROM grc_systems WHERE kind='common' AND id!=?", (sid,)), assets=sys_assets(sid), DESIG=DESIG, STATUS=STATUS,
                  allassets=q("SELECT id,name,site,type FROM assets WHERE COALESCE(demo,0)=0 AND id NOT IN (SELECT asset_id FROM grc_sys_assets WHERE system_id=?) ORDER BY name LIMIT 1000", (sid,)),
                  npoam=len(poam(sid)), msg=msg, cd=json.loads(s.get("remed_custom") or "{}"), can_edit=u["is_admin"] or "ISSO" in u["group_list"])

@router.post("/grc/{sid}/meta")
def grc_meta(sid: int, u=Depends(user), boundary: str = Form(""), owner: str = Form(""), isso: str = Form(""), ao: str = Form(""), emass_id: str = Form(""), ato_date: str = Form(""), ato_exp: str = Form(""), description: str = Form("")):
    require(u, "ISSO"); _sys(sid)
    ex("UPDATE grc_systems SET boundary=?,owner=?,isso=?,ao=?,emass_id=?,ato_date=?,ato_exp=?,description=? WHERE id=?", (boundary, owner, isso, ao, emass_id, ato_date, ato_exp, description, sid))
    audit(u, f"GRC: system #{sid} details updated"); return go(f"/grc/{sid}", "Saved")

@router.post("/grc/{sid}/policy")
def grc_policy(sid: int, u=Depends(user), remed_policy: str = Form(...), fedramp_class: str = Form("B"),
               c_critical: str = Form(""), c_high: str = Form(""), c_moderate: str = Form(""), c_low: str = Form("")):
    """Which deadline rule this system's POA&M, ConMon package and exports use."""
    require(u, "ISSO"); s = _sys(sid)
    from . import remedpolicy as RP
    if remed_policy not in RP.POLICIES: raise HTTPException(400, "Unknown policy")
    if fedramp_class not in ("A", "B", "C", "D"): raise HTTPException(400, "FedRAMP class must be A, B, C or D")
    cust = None
    if remed_policy == "custom":
        try: cust = {k: int(v) for k, v in (("Critical", c_critical), ("High", c_high), ("Moderate", c_moderate), ("Low", c_low))}
        except ValueError: raise HTTPException(400, "Custom days must be whole numbers")
        if any(v < 1 or v > 3650 for v in cust.values()): raise HTTPException(400, "Custom days must be 1 to 3650")
        cust = json.dumps(cust)
    old = s.get("remed_policy") or "bod2604"
    ex("UPDATE grc_systems SET remed_policy=?, fedramp_class=?, remed_custom=COALESCE(?, remed_custom), remed_set_by=?, remed_set_ts=? WHERE id=?",
       (remed_policy, fedramp_class, cust, u["username"], now(), sid))
    audit(u, f"GRC: system #{sid} remediation policy {old} -> {remed_policy}" + (f" class {fedramp_class}" if remed_policy == "fedramp2026" else "") + (f" {cust}" if cust else ""))
    return go(f"/grc/{sid}", f"Remediation policy set to {RP.POLICIES[remed_policy]}. POA&M and ConMon dates use it now.")

def _set(sid, cid, u, designation=None, provider_id=None, status=None, narrative=None, responsible=None, na_just=None):
    if designation is not None and designation not in DESIG: raise HTTPException(400, "bad designation")
    if status is not None and status not in STATUS: raise HTTPException(400, "bad status")
    if provider_id and not q("SELECT 1 FROM grc_systems WHERE id=? AND kind='common' AND id!=?", (provider_id, sid), one=True): raise HTTPException(400, "provider must be a common-control-provider system")
    cur = q("SELECT * FROM grc_impl WHERE system_id=? AND control_id=?", (sid, cid), one=True) or {}
    v = {k: (cur.get(k) if val is None else val) for k, val in dict(designation=designation, provider_id=provider_id, status=status, narrative=narrative, responsible=responsible, na_just=na_just).items()}
    v["designation"] = v["designation"] or "System-Specific"; v["status"] = v["status"] or "Planned"
    if v["designation"] == "System-Specific": v["provider_id"] = None
    if v["designation"] != "System-Specific" and not v["provider_id"]: raise HTTPException(400, "Common/Hybrid controls need a provider")
    ex("""INSERT INTO grc_impl(system_id,control_id,designation,provider_id,status,narrative,responsible,na_just,updated,by) VALUES(?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(system_id,control_id) DO UPDATE SET designation=excluded.designation,provider_id=excluded.provider_id,status=excluded.status,narrative=excluded.narrative,
          responsible=excluded.responsible,na_just=excluded.na_just,updated=excluded.updated,by=excluded.by""",
       (sid, cid, v["designation"], v["provider_id"] or None, v["status"], v["narrative"], v["responsible"], v["na_just"], now(), u["username"]))

@router.post("/grc/{sid}/impl")
async def grc_impl_set(request: Request, sid: int, u=Depends(user)):
    """Inheritance editor: one control (JSON from the inline editor) or form."""
    require(u, "ISSO"); _sys(sid)
    f = await request.json() if "json" in (request.headers.get("content-type") or "") else dict(await request.form())
    pid = f.get("provider_id"); pid = int(pid) if pid not in (None, "", "0", 0) else (None if "provider_id" in f else None)
    try: _set(sid, f["control_id"], u, f.get("designation"), pid, f.get("status"), f.get("narrative"), f.get("responsible"), f.get("na_just"))
    except HTTPException as e: return JSONResponse({"ok": False, "error": e.detail}, 400)
    audit(u, f"GRC: system #{sid} {f['control_id']} → {f.get('designation') or ''} {f.get('status') or ''}".strip()); return {"ok": True}

@router.post("/grc/{sid}/bulk")
def grc_bulk(sid: int, u=Depends(user), family: str = Form(""), designation: str = Form(...), provider_id: str = Form(""), status: str = Form("")):
    require(u, "ISSO"); s, rows = impl(sid); n = 0
    for r in rows:
        if family and r["family"] != family: continue
        try: _set(sid, r["control_id"], u, designation, int(provider_id) if provider_id else None, status or None); n += 1
        except HTTPException as e: return go(f"/grc/{sid}", str(e.detail))
    audit(u, f"GRC: system #{sid} bulk {designation} for {family or 'all families'} ({n} controls)"); return go(f"/grc/{sid}", f"{n} controls set to {designation}")

@router.post("/grc/{sid}/assets")
def grc_assets(sid: int, u=Depends(user), asset_ids: list[int] = Form([]), remove: int = Form(0), site: str = Form("")):
    require(u, "ISSO"); _sys(sid)
    if remove: ex("DELETE FROM grc_sys_assets WHERE system_id=? AND asset_id=?", (sid, remove)); return go(f"/grc/{sid}", "Removed from boundary")
    ids = list(asset_ids) + ([a["id"] for a in q("SELECT id FROM assets WHERE site=? AND COALESCE(demo,0)=0", (site,))] if site else [])
    for a in ids: ex("INSERT OR IGNORE INTO grc_sys_assets(system_id,asset_id) VALUES(?,?)", (sid, a))
    audit(u, f"GRC: {len(ids)} asset(s) added to system #{sid} boundary"); return go(f"/grc/{sid}", f"{len(ids)} asset(s) added")

def _dl(body, name, mt):
    return StreamingResponse(iter([body]), media_type=mt, headers={"Content-Disposition": f"attachment; filename={name}"})
@router.get("/grc/{sid}/export/{what}")
def grc_export(sid: int, what: str, u=Depends(user)):
    require(u, *VIEW); s = _sys(sid); tag = re.sub(r"[^A-Za-z0-9_-]", "_", s["acronym"] or s["name"])[:40]
    X = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    fn = {"ssp.json": lambda: _dl(json.dumps(oscal_ssp(sid), indent=1).encode(), f"{tag}-ssp.json", "application/json"),
          "poam.json": lambda: _dl(json.dumps(oscal_poam(sid), indent=1).encode(), f"{tag}-poam.json", "application/json"),
          "ar.json": lambda: _dl(json.dumps(oscal_ar(sid), indent=1).encode(), f"{tag}-assessment-results.json", "application/json"),
          "emass-controls.xlsx": lambda: _dl(emass_controls(sid), f"{tag}-eMASS-control-information.xlsx", X),
          "emass-poam.xlsx": lambda: _dl(emass_poam(sid), f"{tag}-eMASS-POAM.xlsx", X)}.get(what)
    if not fn: raise HTTPException(404)
    audit(u, f"GRC: export {what} for system #{sid}")
    if what.endswith(".json"):
        doc = {"ssp.json": oscal_ssp, "poam.json": oscal_poam, "ar.json": oscal_ar}[what](sid)
        errs = validate_oscal(doc)
        r = _dl(json.dumps(doc, indent=1).encode(), {"ssp.json": f"{tag}-ssp.json", "poam.json": f"{tag}-poam.json", "ar.json": f"{tag}-assessment-results.json"}[what], "application/json")
        r.headers["X-OSCAL-Version"] = OSCAL_VERSION; r.headers["X-OSCAL-Valid"] = "yes" if not errs else f"no ({len(errs)} errors)"
        if errs: audit(u, f"GRC: OSCAL {what} system #{sid} failed schema check: {errs[0][:200]}")
        return r
    return fn()

@router.get("/grc/{sid}/oscal-check")
def grc_oscal_check(sid: int, u=Depends(user)):
    """Validate the SSP, POA&M and assessment results for this system against the NIST OSCAL JSON schemas."""
    require(u, *VIEW); _sys(sid)
    out = {}
    for k, f in (("ssp", oscal_ssp), ("poam", oscal_poam), ("assessment-results", oscal_ar)):
        e = validate_oscal(f(sid)); out[k] = {"valid": not e, "errors": e}
    audit(u, f"GRC: OSCAL schema check system #{sid}: " + ", ".join(f"{k}={'ok' if v['valid'] else 'errors'}" for k, v in out.items()))
    return JSONResponse({"oscal-version": OSCAL_VERSION, "catalog": catalog_label(), "valid": all(v["valid"] for v in out.values()), "models": out})

def tick(): pass
JINJA = {}


# ------------------------------------------------------------------ Live NIST SP 800-53 Rev 5 OSCAL Catalog Sync & Browser

_NIST_OSCAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS nist_oscal_catalog_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    title TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    oscal_version TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT '',
    families_count INTEGER NOT NULL DEFAULT 0,
    controls_count INTEGER NOT NULL DEFAULT 0,
    enhancements_count INTEGER NOT NULL DEFAULT 0,
    source_url TEXT NOT NULL DEFAULT '',
    synced_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS nist_oscal_controls (
    ctrl_id TEXT PRIMARY KEY,
    family_id TEXT NOT NULL DEFAULT '',
    family_title TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    ctrl_class TEXT NOT NULL DEFAULT '',
    enhancement_count INTEGER NOT NULL DEFAULT 0,
    parent_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_nist_oscal_family ON nist_oscal_controls(family_id, ctrl_id);
"""

_NIST_OSCAL_DEFAULT_URL = (
    "https://raw.githubusercontent.com/usnistgov/oscal-content/main/"
    "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog-min.json"
)
_NIST_OSCAL_ALLOWED_HOSTS = frozenset({"raw.githubusercontent.com"})
_NIST_OSCAL_ALLOWED_PREFIX = "/usnistgov/oscal-content/"
_NIST_OSCAL_MAX_BYTES = 25 * 1024 * 1024



from pydantic import BaseModel as _BaseModel


class NistOscalSyncIn(_BaseModel):
    source_url: str = ""

def ensure_nist_oscal_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_NIST_OSCAL_SCHEMA)


def fetch_nist_oscal_catalog(url: str = _NIST_OSCAL_DEFAULT_URL, *, timeout: int = 25) -> dict:
    """Fetch public-domain NIST SP 800-53 Rev 5 OSCAL JSON catalog from NIST's official oscal-content repo."""
    import urllib.parse
    import httpx

    target = (url or _NIST_OSCAL_DEFAULT_URL).strip()
    parsed = urllib.parse.urlparse(target)
    if (
        parsed.scheme != "https"
        or (parsed.hostname or "").lower() not in _NIST_OSCAL_ALLOWED_HOSTS
        or not (parsed.path or "").startswith(_NIST_OSCAL_ALLOWED_PREFIX)
        or ".." in (parsed.path or "")
    ):
        raise ValueError("NIST OSCAL URL must be https://raw.githubusercontent.com/usnistgov/oscal-content/...")

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            target,
            headers={"Accept": "application/json", "User-Agent": "MMIT-NIST-OSCAL/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _NIST_OSCAL_MAX_BYTES:
                    raise ValueError("NIST OSCAL catalog exceeded 25 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def sync_nist_oscal_catalog(*, url: str = _NIST_OSCAL_DEFAULT_URL, fetcher=None, audit_user=None) -> dict:
    """Parse and persist NIST SP 800-53 Rev 5 OSCAL catalog families, controls, and enhancements."""
    from .. import db as _db

    ensure_nist_oscal_schema()
    fn = fetcher or fetch_nist_oscal_catalog
    raw = fn(url)
    cat = raw.get("catalog") if isinstance(raw, dict) else None
    if not isinstance(cat, dict):
        raise ValueError("invalid OSCAL catalog payload (missing catalog object)")

    meta = cat.get("metadata") or {}
    title = str(meta.get("title") or "NIST SP 800-53 Rev 5")[:200]
    version = str(meta.get("version") or "")[:40]
    oscal_ver = str(meta.get("oscal-version") or "")[:40]
    last_mod = str(meta.get("last-modified") or "")[:40]

    groups = [g for g in (cat.get("groups") or []) if isinstance(g, dict)]
    rows = []
    controls_count = 0
    enhancements_count = 0

    for g in groups:
        fid = str(g.get("id") or "").upper()[:16]
        ftitle = str(g.get("title") or "")[:160]
        for c in (g.get("controls") or []):
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "").upper()[:32]
            ctitle = str(c.get("title") or "")[:200]
            cclass = str(c.get("class") or "SP800-53")[:40]
            enhs = [e for e in (c.get("controls") or []) if isinstance(e, dict)]
            if cid:
                controls_count += 1
                rows.append((cid, fid, ftitle, ctitle, cclass, len(enhs), ""))
            for e in enhs:
                eid = str(e.get("id") or "").upper()[:32]
                etitle = str(e.get("title") or "")[:200]
                eclass = str(e.get("class") or "SP800-53-enhancement")[:40]
                if eid:
                    enhancements_count += 1
                    rows.append((eid, fid, ftitle, etitle, eclass, 0, cid))

    synced = now()
    with _db.conn() as conn:
        conn.execute("DELETE FROM nist_oscal_controls")
        conn.executemany(
            "INSERT OR REPLACE INTO nist_oscal_controls"
            "(ctrl_id, family_id, family_title, title, ctrl_class, enhancement_count, parent_id) "
            "VALUES(?,?,?,?,?,?,?)",
            rows,
        )
        conn.execute(
            "INSERT OR REPLACE INTO nist_oscal_catalog_meta"
            "(id, title, version, oscal_version, last_modified, families_count, controls_count, enhancements_count, source_url, synced_at) "
            "VALUES(1,?,?,?,?,?,?,?,?,?)",
            (title, version, oscal_ver, last_mod, len(groups), controls_count, enhancements_count, url, synced),
        )

    if audit_user is not None:
        audit(
            audit_user,
            f"NIST SP 800-53 OSCAL sync: v{version} ({len(groups)} families, {controls_count} controls, {enhancements_count} enhancements)",
        )
    return {
        "provider": "nist/oscal-sp800-53-rev5",
        "title": title,
        "version": version,
        "oscal_version": oscal_ver,
        "last_modified": last_mod,
        "families_count": len(groups),
        "controls_count": controls_count,
        "enhancements_count": enhancements_count,
        "synced_at": synced,
    }


@router.post("/api/v1/compliance/nist-oscal-sync")
def api_nist_oscal_sync(request: Request):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    u = None
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:write")
    else:
        u = user(request)
        require(u, "Admin", "ISSO")
    try:
        return JSONResponse(sync_nist_oscal_catalog(audit_user=u))
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"NIST OSCAL sync failed: {str(exc)[:120]}")


@router.get("/api/v1/compliance/nist-oscal-status")
def api_nist_oscal_status(request: Request, family: str = "", q_text: str = "", limit: int = 100):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    ensure_nist_oscal_schema()
    meta = q("SELECT * FROM nist_oscal_catalog_meta WHERE id=1", one=True) or {}
    fams = q(
        "SELECT family_id, family_title, "
        "SUM(CASE WHEN parent_id='' THEN 1 ELSE 0 END) AS base_controls, "
        "SUM(CASE WHEN parent_id!='' THEN 1 ELSE 0 END) AS enhancements "
        "FROM nist_oscal_controls GROUP BY family_id, family_title ORDER BY family_id"
    )
    sql = "SELECT ctrl_id, family_id, family_title, title, ctrl_class, enhancement_count, parent_id FROM nist_oscal_controls WHERE 1=1"
    args = []
    if family.strip():
        sql += " AND family_id=?"
        args.append(family.strip().upper()[:16])
    if q_text.strip():
        like = f"%{q_text.strip()[:80]}%"
        sql += " AND (ctrl_id LIKE ? OR title LIKE ?)"
        args.extend([like, like])
    lim = max(1, min(int(limit or 100), 500))
    sql += " ORDER BY family_id, ctrl_id LIMIT ?"
    args.append(lim)
    ctrls = [dict(r) for r in q(sql, args)]
    return JSONResponse({
        "provider": "nist/oscal-sp800-53-rev5",
        "synced": bool(meta),
        "version": str(meta.get("version") or ""),
        "oscal_version": str(meta.get("oscal_version") or ""),
        "families_count": int(meta.get("families_count") or len(fams)),
        "controls_count": int(meta.get("controls_count") or 0),
        "enhancements_count": int(meta.get("enhancements_count") or 0),
        "synced_at": str(meta.get("synced_at") or ""),
        "families": [dict(f) for f in fams],
        "controls": ctrls,
    })


# ------------------------------------------------------------------ NIST SP 800-53 Rev 5 LOW / MODERATE / HIGH OSCAL Baseline Profiles

class NistOscalBaselineSyncIn(_BaseModel):
    baseline: str = "all"


_NIST_OSCAL_BASELINES_SCHEMA = """
CREATE TABLE IF NOT EXISTS nist_oscal_baseline_meta (
    baseline TEXT PRIMARY KEY,
    version TEXT NOT NULL DEFAULT '',
    oscal_version TEXT NOT NULL DEFAULT '',
    families_count INTEGER NOT NULL DEFAULT 0,
    controls_count INTEGER NOT NULL DEFAULT 0,
    enhancements_count INTEGER NOT NULL DEFAULT 0,
    synced_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS nist_oscal_baseline_controls (
    baseline TEXT NOT NULL,
    ctrl_id TEXT NOT NULL,
    family_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    is_enhancement INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(baseline, ctrl_id)
);
CREATE INDEX IF NOT EXISTS idx_nist_bl_fam ON nist_oscal_baseline_controls(baseline, family_id);
"""

_NIST_BASELINE_URLS = {
    "LOW": "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog-min.json",
    "MODERATE": "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog-min.json",
    "HIGH": "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog-min.json",
}


def ensure_nist_baseline_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_NIST_OSCAL_BASELINES_SCHEMA)


def sync_nist_oscal_baselines(baseline: str = "all", *, fetcher=None, audit_user=None) -> dict:
    """Sync official NIST SP 800-53 Rev 5 LOW, MODERATE, and/or HIGH OSCAL resolved-profile catalogs."""
    from .. import db as _db

    ensure_nist_baseline_schema()
    bl = (baseline or "all").strip().upper()
    targets = ("LOW", "MODERATE", "HIGH") if bl == "ALL" else (bl,)
    for t in targets:
        if t not in _NIST_BASELINE_URLS:
            raise ValueError("baseline must be one of: all, LOW, MODERATE, HIGH")

    fn = fetcher or fetch_nist_oscal_catalog
    synced = now()
    summary = {}
    for t in targets:
        raw = fn(_NIST_BASELINE_URLS[t])
        cat = raw.get("catalog") if isinstance(raw, dict) else None
        if not isinstance(cat, dict):
            raise ValueError(f"invalid OSCAL baseline payload for {t}")
        meta = cat.get("metadata") or {}
        ver = str(meta.get("version") or "")[:40]
        over = str(meta.get("oscal-version") or "")[:40]
        groups = [g for g in (cat.get("groups") or []) if isinstance(g, dict)]
        rows = []
        bc = 0
        ec = 0
        for g in groups:
            fid = str(g.get("id") or "").upper()[:16]
            for c in (g.get("controls") or []):
                if not isinstance(c, dict):
                    continue
                cid = str(c.get("id") or "").upper()[:32]
                ctitle = str(c.get("title") or "")[:200]
                if cid:
                    bc += 1
                    rows.append((t, cid, fid, ctitle, 0))
                for e in (c.get("controls") or []):
                    if not isinstance(e, dict):
                        continue
                    eid = str(e.get("id") or "").upper()[:32]
                    etitle = str(e.get("title") or "")[:200]
                    if eid:
                        ec += 1
                        rows.append((t, eid, fid, etitle, 1))
        with _db.conn() as conn:
            conn.execute("DELETE FROM nist_oscal_baseline_controls WHERE baseline=?", (t,))
            conn.executemany(
                "INSERT OR REPLACE INTO nist_oscal_baseline_controls(baseline, ctrl_id, family_id, title, is_enhancement) "
                "VALUES(?,?,?,?,?)",
                rows,
            )
            conn.execute(
                "INSERT OR REPLACE INTO nist_oscal_baseline_meta"
                "(baseline, version, oscal_version, families_count, controls_count, enhancements_count, synced_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (t, ver, over, len(groups), bc, ec, synced),
            )
        summary[t] = {
            "version": ver,
            "oscal_version": over,
            "families_count": len(groups),
            "controls_count": bc,
            "enhancements_count": ec,
        }

    if audit_user is not None:
        audit(audit_user, f"NIST SP 800-53 OSCAL baseline sync ({bl}): " + ", ".join(f"{k}={v['controls_count']}+{v['enhancements_count']}" for k, v in summary.items()))
    return {"provider": "nist/oscal-sp800-53-baselines", "baselines": summary, "synced_at": synced}


@router.post("/api/v1/compliance/nist-oscal-baselines/sync")
def api_nist_oscal_baselines_sync(request: Request, baseline: str = "all"):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    u = None
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:write")
    else:
        u = user(request)
        require(u, "Admin", "ISSO")
    try:
        return JSONResponse(sync_nist_oscal_baselines(baseline=baseline, audit_user=u))
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"NIST OSCAL baseline sync failed: {str(exc)[:120]}")


@router.get("/api/v1/compliance/nist-oscal-baselines")
def api_nist_oscal_baselines(request: Request, baseline: str = "", family: str = "", limit: int = 100):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    ensure_nist_baseline_schema()
    metas = [dict(r) for r in q("SELECT * FROM nist_oscal_baseline_meta ORDER BY CASE baseline WHEN 'LOW' THEN 1 WHEN 'MODERATE' THEN 2 WHEN 'HIGH' THEN 3 ELSE 4 END")]
    sql = "SELECT baseline, ctrl_id, family_id, title, is_enhancement FROM nist_oscal_baseline_controls WHERE 1=1"
    args = []
    if baseline.strip():
        sql += " AND baseline=?"
        args.append(baseline.strip().upper()[:16])
    if family.strip():
        sql += " AND family_id=?"
        args.append(family.strip().upper()[:16])
    lim = max(1, min(int(limit or 100), 500))
    sql += " ORDER BY baseline, family_id, ctrl_id LIMIT ?"
    args.append(lim)
    ctrls = [dict(r) for r in q(sql, args)]
    return JSONResponse({"provider": "nist/oscal-sp800-53-baselines", "baselines": metas, "controls": ctrls, "count": len(ctrls)})


# ------------------------------------------------------------------ Automated CMMC L2 / FedRAMP SSP & POA&M Evidence Pack Generator

def build_compliance_evidence_pack(framework: str = "CMMC-L2", *, org_id: int | None = None) -> dict:
    """Assemble live cross-module auditor evidence (CMDB, SBOM/KEV/EPSS, OS EOL, NIST OSCAL, certs, findings, firewalls)."""
    fw = (framework or "CMMC-L2").strip().upper()
    if fw not in ("CMMC-L2", "FEDRAMP-MODERATE", "FEDRAMP-HIGH", "NIST-800-53"):
        raise ValueError("framework must be one of: CMMC-L2, FEDRAMP-MODERATE, FEDRAMP-HIGH, NIST-800-53")

    def _safe_count(sql: str, params: tuple = ()) -> int:
        try:
            row = q(sql, params, one=True)
            return int(row["n"]) if row and row.get("n") is not None else 0
        except Exception:
            return 0

    def _safe_rows(sql: str, params: tuple = ()) -> list[dict]:
        try:
            return [dict(r) for r in q(sql, params)]
        except Exception:
            return []

    org_w = " WHERE org_id=?" if org_id else ""
    org_p = (org_id,) if org_id else ()

    assets_total = _safe_count(f"SELECT COUNT(*) n FROM assets{org_w}", org_p)
    open_findings = _safe_count(
        "SELECT COUNT(*) n FROM findings WHERE status IN ('Open','Pending Verification')" + (" AND asset_id IN (SELECT id FROM assets WHERE org_id=?)" if org_id else ""),
        org_p,
    )
    poam_items = _safe_count(
        "SELECT COUNT(*) n FROM findings WHERE disposition='POA&M'" + (" AND asset_id IN (SELECT id FROM assets WHERE org_id=?)" if org_id else ""),
        org_p,
    )
    sbom_snaps = _safe_count("SELECT COUNT(*) n FROM agent_sbom_snapshots")
    sbom_vulns = _safe_count("SELECT COUNT(*) n FROM sbom_osv_findings")
    kev_entries = _safe_count("SELECT COUNT(*) n FROM kev_catalog_entries")
    eol_total = _safe_count("SELECT COUNT(*) n FROM asset_eol_status")
    eol_expired = _safe_count("SELECT COUNT(*) n FROM asset_eol_status WHERE status='eol'")
    oscal_controls = _safe_count("SELECT COUNT(*) n FROM nist_oscal_controls")
    linux_advisories = _safe_count("SELECT COUNT(*) n FROM sbom_linux_advisories")
    bgp_audits = _safe_count("SELECT COUNT(*) n FROM net_intel_bgp_origin_cache")
    ioc_indicators = _safe_count("SELECT COUNT(*) n FROM net_intel_ioc_feed")
    certs_tracked = _safe_count("SELECT COUNT(*) n FROM tls_certs")

    domains = [
        {
            "domain": "Asset & Configuration Management (CM-8 / CM-2)",
            "controls": ["CM-2", "CM-6", "CM-8"],
            "status": "evidence_present" if assets_total > 0 else "needs_data",
            "metrics": {"cmdb_assets": assets_total, "os_eol_tracked": eol_total, "os_eol_expired": eol_expired},
        },
        {
            "domain": "Vulnerability & Supply-Chain Remediation (RA-5 / SI-2 / SR-3)",
            "controls": ["RA-5", "SI-2", "SR-3"],
            "status": "evidence_present" if (sbom_snaps > 0 or kev_entries > 0 or linux_advisories > 0) else "needs_data",
            "metrics": {
                "agent_sbom_snapshots": sbom_snaps,
                "sbom_osv_findings": sbom_vulns,
                "cisa_kev_catalog_entries": kev_entries,
                "linux_oss_advisories": linux_advisories,
            },
        },
        {
            "domain": "Boundary Protection & Routing Security (SC-7 / SC-8)",
            "controls": ["SC-7", "SC-8", "SC-12"],
            "status": "evidence_present" if (bgp_audits > 0 or ioc_indicators > 0 or certs_tracked > 0) else "needs_data",
            "metrics": {"bgp_manrs_audits": bgp_audits, "edl_ioc_indicators": ioc_indicators, "tls_certs_tracked": certs_tracked},
        },
        {
            "domain": "Continuous Monitoring & POA&M Governance (CA-5 / CA-7)",
            "controls": ["CA-5", "CA-7", "PL-2"],
            "status": "evidence_present" if (oscal_controls > 0 or open_findings > 0 or poam_items > 0) else "needs_data",
            "metrics": {"nist_oscal_controls_cached": oscal_controls, "open_findings": open_findings, "poam_items": poam_items},
        },
    ]
    covered = sum(1 for d in domains if d["status"] == "evidence_present")
    readiness_pct = int(round((covered / len(domains)) * 100)) if domains else 0

    return {
        "framework": fw,
        "generated_at": now(),
        "org_id": org_id,
        "readiness_pct": readiness_pct,
        "domains_with_evidence": covered,
        "domains_total": len(domains),
        "domains": domains,
    }


@router.get("/api/v1/compliance/evidence-pack")
def api_compliance_evidence_pack(request: Request, framework: str = "CMMC-L2", org: int = 0):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    org_id = org or None
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "compliance:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        if org_id and 0 not in allowed and org_id not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        if not org_id and 0 not in allowed:
            org_id = next(iter(allowed), None)
    else:
        u = user(request)
        require(u, *VIEW)

    try:
        return JSONResponse(build_compliance_evidence_pack(framework=framework, org_id=org_id))
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc))


# ------------------------------------------------------------------ NIST SP 800-53 CP-9 / CP-10 Automated Backup Restore-Test Compliance

class BackupRestoreTestIn(_BaseModel):
    target_label: str = "primary-sqlite"
    rpo_target_hours: int = 24
    rto_target_ms: int = 60000


_BACKUP_RESTORE_SCHEMA = """
CREATE TABLE IF NOT EXISTS cp9_backup_restore_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_label TEXT NOT NULL DEFAULT 'primary-sqlite',
    status TEXT NOT NULL DEFAULT 'pass',
    integrity_ok INTEGER NOT NULL DEFAULT 1,
    tables_verified INTEGER NOT NULL DEFAULT 0,
    rto_ms INTEGER NOT NULL DEFAULT 0,
    rpo_target_hours INTEGER NOT NULL DEFAULT 24,
    rto_target_ms INTEGER NOT NULL DEFAULT 60000,
    snapshot_bytes INTEGER NOT NULL DEFAULT 0,
    snapshot_sha256 TEXT NOT NULL DEFAULT '',
    nist_controls TEXT NOT NULL DEFAULT 'CP-9,CP-10',
    tested_by TEXT NOT NULL DEFAULT 'system',
    tested_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_br_tests_ts ON cp9_backup_restore_verifications(tested_at DESC);
"""


def ensure_backup_restore_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_BACKUP_RESTORE_SCHEMA)


def run_backup_restore_test(
    target_label: str = "primary-sqlite",
    *,
    rpo_target_hours: int = 24,
    rto_target_ms: int = 60000,
    tested_by: str = "system",
    audit_user=None,
) -> dict:
    """Execute a live non-destructive SQLite snapshot restore test (PRAGMA integrity_check + schema count + SHA-256 + RTO ms)."""
    import hashlib
    import os
    import sqlite3
    import tempfile
    import time
    from .. import db as _db

    ensure_backup_restore_schema()
    label = (target_label or "primary-sqlite").strip()[:80]
    rpo_h = max(1, min(int(rpo_target_hours or 24), 720))
    rto_lim = max(100, min(int(rto_target_ms or 60000), 3600000))

    t0 = time.monotonic()
    tables_verified = 0
    integrity_ok = 0
    snap_bytes = 0
    snap_sha = ""
    with tempfile.TemporaryDirectory(prefix="mmit-restore-test-") as td:
        snap_path = os.path.join(td, "restore-verify.db")
        with _db.conn() as src_conn:
            dst_conn = sqlite3.connect(snap_path)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
        snap_bytes = os.path.getsize(snap_path)
        h = hashlib.sha256()
        with open(snap_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        snap_sha = h.hexdigest()

        vconn = sqlite3.connect(f"file:{snap_path}?mode=ro", uri=True)
        try:
            chk = vconn.execute("PRAGMA integrity_check").fetchone()
            integrity_ok = 1 if chk and str(chk[0]).lower() == "ok" else 0
            row = vconn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()
            tables_verified = int(row[0]) if row else 0
        finally:
            vconn.close()

    rto_ms = int(round((time.monotonic() - t0) * 1000))
    status = "pass" if (integrity_ok == 1 and tables_verified > 0 and rto_ms <= rto_lim) else "fail"
    ts = now()
    ex(
        "INSERT INTO cp9_backup_restore_verifications"
        "(target_label, status, integrity_ok, tables_verified, rto_ms, rpo_target_hours, rto_target_ms, snapshot_bytes, snapshot_sha256, nist_controls, tested_by, tested_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (label, status, integrity_ok, tables_verified, rto_ms, rpo_h, rto_lim, snap_bytes, snap_sha, "CP-9,CP-10", str(tested_by)[:80], ts),
    )
    if audit_user is not None:
        audit(audit_user, f"CP-9 backup restore test ({label}): status={status} tables={tables_verified} rto_ms={rto_ms}")
    return {
        "target_label": label,
        "status": status,
        "integrity_ok": bool(integrity_ok),
        "tables_verified": tables_verified,
        "rto_ms": rto_ms,
        "rpo_target_hours": rpo_h,
        "rto_target_ms": rto_lim,
        "snapshot_bytes": snap_bytes,
        "snapshot_sha256": snap_sha,
        "nist_controls": ["CP-9", "CP-10"],
        "tested_at": ts,
    }


@router.post("/api/v1/compliance/backup-restore-tests")
def api_run_backup_restore_test(request: Request, target_label: str = "primary-sqlite", rpo_target_hours: int = 24, rto_target_ms: int = 60000):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    u = None
    who = "api"
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:write")
    else:
        u = user(request)
        require(u, "Admin", "ISSO")
        who = u.get("username") or "admin"
    return JSONResponse(
        run_backup_restore_test(
            target_label=target_label,
            rpo_target_hours=rpo_target_hours,
            rto_target_ms=rto_target_ms,
            tested_by=who,
            audit_user=u,
        )
    )


@router.get("/api/v1/compliance/backup-restore-tests")
def api_list_cp9_backup_restore_verifications(request: Request, limit: int = 25):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    ensure_backup_restore_schema()
    lim = max(1, min(int(limit or 25), 200))
    rows = [dict(r) for r in q("SELECT * FROM cp9_backup_restore_verifications ORDER BY id DESC LIMIT ?", (lim,))]
    total = len(rows)
    passed = sum(1 for r in rows if r.get("status") == "pass")
    pass_rate = int(round((passed / total) * 100)) if total else 0
    return JSONResponse({
        "nist_controls": ["CP-9", "CP-10"],
        "cp9_compliant": bool(total > 0 and rows[0].get("status") == "pass"),
        "pass_rate_pct": pass_rate,
        "last_verified_at": rows[0]["tested_at"] if rows else "",
        "tests": rows,
        "count": total,
    })


from datetime import datetime, timezone
from fastapi.responses import PlainTextResponse

def _parse_iso_dt(val: str):
    if not val:
        return None
    s = str(val).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            if fmt is None:
                dt = datetime.fromisoformat(s)
            else:
                dt = datetime.strptime(s[:19], fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            continue
    return None


def audit_pki_tls_lifecycle(warning_days: int = 30, max_lifetime_days: int = 47) -> dict:
    """Audit PKI & TLS certificates against NIST SP 800-52r2, FIPS 140-3 key sizes, CA/B Forum 47-day readiness, and PQC posture."""
    now_dt = datetime.now(timezone.utc)
    warn_d = max(1, min(int(warning_days or 30), 365))
    max_life = max(7, min(int(max_lifetime_days or 47), 825))

    rows = [
        dict(r)
        for r in q(
            "SELECT id, name, host, port, subject, issuer, key_type, key_size, sig_alg, "
            "not_before, not_after, auto_renew, renew_days, status, owner_group "
            "FROM certs ORDER BY id ASC"
        )
    ]

    items = []
    expired_count = 0
    expiring_soon_count = 0
    weak_crypto_count = 0
    unautomated_count = 0
    cab_47day_ready_count = 0
    pqc_ready_count = 0
    total_penalty = 0

    for c in rows:
        findings = []
        penalty = 0
        nb = _parse_iso_dt(c.get("not_before") or "")
        na = _parse_iso_dt(c.get("not_after") or "")
        days_left = None
        validity_days = None

        if na is not None:
            days_left = int((na - now_dt).total_seconds() // 86400)
            if days_left < 0:
                expired_count += 1
                findings.append({"severity": "critical", "code": "CERT_EXPIRED", "detail": f"Expired {abs(days_left)}d ago"})
                penalty += 30
            elif days_left <= 14:
                expiring_soon_count += 1
                findings.append({"severity": "high", "code": "CERT_EXPIRING_14D", "detail": f"Expires in {days_left}d"})
                penalty += 18
            elif days_left <= warn_d:
                expiring_soon_count += 1
                findings.append({"severity": "medium", "code": "CERT_EXPIRING_SOON", "detail": f"Expires in {days_left}d (<= {warn_d}d)"})
                penalty += 10

        if nb is not None and na is not None and na > nb:
            validity_days = int((na - nb).total_seconds() // 86400)
            if validity_days <= max_life:
                cab_47day_ready_count += 1
            else:
                findings.append({
                    "severity": "low",
                    "code": "EXCEEDS_CAB_47DAY",
                    "detail": f"Lifetime {validity_days}d exceeds {max_life}d CA/B Forum target",
                })
                penalty += 4

        kt = str(c.get("key_type") or "").upper()
        ks = int(c.get("key_size") or 0)
        sig = str(c.get("sig_alg") or "").lower()

        is_pqc = any(tok in kt or tok in sig for tok in ("ML-DSA", "MLDSA", "DILITHIUM", "SLH-DSA", "FALCON", "HYBRID"))
        if is_pqc:
            pqc_ready_count += 1

        weak = False
        if "md5" in sig or "sha1" in sig or "sha-1" in sig:
            weak = True
            findings.append({"severity": "critical", "code": "WEAK_SIG_ALG", "detail": f"Deprecated signature algorithm: {c.get('sig_alg')}"})
            penalty += 25
        if "RSA" in kt and ks and ks < 2048:
            weak = True
            findings.append({"severity": "critical", "code": "WEAK_RSA_KEY", "detail": f"RSA-{ks} below NIST SP 800-52r2 2048-bit floor"})
            penalty += 25
        elif ("EC" in kt or "ECDSA" in kt) and ks and ks < 256:
            weak = True
            findings.append({"severity": "high", "code": "WEAK_EC_KEY", "detail": f"ECDSA-{ks} below P-256 floor"})
            penalty += 20
        if weak:
            weak_crypto_count += 1

        auto_renew = bool(c.get("auto_renew"))
        if not auto_renew:
            unautomated_count += 1
            findings.append({"severity": "medium", "code": "NO_AUTO_RENEW", "detail": "Manual renewal only; enable ACME/EST/SCEP automation"})
            penalty += 8

        cert_score = max(0, 100 - penalty)
        total_penalty += penalty
        items.append({
            "id": c.get("id"),
            "name": c.get("name") or c.get("host") or f"cert-{c.get('id')}",
            "host": c.get("host") or "",
            "port": c.get("port") or 443,
            "issuer": c.get("issuer") or "",
            "key_type": kt or "UNKNOWN",
            "key_size": ks,
            "sig_alg": c.get("sig_alg") or "",
            "days_left": days_left,
            "validity_days": validity_days,
            "auto_renew": auto_renew,
            "pqc_ready": is_pqc,
            "score": cert_score,
            "findings": findings,
        })

    total = len(items)
    score = max(0, int(round(100 - (total_penalty / max(1, total))))) if total else 100
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-52 Rev 2", "FIPS 140-3", "CA/B Forum 47-Day Lifecycle", "NIST PQC ML-DSA"],
        "summary": {
            "total_certs": total,
            "score": score,
            "grade": grade,
            "expired_count": expired_count,
            "expiring_soon_count": expiring_soon_count,
            "weak_crypto_count": weak_crypto_count,
            "unautomated_count": unautomated_count,
            "cab_47day_ready_count": cab_47day_ready_count,
            "pqc_ready_count": pqc_ready_count,
        },
        "thresholds": {"warning_days": warn_d, "max_lifetime_days": max_life},
        "certificates": items,
    }


def _pki_tls_audit_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# PKI & TLS Certificate Lifecycle Compliance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Certificates Audited:** {s['total_certs']}",
        f"- **Expired / Expiring Soon:** {s['expired_count']} / {s['expiring_soon_count']}",
        f"- **Weak Crypto (NIST 800-52r2):** {s['weak_crypto_count']}",
        f"- **Manual Renewal (No Auto-Renew):** {s['unautomated_count']}",
        f"- **CA/B Forum 47-Day Ready:** {s['cab_47day_ready_count']} / {s['total_certs']}",
        f"- **PQC / Hybrid Ready:** {s['pqc_ready_count']} / {s['total_certs']}",
        "",
        "| Certificate | Host | Key | Days Left | Auto-Renew | Score | Findings |",
        "|---|---|---|---:|---|---:|---|",
    ]
    for item in report["certificates"]:
        f_txt = ", ".join(f["code"] for f in item["findings"]) or "CLEAN"
        dl = str(item["days_left"]) if item["days_left"] is not None else "n/a"
        lines.append(
            f"| {item['name']} | {item['host']}:{item['port']} | {item['key_type']}-{item['key_size']} | {dl} | {'yes' if item['auto_renew'] else 'no'} | {item['score']} | {f_txt} |"
        )
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/pki-tls-audit")
def api_pki_tls_lifecycle_audit(request: Request, warning_days: int = 30, max_lifetime_days: int = 47, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_pki_tls_lifecycle(warning_days=warning_days, max_lifetime_days=max_lifetime_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_pki_tls_audit_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_identity_zero_trust(max_token_days: int = 90) -> dict:
    """Audit Identity & Privileged Access against NIST SP 800-53 AC-2/AC-6/IA-2(1) and CISA Zero Trust Maturity Model."""
    now_dt = datetime.now(timezone.utc)
    now_ts = now_dt.timestamp()
    max_tok_d = max(1, min(int(max_token_days or 90), 365))

    users = []
    try:
        users = [dict(r) for r in q("SELECT id, username, groups, source FROM users ORDER BY id ASC")]
    except Exception:
        users = []

    orgs = []
    try:
        orgs = [dict(r) for r in q("SELECT id, name, require_mfa FROM orgs ORDER BY id ASC")]
    except Exception:
        orgs = []

    clients = []
    try:
        clients = [dict(r) for r in q("SELECT id, name, client_id, scopes, disabled FROM api_clients ORDER BY id ASC")]
    except Exception:
        clients = []

    tokens = []
    try:
        tokens = [dict(r) for r in q("SELECT client_id, scopes, exp FROM api_tokens")]
    except Exception:
        tokens = []

    findings = []
    penalty = 0

    total_users = len(users)
    priv_users = [u for u in users if any(g.strip().lower() in ("admin", "isso", "superadmin") for g in str(u.get("groups") or "").split(","))]
    local_priv_users = [u for u in priv_users if str(u.get("source") or "local").lower() == "local"]

    if total_users > 0 and (len(priv_users) / total_users) > 0.35 and len(priv_users) >= 2:
        findings.append({
            "severity": "medium",
            "control": "AC-6",
            "code": "PRIVILEGED_SPRAWL",
            "detail": f"{len(priv_users)}/{total_users} accounts hold Admin/ISSO privileges (>35% threshold)",
        })
        penalty += 12

    if local_priv_users:
        findings.append({
            "severity": "medium",
            "control": "IA-2(1)",
            "code": "LOCAL_PRIVILEGED_ACCOUNTS",
            "detail": f"{len(local_priv_users)} privileged account(s) use local auth instead of federated SSO/OIDC",
        })
        penalty += min(15, 5 * len(local_priv_users))

    orgs_without_mfa = [o for o in orgs if not int(o.get("require_mfa") or 0)]
    if orgs_without_mfa:
        findings.append({
            "severity": "high",
            "control": "IA-2(1)",
            "code": "ORG_MFA_NOT_ENFORCED",
            "detail": f"{len(orgs_without_mfa)}/{len(orgs)} org(s) do not enforce mandatory MFA",
        })
        penalty += min(25, 12 * len(orgs_without_mfa))

    active_clients = [c for c in clients if not int(c.get("disabled") or 0)]
    broad_clients = [
        c for c in active_clients
        if "*" in str(c.get("scopes") or "") or ":write" in str(c.get("scopes") or "")
    ]
    if broad_clients:
        findings.append({
            "severity": "medium",
            "control": "AC-6(1)",
            "code": "BROAD_API_CLIENT_SCOPES",
            "detail": f"{len(broad_clients)} active API client(s) hold wildcard or write scopes",
        })
        penalty += min(18, 6 * len(broad_clients))

    long_lived_tokens = 0
    expired_tokens = 0
    for tk in tokens:
        exp = float(tk.get("exp") or 0)
        if exp <= 0:
            long_lived_tokens += 1
        elif exp < now_ts:
            expired_tokens += 1
        elif (exp - now_ts) > (max_tok_d * 86400):
            long_lived_tokens += 1

    if long_lived_tokens:
        findings.append({
            "severity": "high",
            "control": "AC-2",
            "code": "LONG_LIVED_API_TOKENS",
            "detail": f"{long_lived_tokens} API token(s) exceed {max_tok_d}-day TTL or have no expiry",
        })
        penalty += min(20, 10 * long_lived_tokens)

    if expired_tokens:
        findings.append({
            "severity": "low",
            "control": "AC-2(3)",
            "code": "STALE_EXPIRED_TOKENS",
            "detail": f"{expired_tokens} expired token(s) remain unpurged in api_tokens",
        })
        penalty += 5

    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    zt_stage = "Optimal" if score >= 90 else ("Advanced" if score >= 75 else ("Initial" if score >= 55 else "Traditional"))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-53 AC-2/AC-6/IA-2(1)", "CISA Zero Trust Maturity Model (Identity)"],
        "summary": {
            "score": score,
            "grade": grade,
            "zero_trust_stage": zt_stage,
            "total_users": total_users,
            "privileged_users": len(priv_users),
            "local_privileged_users": len(local_priv_users),
            "orgs_without_mfa": len(orgs_without_mfa),
            "active_api_clients": len(active_clients),
            "broad_api_clients": len(broad_clients),
            "long_lived_tokens": long_lived_tokens,
            "expired_tokens": expired_tokens,
            "finding_count": len(findings),
        },
        "findings": findings,
    }


def _identity_zero_trust_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Zero Trust Identity & Privileged Access Compliance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']}, CISA ZT Stage: {s['zero_trust_stage']})",
        f"- **Users / Privileged / Local-Priv:** {s['total_users']} / {s['privileged_users']} / {s['local_privileged_users']}",
        f"- **Orgs Missing Mandatory MFA:** {s['orgs_without_mfa']}",
        f"- **Active API Clients / Broad-Scope:** {s['active_api_clients']} / {s['broad_api_clients']}",
        f"- **Long-Lived / Expired Tokens:** {s['long_lived_tokens']} / {s['expired_tokens']}",
        "",
        "| Severity | Control | Code | Detail |",
        "|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | AC-2/IA-2 | CLEAN | No identity or privileged-access findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/identity-zero-trust-audit")
def api_identity_zero_trust_audit(request: Request, max_token_days: int = 90, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_identity_zero_trust(max_token_days=max_token_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_identity_zero_trust_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def build_server_readiness_bundle() -> dict:
    """Unified CISO/ISSO Server & Infrastructure Audit Readiness Bundle aggregating Fleet Drift, PKI/TLS, Container NIST 800-190, Zero Trust Identity, and CP-9 Backup Verification."""
    from . import sbom as _sbom, tenancy as _tenancy

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fleet = _sbom.compute_fleet_drift_audit()
    pki = audit_pki_tls_lifecycle()
    containers = _sbom.audit_container_nist800190()
    identity = audit_identity_zero_trust()

    ensure_backup_restore_schema()
    cp9_rows = [dict(r) for r in q("SELECT * FROM cp9_backup_restore_verifications ORDER BY id DESC LIMIT 10")]
    cp9_passed = sum(1 for r in cp9_rows if r.get("status") == "pass")
    cp9_score = int(round((cp9_passed / len(cp9_rows)) * 100)) if cp9_rows else 0
    cp9_compliant = bool(cp9_rows and cp9_rows[0].get("status") == "pass")

    fleet_score = int((fleet.get("summary") or {}).get("fleet_score", 100))
    pki_score = int((pki.get("summary") or {}).get("score", 100))
    container_score = int((containers.get("summary") or {}).get("score", 100))
    identity_score = int((identity.get("summary") or {}).get("score", 100))

    # Weighted composite readiness score (equal 20% across 5 pillars)
    composite = int(round((fleet_score + pki_score + container_score + identity_score + cp9_score) / 5.0))
    grade = "A" if composite >= 90 else ("B" if composite >= 80 else ("C" if composite >= 70 else ("D" if composite >= 60 else "F")))
    readiness = "READY" if composite >= 85 and cp9_compliant else ("CONDITIONAL" if composite >= 65 else "AT_RISK")

    priorities = []
    if not cp9_compliant:
        priorities.append({"pillar": "backup_cp9", "severity": "high", "action": "Run POST /api/v1/compliance/backup-restore-tests to establish NIST CP-9/CP-10 restore evidence"})
    if (pki.get("summary") or {}).get("expired_count", 0) > 0:
        priorities.append({"pillar": "pki_tls", "severity": "critical", "action": f"Renew {pki['summary']['expired_count']} expired TLS certificate(s)"})
    if (pki.get("summary") or {}).get("weak_crypto_count", 0) > 0:
        priorities.append({"pillar": "pki_tls", "severity": "critical", "action": f"Replace {pki['summary']['weak_crypto_count']} weak-crypto certificate(s) (NIST SP 800-52r2)"})
    if (containers.get("summary") or {}).get("privileged_count", 0) > 0:
        priorities.append({"pillar": "containers_800190", "severity": "critical", "action": f"Remove privileged/root flags from {containers['summary']['privileged_count']} container workload(s)"})
    if (identity.get("summary") or {}).get("orgs_without_mfa", 0) > 0:
        priorities.append({"pillar": "identity_zt", "severity": "high", "action": f"Enforce mandatory MFA on {identity['summary']['orgs_without_mfa']} organization(s)"})
    if (identity.get("summary") or {}).get("long_lived_tokens", 0) > 0:
        priorities.append({"pillar": "identity_zt", "severity": "high", "action": f"Rotate {identity['summary']['long_lived_tokens']} API token(s) exceeding 90-day TTL"})

    return {
        "generated_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 Rev 5 (AC-2, AC-6, CM-2, CP-9, CP-10, IA-2, SC-7, SI-2)",
            "NIST SP 800-52 Rev 2 & CA/B Forum 47-Day Lifecycle",
            "NIST SP 800-190 Container Security Guide",
            "CISA Zero Trust Maturity Model",
        ],
        "summary": {
            "composite_score": composite,
            "grade": grade,
            "readiness_status": readiness,
            "cp9_compliant": cp9_compliant,
            "priority_count": len(priorities),
        },
        "pillars": {
            "fleet_drift": {"score": fleet_score, "summary": fleet.get("summary") or {}},
            "pki_tls": {"score": pki_score, "summary": pki.get("summary") or {}},
            "containers_800190": {"score": container_score, "summary": containers.get("summary") or {}},
            "identity_zt": {"score": identity_score, "summary": identity.get("summary") or {}},
            "backup_cp9": {"score": cp9_score, "compliant": cp9_compliant, "tests_recorded": len(cp9_rows)},
        },
        "priorities": priorities,
    }


def _server_readiness_bundle_markdown(bundle: dict) -> str:
    s = bundle["summary"]
    p = bundle["pillars"]
    lines = [
        "# Enterprise Server & Infrastructure Audit Readiness Bundle",
        "",
        f"- **Generated At:** {bundle['generated_at']}",
        f"- **Composite Score:** {s['composite_score']}/100 (Grade {s['grade']}, Status: {s['readiness_status']})",
        f"- **NIST CP-9 Backup Restore Compliant:** {'yes' if s['cp9_compliant'] else 'no'}",
        "",
        "| Pillar | Score |",
        "|---|---:|",
        f"| Fleet Patch & Compliance Drift | {p['fleet_drift']['score']}/100 |",
        f"| PKI / TLS Lifecycle (NIST 800-52r2 & PQC) | {p['pki_tls']['score']}/100 |",
        f"| Container Runtime & Supply Chain (NIST 800-190) | {p['containers_800190']['score']}/100 |",
        f"| Zero Trust Identity & Privileged Access | {p['identity_zt']['score']}/100 |",
        f"| Backup Restore Verification (NIST CP-9/CP-10) | {p['backup_cp9']['score']}/100 |",
        "",
        "## Top Remediation Priorities",
        "",
    ]
    if bundle["priorities"]:
        for pr in bundle["priorities"]:
            lines.append(f"- **[{pr['severity'].upper()}] ({pr['pillar']})** {pr['action']}")
    else:
        lines.append("- None — all five server/infrastructure compliance pillars are clean.")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/server-readiness-bundle")
def api_server_readiness_bundle(request: Request, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    bundle = build_server_readiness_bundle()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_server_readiness_bundle_markdown(bundle), media_type="text/markdown; charset=utf-8")
    return JSONResponse(bundle)


def audit_change_control_cm3() -> dict:
    """Audit Change Management & Automation Governance against NIST SP 800-53 CM-3/CM-4/CM-5 and SOC 2 CC8.1."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    changes = []
    try:
        changes = [
            dict(r)
            for r in q(
                "SELECT id, title, change_type, risk, requester, start, end, status, backout, ticket_id "
                "FROM changes ORDER BY id ASC"
            )
        ]
    except Exception:
        changes = []

    jobs = []
    try:
        jobs = [
            dict(r)
            for r in q(
                "SELECT id, change_id, playbook, status, check_mode, ts, finished "
                "FROM ansible_jobs ORDER BY id ASC"
            )
        ]
    except Exception:
        jobs = []

    findings = []
    penalty = 0

    total_changes = len(changes)
    missing_backout = [c for c in changes if not str(c.get("backout") or "").strip()]
    emergency_changes = [c for c in changes if str(c.get("change_type") or "").strip().lower() == "emergency"]
    high_risk_unapproved = [
        c for c in changes
        if str(c.get("risk") or "").strip().lower() in ("high", "critical")
        and str(c.get("status") or "").strip().lower() in ("implemented", "completed", "closed", "in progress")
        and not c.get("ticket_id")
    ]

    if missing_backout:
        findings.append({
            "severity": "high",
            "control": "CM-3",
            "code": "MISSING_BACKOUT_PLAN",
            "detail": f"{len(missing_backout)}/{total_changes} change record(s) lack a documented rollback/backout plan",
        })
        penalty += min(25, 8 * len(missing_backout))

    if total_changes > 0 and (len(emergency_changes) / total_changes) > 0.25:
        findings.append({
            "severity": "medium",
            "control": "CM-3(2)",
            "code": "HIGH_EMERGENCY_CHANGE_RATIO",
            "detail": f"{len(emergency_changes)}/{total_changes} changes ({int(round(len(emergency_changes)/total_changes*100))}%) are Emergency bypasses (>25% threshold)",
        })
        penalty += 15

    if high_risk_unapproved:
        findings.append({
            "severity": "critical",
            "control": "CM-4",
            "code": "HIGH_RISK_UNLINKED_CHANGE",
            "detail": f"{len(high_risk_unapproved)} high/critical active or completed change(s) have no linked ticket/CAB reference",
        })
        penalty += min(30, 15 * len(high_risk_unapproved))

    total_jobs = len(jobs)
    failed_jobs = [j for j in jobs if str(j.get("status") or "").strip().lower() in ("failed", "error")]
    unlinked_live_jobs = [j for j in jobs if not j.get("change_id") and not int(j.get("check_mode") or 0)]

    if failed_jobs:
        findings.append({
            "severity": "medium",
            "control": "CM-5",
            "code": "FAILED_AUTOMATION_JOBS",
            "detail": f"{len(failed_jobs)}/{total_jobs} Ansible automation run(s) failed without clean remediation",
        })
        penalty += min(18, 6 * len(failed_jobs))

    if unlinked_live_jobs:
        findings.append({
            "severity": "high",
            "control": "CM-3",
            "code": "UNLINKED_LIVE_AUTOMATION",
            "detail": f"{len(unlinked_live_jobs)} non-check-mode Ansible run(s) executed without an approved change_id",
        })
        penalty += min(20, 10 * len(unlinked_live_jobs))

    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    job_success_pct = int(round(((total_jobs - len(failed_jobs)) / total_jobs) * 100)) if total_jobs else 100

    return {
        "audited_at": now_iso,
        "frameworks": ["NIST SP 800-53 CM-3/CM-4/CM-5", "SOC 2 CC8.1 Change Management", "ITIL 4 Change Enablement"],
        "summary": {
            "score": score,
            "grade": grade,
            "total_changes": total_changes,
            "missing_backout_count": len(missing_backout),
            "emergency_change_count": len(emergency_changes),
            "high_risk_unlinked_count": len(high_risk_unapproved),
            "total_automation_jobs": total_jobs,
            "failed_automation_jobs": len(failed_jobs),
            "unlinked_live_jobs": len(unlinked_live_jobs),
            "automation_success_pct": job_success_pct,
            "finding_count": len(findings),
        },
        "findings": findings,
    }


def _change_control_cm3_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Change Control, CAB Governance & Automation Compliance Audit (NIST CM-3 / SOC 2 CC8.1)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Changes Audited:** {s['total_changes']} (Missing Backout: {s['missing_backout_count']}, Emergency: {s['emergency_change_count']}, High-Risk Unlinked: {s['high_risk_unlinked_count']})",
        f"- **Automation Jobs:** {s['total_automation_jobs']} (Success Rate: {s['automation_success_pct']}%, Unlinked Live Runs: {s['unlinked_live_jobs']})",
        "",
        "| Severity | Control | Code | Detail |",
        "|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | CM-3/CC8.1 | CLEAN | No change-control or automation governance findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/change-control-audit")
def api_change_control_cm3_audit(request: Request, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_change_control_cm3()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_change_control_cm3_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_incident_ir_sla(circia_hours: int = 72, crit_vuln_days: int = 15, high_vuln_days: int = 30) -> dict:
    """Audit Incident Response SLAs & Vulnerability Remediation Windows against DFARS 252.204-7012 / CISA CIRCIA 72h, FedRAMP, and NIST SP 800-53 IR-4/IR-6."""
    now_dt = datetime.now(timezone.utc)
    c_hrs = max(1, min(int(circia_hours or 72), 720))
    c_days = max(1, min(int(crit_vuln_days or 15), 180))
    h_days = max(1, min(int(high_vuln_days or 30), 365))

    tickets = []
    try:
        tickets = [
            dict(r)
            for r in q(
                "SELECT id, title, group_name, priority, status, created, due, closed "
                "FROM tickets ORDER BY id ASC"
            )
        ]
    except Exception:
        tickets = []

    findings_rows = []
    try:
        findings_rows = [
            dict(r)
            for r in q(
                "SELECT id, asset_id, source, title, severity, status, cve, ts "
                "FROM findings ORDER BY id ASC"
            )
        ]
    except Exception:
        findings_rows = []

    audit_findings = []
    penalty = 0

    open_statuses = {"open", "new", "in progress", "pending", "investigating", "assigned"}
    open_tickets = [t for t in tickets if str(t.get("status") or "open").strip().lower() in open_statuses]

    circia_breaches = []
    sla_overdue_tickets = []
    for t in open_tickets:
        prio = str(t.get("priority") or "").strip().lower()
        cr = _parse_iso_dt(t.get("created") or "")
        due = _parse_iso_dt(t.get("due") or "")
        if due is not None and due < now_dt:
            sla_overdue_tickets.append(t["id"])
        if prio in ("critical", "p1", "high", "urgent") and cr is not None:
            age_h = (now_dt - cr).total_seconds() / 3600.0
            if age_h > c_hrs:
                circia_breaches.append(t["id"])

    if circia_breaches:
        audit_findings.append({
            "severity": "critical",
            "control": "IR-6 / DFARS 7012",
            "code": "CIRCIA_72H_BREACH",
            "detail": f"{len(circia_breaches)} open Critical/High incident ticket(s) exceed the {c_hrs}-hour DFARS 7012 / CISA CIRCIA reporting window",
        })
        penalty += min(35, 15 * len(circia_breaches))

    if sla_overdue_tickets:
        audit_findings.append({
            "severity": "high",
            "control": "IR-4",
            "code": "INCIDENT_SLA_OVERDUE",
            "detail": f"{len(sla_overdue_tickets)} open ticket(s) are past their target due date",
        })
        penalty += min(20, 6 * len(sla_overdue_tickets))

    open_findings = [f for f in findings_rows if str(f.get("status") or "open").strip().lower() not in ("closed", "resolved", "remediated", "false positive")]
    overdue_crit_vulns = []
    overdue_high_vulns = []
    for f in open_findings:
        sev = str(f.get("severity") or "").strip().lower()
        ts_dt = _parse_iso_dt(f.get("ts") or "")
        if ts_dt is None:
            continue
        age_d = (now_dt - ts_dt).total_seconds() / 86400.0
        if sev == "critical" and age_d > c_days:
            overdue_crit_vulns.append(f["id"])
        elif sev == "high" and age_d > h_days:
            overdue_high_vulns.append(f["id"])

    if overdue_crit_vulns:
        audit_findings.append({
            "severity": "critical",
            "control": "SI-2 / BOD 22-01",
            "code": "CRITICAL_VULN_SLA_BREACH",
            "detail": f"{len(overdue_crit_vulns)} open Critical finding(s) exceed the {c_days}-day remediation SLA",
        })
        penalty += min(30, 10 * len(overdue_crit_vulns))

    if overdue_high_vulns:
        audit_findings.append({
            "severity": "high",
            "control": "SI-2 / FedRAMP",
            "code": "HIGH_VULN_SLA_BREACH",
            "detail": f"{len(overdue_high_vulns)} open High finding(s) exceed the {h_days}-day remediation SLA",
        })
        penalty += min(18, 5 * len(overdue_high_vulns))

    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["DFARS 252.204-7012 (72h Reporting)", "CISA CIRCIA", "NIST SP 800-53 IR-4/IR-6/SI-2", "FedRAMP Vulnerability SLA"],
        "summary": {
            "score": score,
            "grade": grade,
            "circia_72h_compliant": len(circia_breaches) == 0,
            "open_tickets": len(open_tickets),
            "circia_72h_breaches": len(circia_breaches),
            "sla_overdue_tickets": len(sla_overdue_tickets),
            "open_findings": len(open_findings),
            "overdue_critical_findings": len(overdue_crit_vulns),
            "overdue_high_findings": len(overdue_high_vulns),
            "finding_count": len(audit_findings),
        },
        "thresholds": {"circia_hours": c_hrs, "critical_vuln_days": c_days, "high_vuln_days": h_days},
        "findings": audit_findings,
    }


def _incident_ir_sla_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Incident Response & Breach-Notification SLA Audit (DFARS 7012 / CISA CIRCIA / NIST IR-6)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **DFARS 7012 / CIRCIA 72h Compliant:** {'yes' if s['circia_72h_compliant'] else 'NO'}",
        f"- **Open Tickets / 72h Breaches / Past-Due:** {s['open_tickets']} / {s['circia_72h_breaches']} / {s['sla_overdue_tickets']}",
        f"- **Open Vuln Findings / Overdue Crit / Overdue High:** {s['open_findings']} / {s['overdue_critical_findings']} / {s['overdue_high_findings']}",
        "",
        "| Severity | Control | Code | Detail |",
        "|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | IR-4/IR-6 | CLEAN | No incident SLA or vulnerability remediation breaches |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/incident-sla-audit")
def api_incident_ir_sla_audit(request: Request, circia_hours: int = 72, crit_vuln_days: int = 15, high_vuln_days: int = 30, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_incident_ir_sla(circia_hours=circia_hours, crit_vuln_days=crit_vuln_days, high_vuln_days=high_vuln_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_incident_ir_sla_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_log_retention_au11(min_active_days: int = 365, fti_years: int = 7) -> dict:
    """Audit Audit-Log Integrity, Actor Attribution & Retention Readiness against NIST SP 800-53 AU-2/AU-9/AU-11, OMB M-21-31, and IRS Pub 1075."""
    now_dt = datetime.now(timezone.utc)
    min_days = max(30, min(int(min_active_days or 365), 3650))
    fti_yrs = max(1, min(int(fti_years or 7), 15))

    rows = []
    try:
        rows = [dict(r) for r in q("SELECT id, ts, who, action FROM audit ORDER BY id ASC")]
    except Exception:
        rows = []

    orgs = []
    try:
        orgs = [dict(r) for r in q("SELECT id, name, data_class FROM orgs ORDER BY id ASC")]
    except Exception:
        orgs = []

    findings = []
    penalty = 0

    total_events = len(rows)
    blank_actor = [r for r in rows if not str(r.get("who") or "").strip()]
    blank_action = [r for r in rows if not str(r.get("action") or "").strip()]

    dts = [dt for dt in (_parse_iso_dt(r.get("ts") or "") for r in rows) if dt is not None]
    oldest_dt = min(dts) if dts else None
    newest_dt = max(dts) if dts else None
    span_days = int((newest_dt - oldest_dt).total_seconds() // 86400) if (oldest_dt and newest_dt) else 0
    hours_since_last = round((now_dt - newest_dt).total_seconds() / 3600.0, 1) if newest_dt else None

    if total_events == 0:
        findings.append({
            "severity": "critical",
            "control": "AU-2 / AU-12",
            "code": "EMPTY_AUDIT_LOG",
            "detail": "No audit trail records found; verify audit logging middleware is active",
        })
        penalty += 40

    if blank_actor:
        findings.append({
            "severity": "high",
            "control": "AU-3",
            "code": "UNATTRIBUTED_AUDIT_EVENTS",
            "detail": f"{len(blank_actor)}/{total_events} audit event(s) lack an attributed actor (who)",
        })
        penalty += min(25, 10 * len(blank_actor))

    if blank_action:
        findings.append({
            "severity": "medium",
            "control": "AU-3",
            "code": "EMPTY_AUDIT_ACTIONS",
            "detail": f"{len(blank_action)}/{total_events} audit event(s) have empty action descriptions",
        })
        penalty += min(15, 5 * len(blank_action))

    if hours_since_last is not None and hours_since_last > 72:
        findings.append({
            "severity": "medium",
            "control": "AU-5",
            "code": "STALE_AUDIT_INGESTION",
            "detail": f"No new audit events recorded in {hours_since_last}h (>72h staleness threshold)",
        })
        penalty += 12

    fti_orgs = [o for o in orgs if "fti" in str(o.get("data_class") or "").lower() or "1075" in str(o.get("data_class") or "").lower()]
    required_retention_days = max(min_days, fti_yrs * 365) if fti_orgs else min_days

    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-53 AU-2/AU-3/AU-5/AU-9/AU-11", "OMB M-21-31 (12m Active / 18m Cold)", "IRS Pub 1075 (7-Year FTI Retention)"],
        "summary": {
            "score": score,
            "grade": grade,
            "total_events": total_events,
            "unattributed_events": len(blank_actor),
            "empty_action_events": len(blank_action),
            "observed_span_days": span_days,
            "hours_since_last_event": hours_since_last,
            "fti_org_count": len(fti_orgs),
            "required_retention_days": required_retention_days,
            "finding_count": len(findings),
        },
        "findings": findings,
    }


def _audit_log_retention_au11_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Audit-Log Integrity & Retention Compliance Audit (NIST AU-2/AU-11 / OMB M-21-31)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Total Audit Events:** {s['total_events']} (Observed Span: {s['observed_span_days']}d)",
        f"- **Unattributed / Empty-Action Events:** {s['unattributed_events']} / {s['empty_action_events']}",
        f"- **Required Retention Policy:** {s['required_retention_days']}d (FTI Orgs: {s['fti_org_count']})",
        "",
        "| Severity | Control | Code | Detail |",
        "|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | AU-2/AU-11 | CLEAN | Audit trail integrity and actor attribution verified |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/audit-log-retention-audit")
def api_audit_log_retention_au11(request: Request, min_active_days: int = 365, fti_years: int = 7, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_log_retention_au11(min_active_days=min_active_days, fti_years=fti_years)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_audit_log_retention_au11_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def _dr_parse_dt(raw: str):
    txt = str(raw or "").strip()
    if not txt:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(txt[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _dr_table_exists(c, name: str) -> bool:
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def audit_dr_readiness_cp4(default_cadence_days: int = 180, default_review_days: int = 365) -> dict:
    """Audit server & service disaster recovery targets, live failover exercises,
    RTO/RPO attainment, and formal contingency plan reviews against
    NIST SP 800-53 CP-2 / CP-4 / CP-10, FedRAMP Moderate/High, ISO 22301, and SOC 2 A1.3."""
    cadence_def = max(30, min(int(default_cadence_days or 180), 730))
    review_def = max(30, min(int(default_review_days or 365), 730))
    now_dt = datetime.now(timezone.utc)

    findings = []
    penalty = 0

    def _add(code: str, severity: str, control: str, resource: str, detail: str, weight: int):
        nonlocal penalty
        penalty += weight
        findings.append({
            "code": code,
            "severity": severity,
            "control": control,
            "resource": resource,
            "detail": detail,
        })

    targets_total = 0
    targets_tested = 0
    targets_overdue = 0
    rto_breaches = 0
    rpo_breaches = 0
    exercises_failed = 0
    plans_total = 0
    plans_overdue = 0

    from ..db import conn as _db_conn
    with _db_conn() as c:
        if _dr_table_exists(c, "dr_service_targets"):
            trows = c.execute(
                "SELECT id, service_name, tier, target_rto_minutes, target_rpo_minutes, "
                "test_cadence_days, recovery_site, owner_name, status "
                "FROM dr_service_targets WHERE lower(coalesce(status,'active'))='active' ORDER BY id"
            ).fetchall()
            targets_total = len(trows)
            has_ex = _dr_table_exists(c, "dr_exercises")
            for t in trows:
                svc = str(t["service_name"] or f"target#{t['id']}")
                tier = str(t["tier"] or "tier1_high").lower()
                is_tier1 = ("tier1" in tier) or ("high" in tier) or ("crit" in tier)
                cad = max(30, int(t["test_cadence_days"] or cadence_def))
                if not str(t["recovery_site"] or "").strip():
                    _add("DR_MISSING_RECOVERY_SITE", "high", "CP-7", svc, "Active DR service target has no designated off-site recovery location", 10)
                if not str(t["owner_name"] or "").strip():
                    _add("DR_MISSING_OWNER", "medium", "CP-2", svc, "Active DR service target has no assigned recovery owner", 5)

                ex = None
                if has_ex:
                    ex = c.execute(
                        "SELECT id, exercise_type, executed_at, actual_rto_minutes, actual_rpo_minutes, sla_status, outcome "
                        "FROM dr_exercises WHERE target_id=? ORDER BY executed_at DESC, id DESC LIMIT 1",
                        (t["id"],),
                    ).fetchone()
                if not ex:
                    targets_overdue += 1
                    _add(
                        "DR_NEVER_TESTED",
                        "critical" if is_tier1 else "high",
                        "CP-4",
                        svc,
                        f"No DR exercise recorded for {tier} service target",
                        18 if is_tier1 else 12,
                    )
                    continue

                targets_tested += 1
                ex_dt = _dr_parse_dt(ex["executed_at"])
                if ex_dt is not None:
                    age_d = max(0, int((now_dt - ex_dt).total_seconds() // 86400))
                    if age_d > cad:
                        targets_overdue += 1
                        _add("DR_TEST_OVERDUE", "high", "CP-4", svc, f"Last DR exercise was {age_d}d ago (cadence {cad}d)", 12)
                outcome = str(ex["outcome"] or "").strip().lower()
                if outcome and outcome not in ("passed", "pass", "success", "met"):
                    exercises_failed += 1
                    _add("DR_EXERCISE_FAILED", "critical", "CP-4", svc, f"Latest DR exercise outcome was '{ex['outcome']}'", 18)
                t_rto = int(t["target_rto_minutes"] or 0)
                a_rto = int(ex["actual_rto_minutes"] or 0)
                if t_rto > 0 and a_rto > t_rto:
                    rto_breaches += 1
                    _add("DR_RTO_BREACH", "high", "CP-10", svc, f"Actual RTO {a_rto}m exceeded target {t_rto}m", 12)
                t_rpo = int(t["target_rpo_minutes"] or 0)
                a_rpo = int(ex["actual_rpo_minutes"] or 0)
                if t_rpo > 0 and a_rpo > t_rpo:
                    rpo_breaches += 1
                    _add("DR_RPO_BREACH", "high", "CP-9", svc, f"Actual RPO {a_rpo}m exceeded target {t_rpo}m", 12)
                ex_type = str(ex["exercise_type"] or "").strip().lower()
                if is_tier1 and ex_type == "tabletop":
                    _add("DR_TIER1_TABLETOP_ONLY", "medium", "CP-4(1)", svc, "Tier-1 critical service last tested via tabletop only (functional failover test required)", 8)

        if _dr_table_exists(c, "cmp_dr_plans"):
            prows = c.execute(
                "SELECT id, name, rto_min, rpo_min, failover_steps, owner, review_days, last_reviewed "
                "FROM cmp_dr_plans ORDER BY id"
            ).fetchall()
            plans_total = len(prows)
            has_pt = _dr_table_exists(c, "cmp_dr_tests")
            for p in prows:
                pname = str(p["name"] or f"plan#{p['id']}")
                if not str(p["failover_steps"] or "").strip():
                    _add("DR_PLAN_MISSING_RUNBOOK", "high", "CP-2", pname, "Contingency plan has no documented failover runbook steps", 10)
                rev_lim = max(30, int(p["review_days"] or review_def))
                rdt = _dr_parse_dt(p["last_reviewed"])
                if rdt is None:
                    plans_overdue += 1
                    _add("DR_PLAN_REVIEW_OVERDUE", "medium", "CP-2(1)", pname, "Contingency plan has never been formally reviewed", 8)
                else:
                    rage = max(0, int((now_dt - rdt).total_seconds() // 86400))
                    if rage > rev_lim:
                        plans_overdue += 1
                        _add("DR_PLAN_REVIEW_OVERDUE", "medium", "CP-2(1)", pname, f"Contingency plan last reviewed {rage}d ago (limit {rev_lim}d)", 8)
                if has_pt:
                    pt = c.execute(
                        "SELECT actual_rto_min, actual_rpo_min, result FROM cmp_dr_tests WHERE plan_id=? ORDER BY test_date DESC, id DESC LIMIT 1",
                        (p["id"],),
                    ).fetchone()
                    if pt:
                        res = str(pt["result"] or "").strip().lower()
                        if res and res not in ("pass", "passed", "success", "met"):
                            exercises_failed += 1
                            _add("DR_PLAN_TEST_FAILED", "high", "CP-4", pname, f"Latest formal DR plan test result was '{pt['result']}'", 14)
                        if p["rto_min"] and pt["actual_rto_min"] and int(pt["actual_rto_min"]) > int(p["rto_min"]):
                            rto_breaches += 1
                            _add("DR_PLAN_RTO_BREACH", "high", "CP-10", pname, f"Plan test actual RTO {pt['actual_rto_min']}m > target {p['rto_min']}m", 10)
                        if p["rpo_min"] and pt["actual_rpo_min"] and int(pt["actual_rpo_min"]) > int(p["rpo_min"]):
                            rpo_breaches += 1
                            _add("DR_PLAN_RPO_BREACH", "high", "CP-9", pname, f"Plan test actual RPO {pt['actual_rpo_min']}m > target {p['rpo_min']}m", 10)

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": [
            "NIST SP 800-53 CP-2 (Contingency Plan)",
            "NIST SP 800-53 CP-4 (Contingency Plan Testing)",
            "NIST SP 800-53 CP-10 (System Recovery & Reconstitution)",
            "ISO 22301 / SOC 2 A1.3",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "total_findings": len(findings),
            "targets_total": targets_total,
            "targets_tested": targets_tested,
            "targets_overdue": targets_overdue,
            "rto_breaches": rto_breaches,
            "rpo_breaches": rpo_breaches,
            "exercises_failed": exercises_failed,
            "plans_total": plans_total,
            "plans_overdue": plans_overdue,
        },
        "thresholds": {
            "default_cadence_days": cadence_def,
            "default_review_days": review_def,
        },
        "findings": findings,
    }


def _dr_readiness_cp4_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Server Disaster Recovery & RTO/RPO Readiness Audit (NIST CP-2 / CP-4 / CP-10 / ISO 22301)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Service Targets:** {s['targets_total']} active ({s['targets_tested']} tested, {s['targets_overdue']} untested/overdue)",
        f"- **RTO / RPO Breaches:** {s['rto_breaches']} / {s['rpo_breaches']} (Failed Exercises: {s['exercises_failed']})",
        f"- **Formal DR Plans:** {s['plans_total']} total ({s['plans_overdue']} review overdue)",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | CP-2/CP-4 | CLEAN | all | All DR targets, exercises, and contingency plans verified |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/dr-readiness-audit")
def api_dr_readiness_cp4_audit(
    request: Request,
    default_cadence_days: int = 180,
    default_review_days: int = 365,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_dr_readiness_cp4(
        default_cadence_days=default_cadence_days,
        default_review_days=default_review_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_dr_readiness_cp4_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_access_review_policy_ac2(default_renewal_days: int = 365) -> dict:
    """Audit periodic user access review campaigns, terminated-user access retention,
    security policy renewals & acknowledgements, and CAPA closure discipline against
    NIST SP 800-53 AC-2(3) / CA-5 / PL-1, SOC 2 CC4.2/CC6.2/CC6.3, and ISO 27001."""
    ren_def = max(30, min(int(default_renewal_days or 365), 730))
    now_dt = datetime.now(timezone.utc)

    findings = []
    penalty = 0

    def _add(code: str, severity: str, control: str, resource: str, detail: str, weight: int):
        nonlocal penalty
        penalty += weight
        findings.append({
            "code": code,
            "severity": severity,
            "control": control,
            "resource": resource,
            "detail": detail,
        })

    campaigns_total = 0
    campaigns_overdue = 0
    terminated_retained = 0
    pending_items = 0
    policies_total = 0
    policies_overdue = 0
    policies_unacked = 0
    capas_total = 0
    capas_overdue = 0
    capas_unverified = 0

    from ..db import conn as _db_conn
    with _db_conn() as c:
        if _dr_table_exists(c, "cmp_ar_campaigns"):
            crows = c.execute(
                "SELECT id, name, due_date, status FROM cmp_ar_campaigns ORDER BY id"
            ).fetchall()
            campaigns_total = len(crows)
            has_items = _dr_table_exists(c, "cmp_ar_items")
            for camp in crows:
                cname = str(camp["name"] or f"campaign#{camp['id']}")
                st = str(camp["status"] or "Open").strip().lower()
                ddt = _dr_parse_dt(camp["due_date"])
                if st not in ("closed", "completed", "done") and ddt is not None and ddt < now_dt:
                    campaigns_overdue += 1
                    over_d = max(1, int((now_dt - ddt).total_seconds() // 86400))
                    _add("ACCESS_REVIEW_CAMPAIGN_OVERDUE", "high", "AC-2(3)", cname, f"Access review campaign overdue by {over_d}d", 12)
                if has_items:
                    irows = c.execute(
                        "SELECT username, person_status, decision FROM cmp_ar_items WHERE campaign_id=?",
                        (camp["id"],),
                    ).fetchall()
                    for item in irows:
                        pst = str(item["person_status"] or "").strip().lower()
                        dec = str(item["decision"] or "").strip().lower()
                        if pst in ("terminated", "inactive", "offboarded", "separated") and dec not in ("revoke", "revoked", "removed", "deny"):
                            terminated_retained += 1
                            _add(
                                "TERMINATED_USER_ACCESS_RETAINED",
                                "critical",
                                "AC-2(3)",
                                f"{cname}:{item['username'] or 'user'}",
                                f"Inactive/terminated account ({item['person_status']}) not revoked (decision='{item['decision'] or 'pending'}')",
                                18,
                            )
                        elif st not in ("closed", "completed", "done") and not dec:
                            pending_items += 1
            if pending_items > 0:
                _add("ACCESS_REVIEW_ITEMS_PENDING", "medium", "AC-2(3)", "access-reviews", f"{pending_items} user access review items still awaiting reviewer decision", 6)

        if _dr_table_exists(c, "cmp_policies"):
            prows = c.execute(
                "SELECT id, name, version, effective_date, renewal_days, active FROM cmp_policies WHERE coalesce(active,1)=1 ORDER BY id"
            ).fetchall()
            policies_total = len(prows)
            has_acks = _dr_table_exists(c, "cmp_policy_acks")
            for pol in prows:
                pname = str(pol["name"] or f"policy#{pol['id']}")
                rlim = max(30, int(pol["renewal_days"] or ren_def))
                edt = _dr_parse_dt(pol["effective_date"])
                if edt is not None:
                    age_d = max(0, int((now_dt - edt).total_seconds() // 86400))
                    if age_d > rlim:
                        policies_overdue += 1
                        _add("POLICY_RENEWAL_OVERDUE", "medium", "PL-1", pname, f"Policy v{pol['version'] or '1.0'} is {age_d}d old (renewal limit {rlim}d)", 8)
                if has_acks:
                    acnt = int(c.execute("SELECT COUNT(*) FROM cmp_policy_acks WHERE policy_id=?", (pol["id"],)).fetchone()[0] or 0)
                    if acnt == 0:
                        policies_unacked += 1
                        _add("POLICY_ZERO_ACKNOWLEDGEMENTS", "medium", "PL-1", pname, "Active security policy has zero recorded workforce acknowledgements", 6)

        if _dr_table_exists(c, "cmp_capa"):
            krows = c.execute(
                "SELECT id, capa_key, title, due_date, status, effectiveness_check FROM cmp_capa ORDER BY id"
            ).fetchall()
            capas_total = len(krows)
            for k in krows:
                kref = str(k["capa_key"] or k["title"] or f"capa#{k['id']}")
                kst = str(k["status"] or "Open").strip().lower()
                kdt = _dr_parse_dt(k["due_date"])
                if kst not in ("closed", "completed", "verified", "done"):
                    if kdt is not None and kdt < now_dt:
                        capas_overdue += 1
                        over_d = max(1, int((now_dt - kdt).total_seconds() // 86400))
                        _add("CAPA_CLOSURE_OVERDUE", "high", "CA-5", kref, f"Open CAPA overdue by {over_d}d", 10)
                else:
                    if not str(k["effectiveness_check"] or "").strip():
                        capas_unverified += 1
                        _add("CAPA_MISSING_EFFECTIVENESS_CHECK", "medium", "CA-5", kref, "Closed CAPA lacks documented effectiveness verification", 6)

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": [
            "NIST SP 800-53 AC-2(3) (Disable Inactive/Terminated Accounts & Access Reviews)",
            "NIST SP 800-53 CA-5 (Plan of Action & Milestones / CAPA)",
            "NIST SP 800-53 PL-1 (Security Policy & Procedures)",
            "SOC 2 CC4.2 / CC6.2 / CC6.3 / ISO 27001 A.5.1 / A.5.18",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "total_findings": len(findings),
            "campaigns_total": campaigns_total,
            "campaigns_overdue": campaigns_overdue,
            "terminated_users_retained": terminated_retained,
            "pending_review_items": pending_items,
            "policies_total": policies_total,
            "policies_overdue": policies_overdue,
            "policies_unacked": policies_unacked,
            "capas_total": capas_total,
            "capas_overdue": capas_overdue,
            "capas_unverified": capas_unverified,
        },
        "thresholds": {
            "default_renewal_days": ren_def,
        },
        "findings": findings,
    }


def _access_review_policy_ac2_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Access Review, Security Policy & CAPA Governance Audit (NIST AC-2(3) / CA-5 / PL-1 / SOC 2)",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Access Review Campaigns:** {s['campaigns_total']} total ({s['campaigns_overdue']} overdue, {s['terminated_users_retained']} terminated retained, {s['pending_review_items']} pending)",
        f"- **Active Security Policies:** {s['policies_total']} total ({s['policies_overdue']} renewal overdue, {s['policies_unacked']} zero acks)",
        f"- **CAPA Governance:** {s['capas_total']} total ({s['capas_overdue']} overdue, {s['capas_unverified']} closed without effectiveness check)",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | AC-2(3)/CA-5/PL-1 | CLEAN | all | All access reviews, security policies, and CAPAs verified |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/access-review-policy-audit")
def api_access_review_policy_ac2_audit(
    request: Request,
    default_renewal_days: int = 365,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_access_review_policy_ac2(default_renewal_days=default_renewal_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_access_review_policy_ac2_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def _pillar_grade(score: int) -> str:
    return "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))


def _extract_pillar_metrics(raw: dict) -> tuple[int, list[dict]]:
    if not isinstance(raw, dict):
        return 0, []
    summary = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    score = raw.get("fleet_score")
    if score is None:
        score = summary.get("score")
    if score is None:
        score = raw.get("score", 100)
    try:
        score_i = max(0, min(100, int(round(float(score)))))
    except (TypeError, ValueError):
        score_i = 0

    items = []
    if isinstance(raw.get("findings"), list):
        items = [f for f in raw["findings"] if isinstance(f, dict)]
    elif isinstance(raw.get("workloads"), list):
        for w in raw["workloads"]:
            for f in (w.get("findings") or []):
                if isinstance(f, dict):
                    items.append({**f, "resource": f.get("resource") or w.get("name") or w.get("container") or "workload"})
    elif isinstance(raw.get("vendors"), list):
        for v in raw["vendors"]:
            for f in (v.get("findings") or []):
                if isinstance(f, dict):
                    items.append({**f, "resource": f.get("resource") or v.get("name") or "vendor"})
    elif isinstance(raw.get("hosts"), list):
        for h in raw["hosts"]:
            for f in (h.get("findings") or []):
                if isinstance(f, dict):
                    items.append({**f, "resource": f.get("resource") or h.get("name") or "host"})
    return score_i, items


def audit_enterprise_server_posture(top_n: int = 15) -> dict:
    """Unified 80-Pillar Enterprise Server & Compliance Executive Posture Scorecard
    aggregating Fleet Drift, PKI/TLS, Containers 800-190, Zero Trust Identity,
    Change Control, Incident/Vuln SLA, Vendor SCRM, Audit-Log Retention,
    Cryptographic Posture, DR RTO/RPO, OS Hardening Baseline, and Access Review/Policy/CAPA."""
    from . import sbom as _sbom
    from . import tenancy as _tenancy, backup_verify as _bv, mfa as _mfa, ir_runbooks as _ir, pwpolicy as _pw, atrest as _atrest, ntp as _ntp, agentupdate as _au, selfbackup as _sb, kev_priority as _kev, inbound_webhooks as _inwh, servicedep as _sdep, admgmt as _ad, sso as _sso, eol_radar as _eol, aiprov as _aiprov, pii_guard as _pii, exportctl as _ec, service_restarter as _sr, threat_intel as _ti, dfars as _dfars, agent_scripts as _ascr, bod2602 as _b2602, cmmcprog as _cmmc, bod2604 as _b2604, conmon as _conmon, stigview as _stig, pia_register as _pia, dr_exercises as _drex, ssp_workbench as _ssp, mcp_hub as _mcp, access_reviews as _ar, config_baselines as _cb, security_training as _st, risk_waivers as _rw
    from . import approvals as _appr
    from . import audit_bundle as _abun
    from . import auditview as _aview
    from . import evidence_auto as _evauto
    from . import exposure as _exp
    from . import cert_radar as _crad
    from . import agency_checklists as _agchk
    from . import cmdbsync as _cmdb
    from . import chatops_itsm as _chatops
    from . import vendor_risk as _vrisk
    from . import agent_telemetry as _agtel
    from . import servicenow as _sn
    from . import supplychain as _scrm
    from . import statuspage as _spage
    from . import cfgexport as _cfgexp
    from . import aieval as _aieval
    from . import catfulfill_server as _catfs
    from . import snmptraps as _snmp
    from . import chgctl as _chgctl
    from . import cisrollup as _cisr, backups as _bkp, cfgchanges as _cc, certmon as _cm, svcmon as _sm, syslogd as _sl
    from . import cisrollup as _cisr, backups as _bkp, cfgchanges as _cc, certmon as _cm, svcmon as _sm, syslogd as _sl, auto_evidence as _aev, cfgcopy as _ccopy, cisattest as _cat, segmentation_matrix as _segm, topo as _topo, auditlog as _auditlog, certauto as _certauto, container_agent as _container_agent, dcimx as _dcimx, enterprise_connectors as _entconn, awsposture as _awsp, cloudposture as _cloudp, evidencepkg as _evpkg, integrations_hub as _inthub, monv2 as _monv2, profiles as _profiles, problems as _problems, oncall as _oncall, repsched as _repsched, webauthn as _webauthn, sessions as _sessions, useradmin as _useradmin, oidc as _oidc, jirapd as _jirapd, netcfg as _netcfg, netbox as _netbox, licenses as _licenses, itil_iso20k as _itil_iso20k, pathtrace as _pathtrace, netpatch as _netpatch, apiwrite as _apiwrite, assetprop as _assetprop, cmppack as _cmppack, ipamx as _ipamx, qol as _qol, crosswalks as _crosswalks, csf as _csf, flows as _flows, ipsec as _ipsec, vendor_diag as _vendor_diag, ctrlclass as _ctrlclass, itential as _itential, junos_netconf as _junos_netconf, mir as _mir, siteinfo as _siteinfo, cisco_dnac as _cisco_dnac, juniper_mist as _juniper_mist, meraki as _meraki, fwretrieve as _fwretrieve, panos_upgrade as _panos_upgrade, fortigate_upgrade as _fortigate_upgrade, fwrules as _fwrules, passkeys as _passkeys, people as _people, onboard as _onboard, fim as _fim, hostfw as _hostfw, pam as _pam, patching as _patching, harden as _harden, dcim as _dcim, evidence as _evidence, itsm as _itsm, kb as _kb, lifecycle as _lifecycle, cloud_posture as _cloud_posture, catfulfill as _catfulfill, custdir as _custdir, execdash as _execdash, milestones as _milestones, vulnscan as _vulnscan, rbac as _rbac, poam as _poam, policy_diff as _policy_diff, net_intel as _net_intel, pm as _pm, report_builder as _report_builder, ocr as _ocr, timekeep as _timekeep, hr as _hr, finproc as _finproc, p2p as _p2p, intel as _intel, capture as _capture, proposals as _proposals, bdcapture as _bdcapture, kcontracts as _kcontracts, opportunity_radar as _opportunity_radar, pricing as _pricing, propcontent as _propcontent, records as _records, repcatalog as _repcatalog, rfpshred as _rfpshred

    limit_n = max(5, min(int(top_n or 15), 50))
    now_dt = datetime.now(timezone.utc)

    pillar_specs = [
        ("fleet_drift", "Fleet Patch & EOL Drift", "SI-2 / CM-8", "/api/v1/sbom/fleet-drift-audit", lambda: _sbom.compute_fleet_drift_audit()),
        ("pki_tls", "PKI & TLS Certificate Lifecycle", "SC-12 / SC-17", "/api/v1/compliance/pki-tls-audit", lambda: audit_pki_tls_lifecycle()),
        ("containers_800190", "Container Runtime (NIST 800-190)", "CM-7 / SC-39", "/api/v1/sbom/container-compliance-audit", lambda: _sbom.audit_container_nist800190()),
        ("zero_trust_identity", "Zero Trust Identity & Privileged Access", "AC-2 / AC-6 / IA-2", "/api/v1/compliance/identity-zero-trust-audit", lambda: audit_identity_zero_trust()),
        ("change_control", "Change Control & CAB Governance", "CM-3 / CM-4 / SOC 2 CC8.1", "/api/v1/compliance/change-control-audit", lambda: audit_change_control_cm3()),
        ("incident_vuln_sla", "Incident Response & Vuln SLA", "IR-6 / RA-5 / DFARS 7012", "/api/v1/compliance/incident-sla-audit", lambda: audit_incident_ir_sla()),
        ("vendor_scrm", "Third-Party Vendor SCRM (800-161)", "SR-3 / SR-6 / SOC 2 CC9.2", "/api/v1/sbom/vendor-scrm-audit", lambda: _sbom.audit_vendor_scrm_800161()),
        ("audit_log_retention", "Audit-Log Integrity & Retention", "AU-2 / AU-11 / M-21-31", "/api/v1/compliance/audit-log-retention-audit", lambda: audit_log_retention_au11()),
        ("crypto_posture", "Cryptographic & Encryption-at-Rest", "SC-12 / SC-13 / SC-28", "/api/v1/sbom/crypto-posture-audit", lambda: _sbom.audit_crypto_posture_sc13()),
        ("dr_readiness", "Disaster Recovery & RTO/RPO", "CP-2 / CP-4 / CP-10", "/api/v1/compliance/dr-readiness-audit", lambda: audit_dr_readiness_cp4()),
        ("os_hardening", "OS Hardening & Attack Surface", "CM-2 / CM-6 / CM-7", "/api/v1/sbom/os-hardening-baseline-audit", lambda: _sbom.audit_os_hardening_baseline_cm6()),
        ("access_review_policy", "Access Reviews, Policies & CAPA", "AC-2(3) / CA-5 / PL-1", "/api/v1/compliance/access-review-policy-audit", lambda: audit_access_review_policy_ac2()),
        ("software_license_cmdb", "Software License (SAM) & CMDB Lifecycle", "CM-8 / SA-22 / ISO 19770", "/api/v1/sbom/software-license-cmdb-audit", lambda: _sbom.audit_software_license_cmdb_cm8()),
        ("dcim_physical_power", "DCIM Physical, Rack Power & Thermal", "PE-2 / PE-9 / PE-14", "/api/v1/compliance/dcim-physical-power-audit", lambda: audit_dcim_physical_power()),
        ("fim_hostfw_patching", "FIM, Host Firewall & Enterprise Patching", "SI-2 / SI-7 / SC-7(12)", "/api/v1/sbom/fim-hostfw-patching-audit", lambda: _sbom.audit_fim_hostfw_patching()),
        ("monitoring_availability", "Monitoring, Alert Routing & Backup RPO", "SI-4 / AU-6 / CP-9", "/api/v1/compliance/monitoring-availability-audit", lambda: audit_monitoring_availability()),
        ("pam_waiver_poam", "PAM Checkouts, Risk Waivers & POA&M SLA", "AC-6(2) / CA-5 / RA-3", "/api/v1/sbom/pam-waiver-poam-audit", lambda: _sbom.audit_pam_waiver_poam()),
        ("privacy_training_ato", "Privacy (PIA), Security Training & ATO", "AT-2 / PT-2 / CA-6", "/api/v1/compliance/privacy-training-ato-audit", lambda: audit_privacy_training_ato()),
        ("endpoint_agent_hygiene", "Endpoint Agent Hygiene, Listeners & Certs", "CM-6 / CM-7 / SC-12", "/api/v1/sbom/endpoint-agent-hygiene-audit", lambda: _sbom.audit_endpoint_agent_hygiene()),
        ("api_token_webhook", "API Token Lifecycle & Webhook Signing", "IA-5 / SC-8 / SC-23", "/api/v1/compliance/api-token-webhook-audit", lambda: audit_api_token_webhook()),
        ("cloud_posture_evidence", "Multi-Cloud Posture (CSPM) & Evidence Vault", "CA-7 / CM-8 / AU-9", "/api/v1/sbom/cloud-posture-evidence-audit", lambda: _sbom.audit_cloud_posture_evidence()),
        ("acr_cert_automation", "ACR Cert Automation & CT Shadow-Certs", "SC-12 / SC-17 / CA/B 47d", "/api/v1/sbom/acr-cert-automation-audit", lambda: _sbom.audit_acr_cert_automation()),
        ("vuln_scan_hostkey", "Vuln-Scan KEV/EPSS & SSH Host-Key Hygiene", "RA-5 / SI-2 / BOD 22-01", "/api/v1/compliance/vuln-scan-hostkey-audit", lambda: audit_vuln_scan_hostkey()),
        ("tenancy_rbac_isolation", "Multi-Tenant Isolation, RBAC & API Clients", "AC-2 / AC-4 / AC-6", "/api/v1/compliance/tenancy-rbac-isolation-audit", lambda: _tenancy.audit_tenancy_rbac_isolation()),
        ("sbom_supply_chain_provenance", "SBOM Provenance, License Risk & OpenSSF", "EO 14028 / SR-3 / RA-5", "/api/v1/sbom/supply-chain-provenance-audit", lambda: _sbom.audit_sbom_supply_chain_provenance()),
        ("backup_restore_resilience", "Backup Resilience, TLS & Restore Verification", "CP-9 / CP-10 / AU-9", "/api/v1/compliance/backup-restore-resilience-audit", lambda: _bv.audit_backup_restore_resilience()),
        ("mfa_passkey_session", "MFA, FIDO2 Passkeys & Session Assurance", "IA-2(1) / AC-12 / AAL3", "/api/v1/compliance/mfa-passkey-session-audit", lambda: _mfa.audit_mfa_passkey_session_assurance()),
        ("ir_runbook_readiness", "IR Runbooks, Tabletop Drills & DFARS 72h", "IR-3 / IR-4 / IR-8", "/api/v1/compliance/ir-runbook-readiness-audit", lambda: _ir.audit_ir_runbook_readiness()),
        ("password_policy_hygiene", "Password Policy, Blocklist & Break-Glass", "IA-5(1) / 800-63B-4", "/api/v1/compliance/password-policy-hygiene-audit", lambda: _pw.audit_password_policy_hygiene()),
        ("siem_syslog_forwarding", "SIEM Syslog TLS Forwarding & Audit Lag", "AU-4 / AU-9(2) / M-21-31", "/api/v1/compliance/siem-syslog-forwarding-audit", lambda: audit_siem_syslog_forwarding()),
        ("encryption_at_rest_custody", "Encryption-at-Rest & DB Key Custody", "SC-28 / SC-12 / FIPS", "/api/v1/compliance/encryption-at-rest-audit", lambda: _atrest.audit_encryption_at_rest_custody()),
        ("ntp_time_sync_integrity", "Server NTP Redundancy & Time-Sync Integrity", "AU-8 / PCI 10.6 / M-21-31", "/api/v1/compliance/ntp-time-sync-audit", lambda: _ntp.audit_ntp_time_sync()),
        ("agent_update_integrity", "Endpoint Agent Signing & Version Skew", "SI-7 / CM-2 / BOD 22-01", "/api/v1/compliance/agent-update-integrity-audit", lambda: _au.audit_agent_update_integrity()),
        ("self_backup_resilience", "Platform Self-Backup Schedule & Retention", "CP-9 / CP-9(1) / A1.2", "/api/v1/compliance/self-backup-resilience-audit", lambda: _sb.audit_self_backup_resilience()),
        ("kev_patch_sla_compliance", "CISA BOD 22-01 KEV Patch-SLA & POA&M", "BOD 22-01 / RA-5 / SI-2", "/api/v1/compliance/kev-patch-sla-audit", lambda: _kev.audit_kev_patch_sla_compliance()),
        ("inbound_webhook_security", "Inbound HMAC Webhook Secret & Replay Hygiene", "IA-3 / SC-8 / OWASP API2", "/api/v1/compliance/inbound-webhook-security-audit", lambda: _inwh.audit_inbound_webhook_security()),
        ("service_dependency_spof", "Service Dependency SPOF & Blast-Radius", "CP-2 / CP-10 / ISO 22301", "/api/v1/compliance/service-dependency-spof-audit", lambda: _sdep.audit_service_dependency_spof()),
        ("ad_directory_hygiene", "Active Directory LDAPS & Bind Least-Privilege", "AC-6 / SC-8 / CIS AD", "/api/v1/compliance/ad-directory-hygiene-audit", lambda: _ad.audit_ad_directory_hygiene()),
        ("sso_federation_security", "SSO / OIDC / SAML 2.0 & SCIM Federation Security", "IA-2 / IA-8 / SC-8", "/api/v1/compliance/sso-federation-security-audit", lambda: _sso.audit_sso_federation_security()),
        ("eol_lifecycle_risk", "End-of-Life & Unsupported System Lifecycle Risk", "SA-22 / CM-8 / SI-2", "/api/v1/compliance/eol-lifecycle-risk-audit", lambda: _eol.audit_eol_lifecycle_risk()),
        ("ai_egress_governance", "AI Egress, Model Provenance & Guardrail Governance", "AI RMF / ISO 42001 / OMB M-24-10", "/api/v1/compliance/ai-egress-governance-audit", lambda: _aiprov.audit_ai_egress_governance()),
        ("pii_dlp_guardrail", "PII Detection, Redaction & DLP Guardrail Hygiene", "PT-2 / SI-10 / GDPR Art. 32", "/api/v1/compliance/pii-dlp-guardrail-audit", lambda: _pii.audit_pii_dlp_guardrail()),
        ("export_control_itar_ear", "ITAR / EAR Export Control & CSL Screening", "ITAR 22 CFR / EAR 15 CFR / AC-3", "/api/v1/compliance/export-control-itar-ear-audit", lambda: _ec.audit_export_control_itar_ear()),
        ("service_restarter_sod", "Service Restarter Two-Person SoD & Critical Allowlist", "AC-5 / CM-3 / SOC 2 CC8.1", "/api/v1/compliance/service-restarter-sod-audit", lambda: _sr.audit_service_restarter_sod()),
        ("threat_intel_ioc_hygiene", "Threat-Intel IOC Correlation & Reputation Hygiene", "SI-4 / SI-5 / CISA AIS", "/api/v1/compliance/threat-intel-ioc-audit", lambda: _ti.audit_threat_intel_ioc_hygiene()),
        ("dfars_cui_reporting", "DFARS 252.204-7012 72h DIBNet & CUI FedRAMP Equivalency", "DFARS 252.204-7012 / 800-171", "/api/v1/compliance/dfars-cui-reporting-audit", lambda: _dfars.audit_dfars_cui_reporting()),
        ("agent_script_guard", "Signed Remote Agent Script Execution & SoD Guardrails", "CM-7 / AC-5 / SI-7", "/api/v1/compliance/agent-script-guard-audit", lambda: _ascr.audit_agent_script_guard()),
        ("bod2602_edge_eos", "CISA BOD 26-02 End-of-Support Edge Decommission Compliance", "CISA BOD 26-02 / SA-22", "/api/v1/compliance/bod2602-edge-eos-audit", lambda: _b2602.audit_bod2602_edge_eos()),
        ("cmmc_sprs_readiness", "CMMC 2.0 & SPRS Annual Affirmation Readiness", "32 CFR 170 / 800-171", "/api/v1/compliance/cmmc-sprs-readiness-audit", lambda: _cmmc.audit_cmmc_sprs_readiness()),
        ("bod2604_ssvc_sla", "CISA BOD 26-04 SSVC Remediation SLA & Due-Date Governance", "CISA BOD 26-04 / SI-2", "/api/v1/compliance/bod2604-ssvc-sla-audit", lambda: _b2604.audit_bod2604_ssvc_sla()),
        ("fedramp_conmon_cadence", "FedRAMP ConMon Monthly Cadence, SLA & DR SoD", "FedRAMP ConMon / CA-7", "/api/v1/compliance/fedramp-conmon-cadence-audit", lambda: _conmon.audit_fedramp_conmon_cadence()),
        ("disa_stig_cat1_hygiene", "DISA STIG CAT I Zero-Tolerance & Checklist Currency", "DISA STIG / CM-6", "/api/v1/compliance/disa-stig-cat1-audit", lambda: _stig.audit_disa_stig_cat1_hygiene()),
        ("pia_sorn_privacy", "Privacy Impact Assessment (PIA) & SORN Governance", "E-Gov Sec 208 / GDPR Art 35", "/api/v1/compliance/pia-sorn-privacy-audit", lambda: _pia.audit_pia_sorn_privacy()),
        ("dr_tabletop_cadence", "Disaster Recovery Tabletop & RTO/RPO SLA Cadence", "NIST CP-4 / ISO 22301", "/api/v1/compliance/dr-tabletop-cadence-audit", lambda: _drex.audit_dr_tabletop_cadence()),
        ("ssp_ato_freshness", "System Security Plan (SSP) & ATO Package Readiness", "NIST PL-2 / CA-6 / FedRAMP", "/api/v1/compliance/ssp-ato-freshness-audit", lambda: _ssp.audit_ssp_ato_freshness()),
        ("mcp_tool_governance", "Enterprise MCP Server & AI Tool Integration Governance", "NIST AI RMF / OWASP LLM", "/api/v1/compliance/mcp-tool-governance-audit", lambda: _mcp.audit_mcp_tool_governance()),
        ("quarterly_access_review_sod", "Quarterly Access Review & Self-Certification SoD", "NIST AC-2(3) / SOX ITGC", "/api/v1/compliance/quarterly-access-review-audit", lambda: _ar.audit_quarterly_access_review_sod()),
        ("config_baseline_drift", "Golden Configuration Baseline & Drift Integrity", "NIST CM-2 / CM-3 / CIS v8", "/api/v1/compliance/config-baseline-drift-audit", lambda: _cb.audit_config_baseline_drift()),
        ("security_awareness_training", "Security Awareness & Role-Based Training Compliance", "NIST AT-2 / AT-3 / FedRAMP", "/api/v1/compliance/security-training-audit", lambda: _st.audit_security_awareness_training()),
        ("risk_waiver_expiry_sod", "Risk Waiver Expiry, Compensating Controls & SoD", "NIST CA-5 / PM-9 / SOC 2", "/api/v1/compliance/risk-waiver-expiry-audit", lambda: _rw.audit_risk_waiver_expiry_sod()),
        ("esign_approval_integrity", "21 CFR Part 11 Electronic Signature & Approval Integrity", "21 CFR Part 11 / NIST AU-10 / SOX", "/api/v1/compliance/esign-approval-audit", lambda: _appr.audit_esign_approval_integrity()),
        ("audit_bundle_freshness", "Audit Evidence Bundle Signing & Export Freshness", "SOC 2 CC4.1/CC7.2 / FedRAMP AU-9", "/api/v1/compliance/audit-bundle-freshness-audit", lambda: _abun.audit_bundle_freshness()),
        ("audit_pbc_readiness", "External Auditor Window & PBC Readiness", "SOC 2 CC4.1/CC6.2 / FedRAMP CA-2", "/api/v1/compliance/audit-pbc-readiness-audit", lambda: _aview.audit_pbc_readiness()),
        ("evidence_vault_custody", "Evidence Vault Chain-of-Custody & Class-C Captures", "NIST AU-9 / CA-7 / SOC 2", "/api/v1/compliance/evidence-vault-custody-audit", lambda: _evauto.audit_evidence_vault_custody()),
        ("host_port_exposure", "Host Listening Port & Attack Surface Exposure", "CIS Control 4 / NIST CM-7 / STIG", "/api/v1/compliance/host-port-exposure-audit", lambda: _exp.audit_host_port_exposure()),
        ("cert_ct_radar_hygiene", "Certificate Transparency Radar & Renewal Milestones", "NIST SC-17 / CA/B Forum / CIS 3.10", "/api/v1/compliance/cert-ct-radar-audit", lambda: _crad.audit_cert_ct_radar_hygiene()),
        ("agency_checklist_compliance", "Agency Custom Benchmark & Checklist Compliance", "NIST CA-2 / CM-2 / Agency Mandates", "/api/v1/compliance/agency-checklist-audit", lambda: _agchk.audit_agency_checklist_compliance()),
        ("cmdb_sync_integrity", "CMDB Discovery Reconciliation & Sync Integrity", "CIS 1.1 / NIST CM-8 / ITIL SACM", "/api/v1/compliance/cmdb-sync-integrity-audit", lambda: _cmdb.audit_cmdb_sync_integrity()),
        ("chatops_itsm_delivery", "ChatOps & ITSM Incident Alert Delivery Reliability", "NIST IR-6 / SOC 2 CC7.4 / ITIL", "/api/v1/compliance/chatops-itsm-delivery-audit", lambda: _chatops.audit_chatops_itsm_delivery()),
        ("vendor_risk_attestation", "Third-Party Vendor Risk & Attestation Freshness", "NIST 800-161 SR-3/SR-6 / SOC 2 CC9.2", "/api/v1/compliance/vendor-risk-attestation-audit", lambda: _vrisk.audit_vendor_risk_attestation()),
        ("agent_telemetry_hygiene", "Endpoint Agent Telemetry, Local Cert & SBOM Hygiene", "NIST SP 800-53 SI-7/CM-8 / CIS 1-2", "/api/v1/compliance/agent-telemetry-hygiene-audit", lambda: _agtel.audit_agent_telemetry_hygiene()),
        ("servicenow_cmdb_itsm_sync", "ServiceNow CMDB & ITSM Integration Health", "NIST SP 800-53 CM-8/IR-6 / ITIL v4", "/api/v1/compliance/servicenow-sync-audit", lambda: _sn.audit_servicenow_sync()),
        ("supply_chain_ndaa_taa", "Supply Chain NDAA 889, TAA & SCRM Waiver Governance", "NDAA Sec 889 / TAA / NIST 800-161 SR-3", "/api/v1/compliance/supply-chain-ndaa-taa-audit", lambda: _scrm.audit_supply_chain_ndaa_taa()),
        ("statuspage_sla_incident_comms", "Status Page SLA, Incident Comms & Upstream Health", "SOC 2 A1.2 / ISO 22301 / ITIL v4", "/api/v1/compliance/statuspage-sla-comms-audit", lambda: _spage.audit_statuspage_sla_comms()),
        ("config_export_backup_hygiene", "Automated Config Export Encryption & Backup Hygiene", "NIST SP 800-53 CP-9/CM-3 / CIS 11", "/api/v1/compliance/config-export-hygiene-audit", lambda: _cfgexp.audit_config_export_hygiene()),
        ("ai_model_eval_guardrails", "AI Model Evaluation Drift & Citation Guardrails", "NIST AI RMF 1.0 / OMB M-24-10", "/api/v1/compliance/ai-eval-guardrails-audit", lambda: _aieval.audit_ai_eval_guardrails()),
        ("server_catalog_provisioning", "Server Catalog Provisioning, CA & Access Grants", "NIST SP 800-53 CM-2/AC-2/IA-5", "/api/v1/compliance/server-catalog-provisioning-audit", lambda: _catfs.audit_server_catalog_provisioning()),
        ("snmp_trap_ingestion_security", "SNMPv3 Trap Ingestion Security & Drop Rate", "NIST SP 800-53 SC-8/AU-9 / DISA STIG", "/api/v1/compliance/snmp-trap-security-audit", lambda: _snmp.audit_snmp_trap_security()),
        ("change_freeze_cab_discipline", "Change Freeze Governance, Standard Models & CAB", "ITIL v4 / SOC 2 CC8.1 / NIST CM-3", "/api/v1/compliance/change-freeze-cab-audit", lambda: _chgctl.audit_change_freeze_cab()),
        ("cis_controls_v8_rollup", "CIS Controls v8 IG1-IG3 Mapping & Rollup Freshness", "CIS Controls v8 / NIST CSF 2.0", "/api/v1/compliance/cis-controls-rollup-audit", lambda: _cisr.audit_cis_controls_rollup()),
        ("backup_job_health", "Enterprise Backup Job SLA & Run-Health", "NIST SP 800-53 CP-9/SC-8 / CIS 11.2", "/api/v1/compliance/backup-job-health-audit", lambda: _bkp.audit_backup_job_health()),
        ("cfg_change_integrity", "Configuration Change Integrity & Drift-Check", "NIST SP 800-53 CM-3/CM-6/AC-5 / CIS 4.1", "/api/v1/compliance/cfg-change-integrity-audit", lambda: _cc.audit_cfg_change_integrity()),
        ("server_cert_watch", "Server TLS Certificate Watch & Expiry Hygiene", "NIST SP 800-53 SC-17/SC-8/SC-13 / CIS 3.10", "/api/v1/compliance/server-cert-watch-audit", lambda: _cm.audit_server_cert_watch()),
        ("server_service_watch", "Critical Server Service Availability & Watchlist", "NIST SP 800-53 CP-10/SI-7/SI-4 / CIS 4.8", "/api/v1/compliance/server-service-watch-audit", lambda: _sm.audit_server_service_watch()),
        ("server_syslog_hygiene", "Server Syslog Ingestion & Alert-Rule Hygiene", "NIST SP 800-53 AU-6/AU-3 / OMB M-21-31", "/api/v1/compliance/server-syslog-hygiene-audit", lambda: _sl.audit_server_syslog_hygiene()),
        ("auto_evidence_freshness", "Automated Evidence Collection Freshness & Coverage", "NIST SP 800-53 CA-7/AU-9 / FedRAMP ConMon", "/api/v1/compliance/auto-evidence-freshness-audit", lambda: _aev.audit_auto_evidence_freshness()),
        ("offbox_config_replication", "Off-Box Config Replication & Transfer Integrity", "NIST SP 800-53 CP-9/SC-8/SI-7 / CIS 11.4", "/api/v1/compliance/offbox-config-replication-audit", lambda: _ccopy.audit_offbox_config_replication()),
        ("cis_manual_attestation_hygiene", "CIS Benchmark Manual Attestation & Evidence Currency", "NIST SP 800-53 CA-2/AC-5/AU-9 / CIS", "/api/v1/compliance/cis-manual-attestation-audit", lambda: _cat.audit_cis_manual_attestation()),
        ("workload_segmentation_matrix", "Server Workload Micro-Segmentation Matrix Compliance", "NIST SP 800-207 / SC-7 / PCI-DSS 4.0", "/api/v1/compliance/workload-segmentation-matrix-audit", lambda: _segm.audit_workload_segmentation_matrix()),
        ("infra_topology_integrity", "Infrastructure Topology Discovery & Asset-Link Integrity", "NIST SP 800-53 CM-8 / CISA BOD 23-01", "/api/v1/compliance/infra-topology-integrity-audit", lambda: _topo.audit_infra_topology_integrity()),
        ("audit_log_chain", "Cryptographic Audit Log Anchoring & Chain Integrity", "NIST SP 800-53 AU-9 / OMB M-21-31", "/api/v1/compliance/audit-log-chain-audit", lambda: _auditlog.audit_audit_log_chain()),
        ("cert_auto_lifecycle", "Automated Certificate Lifecycle & Push Hygiene", "NIST SP 800-53 SC-12 / ACME / AD CS", "/api/v1/compliance/cert-auto-lifecycle-audit", lambda: _certauto.audit_cert_auto_lifecycle()),
        ("container_workload_security", "Container Runtime Workload & Finding Security", "NIST SP 800-190 / CIS Docker & K8s", "/api/v1/compliance/container-workload-security-audit", lambda: _container_agent.audit_container_workload_security()),
        ("dcim_pdu_telemetry", "Data Center PDU Telemetry & Power Capacity Hygiene", "NIST SP 800-53 PE-9 / PE-14 / ASHRAE", "/api/v1/compliance/dcim-pdu-telemetry-audit", lambda: _dcimx.audit_dcim_pdu_telemetry()),
        ("enterprise_connector_health", "Enterprise EDR, Ansible & Cloud Connector Health", "NIST SP 800-53 SI-4 / CM-8 / CISA CDM", "/api/v1/compliance/enterprise-connector-health-audit", lambda: _entconn.audit_enterprise_connector_health()),
        ("aws_posture_hygiene", "AWS Cloud Security Posture & Account Compliance", "CIS AWS Foundations / NIST CM-6", "/api/v1/compliance/aws-posture-hygiene-audit", lambda: _awsp.audit_aws_posture_hygiene()),
        ("multicloud_posture_hygiene", "Multi-Cloud CSPM Posture & Finding Remediation", "CIS Cloud / NIST SP 800-53 CA-7", "/api/v1/compliance/multicloud-posture-hygiene-audit", lambda: _cloudp.audit_multicloud_posture_hygiene()),
        ("evidence_package_custody", "Signed Compliance Evidence Package & Chain-of-Custody", "NIST SP 800-53 AU-9 / FedRAMP ConMon", "/api/v1/compliance/evidence-package-custody-audit", lambda: _evpkg.audit_evidence_package_custody()),
        ("integrations_hub_health", "Enterprise Integrations Hub Health & Connectivity", "NIST SP 800-53 CA-3 / SI-4", "/api/v1/compliance/integrations-hub-health-audit", lambda: _inthub.audit_integrations_hub_health()),
        ("monitoring_suppression_hygiene", "Server Monitoring Thresholds, Maintenance & Suppression Hygiene", "NIST SP 800-53 SI-4 / AU-5 / ITIL", "/api/v1/compliance/monitoring-suppression-hygiene-audit", lambda: _monv2.audit_monitoring_suppression_hygiene()),
        ("hardening_profile_drift", "Server Hardening Profile Drift & Deviation Governance", "NIST SP 800-53 CM-6 / CIS Benchmarks", "/api/v1/compliance/hardening-profile-drift-audit", lambda: _profiles.audit_hardening_profile_drift()),
        ("problem_rca_hygiene", "ITSM Problem Management & Root-Cause Action Hygiene", "ITIL v4 Problem Mgmt / ISO 20000", "/api/v1/compliance/problem-rca-hygiene-audit", lambda: _problems.audit_problem_rca_hygiene()),
        ("oncall_escalation_readiness", "On-Call Escalation & Incident Coverage Readiness", "NIST SP 800-53 IR-4 / ISO 22301", "/api/v1/compliance/oncall-escalation-readiness-audit", lambda: _oncall.audit_oncall_escalation_readiness()),
        ("scheduled_report_delivery", "Scheduled Compliance Report Delivery & Ownership Hygiene", "NIST SP 800-53 CA-7 / FedRAMP ConMon", "/api/v1/compliance/scheduled-report-delivery-audit", lambda: _repsched.audit_scheduled_report_delivery()),
        ("webauthn_fido2_hygiene", "FIDO2 / WebAuthn Phishing-Resistant Credential Hygiene", "OMB M-22-09 / NIST SP 800-63B AAL3", "/api/v1/compliance/webauthn-fido2-hygiene-audit", lambda: _webauthn.audit_webauthn_fido2_hygiene()),
        ("user_session_hygiene", "Active User Session Lifetime & Revocation Hygiene", "NIST SP 800-53 AC-12 / OWASP ASVS", "/api/v1/compliance/user-session-hygiene-audit", lambda: _sessions.audit_user_session_hygiene()),
        ("password_reset_token_hygiene", "Password Reset Token Expiry & Credential Recovery Hygiene", "NIST SP 800-63B / OWASP ASVS 2.5", "/api/v1/compliance/password-reset-token-audit", lambda: _useradmin.audit_password_reset_token_hygiene()),
        ("oidc_mtls_binding_hygiene", "OIDC Federation State & mTLS Client-Cert Binding Hygiene", "OMB M-22-09 / RFC 8705 / NIST IA-2", "/api/v1/compliance/oidc-mtls-binding-audit", lambda: _oidc.audit_oidc_mtls_binding_hygiene()),
        ("itsm_jira_pd_sync", "ITSM Jira & PagerDuty Connector Sync Reliability", "ITIL v4 / NIST SP 800-53 IR-6", "/api/v1/compliance/itsm-jira-pd-sync-audit", lambda: _jirapd.audit_itsm_jira_pd_sync()),
        ("infra_config_drift", "Infrastructure Config Target & Unacknowledged Drift Hygiene", "NIST SP 800-53 CM-3 / CIS v8 4.1", "/api/v1/compliance/infra-config-drift-audit", lambda: _netcfg.audit_infra_config_drift()),
        ("netbox_sync_hygiene", "NetBox DCIM/IPAM Source-of-Truth Sync Hygiene", "NIST SP 800-53 CM-8 / CIS v8 1.1", "/api/v1/compliance/netbox-sync-hygiene-audit", lambda: _netbox.audit_netbox_sync_hygiene()),
        ("sam_license_compliance", "Software Asset Management & License Compliance Hygiene", "ISO/IEC 19770-1 / CIS v8 2.1", "/api/v1/compliance/sam-license-compliance-audit", lambda: _licenses.audit_sam_license_compliance()),
        ("iso20k_service_readiness", "ISO/IEC 20000-1 & ITIL v4 Service Management Readiness", "ISO/IEC 20000-1 / ITIL v4", "/api/v1/compliance/iso20k-service-readiness-audit", lambda: _itil_iso20k.audit_iso20k_service_readiness()),
        ("path_trace_spof_resilience", "Critical Service Path-Trace SPOF & HA Resilience", "NIST SP 800-53 CP-8 / ISO 22301", "/api/v1/compliance/path-trace-spof-resilience-audit", lambda: _pathtrace.audit_path_trace_spof_resilience()),
        ("infra_patch_plan_hygiene", "Infrastructure Patch Baseline & Rollout Plan Hygiene", "NIST SP 800-53 SI-2 / CISA KEV", "/api/v1/compliance/infra-patch-plan-hygiene-audit", lambda: _netpatch.audit_infra_patch_plan_hygiene()),
        ("api_write_toggle_hygiene", "API Write-Gate Exposure & Least-Privilege Toggle Hygiene", "NIST SP 800-53 AC-6 / OWASP API4", "/api/v1/compliance/api-write-toggle-hygiene-audit", lambda: _apiwrite.audit_api_write_toggle_hygiene()),
        ("asset_property_custody", "Asset Property Custody & Hardware Accountability Hygiene", "FAR 52.245-1 / NIST SP 800-53 CM-8", "/api/v1/compliance/asset-property-custody-audit", lambda: _assetprop.audit_asset_property_custody()),
        ("poam_dr_plan_currency", "POA&M Remediation & Disaster Recovery Plan Currency", "FedRAMP / NIST SP 800-53 CA-5 & CP-2", "/api/v1/compliance/poam-dr-plan-currency-audit", lambda: _cmppack.audit_poam_dr_plan_currency()),
        ("ipam_dhcp_dns_hygiene", "Enterprise IPAM DHCP Scope & DNS Audit Hygiene", "NIST SP 800-53 SC-20 / CIS v8 1.4", "/api/v1/compliance/ipam-dhcp-dns-hygiene-audit", lambda: _ipamx.audit_ipam_dhcp_dns_hygiene()),
        ("background_job_reliability", "Background Worker Job Reliability & Failure Hygiene", "SRE / NIST SP 800-53 SI-17", "/api/v1/compliance/background-job-reliability-audit", lambda: _qol.audit_background_job_reliability()),
        ("crosswalk_attestation_currency", "Compliance Crosswalk Attestation & Evidence Currency", "SOC 2 / FedRAMP / ISO 27001", "/api/v1/compliance/crosswalk-attestation-currency-audit", lambda: _crosswalks.audit_crosswalk_attestation_currency()),
        ("nist_csf_profile_gap", "NIST CSF 2.0 Profile Tier Gap & Target Maturity", "NIST CSF 2.0", "/api/v1/compliance/nist-csf-profile-gap-audit", lambda: _csf.audit_nist_csf_profile_gap()),
        ("flow_exporter_hygiene", "NetFlow / IPFIX Telemetry Exporter & Collector Hygiene", "NIST SP 800-53 AU-6 / SI-4", "/api/v1/compliance/flow-exporter-hygiene-audit", lambda: _flows.audit_flow_exporter_hygiene()),
        ("ipsec_tunnel_hygiene", "IPsec VPN Tunnel Encryption & Crypto Hygiene", "NIST SP 800-77 / CNSA 2.0 / FIPS 140-3", "/api/v1/compliance/ipsec-tunnel-hygiene-audit", lambda: _ipsec.audit_ipsec_tunnel_hygiene()),
        ("vendor_diag_bundle_hygiene", "Vendor Support Diagnostic Bundle & Integrity Hygiene", "NIST SP 800-53 SI-7 / AU-9", "/api/v1/compliance/vendor-diag-bundle-hygiene-audit", lambda: _vendor_diag.audit_vendor_diag_bundle_hygiene()),
        ("control_classification_hygiene", "Control Classification & Inheritance Governance Hygiene", "NIST SP 800-53 CA-2 / FedRAMP", "/api/v1/compliance/control-classification-hygiene-audit", lambda: _ctrlclass.audit_control_classification_hygiene()),
        ("automation_orchestration_hygiene", "Network & Infrastructure Automation Orchestration Hygiene", "NIST SP 800-53 CM-3 / SC-8", "/api/v1/compliance/automation-orchestration-hygiene-audit", lambda: _itential.audit_automation_orchestration_hygiene()),
        ("netconf_hardening_backup", "NETCONF / Junos Backup & Hardening Run Hygiene", "NIST SP 800-53 CM-6 / CP-9", "/api/v1/compliance/netconf-hardening-backup-audit", lambda: _junos_netconf.audit_netconf_hardening_backup()),
        ("mir_version_custody", "Major Incident Report (MIR) Custody & Delivery Hygiene", "ITIL v4 / NIST SP 800-53 IR-6", "/api/v1/compliance/mir-version-custody-audit", lambda: _mir.audit_mir_version_custody()),
        ("legal_ack_compliance", "Legal, Acceptable-Use & Policy Acknowledgement Hygiene", "NIST SP 800-53 PL-4 / AC-8", "/api/v1/compliance/legal-ack-compliance-audit", lambda: _siteinfo.audit_legal_ack_compliance()),
        ("cisco_dnac_sync_hygiene", "Cisco Catalyst Center / DNAC Inventory & Sync Hygiene", "NIST SP 800-53 CM-8 / SC-8", "/api/v1/compliance/cisco-dnac-sync-hygiene-audit", lambda: _cisco_dnac.audit_cisco_dnac_sync_hygiene()),
        ("juniper_mist_sync_hygiene", "Juniper Mist Cloud Wireless & Campus Sync Hygiene", "NIST SP 800-53 CM-8 / AC-18", "/api/v1/compliance/juniper-mist-sync-hygiene-audit", lambda: _juniper_mist.audit_juniper_mist_sync_hygiene()),
        ("meraki_fleet_sync_hygiene", "Cisco Meraki Cloud Fleet & Connector Sync Hygiene", "NIST SP 800-53 CM-8 / SI-2", "/api/v1/compliance/meraki-fleet-sync-hygiene-audit", lambda: _meraki.audit_meraki_fleet_sync_hygiene()),
        ("fw_retrieval_freshness", "Firewall Configuration Retrieval & Backup Freshness", "NIST SP 800-53 CP-9 / CM-3", "/api/v1/compliance/fw-retrieval-freshness-audit", lambda: _fwretrieve.audit_fw_retrieval_freshness()),
        ("fw_upgrade_exec_hygiene", "Firewall Firmware Upgrade Execution & Rollback Hygiene", "NIST SP 800-53 SI-2 / CM-3", "/api/v1/compliance/fw-upgrade-exec-hygiene-audit", lambda: _panos_upgrade.audit_fw_upgrade_exec_hygiene()),
        ("fortigate_upgrade_exec", "FortiGate Firmware Upgrade Execution & HA Safety Hygiene", "NIST SP 800-53 SI-2 / SC-8", "/api/v1/compliance/fortigate-upgrade-exec-audit", lambda: _fortigate_upgrade.audit_fortigate_upgrade_exec()),
        ("fw_rulebase_analysis", "Firewall Rulebase Analysis & Risk Hygiene", "PCI-DSS 4.0 Req 1 / NIST SC-7", "/api/v1/compliance/fw-rulebase-analysis-audit", lambda: _fwrules.audit_fw_rulebase_analysis()),
        ("passkey_credential_integrity", "Passkey Credential Attestation & Sign-Count Integrity", "NIST SP 800-63B AAL3 / FIDO2", "/api/v1/compliance/passkey-credential-integrity-audit", lambda: _passkeys.audit_passkey_credential_integrity()),
        ("people_team_ownership", "Workforce Directory & Operational Team Ownership Hygiene", "NIST SP 800-53 PS-4 / AC-2", "/api/v1/compliance/people-team-ownership-audit", lambda: _people.audit_people_team_ownership()),
        ("tenant_onboarding_hygiene", "Tenant Onboarding & Org Assignment Governance Hygiene", "SOC 2 CC6.1 / NIST AC-6", "/api/v1/compliance/tenant-onboarding-hygiene-audit", lambda: _onboard.audit_tenant_onboarding_hygiene()),
        ("fim_baseline_tamper", "File Integrity Monitoring (FIM) Baseline & Tamper Drift", "PCI-DSS 4.0 Req 11.5 / NIST SI-7", "/api/v1/compliance/fim-baseline-tamper-audit", lambda: _fim.audit_fim_baseline_tamper()),
        ("host_firewall_governance", "Host-Based Firewall Sync & Rule Governance Hygiene", "CIS Control 4 / NIST SC-7", "/api/v1/compliance/host-firewall-governance-audit", lambda: _hostfw.audit_host_firewall_governance()),
        ("pam_checkout_hygiene", "Privileged Access (PAM) Checkout Expiry & Session Hygiene", "NIST SP 800-53 AC-6 / SOC 2 CC6.2", "/api/v1/compliance/pam-checkout-hygiene-audit", lambda: _pam.audit_pam_checkout_hygiene()),
        ("server_patching_fleet", "Server Fleet Patching Job & SLA Compliance Hygiene", "NIST SP 800-53 SI-2 / CISA KEV", "/api/v1/compliance/server-patching-fleet-audit", lambda: _patching.audit_server_patching_fleet()),
        ("os_hardening_run", "OS Hardening Run Execution & Remediation Hygiene", "NIST SP 800-53 CM-6 / CIS Benchmark", "/api/v1/compliance/os-hardening-run-audit", lambda: _harden.audit_os_hardening_run()),
        ("dcim_rack_power_capacity", "DCIM Rack Power Capacity & Dual-Feed Redundancy", "NIST SP 800-53 PE-11 / Uptime Tier III", "/api/v1/compliance/dcim-rack-power-capacity-audit", lambda: _dcim.audit_dcim_rack_power_capacity()),
        ("evidence_chain_eval", "Evidence Hash-Chain Verification & Control Evaluation", "SOC 2 CC7.2 / NIST AU-9", "/api/v1/compliance/evidence-chain-eval-audit", lambda: _evidence.audit_evidence_chain_eval()),
        ("itsm_service_sla_governance", "ITSM Service Catalog Ownership & SLA Governance", "ISO/IEC 20000-1 / ITIL v4", "/api/v1/compliance/itsm-service-sla-governance-audit", lambda: _itsm.audit_itsm_service_sla_governance()),
        ("kb_runbook_currency", "Knowledge Base & Operational Runbook Currency", "SOC 2 CC7.4 / ISO 27001 A.5.37", "/api/v1/compliance/kb-runbook-currency-audit", lambda: _kb.audit_kb_runbook_currency()),
        ("asset_lifecycle_eos", "Asset Lifecycle & End-of-Support (EOS/EOL) Governance", "CISA BOD 26-02 / NIST SA-22", "/api/v1/compliance/asset-lifecycle-eos-audit", lambda: _lifecycle.audit_asset_lifecycle_eos()),
        ("cloud_inventory_posture", "Cloud Inventory CSPM Posture Runs & Finding Hygiene", "CIS Cloud / NIST SP 800-53 CA-7", "/api/v1/compliance/cloud-inventory-posture-audit", lambda: _cloud_posture.audit_cloud_inventory_posture()),
        ("catalog_fulfillment_governance", "Service Catalog Fulfillment & Customer-Approval Policy", "SOC 2 CC8.1 / NIST CM-3", "/api/v1/compliance/catalog-fulfillment-governance-audit", lambda: _catfulfill.audit_catalog_fulfillment_governance()),
        ("customer_directory_chargecode", "Customer Contact Directory & Billing Charge-Code Hygiene", "SOC 2 CC2.2 / ISO 20000-1", "/api/v1/compliance/customer-directory-chargecode-audit", lambda: _custdir.audit_customer_directory_chargecode()),
        ("exec_board_pack_custody", "Executive Board Pack Cryptographic Custody & Currency", "SEC Cyber Rule / NIST AU-9", "/api/v1/compliance/exec-board-pack-custody-audit", lambda: _execdash.audit_exec_board_pack_custody()),
        ("milestone_notice_delivery", "Compliance Milestone Schedule & Notice Delivery", "SOC 2 CC1.4 / FedRAMP ConMon", "/api/v1/compliance/milestone-notice-delivery-audit", lambda: _milestones.audit_milestone_notice_delivery()),
        ("vulnscan_fleet_hygiene", "Vulnerability Scanner Fleet & KEV/EPSS Posture", "NIST RA-5 / CISA BOD 22-01 / FedRAMP ConMon", "/api/v1/compliance/vulnscan-fleet-hygiene-audit", lambda: _vulnscan.audit_vulnscan_fleet_hygiene()),
        ("rbac_template_idp_governance", "RBAC Template & IdP Group Mapping Governance", "NIST AC-2 / AC-6 / SOC 2 CC6.1", "/api/v1/compliance/rbac-template-idp-governance-audit", lambda: _rbac.audit_rbac_template_idp_governance()),
        ("poam_milestone_slippage", "POA&M Plan & Milestone Slippage Governance", "FedRAMP CA-5 / NIST PM-4 / CMMC CA.L2-3.12.2", "/api/v1/compliance/poam-milestone-slippage-audit", lambda: _poam.audit_poam_milestone_slippage()),
        ("policy_diff_drift", "Policy Diff & Exposure Regression Governance", "NIST CM-3 / PCI DSS 1.2 / SOC 2 CC8.1", "/api/v1/compliance/policy-diff-drift-audit", lambda: _policy_diff.audit_policy_diff_drift()),
        ("net_intel_cache_freshness", "Network & Cloud Prefix / RPKI Intelligence Freshness", "NIST SC-7 / CISA SCuBA / MANRS RPKI", "/api/v1/compliance/net-intel-cache-freshness-audit", lambda: _net_intel.audit_net_intel_cache_freshness()),
        ("program_delivery_raid", "Program Delivery Gates, RAID & Baseline Governance", "PMI PMBOK / ISO 21502 / GovCon Program Control", "/api/v1/compliance/program-delivery-raid-audit", lambda: _pm.audit_program_delivery_raid()),
        ("custom_report_builder", "Custom Report Builder Governance & PII Guardrails", "NIST AC-3 / PT-2 / SOC 2 CC6.1", "/api/v1/compliance/custom-report-builder-audit", lambda: _report_builder.audit_custom_report_builder()),
        ("ocr_pipeline_integrity", "Document OCR Pipeline & Evidence Verification Hygiene", "NIST AU-9 / SOC 2 CC7.2 / Evidence Integrity", "/api/v1/compliance/ocr-pipeline-integrity-audit", lambda: _ocr.audit_ocr_pipeline_integrity()),
        ("timekeeping_approval_integrity", "Timekeeping Certification & DCAA Floor-Check Integrity", "DCAA CAM 5-900 / FAR 31.201-2 / SOX ITGC", "/api/v1/compliance/timekeeping-approval-integrity-audit", lambda: _timekeep.audit_timekeeping_approval_integrity()),
        ("hr_case_sla_hygiene", "HR Case SLA & Joiner/Mover/Leaver IT-Ticket Linkage", "NIST PS-4 / PS-5 / SOC 2 CC6.2", "/api/v1/compliance/hr-case-sla-hygiene-audit", lambda: _hr.audit_hr_case_sla_hygiene()),
        ("procurement_po_approval", "Procurement, PO Approval & Disposal Chain-of-Custody", "SOX ITGC / NIST SP 800-88 / FAR 45", "/api/v1/compliance/procurement-po-approval-audit", lambda: _finproc.audit_procurement_po_approval()),
        ("p2p_delegation_budget", "Procure-to-Pay Delegation, Budget & Attachment Custody", "SOX 404 / COSO ICFR / NIST AU-9", "/api/v1/compliance/p2p-delegation-budget-audit", lambda: _p2p.audit_p2p_delegation_budget()),
        ("entity_intel_feed_freshness", "SAM.gov Entity & Market Intelligence Feed Freshness", "FAR 9.4 / SAM.gov Responsibility / SCRM", "/api/v1/compliance/entity-intel-feed-freshness-audit", lambda: _intel.audit_entity_intel_feed_freshness()),
        ("capture_plan_gate", "Control Evidence Capture Plan & Task SLA Governance", "FedRAMP ConMon / SOC 2 CC4.1 / NIST CA-7", "/api/v1/compliance/capture-plan-gate-audit", lambda: _capture.audit_capture_plan_gate()),
        ("proposal_pipeline_pricing", "Proposal Pipeline, Compliance Matrix & Contract Hygiene", "FAR Part 15 / Shipley Capture / GovCon Contract PoP", "/api/v1/compliance/proposal-pipeline-pricing-audit", lambda: _proposals.audit_proposal_pipeline_pricing()),
        ("bd_capture_gate_feed", "BD Capture Gate E-Signature & SAM Feed Hygiene", "Shipley Gate Governance / FAR Part 15 / SOX ITGC", "/api/v1/compliance/bd-capture-gate-feed-audit", lambda: _bdcapture.audit_bd_capture_gate_feed()),
        ("contract_clin_mod_cpars", "Contract CLIN Funding, Modification Custody & CPARS SLA", "FAR 52.232-22 / SF-30 Mod Custody / CPARS", "/api/v1/compliance/contract-clin-mod-cpars-audit", lambda: _kcontracts.audit_contract_clin_mod_cpars()),
        ("opportunity_radar_feed", "Opportunity Radar Source TLS & Watchlist Hygiene", "NIST SC-8 / GovCon Acquisition Intelligence", "/api/v1/compliance/opportunity-radar-feed-audit", lambda: _opportunity_radar.audit_opportunity_radar_feed()),
        ("pricing_model_boe_freshness", "Pricing Model Indirect-Rate, BOE & Benchmark Freshness", "DCAA Cost/Pricing / FAR 15.404 / FAR 52.219-14", "/api/v1/compliance/pricing-model-boe-freshness-audit", lambda: _pricing.audit_pricing_model_boe_freshness()),
        ("proposal_content_key_personnel", "Proposal Content Library, Past Performance & Key Personnel", "FAR 15.305 / GAO Key Personnel / Past Performance", "/api/v1/compliance/proposal-content-key-personnel-audit", lambda: _propcontent.audit_proposal_content_key_personnel()),
        ("change_record_journal", "Change Record Journal, Backout & Approval Attribution", "ITIL v4 Change Enablement / SOX ITGC / NIST CM-3", "/api/v1/compliance/change-record-journal-audit", lambda: _records.audit_change_record_journal()),
        ("report_catalog_governance", "Report Catalog Governance & Operational Alert Delivery", "SOC 2 CC7.2 / NIST AU-5 / Multi-Tenant Reporting", "/api/v1/compliance/report-catalog-governance-audit", lambda: _repcatalog.audit_report_catalog_governance()),
        ("rfp_shred_review_custody", "RFP Shred, Color-Team Review & Submission Receipt Custody", "FAR 15.208 / Shipley Color Teams / Proposal Custody", "/api/v1/compliance/rfp-shred-review-custody-audit", lambda: _rfpshred.audit_rfp_shred_review_custody()),
        ("ipam_switchport_hygiene", "IPAM Subnet Allocation & Switch-Port Hygiene", "DISA L2 Switch STIG / CIS Control 1 / IPAM", "/api/v1/compliance/ipam-switchport-hygiene-audit", lambda: audit_ipam_switchport_hygiene()),
        ("circuit_entitlement_vendor_case", "Telecom Circuit, Entitlement & Automation Run Hygiene", "NIST SA-22 / ITIL Supplier & Capacity Management", "/api/v1/compliance/circuit-entitlement-vendor-case-audit", lambda: audit_circuit_entitlement_vendor_case()),
        ("server_tls_cert_inventory", "Server TLS Certificate Expiration, Key Strength & Sig-Alg", "NIST SP 800-52r2 / FIPS 140-3 / ACME Lifecycle", "/api/v1/compliance/server-tls-cert-inventory-audit", lambda: audit_server_tls_cert_inventory()),
        ("server_cve_kev_sla", "CISA KEV Due-Date & Open Critical CVE Patch SLA", "CISA BOD 22-01 / FedRAMP RA-5 / NIST SI-2", "/api/v1/compliance/server-cve-kev-sla-audit", lambda: audit_server_cve_kev_sla()),
        ("cmdb_eol_resource_saturation", "CMDB Asset EOL Lifecycle & Server Resource Saturation", "NIST CM-8 / SA-22 / CIS Control 1", "/api/v1/compliance/cmdb-eol-resource-saturation-audit", lambda: audit_cmdb_eol_resource_saturation()),
        ("multicloud_account_finops", "Multi-Cloud Account Sync, Orphan Resource & FinOps Hygiene", "FinOps FOCUS / CIS Cloud Foundations / NIST CM-8", "/api/v1/compliance/multicloud-account-finops-audit", lambda: audit_multicloud_account_finops()),
        ("core_platform_auth_ticket", "Core Platform User Auth, Ticket SLA & Audit Trail Hygiene", "NIST IA-5 / AU-3 / ITIL Incident SLA", "/api/v1/compliance/core-platform-auth-ticket-audit", lambda: audit_core_platform_auth_ticket()),
        ("cab_change_approval_playbook", "CAB Change Approval, Backout Plan & Ansible Playbook Hygiene", "NIST CM-3 / ITIL Change Enablement", "/api/v1/compliance/cab-change-approval-playbook-audit", lambda: audit_cab_change_approval_playbook()),
        ("core_compliance_findings_remediation", "Core Compliance Control Pass-Rate, Findings & Hook Coverage", "NIST CA-7 / RA-5 / CIS Benchmarks", "/api/v1/compliance/core-compliance-findings-remediation-audit", lambda: audit_core_compliance_findings_remediation()),
        ("it_contract_vendor_budget_renewal", "IT Contract Renewal, Vendor Directory & FY Budget Hygiene", "ITIL Financial & Supplier Management / NIST SA-9", "/api/v1/compliance/it-contract-vendor-budget-renewal-audit", lambda: audit_it_contract_vendor_budget_renewal()),
        ("it_project_task_raci_delivery", "IT Project Delivery, WBS Task Overdue & RACI Accountability", "PMBOK / ITIL Portfolio & Project Governance", "/api/v1/compliance/it-project-task-raci-delivery-audit", lambda: audit_it_project_task_raci_delivery()),
        ("alert_delivery_service_catalog_config", "Operational Alert Delivery, Service Catalog & Settings Hygiene", "NIST IR-4 / SI-4 / ITIL Service Catalog", "/api/v1/compliance/alert-delivery-service-catalog-config-audit", lambda: audit_alert_delivery_service_catalog_config()),
        ("server_blast_radius_unpatched_kev", "Cross-Table CISA KEV Blast-Radius & Unticketed Exposure", "CISA BOD 22-01 / NIST RA-5 / CM-8", "/api/v1/compliance/server-blast-radius-unpatched-kev-audit", lambda: audit_server_blast_radius_unpatched_kev()),
        ("server_eol_compliance_exposure", "Cross-Table EOL Asset Compliance & Finding Exposure", "NIST SA-22 / CA-7 / SI-2", "/api/v1/compliance/server-eol-compliance-exposure-audit", lambda: audit_server_eol_compliance_exposure()),
        ("change_incident_correlation_stability", "Cross-Table Change Failure Rate & Incident Correlation", "ITIL Change-Incident / DORA CFR", "/api/v1/compliance/change-incident-correlation-stability-audit", lambda: audit_change_incident_correlation_stability()),
        ("cloud_cost_orphan_contract_governance", "Cross-Table Orphan Cloud Spend & FY Cloud Budget Run-Rate", "FinOps FOCUS / NIST CM-8", "/api/v1/compliance/cloud-cost-orphan-contract-governance-audit", lambda: audit_cloud_cost_orphan_contract_governance()),
        ("privileged_access_audit_trail_integrity", "Cross-Table Privileged Auth, Audit Trail & Cert Auto-Renew", "NIST AC-2 / AU-3 / SC-12", "/api/v1/compliance/privileged-access-audit-trail-integrity-audit", lambda: audit_privileged_access_audit_trail_integrity()),
        ("subnet_ipam_asset_reconciliation", "Cross-Table Subnet IPAM, Asset & Switch-Port Reconciliation", "NIST CM-8 / CIS Control 1", "/api/v1/compliance/subnet-ipam-asset-reconciliation-audit", lambda: audit_subnet_ipam_asset_reconciliation()),
        ("ticket_sla_vendor_escalation_hygiene", "Cross-Table Ticket SLA, Work-Note & Vendor Escalation Hygiene", "ITIL Incident & Supplier Management", "/api/v1/compliance/ticket-sla-vendor-escalation-hygiene-audit", lambda: audit_ticket_sla_vendor_escalation_hygiene()),
        ("circuit_contract_capacity_alignment", "Cross-Table Circuit Renewal, Contract & Host Saturation Telemetry", "ITIL Capacity & Supplier Management", "/api/v1/compliance/circuit-contract-capacity-alignment-audit", lambda: audit_circuit_contract_capacity_alignment()),
        ("entitlement_asset_license_trueup", "Cross-Table Hardware/Software Entitlement & Contract True-Up", "ISO/IEC 19770 SAM / FinOps Licensing", "/api/v1/compliance/entitlement-asset-license-trueup-audit", lambda: audit_entitlement_asset_license_trueup()),
        ("executive_200p_server_posture_readiness", "Executive 200-Pillar Server Readiness & Board Synthesis", "NIST CSF 2.0 GV.OC / FedRAMP ConMon", "/api/v1/compliance/executive-200p-server-posture-readiness-audit", lambda: audit_executive_200p_server_posture_readiness()),
        ("server_backup_dr_rto_rpo_readiness", "Server Backup Snapshot, Storage Pressure & DR Readiness", "NIST CP-9 / CP-10 / ISO 22301", "/api/v1/compliance/server-backup-dr-rto-rpo-readiness-audit", lambda: audit_server_backup_dr_rto_rpo_readiness()),
        ("server_patch_window_maintenance_hygiene", "Server Patch Window, Multi-CVE Backlog & Playbook Queue", "NIST SI-2 / CM-3 / CIS Control 7", "/api/v1/compliance/server-patch-window-maintenance-hygiene-audit", lambda: audit_server_patch_window_maintenance_hygiene()),
        ("server_capacity_budget_forecast_drift", "Server Multi-Resource Capacity & FY Budget Forecast Drift", "ITIL Capacity & Financial Mgmt / FinOps", "/api/v1/compliance/server-capacity-budget-forecast-drift-audit", lambda: audit_server_capacity_budget_forecast_drift()),
        ("server_identity_rbac_session_audit", "Server Identity Hygiene, Privileged Audit & Access SLA", "NIST AC-2 / AC-6 / AU-2", "/api/v1/compliance/server-identity-rbac-session-audit", lambda: audit_server_identity_rbac_session_audit()),
        ("server_fleet_lifecycle_decommission_hygiene", "Zombie EOL Server Decommission Drift (IP/Cert/Entitlement)", "NIST CM-8 / SA-22 / CIS Control 1", "/api/v1/compliance/server-fleet-lifecycle-decommission-hygiene-audit", lambda: audit_server_fleet_lifecycle_decommission_hygiene()),
        ("server_snmp_monitoring_telemetry_coverage", "Server Telemetry Blind-Spot & Legacy SNMP Coverage", "NIST SI-4 / CIS Control 8", "/api/v1/compliance/server-snmp-monitoring-telemetry-coverage-audit", lambda: audit_server_snmp_monitoring_telemetry_coverage()),
        ("server_ansible_automation_drift_hygiene", "Untracked Ansible Prod Mutations & Diagnostic Hygiene", "NIST CM-3 / CM-6 / Automation Governance", "/api/v1/compliance/server-ansible-automation-drift-hygiene-audit", lambda: audit_server_ansible_automation_drift_hygiene()),
        ("server_vendor_sla_rma_escalation_audit", "Vendor RMA Escalation & Degraded Circuit Coverage", "ITIL Supplier Management / NIST SR-6", "/api/v1/compliance/server-vendor-sla-rma-escalation-audit", lambda: audit_server_vendor_sla_rma_escalation_audit()),
        ("server_timekeeping_project_effort_integrity", "IT Project Burn-Rate Overrun & Effort Integrity", "PMBOK Cost/Effort / DCAA Timekeeping", "/api/v1/compliance/server-timekeeping-project-effort-integrity-audit", lambda: audit_server_timekeeping_project_effort_integrity()),
        ("server_pki_key_crypto_hygiene_synthesis", "Server PKI Crypto Strength, ACME Deploy-Hook & CVE Risk", "NIST SP 800-52r2 / SC-12 / CNSA 2.0", "/api/v1/compliance/server-pki-key-crypto-hygiene-synthesis-audit", lambda: audit_server_pki_key_crypto_hygiene_synthesis()),
        ("server_warranty_support_renewal_hygiene", "Server Warranty/Support Expiry & Public Exposure Governance", "ITIL Asset Lifecycle / NIST SA-22 / CM-8", "/api/v1/compliance/server-warranty-support-renewal-hygiene-audit", lambda: audit_server_warranty_support_renewal_hygiene()),
        ("server_compliance_control_evidence_freshness", "Finding ISSO/Owner Attribution, BOD SLA & Control Hooks", "NIST CA-7 / FedRAMP ConMon / CISA BOD 22-01", "/api/v1/compliance/server-compliance-control-evidence-freshness-audit", lambda: audit_server_compliance_control_evidence_freshness()),
        ("server_cloud_spend_budget_envelope_audit", "Cloud Account Sync, Orphan Cost & Budget Envelope Drift", "FinOps FOCUS / Cloud Cost Governance", "/api/v1/compliance/server-cloud-spend-budget-envelope-audit", lambda: audit_server_cloud_spend_budget_envelope_audit()),
        ("server_snmpv3_exposure_and_inventory_hygiene", "SNMPv3 Migration Debt, Login Failures & DCIM Asset Tags", "CIS Control 1 / NIST SC-8 / DCIM Hygiene", "/api/v1/compliance/server-snmpv3-exposure-and-inventory-hygiene-audit", lambda: audit_server_snmpv3_exposure_and_inventory_hygiene()),
        ("server_alert_storm_and_webhook_delivery_hygiene", "Alert Storm Suppression & Failed Webhook Delivery Audit", "SRE Alerting Hygiene / NIST IR-4", "/api/v1/compliance/server-alert-storm-and-webhook-delivery-hygiene-audit", lambda: audit_server_alert_storm_and_webhook_delivery_hygiene()),
        ("server_ticket_sla_response_and_major_incident_audit", "Major Incident Commander, Response SLA & Assignee Hygiene", "ITIL Incident Management / SRE SLA", "/api/v1/compliance/server-ticket-sla-response-and-major-incident-audit", lambda: audit_server_ticket_sla_response_and_major_incident_audit()),
        ("server_change_cab_backout_and_pir_audit", "Emergency/High-Risk Change Backout, Test Plan & PIR Audit", "NIST CM-3 / ITIL CAB Governance", "/api/v1/compliance/server-change-cab-backout-and-pir-audit", lambda: audit_server_change_cab_backout_and_pir_audit()),
        ("server_contract_renewal_owner_and_tbm_audit", "IT Contract Renewal Window, Owner & TBM Classification Audit", "ITAM / TBM / Vendor Procurement Governance", "/api/v1/compliance/server-contract-renewal-owner-and-tbm-audit", lambda: audit_server_contract_renewal_owner_and_tbm_audit()),
        ("server_entitlement_expiry_and_orphan_audit", "Hardware/Software Entitlement Expiry & Orphan Asset Audit", "ISO 19770-1 SAM / License Audit Defense", "/api/v1/compliance/server-entitlement-expiry-and-orphan-audit", lambda: audit_server_entitlement_expiry_and_orphan_audit()),
        ("executive_220p_server_milestone_13_synthesis", "Executive 220-Pillar Milestone 13 Server Risk Convergence", "NIST CSF 2.0 GV.RM / FedRAMP ConMon", "/api/v1/compliance/executive-220p-server-milestone-13-synthesis-audit", lambda: audit_executive_220p_server_milestone_13_synthesis()),
        ("server_webhook_security_and_tls_audit", "Outbound Webhook HTTPS Enforcement & HMAC Secret Hygiene", "NIST SC-8 / OWASP Webhook Security", "/api/v1/compliance/server-webhook-security-and-tls-audit", lambda: audit_server_webhook_security_and_tls_audit()),
        ("server_maint_window_governance_audit", "Maintenance Window Attribution, Scope & Schedule Integrity", "ITIL Change & Release / NIST CM-3", "/api/v1/compliance/server-maint-window-governance-audit", lambda: audit_server_maint_window_governance_audit()),
        ("server_charge_code_billing_and_expiry_audit", "Billable Charge-Code Expiry, Contract Link & Project Drift", "DCAA Cost Accounting / FinOps Showback", "/api/v1/compliance/server-charge-code-billing-and-expiry-audit", lambda: audit_server_charge_code_billing_and_expiry_audit()),
        ("server_audit_hash_chain_and_auth_failures_audit", "Audit Log Hash-Chain Integrity & Failed-Event Attribution", "NIST AU-9 / AU-10 Non-Repudiation", "/api/v1/compliance/server-audit-hash-chain-and-auth-failures-audit", lambda: audit_server_audit_hash_chain_and_auth_failures_audit()),
        ("server_project_schedule_budget_health_audit", "IT Project Schedule Slip, Sponsorship & WBS Task Coverage", "PMBOK Schedule & Scope Control", "/api/v1/compliance/server-project-schedule-budget-health-audit", lambda: audit_server_project_schedule_budget_health_audit()),
        ("server_pam_checkout_overdue_and_ticket_audit", "PAM Overdue Checkouts, Missing Ticket & Reveal Hygiene", "NIST AC-6 / PAM Zero Standing Privilege", "/api/v1/compliance/server-pam-checkout-overdue-and-ticket-audit", lambda: audit_server_pam_checkout_overdue_and_ticket_audit()),
        ("server_api_token_expiry_and_wildcard_scope_audit", "API Token Wildcard Scope, IP Allowlist & Expiry Hygiene", "OWASP API Security / NIST IA-5", "/api/v1/compliance/server-api-token-expiry-and-wildcard-scope-audit", lambda: audit_server_api_token_expiry_and_wildcard_scope_audit()),
        ("server_session_hijack_and_stale_admin_audit", "Admin Session Fingerprinting & Locked-Session Hygiene", "NIST AC-12 / Session Security", "/api/v1/compliance/server-session-hijack-and-stale-admin-audit", lambda: audit_server_session_hijack_and_stale_admin_audit()),
        ("server_backup_run_failure_and_detail_audit", "Server Backup Job Run Failure & Diagnostic Integrity", "NIST CP-9 / ISO 22301 Backup Assurance", "/api/v1/compliance/server-backup-run-failure-and-detail-audit", lambda: audit_server_backup_run_failure_and_detail_audit()),
        ("server_fim_critical_unreviewed_drift_audit", "Critical File Integrity Monitoring (FIM) Unreviewed Drift", "PCI-DSS Req 11.5 / NIST SI-7 FIM", "/api/v1/compliance/server-fim-critical-unreviewed-drift-audit", lambda: audit_server_fim_critical_unreviewed_drift_audit()),
        ("server_agent_fleet_enrollment_and_key_rotation_audit", "Agent Fleet Pending Key Rotation, CMDB Link & Heartbeat", "NIST IA-5 / CM-8 Endpoint Governance", "/api/v1/compliance/server-agent-fleet-enrollment-and-key-rotation-audit", lambda: audit_server_agent_fleet_enrollment_and_key_rotation_audit()),
        ("server_patch_job_failure_and_change_link_audit", "Server Patch Job Failures & Untracked Change Governance", "NIST SI-2 / CM-3 Patch Management", "/api/v1/compliance/server-patch-job-failure-and-change-link-audit", lambda: audit_server_patch_job_failure_and_change_link_audit()),
        ("server_sbom_osv_kev_and_high_epss_audit", "SBOM OSV KEV Hits & High-EPSS Package Exposure", "EO 14028 SBOM / CISA KEV / EPSS", "/api/v1/compliance/server-sbom-osv-kev-and-high-epss-audit", lambda: audit_server_sbom_osv_kev_and_high_epss_audit()),
        ("server_container_finding_critical_remediation_audit", "Container Workload Critical/High Findings & Remediation", "CIS Container / NIST SP 800-190", "/api/v1/compliance/server-container-finding-critical-remediation-audit", lambda: audit_server_container_finding_critical_remediation_audit()),
        ("server_dr_exercise_rto_rpo_sla_and_evidence_audit", "DR Exercise RTO/RPO SLA Breaches & Evidence Integrity", "NIST CP-4 / ISO 22301 DR Testing", "/api/v1/compliance/server-dr-exercise-rto-rpo-sla-and-evidence-audit", lambda: audit_server_dr_exercise_rto_rpo_sla_and_evidence_audit()),
        ("server_poam_overdue_and_milestone_drift_audit", "POA&M Overdue Completion, Chronic Milestone Slip & POC", "FedRAMP POA&M / NIST CA-5", "/api/v1/compliance/server-poam-overdue-and-milestone-drift-audit", lambda: audit_server_poam_overdue_and_milestone_drift_audit()),
        ("server_risk_waiver_expiry_and_compensating_audit", "Expired Risk Waivers & Missing Compensating Controls", "NIST PM-9 / Risk Acceptance Governance", "/api/v1/compliance/server-risk-waiver-expiry-and-compensating-audit", lambda: audit_server_risk_waiver_expiry_and_compensating_audit()),
        ("server_host_firewall_drift_and_permissive_mode_audit", "Host Firewall Ruleset Drift, Permissive Mode & Sync Failure", "CIS Host Firewall / NIST SC-7", "/api/v1/compliance/server-host-firewall-drift-and-permissive-mode-audit", lambda: audit_server_host_firewall_drift_and_permissive_mode_audit()),
        ("server_stig_rereview_and_open_cat1_audit", "DISA STIG Pending Re-Review & Unattributed Open Findings", "DISA STIG / DoD RMF", "/api/v1/compliance/server-stig-rereview-and-open-cat1-audit", lambda: audit_server_stig_rereview_and_open_cat1_audit()),
        ("server_ct_log_shadow_cert_cmdb_gap_audit", "Certificate Transparency Shadow Certs & 14d Expiry Gap", "NIST SC-12 / External Attack Surface Mgmt", "/api/v1/compliance/server-ct-log-shadow-cert-cmdb-gap-audit", lambda: audit_server_ct_log_shadow_cert_cmdb_gap_audit()),
        ("server_vault_credential_rotation_and_sudo_pam_audit", "Vault Credential Overdue Rotation & Sudo PAM Checkout", "NIST IA-5 / PAM Credential Governance", "/api/v1/compliance/server-vault-credential-rotation-and-sudo-pam-audit", lambda: audit_server_vault_credential_rotation_and_sudo_pam_audit()),
        ("server_agent_local_cert_expiry_and_selfsigned_audit", "Endpoint Local TLS Cert Expiry & Self-Signed Hygiene", "NIST SC-12 / Endpoint PKI Lifecycle", "/api/v1/compliance/server-agent-local-cert-expiry-and-selfsigned-audit", lambda: audit_server_agent_local_cert_expiry_and_selfsigned_audit()),
        ("server_agent_script_job_approval_and_failure_audit", "Remote Agent Script Dual-Control Approval & Exit Status", "NIST CM-3 / Privileged Automation Control", "/api/v1/compliance/server-agent-script-job-approval-and-failure-audit", lambda: audit_server_agent_script_job_approval_and_failure_audit()),
        ("server_host_security_patch_backlog_and_reboot_audit", "Host OS Security Patch Backlog, Reboot Pending & Errors", "CIS 7 / NIST SI-2 Flaw Remediation", "/api/v1/compliance/server-host-security-patch-backlog-and-reboot-audit", lambda: audit_server_host_security_patch_backlog_and_reboot_audit()),
        ("server_access_review_campaign_overdue_and_attestation_audit", "Access Review Overdue Campaigns & SHA-256 Attestation", "SOC 2 CC6.2 / NIST AC-2(3) Access Reviews", "/api/v1/compliance/server-access-review-campaign-overdue-and-attestation-audit", lambda: audit_server_access_review_campaign_overdue_and_attestation_audit()),
        ("server_agent_exposed_wildcard_listeners_audit", "Endpoint Risky Wildcard Listening Ports & Unattributed Sockets", "CIS 4 / NIST CM-7 Least Functionality", "/api/v1/compliance/server-agent-exposed-wildcard-listeners-audit", lambda: audit_server_agent_exposed_wildcard_listeners_audit()),
        ("server_agent_endpoint_hygiene_critical_findings_audit", "Endpoint Host Hygiene Critical & High Findings", "CIS 5 / NIST CM-6 Endpoint Hardening", "/api/v1/compliance/server-agent-endpoint-hygiene-critical-findings-audit", lambda: audit_server_agent_endpoint_hygiene_critical_findings_audit()),
        ("server_ssp_control_narrative_evidence_and_poam_audit", "SSP Control Narrative Completeness, Evidence & POA&M Links", "FedRAMP SSP / NIST PL-2 System Security Plan", "/api/v1/compliance/server-ssp-control-narrative-evidence-and-poam-audit", lambda: audit_server_ssp_control_narrative_evidence_and_poam_audit()),
        ("server_ad_directory_ldaps_tls_and_ca_pinning_audit", "Active Directory LDAPS Transport Security & CA Pinning", "NIST SC-8 / Directory Bind Hardening", "/api/v1/compliance/server-ad-directory-ldaps-tls-and-ca-pinning-audit", lambda: audit_server_ad_directory_ldaps_tls_and_ca_pinning_audit()),
        ("server_aws_cloud_posture_critical_findings_audit", "AWS Cloud Posture Critical & High Failed Checks", "CIS AWS Foundations / NIST CM-6 Cloud Posture", "/api/v1/compliance/server-aws-cloud-posture-critical-findings-audit", lambda: audit_server_aws_cloud_posture_critical_findings_audit()),
        ("server_agent_enrollment_token_hygiene_audit", "Agent Enrollment Token Expiry, Revocation & Use-Cap Hygiene", "NIST IA-5 / Zero-Trust Agent Onboarding", "/api/v1/compliance/server-agent-enrollment-token-hygiene-audit", lambda: audit_server_agent_enrollment_token_hygiene_audit()),
        ("server_asset_eol_lifecycle_and_unaccepted_drift_audit", "Asset Hardware/OS EOL Lifecycle & Unaccepted Vendor Dates", "NIST SA-22 / Unsupported System Components", "/api/v1/compliance/server-asset-eol-lifecycle-and-unaccepted-drift-audit", lambda: audit_server_asset_eol_lifecycle_and_unaccepted_drift_audit()),
        ("server_asset_compliance_scan_score_and_staleness_audit", "Host Compliance Benchmark Scan Score & 30-Day Staleness", "CIS Benchmarks / NIST CA-7 Continuous Monitoring", "/api/v1/compliance/server-asset-compliance-scan-score-and-staleness-audit", lambda: audit_server_asset_compliance_scan_score_and_staleness_audit()),
        ("server_upstream_provider_outage_and_degradation_audit", "Upstream Cloud/SaaS Provider Active Outages & Degradation", "ISO 22301 / Third-Party Availability Continuity", "/api/v1/compliance/server-upstream-provider-outage-and-degradation-audit", lambda: audit_server_upstream_provider_outage_and_degradation_audit()),
        ("server_threat_intel_high_risk_ioc_exposure_audit", "Threat Intel High-Risk & Malicious IP Indicator Exposure", "NIST SI-5 / Threat Intelligence & IOC Hygiene", "/api/v1/compliance/server-threat-intel-high-risk-ioc-exposure-audit", lambda: audit_server_threat_intel_high_risk_ioc_exposure_audit()),
        ("server_asset_exposed_cleartext_ports_audit", "Asset Discovered Cleartext & Legacy Admin Port Exposure", "CIS 4 / NIST CM-7 Port Surface Hardening", "/api/v1/compliance/server-asset-exposed-cleartext-ports-audit", lambda: audit_server_asset_exposed_cleartext_ports_audit()),
        ("server_asset_property_custodian_and_inventory_audit", "Capitalized Asset Property Tag, Custodian & Annual Inventory", "FAR 52.245 / Enterprise Property Accountability", "/api/v1/compliance/server-asset-property-custodian-and-inventory-audit", lambda: audit_server_asset_property_custodian_and_inventory_audit()),
        ("server_ad_directory_audit_failures_and_mutations_audit", "Active Directory Admin Action Failures & Unattributed Changes", "NIST AU-2 / Directory Change Accountability", "/api/v1/compliance/server-ad-directory-audit-failures-and-mutations-audit", lambda: audit_server_ad_directory_audit_failures_and_mutations_audit()),
        ("server_servicenow_sync_failure_and_error_audit", "ServiceNow ITSM/CMDB Integration Sync Failures & HTTP Errors", "ITIL 4 / CMDB Synchronization Integrity", "/api/v1/compliance/server-servicenow-sync-failure-and-error-audit", lambda: audit_server_servicenow_sync_failure_and_error_audit()),
        ("server_background_activity_job_failure_and_stall_audit", "Platform Background Activity Job Failures & Stalled Workers", "SRE Reliability / Automation Job Health", "/api/v1/compliance/server-background-activity-job-failure-and-stall-audit", lambda: audit_server_background_activity_job_failure_and_stall_audit()),
        ("server_backup_restore_dr_test_audit", "DR Backup Restore Schedule & Integrity Verification", "DR Resilience / Backup Verification", "/api/v1/compliance/server-backup-restore-dr-test-audit", lambda: audit_server_backup_restore_dr_test_audit()),
        ("server_ansible_runner_execution_and_drift_audit", "Ansible Automation Runner Execution & Playbook Failures", "Configuration Automation / IaC Governance", "/api/v1/compliance/server-ansible-runner-execution-and-drift-audit", lambda: audit_server_ansible_runner_execution_and_drift_audit()),
        ("server_audit_pbc_overdue_and_window_readiness_audit", "Active Audit Window PBC Overdue & Evidence Gaps", "Audit Readiness / Evidence Collection", "/api/v1/compliance/server-audit-pbc-overdue-and-window-readiness-audit", lambda: audit_server_audit_pbc_overdue_and_window_readiness_audit()),
        ("server_auth_lockout_and_stepup_failure_audit", "Authentication Lockout Storms & AD Step-Up Failures", "Identity Defense / Brute-Force Protection", "/api/v1/compliance/server-auth-lockout-and-stepup-failure-audit", lambda: audit_server_auth_lockout_and_stepup_failure_audit()),
        ("server_vuln_scanner_target_and_high_cvss_audit", "Vulnerability Scanner Target Health & High-CVSS Exposure", "Vulnerability Management / Patch SLA", "/api/v1/compliance/server-vuln-scanner-target-and-high-cvss-audit", lambda: audit_server_vuln_scanner_target_and_high_cvss_audit()),
        ("server_audit_bundle_signing_and_anchor_audit", "Audit Bundle Signing & Tamper-Evident Anchor Chain", "Audit Integrity / Cryptographic Provenance", "/api/v1/compliance/server-audit-bundle-signing-and-anchor-audit", lambda: audit_server_audit_bundle_signing_and_anchor_audit()),
        ("server_vendor_attestation_expiry_and_risk_audit", "Vendor Attestation Expiry & Critical Risk Cadence", "Third-Party Risk / Vendor Governance", "/api/v1/compliance/server-vendor-attestation-expiry-and-risk-audit", lambda: audit_server_vendor_attestation_expiry_and_risk_audit()),
        ("server_webauthn_passkey_hygiene_and_revocation_audit", "WebAuthn / FIDO2 Passkey Hygiene & Revocation", "Phishing-Resistant MFA / Passkey Governance", "/api/v1/compliance/server-webauthn-passkey-hygiene-and-revocation-audit", lambda: audit_server_webauthn_passkey_hygiene_and_revocation_audit()),
        ("server_agent_script_host_allow_custom_and_nic_audit", "Agent Custom-Script Host Guardrails & NIC Link State", "Endpoint Execution Control / Host Networking", "/api/v1/compliance/server-agent-script-host-allow-custom-and-nic-audit", lambda: audit_server_agent_script_host_allow_custom_and_nic_audit()),
        ("server_ai_eval_golden_citation_and_regression_audit", "AI Golden-Set Evaluation, Citation & Regression", "AI Governance / NIST AI RMF", "/api/v1/compliance/server-ai-eval-golden-citation-and-regression-audit", lambda: audit_server_ai_eval_golden_citation_and_regression_audit()),
        ("server_agency_checklist_open_findings_and_unreviewed_audit", "Agency Checklist Open Critical Findings & Unreviewed Controls", "Federal Compliance / Agency Checklists", "/api/v1/compliance/server-agency-checklist-open-findings-and-unreviewed-audit", lambda: audit_server_agency_checklist_open_findings_and_unreviewed_audit()),
        ("server_api_write_toggle_exposure_and_governance_audit", "API Write-Toggle Scope Exposure & Attribution Governance", "API Security / Least Privilege", "/api/v1/compliance/server-api-write-toggle-exposure-and-governance-audit", lambda: audit_server_api_write_toggle_exposure_and_governance_audit()),
        ("server_aws_posture_run_failure_and_target_auth_audit", "AWS Cloud Posture Run Failures & STS Target Auth", "Cloud Security / AWS CSPM", "/api/v1/compliance/server-aws-posture-run-failure-and-target-auth-audit", lambda: audit_server_aws_posture_run_failure_and_target_auth_audit()),
        ("server_auto_evidence_unlinked_and_unhashed_audit", "Automated Evidence Event Hashing & Artifact Linkage", "Continuous Monitoring / Evidence Integrity", "/api/v1/compliance/server-auto-evidence-unlinked-and-unhashed-audit", lambda: audit_server_auto_evidence_unlinked_and_unhashed_audit()),
        ("server_access_review_privileged_pending_and_unapplied_audit", "Privileged Access Review Pending, Unapplied & SoD Audit", "Identity Governance / Access Recertification", "/api/v1/compliance/server-access-review-privileged-pending-and-unapplied-audit", lambda: audit_server_access_review_privileged_pending_and_unapplied_audit()),
        ("server_asset_tombstone_decommission_hygiene_audit", "Asset Tombstone Decommission & Custody Hygiene", "Asset Lifecycle / Media Sanitization", "/api/v1/compliance/server-asset-tombstone-decommission-hygiene-audit", lambda: audit_server_asset_tombstone_decommission_hygiene_audit()),
        ("server_agent_host_default_route_drift_audit", "Agent Host Default Route Multi-Homing & Drift", "Host Networking / Egress Integrity", "/api/v1/compliance/server-agent-host-default-route-drift-audit", lambda: audit_server_agent_host_default_route_drift_audit()),
        ("server_api_pii_grant_governance_and_staleness_audit", "API PII Disclosure Grant Governance & Staleness", "Privacy Governance / PII Access Control", "/api/v1/compliance/server-api-pii-grant-governance-and-staleness-audit", lambda: audit_server_api_pii_grant_governance_and_staleness_audit()),
        ("server_vuln_due_date_slip_and_sla_extension_audit", "Vulnerability Remediation Due-Date Slip & SLA Extensions", "Vulnerability Management / SLA Drift", "/api/v1/compliance/server-vuln-due-date-slip-and-sla-extension-audit", lambda: audit_server_vuln_due_date_slip_and_sla_extension_audit()),
        ("server_application_cmdb_ownership_and_mapping_audit", "Application CMDB Ownership & Asset Dependency Mapping", "CMDB Integrity / Service Ownership", "/api/v1/compliance/server-application-cmdb-ownership-and-mapping-audit", lambda: audit_server_application_cmdb_ownership_and_mapping_audit()),
        ("server_ai_inference_redaction_and_provenance_audit", "AI Inference Prompt Redaction & Model Provenance", "AI Governance / Prompt Privacy", "/api/v1/compliance/server-ai-inference-redaction-and-provenance-audit", lambda: audit_server_ai_inference_redaction_and_provenance_audit()),
        ("server_api_gateway_error_burst_and_latency_audit", "API Gateway 5xx Error Burst, Auth Failures & Latency", "API Resilience / Threat Telemetry", "/api/v1/compliance/server-api-gateway-error-burst-and-latency-audit", lambda: audit_server_api_gateway_error_burst_and_latency_audit()),
        ("server_asset_tls_cert_watch_coverage_audit", "Asset TLS Certificate Watch Coverage & Orphan Hygiene", "PKI / Certificate Lifecycle", "/api/v1/compliance/server-asset-tls-cert-watch-coverage-audit", lambda: audit_server_asset_tls_cert_watch_coverage_audit()),
        ("server_asset_package_sbom_provenance_and_staleness_audit", "Asset Package SBOM Provenance & Inventory Staleness", "Supply Chain / Endpoint SBOM", "/api/v1/compliance/server-asset-package-sbom-provenance-and-staleness-audit", lambda: audit_server_asset_package_sbom_provenance_and_staleness_audit()),
        ("server_auth_event_anomaly_and_breakglass_audit", "Auth Event Anomaly, Break-Glass & Source IP Attribution", "Identity Telemetry / Break-Glass", "/api/v1/compliance/server-auth-event-anomaly-and-breakglass-audit", lambda: audit_server_auth_event_anomaly_and_breakglass_audit()),
        ("server_cert_renewal_milestone_sla_and_ownership_audit", "Certificate Renewal Milestone SLA & Ticket Ownership", "PKI / Renewal Governance", "/api/v1/compliance/server-cert-renewal-milestone-sla-and-ownership-audit", lambda: audit_server_cert_renewal_milestone_sla_and_ownership_audit()),
        ("server_cfg_export_destination_tls_and_secret_hygiene_audit", "Config Export Destination TLS Verify & Secret Hygiene", "Configuration Backup / Egress Security", "/api/v1/compliance/server-cfg-export-destination-tls-and-secret-hygiene-audit", lambda: audit_server_cfg_export_destination_tls_and_secret_hygiene_audit()),
        ("server_cfg_target_legacy_ssh_and_tls_verify_audit", "Config Backup Target Legacy SHA-1 SSH & TLS Verify", "Configuration Management / Crypto", "/api/v1/compliance/server-cfg-target-legacy-ssh-and-tls-verify-audit", lambda: audit_server_cfg_target_legacy_ssh_and_tls_verify_audit()),
        ("server_change_model_approval_and_backout_governance_audit", "Standard Change Model Backout, Test Plan & Approval", "ITSM / Change Governance", "/api/v1/compliance/server-change-model-approval-and-backout-governance-audit", lambda: audit_server_change_model_approval_and_backout_governance_audit()),
        ("server_cloud_inv_connector_sync_and_posture_findings_audit", "Cloud Inventory Connector Sync & Posture Evidence Hash", "Multi-Cloud CSPM / Inventory", "/api/v1/compliance/server-cloud-inv-connector-sync-and-posture-findings-audit", lambda: audit_server_cloud_inv_connector_sync_and_posture_findings_audit()),
        ("server_cmdb_sync_run_errors_and_drift_audit", "CMDB Sync Run Failures & Reconciliation Errors", "CMDB Integrity / Sync Health", "/api/v1/compliance/server-cmdb-sync-run-errors-and-drift-audit", lambda: audit_server_cmdb_sync_run_errors_and_drift_audit()),
        ("server_evidence_event_hash_chain_integrity_audit", "Evidence Event Tamper-Evident Hash Chain Integrity", "Audit Integrity / Chain of Custody", "/api/v1/compliance/server-evidence-event-hash-chain-integrity-audit", lambda: audit_server_evidence_event_hash_chain_integrity_audit()),
        ("server_evidence_vault_artifact_verification_audit", "Evidence Vault Artifact SHA-256 & Verification", "Compliance Evidence / Vault Integrity", "/api/v1/compliance/server-evidence-vault-artifact-verification-audit", lambda: audit_server_evidence_vault_artifact_verification_audit()),
        ("server_fim_host_silent_and_baseline_coverage_audit", "FIM Host Silent-Alert & Baseline File Coverage", "File Integrity Monitoring / EDR", "/api/v1/compliance/server-fim-host-silent-and-baseline-coverage-audit", lambda: audit_server_fim_host_silent_and_baseline_coverage_audit()),
        ("server_host_fw_rule_expiry_and_any_source_audit", "Host Firewall Wildcard Exposure, Approval & Expiry", "Host Firewall / Micro-Segmentation", "/api/v1/compliance/server-host-fw-rule-expiry-and-any-source-audit", lambda: audit_server_host_fw_rule_expiry_and_any_source_audit()),
        ("server_host_fw_sync_drift_and_hash_mismatch_audit", "Host Firewall Sync Drift & Ruleset Hash Mismatch", "Host Firewall / Drift Enforcement", "/api/v1/compliance/server-host-fw-sync-drift-and-hash-mismatch-audit", lambda: audit_server_host_fw_sync_drift_and_hash_mismatch_audit()),
        ("server_host_listening_ports_wildcard_exposure_audit", "Host Listening Ports Wildcard Bind & Attribution", "Attack Surface / Listening Services", "/api/v1/compliance/server-host-listening-ports-wildcard-exposure-audit", lambda: audit_server_host_listening_ports_wildcard_exposure_audit()),
        ("server_log_detection_rule_coverage_and_hygiene_audit", "Log Detection Rule Pattern & Ticket Routing Hygiene", "SIEM / Detection Engineering", "/api/v1/compliance/server-log-detection-rule-coverage-and-hygiene-audit", lambda: audit_server_log_detection_rule_coverage_and_hygiene_audit()),
        ("server_domain_email_auth_bod1801_posture_audit", "Domain DNSSEC, DMARC & BOD 18-01 Email Auth Posture", "Perimeter DNS / CISA BOD 18-01", "/api/v1/compliance/server-domain-email-auth-bod1801-posture-audit", lambda: audit_server_domain_email_auth_bod1801_posture_audit()),
        ("server_http_security_headers_owasp_baseline_audit", "HTTP Security Headers HSTS, CSP & OWASP Baseline", "Web Perimeter / OWASP Headers", "/api/v1/compliance/server-http-security-headers-owasp-baseline-audit", lambda: audit_server_http_security_headers_owasp_baseline_audit()),
        ("server_config_baseline_pinning_and_attestation_audit", "Config Baseline SHA-256 Pinning & Attestation Cadence", "Configuration Management / Baselines", "/api/v1/compliance/server-config-baseline-pinning-and-attestation-audit", lambda: audit_server_config_baseline_pinning_and_attestation_audit()),
        ("server_config_baseline_drift_ack_hygiene_audit", "Config Baseline Drift Detection & Unacknowledged Checks", "Configuration Management / Drift", "/api/v1/compliance/server-config-baseline-drift-ack-hygiene-audit", lambda: audit_server_config_baseline_drift_ack_hygiene_audit()),
        ("server_ir_runbook_steps_and_ownership_audit", "Incident Response Runbook Completeness & Ownership", "Incident Response / DFARS 72h", "/api/v1/compliance/server-ir-runbook-steps-and-ownership-audit", lambda: audit_server_ir_runbook_steps_and_ownership_audit()),
        ("server_ir_exercise_aar_and_evidence_hash_audit", "Incident Response Exercise AAR, Evidence & DFARS Deadline", "Incident Response / Exercises", "/api/v1/compliance/server-ir-exercise-aar-and-evidence-hash-audit", lambda: audit_server_ir_exercise_aar_and_evidence_hash_audit()),
        ("server_mcp_inbound_readonly_and_allowlist_audit", "Inbound MCP Server Read-Only Guardrail & Tool Allowlist", "AI & MCP Control Plane / Inbound", "/api/v1/compliance/server-mcp-inbound-readonly-and-allowlist-audit", lambda: audit_server_mcp_inbound_readonly_and_allowlist_audit()),
        ("server_mcp_inbound_token_expiry_and_scope_audit", "Inbound MCP Token Expiry, Scope & Revocation Hygiene", "AI & MCP Control Plane / Auth", "/api/v1/compliance/server-mcp-inbound-token-expiry-and-scope-audit", lambda: audit_server_mcp_inbound_token_expiry_and_scope_audit()),
        ("server_mcp_outbound_server_tls_and_auth_audit", "Outbound MCP Server TLS Transport & Auth Hygiene", "AI & MCP Control Plane / Outbound", "/api/v1/compliance/server-mcp-outbound-server-tls-and-auth-audit", lambda: audit_server_mcp_outbound_server_tls_and_auth_audit()),
        ("server_mcp_pull_run_failure_and_error_audit", "Outbound MCP Pull Run Failure & Error Telemetry", "AI & MCP Control Plane / Telemetry", "/api/v1/compliance/server-mcp-pull-run-failure-and-error-audit", lambda: audit_server_mcp_pull_run_failure_and_error_audit()),
        ("server_seg_matrix_policy_rationale_and_ports_audit", "Segmentation Matrix Policy Rationale & Wildcard Ports", "Zero Trust / Microsegmentation", "/api/v1/compliance/server-seg-matrix-policy-rationale-and-ports-audit", lambda: audit_server_seg_matrix_policy_rationale_and_ports_audit()),
        ("server_seg_matrix_audit_verdict_and_evidence_audit", "Segmentation Matrix Audit Verdict, Violations & Evidence", "Zero Trust / Microsegmentation", "/api/v1/compliance/server-seg-matrix-audit-verdict-and-evidence-audit", lambda: audit_server_seg_matrix_audit_verdict_and_evidence_audit()),
        ("server_agent_script_sha256_and_timeout_audit", "Agent Script Integrity, SHA-256 Pinning & Timeout Guardrails", "Endpoint Automation / Script Integrity", "/api/v1/compliance/server-agent-script-sha256-and-timeout-audit", lambda: audit_server_agent_script_sha256_and_timeout_audit()),
        ("server_mcp_audit_log_errors_and_denials_audit", "MCP Audit Log Error & Denied Tool Execution Telemetry", "AI & MCP Control Plane / Audit Trail", "/api/v1/compliance/server-mcp-audit-log-errors-and-denials-audit", lambda: audit_server_mcp_audit_log_errors_and_denials_audit()),
        ("server_policy_diff_run_regressions_and_risk_audit", "Policy Diff Runs Regression & New-Exposure Guardrail", "Policy Governance / Change Risk", "/api/v1/compliance/server-policy-diff-run-regressions-and-risk-audit", lambda: audit_server_policy_diff_run_regressions_and_risk_audit()),
        ("server_pia_review_event_actor_and_trail_audit", "Privacy Impact Assessment (PIA) Review Event Accountability", "Privacy / PIA Governance", "/api/v1/compliance/server-pia-review-event-actor-and-trail-audit", lambda: audit_server_pia_review_event_actor_and_trail_audit()),
        ("server_risk_waiver_event_audit_trail_audit", "Risk Waiver Lifecycle Event Audit Trail & Approval Hygiene", "GRC / Risk Exceptions", "/api/v1/compliance/server-risk-waiver-event-audit-trail-audit", lambda: audit_server_risk_waiver_event_audit_trail_audit()),
        ("server_ssp_narrative_revision_governance_audit", "SSP Control Narrative Revision Governance & Role Attribution", "FedRAMP & RMF / SSP Narratives", "/api/v1/compliance/server-ssp-narrative-revision-governance-audit", lambda: audit_server_ssp_narrative_revision_governance_audit()),
        ("server_ssp_system_profile_boundary_and_isso_audit", "SSP System Profile Impact Level, Boundary & ISSO Attribution", "FedRAMP & RMF / Authorization Boundary", "/api/v1/compliance/server-ssp-system-profile-boundary-and-isso-audit", lambda: audit_server_ssp_system_profile_boundary_and_isso_audit()),
        ("server_training_import_run_sha256_and_skips_audit", "Security Training Import Integrity & SHA-256 Verification", "Workforce Security / Awareness", "/api/v1/compliance/server-training-import-run-sha256-and-skips-audit", lambda: audit_server_training_import_run_sha256_and_skips_audit()),
        ("server_vendor_risk_review_evidence_and_score_audit", "Vendor Risk Review Decision, High-Risk Score & Evidence Binding", "Supply Chain / SCRM Reviews", "/api/v1/compliance/server-vendor-risk-review-evidence-and-score-audit", lambda: audit_server_vendor_risk_review_evidence_and_score_audit()),
        ("server_agency_checklist_sha256_and_mapping_audit", "Agency Compliance Checklist SHA-256 Integrity & Mapping", "Compliance / Agency Checklists", "/api/v1/compliance/server-agency-checklist-sha256-and-mapping-audit", lambda: audit_server_agency_checklist_sha256_and_mapping_audit()),
        ("server_mcp_pull_record_integrity_and_url_audit", "MCP Pull Record Integrity, HTTPS URLs & Raw JSON", "AI & MCP Control Plane / Ingestion", "/api/v1/compliance/server-mcp-pull-record-integrity-and-url-audit", lambda: audit_server_mcp_pull_record_integrity_and_url_audit()),
        ("server_auth_fail_bruteforce_burst_audit", "Authentication Failure Brute-Force Burst Telemetry", "Identity & Access / Brute-Force Defense", "/api/v1/compliance/server-auth-fail-bruteforce-burst-audit", lambda: audit_server_auth_fail_bruteforce_burst_audit()),
        ("server_bod2602_eos_list_freshness_audit", "CISA BOD 26-02 End-of-Support Catalog Freshness", "Vulnerability & Lifecycle / CISA BOD 26-02", "/api/v1/compliance/server-bod2602-eos-list-freshness-audit", lambda: audit_server_bod2602_eos_list_freshness_audit()),
        ("server_bod2602_remediation_plan_overdue_audit", "CISA BOD 26-02 Overdue Remediation Plans & Closure", "Vulnerability & Lifecycle / CISA BOD 26-02", "/api/v1/compliance/server-bod2602-remediation-plan-overdue-audit", lambda: audit_server_bod2602_remediation_plan_overdue_audit()),
        ("server_catfulfill_access_grant_expiry_and_priv_audit", "Catalog Access Grant Expiry & Standing Privilege Hygiene", "Identity & Access / PAM Governance", "/api/v1/compliance/server-catfulfill-access-grant-expiry-and-priv-audit", lambda: audit_server_catfulfill_access_grant_expiry_and_priv_audit()),
        ("server_catfulfill_ca_profile_tls_and_cred_audit", "Catalog CA Profile HTTPS Endpoint & Encrypted Credential", "PKI & Cryptography / CA Profiles", "/api/v1/compliance/server-catfulfill-ca-profile-tls-and-cred-audit", lambda: audit_server_catfulfill_ca_profile_tls_and_cred_audit()),
        ("server_catfulfill_dns_internal_ttl_and_wildcard_audit", "Internal DNS Record Wildcard & TTL Hygiene", "Core Services / Internal DNS", "/api/v1/compliance/server-catfulfill-dns-internal-ttl-and-wildcard-audit", lambda: audit_server_catfulfill_dns_internal_ttl_and_wildcard_audit()),
        ("server_catfulfill_dns_zone_verification_and_cred_audit", "DNS Zone Verification, Credentials & DC Read-Only Lock", "Core Services / DNS Zones", "/api/v1/compliance/server-catfulfill-dns-zone-verification-and-cred-audit", lambda: audit_server_catfulfill_dns_zone_verification_and_cred_audit()),
        ("server_catfulfill_pqc_ca_winrm_tls_and_auth_audit", "PQC CA WinRM HTTPS, TLS Verification & Auth Binding", "PKI & Cryptography / Post-Quantum CA", "/api/v1/compliance/server-catfulfill-pqc-ca-winrm-tls-and-auth-audit", lambda: audit_server_catfulfill_pqc_ca_winrm_tls_and_auth_audit()),
        ("server_catfulfill_server_cred_binding_hygiene_audit", "Server Credential Binding Validity & Timestamp Hygiene", "Identity & Access / Credential Vault", "/api/v1/compliance/server-catfulfill-server-cred-binding-hygiene-audit", lambda: audit_server_catfulfill_server_cred_binding_hygiene_audit()),
        ("server_certauto_profile_cred_and_settings_audit", "CertAuto Profile Credential & Settings Audit", "PKI & Certificate Automation", "/api/v1/compliance/server-certauto-profile-cred-and-settings-audit", lambda: audit_server_certauto_profile_cred_and_settings_audit()),
        ("server_certauto_push_failure_and_sha256_audit", "CertAuto Push Failure & SHA-256 Audit", "PKI & Certificate Automation", "/api/v1/compliance/server-certauto-push-failure-and-sha256-audit", lambda: audit_server_certauto_push_failure_and_sha256_audit()),
        ("server_certauto_run_verdict_and_change_link_audit", "CertAuto Run Verdict & Change-Link Audit", "PKI & Certificate Automation", "/api/v1/compliance/server-certauto-run-verdict-and-change-link-audit", lambda: audit_server_certauto_run_verdict_and_change_link_audit()),
        ("server_certauto_signed_chain_and_sha256_audit", "CertAuto Signed Chain & SHA-256 Audit", "PKI & Certificate Automation", "/api/v1/compliance/server-certauto-signed-chain-and-sha256-audit", lambda: audit_server_certauto_signed_chain_and_sha256_audit()),
        ("server_container_checkin_findings_and_env_scrub_audit", "Container Checkin Findings & Env Scrub Audit", "Container & Workload Security", "/api/v1/compliance/server-container-checkin-findings-and-env-scrub-audit", lambda: audit_server_container_checkin_findings_and_env_scrub_audit()),
        ("server_container_workload_priv_root_and_digest_audit", "Container Workload Priv/Root & Digest Audit", "Container & Workload Security", "/api/v1/compliance/server-container-workload-priv-root-and-digest-audit", lambda: audit_server_container_workload_priv_root_and_digest_audit()),
        ("server_falcon_edr_host_containment_and_vulns_audit", "Falcon EDR Host Containment & Spotlight Vulns Audit", "Endpoint Detection & Response", "/api/v1/compliance/server-falcon-edr-host-containment-and-vulns-audit", lambda: audit_server_falcon_edr_host_containment_and_vulns_audit()),
        ("server_device_cred_tls_sha1_and_test_health_audit", "Device Credential TLS, SHA-1 & Health Audit", "Identity & Access / Credential Vault", "/api/v1/compliance/server-device-cred-tls-sha1-and-test-health-audit", lambda: audit_server_device_cred_tls_sha1_and_test_health_audit()),
        ("server_inbound_webhook_replay_burst_audit", "Inbound Webhook Replay Burst Audit", "API & Integration Security", "/api/v1/compliance/server-inbound-webhook-replay-burst-audit", lambda: audit_server_inbound_webhook_replay_burst_audit()),
        ("server_ipam_dns_audit_drift_and_ptr_mismatch_audit", "IPAM DNS A/PTR Drift & Mismatch Audit", "Core Network & DNS Hygiene", "/api/v1/compliance/server-ipam-dns-audit-drift-and-ptr-mismatch-audit", lambda: audit_server_ipam_dns_audit_drift_and_ptr_mismatch_audit()),
        ("server_agent_sbom_snapshot_freshness_and_coverage_audit", "Agent SBOM Snapshot Freshness & Coverage Audit", "Supply Chain & SBOM Governance", "/api/v1/compliance/server-agent-sbom-snapshot-freshness-and-coverage-audit", lambda: audit_server_agent_sbom_snapshot_freshness_and_coverage_audit()),
        ("server_alert_suppression_critical_and_unwindowed_audit", "Alert Suppression Critical & Unwindowed Guard Audit", "Monitoring & Incident Response", "/api/v1/compliance/server-alert-suppression-critical-and-unwindowed-audit", lambda: audit_server_alert_suppression_critical_and_unwindowed_audit()),
        ("server_api_client_secret_rotation_and_wildcard_scope_audit", "API Client Secret Rotation & Wildcard Scope Audit", "Identity & Access / API Governance", "/api/v1/compliance/server-api-client-secret-rotation-and-wildcard-scope-audit", lambda: audit_server_api_client_secret_rotation_and_wildcard_scope_audit()),
        ("server_asset_service_stopped_auto_and_alert_drift_audit", "Asset Service Stopped-Auto & Alert Drift Audit", "Server Operations & Availability", "/api/v1/compliance/server-asset-service-stopped-auto-and-alert-drift-audit", lambda: audit_server_asset_service_stopped_auto_and_alert_drift_audit()),
        ("server_backup_job_rpo_breach_and_failure_ticket_audit", "Backup Job RPO Breach & Unticketed Failure Audit", "Backup & Disaster Recovery", "/api/v1/compliance/server-backup-job-rpo-breach-and-failure-ticket-audit", lambda: audit_server_backup_job_rpo_breach_and_failure_ticket_audit()),
        ("server_backup_source_tls_verify_and_poll_error_audit", "Backup Source TLS Verification & Poll Health Audit", "Backup & Disaster Recovery", "/api/v1/compliance/server-backup-source-tls-verify-and-poll-error-audit", lambda: audit_server_backup_source_tls_verify_and_poll_error_audit()),
        ("server_capture_task_overdue_and_missing_evidence_audit", "Evidence Capture Task Overdue & Artifact Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-capture-task-overdue-and-missing-evidence-audit", lambda: audit_server_capture_task_overdue_and_missing_evidence_audit()),
        ("server_catalog_fulfillment_failure_and_change_link_audit", "Catalog Fulfillment Failure & Change Linkage Audit", "ITSM & Change Control", "/api/v1/compliance/server-catalog-fulfillment-failure-and-change-link-audit", lambda: audit_server_catalog_fulfillment_failure_and_change_link_audit()),
        ("server_catalog_org_settings_audit_trail_and_disable_audit", "Catalog Org Settings Audit Trail Hygiene Audit", "ITSM & Change Control", "/api/v1/compliance/server-catalog-org-settings-audit-trail-and-disable-audit", lambda: audit_server_catalog_org_settings_audit_trail_and_disable_audit()),
        ("server_certauto_facts_staleness_and_payload_audit", "CertAuto Host Facts Payload & Attribution Audit", "PKI & Certificate Automation", "/api/v1/compliance/server-certauto-facts-staleness-and-payload-audit", lambda: audit_server_certauto_facts_staleness_and_payload_audit()),
        ("server_cfg_change_check_unapproved_and_sha_audit", "Config Change Check Unapproved Drift & SHA Audit", "Configuration Management", "/api/v1/compliance/server-cfg-change-check-unapproved-and-sha-audit", lambda: audit_server_cfg_change_check_unapproved_and_sha_audit()),
        ("server_cfg_copy_failed_and_unverified_sha_audit", "Off-Box Config Copy Failure & SHA Verification Audit", "Configuration Management", "/api/v1/compliance/server-cfg-copy-failed-and-unverified-sha-audit", lambda: audit_server_cfg_copy_failed_and_unverified_sha_audit()),
        ("server_cfg_destination_tls_verify_and_test_health_audit", "Config Archive Destination TLS & Health Audit", "Configuration Management", "/api/v1/compliance/server-cfg-destination-tls-verify-and-test-health-audit", lambda: audit_server_cfg_destination_tls_verify_and_test_health_audit()),
        ("server_cfg_drift_unresolved_and_unexpected_audit", "Config Baseline Drift Unresolved & Unexpected Audit", "Configuration Management", "/api/v1/compliance/server-cfg-drift-unresolved-and-unexpected-audit", lambda: audit_server_cfg_drift_unresolved_and_unexpected_audit()),
        ("server_cfg_export_run_errors_and_commit_audit", "Config Export Run Errors & Commit Integrity Audit", "Configuration Management", "/api/v1/compliance/server-cfg-export-run-errors-and-commit-audit", lambda: audit_server_cfg_export_run_errors_and_commit_audit()),
        ("server_change_org_policy_customer_approval_audit", "Change Org Policy Customer-Approval Audit", "ITSM & Change Control", "/api/v1/compliance/server-change-org-policy-customer-approval-audit", lambda: audit_server_change_org_policy_customer_approval_audit()),
        ("server_chatops_delivery_failure_and_retry_audit", "ChatOps Delivery Failure & Retry Audit", "Monitoring & Incident Response", "/api/v1/compliance/server-chatops-delivery-failure-and-retry-audit", lambda: audit_server_chatops_delivery_failure_and_retry_audit()),
        ("server_chatops_target_private_egress_and_health_audit", "ChatOps Target Private-Egress & Health Audit", "API & Integration Security", "/api/v1/compliance/server-chatops-target-private-egress-and-health-audit", lambda: audit_server_chatops_target_private_egress_and_health_audit()),
        ("server_cis_attestation_expiry_and_esign_audit", "CIS Attestation Expiry & E-Sign Integrity Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-cis-attestation-expiry-and-esign-audit", lambda: audit_server_cis_attestation_expiry_and_esign_audit()),
        ("server_class_c_capture_overdue_and_artifact_audit", "Class-C Capture Overdue & Artifact Hygiene Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-class-c-capture-overdue-and-artifact-audit", lambda: audit_server_class_c_capture_overdue_and_artifact_audit()),
        ("server_cisco_connection_tls_verify_and_health_audit", "Cisco Controller Connection TLS & Health Audit", "Network & Controller Security", "/api/v1/compliance/server-cisco-connection-tls-verify-and-health-audit", lambda: audit_server_cisco_connection_tls_verify_and_health_audit()),
        ("server_cloud_inv_posture_run_critical_and_evidence_audit", "Cloud Inventory Posture Run Critical & Evidence Audit", "Cloud Security Posture", "/api/v1/compliance/server-cloud-inv-posture-run-critical-and-evidence-audit", lambda: audit_server_cloud_inv_posture_run_critical_and_evidence_audit()),
        ("server_cloud_posture_finding_critical_and_mapping_audit", "Cloud Posture Finding Critical & Control-Mapping Audit", "Cloud Security Posture", "/api/v1/compliance/server-cloud-posture-finding-critical-and-mapping-audit", lambda: audit_server_cloud_posture_finding_critical_and_mapping_audit()),
        ("server_cloud_posture_run_failure_and_error_audit", "Cloud Posture Scan Run Failure & Error Audit", "Cloud Security Posture", "/api/v1/compliance/server-cloud-posture-run-failure-and-error-audit", lambda: audit_server_cloud_posture_run_failure_and_error_audit()),
        ("server_cloud_posture_target_cred_and_scope_audit", "Cloud Posture Target Credential & Scope Audit", "Cloud Security Posture", "/api/v1/compliance/server-cloud-posture-target-cred-and-scope-audit", lambda: audit_server_cloud_posture_target_cred_and_scope_audit()),
        ("server_cmdb_sync_result_failure_and_latency_audit", "CMDB Sync Result Failure & Latency Audit", "Asset & CMDB Governance", "/api/v1/compliance/server-cmdb-sync-result-failure-and-latency-audit", lambda: audit_server_cmdb_sync_result_failure_and_latency_audit()),
        ("server_cmmc_affirmation_expiry_and_esign_audit", "CMMC Annual Affirmation Expiry & E-Sign Audit", "GovCon & CMMC Compliance", "/api/v1/compliance/server-cmmc-affirmation-expiry-and-esign-audit", lambda: audit_server_cmmc_affirmation_expiry_and_esign_audit()),
        ("server_cmmc_assessment_ssp_and_closeout_audit", "CMMC Assessment SSP & 180-Day Closeout Audit", "GovCon & CMMC Compliance", "/api/v1/compliance/server-cmmc-assessment-ssp-and-closeout-audit", lambda: audit_server_cmmc_assessment_ssp_and_closeout_audit()),
        ("server_cmp_capa_overdue_and_verification_audit", "Compliance CAPA Overdue & Effectiveness Verification Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-cmp-capa-overdue-and-verification-audit", lambda: audit_server_cmp_capa_overdue_and_verification_audit()),
        ("server_cmp_dr_test_failure_and_witness_audit", "DR Test Failures, Witness & CAPA Linkage Audit", "Backup & Disaster Recovery", "/api/v1/compliance/server-cmp-dr-test-failure-and-witness-audit", lambda: audit_server_cmp_dr_test_failure_and_witness_audit()),
        ("server_cmp_ar_campaign_overdue_and_esign_audit", "Access Review Campaign Overdue & E-Sign Audit", "Identity & Access Governance", "/api/v1/compliance/server-cmp-ar-campaign-overdue-and-esign-audit", lambda: audit_server_cmp_ar_campaign_overdue_and_esign_audit()),
        ("server_cmp_ar_item_undecided_and_terminated_audit", "Access Review Item Terminated-User & Decision Audit", "Identity & Access Governance", "/api/v1/compliance/server-cmp-ar-item-undecided-and-terminated-audit", lambda: audit_server_cmp_ar_item_undecided_and_terminated_audit()),
        ("server_cmp_cdrl_overdue_and_acceptance_audit", "GovCon CDRL Overdue & Acceptance E-Sign Audit", "GovCon & Contract Compliance", "/api/v1/compliance/server-cmp-cdrl-overdue-and-acceptance-audit", lambda: audit_server_cmp_cdrl_overdue_and_acceptance_audit()),
        ("server_cmp_dr_plan_review_and_rto_rpo_audit", "DR Plan Review, Failover Steps & RTO/RPO Audit", "Backup & Disaster Recovery", "/api/v1/compliance/server-cmp-dr-plan-review-and-rto-rpo-audit", lambda: audit_server_cmp_dr_plan_review_and_rto_rpo_audit()),
        ("server_cmp_poam_overdue_and_high_severity_audit", "POA&M Overdue Milestones & Owner Attribution Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-cmp-poam-overdue-and-high-severity-audit", lambda: audit_server_cmp_poam_overdue_and_high_severity_audit()),
        ("server_conmon_dr_pending_and_justification_audit", "ConMon Deviation Request & Justification Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-conmon-dr-pending-and-justification-audit", lambda: audit_server_conmon_dr_pending_and_justification_audit()),
        ("server_conmon_sla_policy_threshold_and_autopromote_audit", "ConMon SLA Threshold & Auto-Promote Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-conmon-sla-policy-threshold-and-autopromote-audit", lambda: audit_server_conmon_sla_policy_threshold_and_autopromote_audit()),
        ("server_control_eval_failed_and_expired_audit", "Control Evaluation Failures & Expiry Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-control-eval-failed-and-expired-audit", lambda: audit_server_control_eval_failed_and_expired_audit()),
        ("server_crosswalk_attestation_expiry_and_sha_audit", "Crosswalk Attestation Expiry & Evidence SHA Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-crosswalk-attestation-expiry-and-sha-audit", lambda: audit_server_crosswalk_attestation_expiry_and_sha_audit()),
        ("server_crypto_rotation_failure_and_incomplete_audit", "Cryptographic Key Rotation Failures & Re-Encryption Audit", "Cryptography & Key Governance", "/api/v1/compliance/server-crypto-rotation-failure-and-incomplete-audit", lambda: audit_server_crypto_rotation_failure_and_incomplete_audit()),
        ("server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit", "DCIM PDU SNMPv3, TLS & Thermal Alert Audit", "Data Center & Physical Security", "/api/v1/compliance/server-dcim-pdu-poll-snmpv3-tls-and-thermal-audit", lambda: audit_server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit()),
        ("server_dcim_pdu_feed_and_circuit_binding_audit", "DCIM PDU Feed & Circuit Binding Audit", "Data Center & Physical Security", "/api/v1/compliance/server-dcim-pdu-feed-and-circuit-binding-audit", lambda: audit_server_dcim_pdu_feed_and_circuit_binding_audit()),
        ("server_dcim_rack_power_budget_and_height_audit", "DCIM Rack Power Budget & U-Height Audit", "Data Center & Physical Security", "/api/v1/compliance/server-dcim-rack-power-budget-and-height-audit", lambda: audit_server_dcim_rack_power_budget_and_height_audit()),
        ("server_dfars_incident_72h_dibnet_and_image_audit", "DFARS 72-Hour DIBNet & Image Preservation Audit", "GovCon & Incident Response", "/api/v1/compliance/server-dfars-incident-72h-dibnet-and-image-audit", lambda: audit_server_dfars_incident_72h_dibnet_and_image_audit()),
        ("server_dr_service_target_site_owner_and_cadence_audit", "DR Service Target Recovery-Site & Cadence Audit", "Backup & Disaster Recovery", "/api/v1/compliance/server-dr-service-target-site-owner-and-cadence-audit", lambda: audit_server_dr_service_target_site_owner_and_cadence_audit()),
        ("server_export_control_item_regime_and_review_audit", "Export Control (ITAR/EAR) Item Classification Audit", "GovCon & Export Control", "/api/v1/compliance/server-export-control-item-regime-and-review-audit", lambda: audit_server_export_control_item_regime_and_review_audit()),
        ("server_export_control_review_open_and_resolution_audit", "Export Control Review Open Queue & Resolution Audit", "GovCon & Export Control", "/api/v1/compliance/server-export-control-review-open-and-resolution-audit", lambda: audit_server_export_control_review_open_and_resolution_audit()),
        ("server_eol_catalog_expired_cycle_coverage_audit", "EOL Software Catalog Hygiene Audit", "Vulnerability & Lifecycle", "/api/v1/compliance/server-eol-catalog-expired-cycle-coverage-audit", lambda: audit_server_eol_catalog_expired_cycle_coverage_audit()),
        ("server_eol_feed_config_https_and_products_audit", "EOL Feed HTTPS Transport & Product-List Audit", "Vulnerability & Lifecycle", "/api/v1/compliance/server-eol-feed-config-https-and-products-audit", lambda: audit_server_eol_feed_config_https_and_products_audit()),
        ("server_escalation_policy_steps_and_group_audit", "Incident Escalation Policy & On-Call Coverage Audit", "Incident Response & SRE", "/api/v1/compliance/server-escalation-policy-steps-and-group-audit", lambda: audit_server_escalation_policy_steps_and_group_audit()),
        ("server_esign_chain_hash_and_signature_integrity_audit", "E-Signature Chain-Hash & Non-Repudiation Audit", "Cryptography & Non-Repudiation", "/api/v1/compliance/server-esign-chain-hash-and-signature-integrity-audit", lambda: audit_server_esign_chain_hash_and_signature_integrity_audit()),
        ("server_evidence_package_sha256_and_manifest_audit", "Audit Evidence Package SHA-256 & Manifest Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-evidence-package-sha256-and-manifest-audit", lambda: audit_server_evidence_package_sha256_and_manifest_audit()),
        ("server_exec_board_pack_sha256_and_payload_audit", "Executive Board Pack Integrity & Payload Audit", "Executive Governance", "/api/v1/compliance/server-exec-board-pack-sha256-and-payload-audit", lambda: audit_server_exec_board_pack_sha256_and_payload_audit()),
        ("server_falcon_connector_https_secret_and_sync_audit", "CrowdStrike Falcon Connector HTTPS & Sync Audit", "Endpoint & EDR Security", "/api/v1/compliance/server-falcon-connector-https-secret-and-sync-audit", lambda: audit_server_falcon_connector_https_secret_and_sync_audit()),
        ("server_fim_baseline_sha256_and_ownership_audit", "FIM Baseline SHA-256 & Mode Audit", "Host Integrity & FIM", "/api/v1/compliance/server-fim-baseline-sha256-and-ownership-audit", lambda: audit_server_fim_baseline_sha256_and_ownership_audit()),
        ("server_fin_approval_pending_and_esign_audit", "Finance Approval E-Sign & Attribution Audit", "Finance & Procurement Controls", "/api/v1/compliance/server-fin-approval-pending-and-esign-audit", lambda: audit_server_fin_approval_pending_and_esign_audit()),
        ("server_fin_customer_contract_pop_and_cui_owner_audit", "Customer Contract PoP & CUI Ownership Audit", "GovCon & Contract Compliance", "/api/v1/compliance/server-fin-customer-contract-pop-and-cui-owner-audit", lambda: audit_server_fin_customer_contract_pop_and_cui_owner_audit()),
        ("server_fin_delegation_self_and_ceiling_audit", "Financial Delegation SoD & Ceiling Audit", "Finance & Procurement Controls", "/api/v1/compliance/server-fin-delegation-self-and-ceiling-audit", lambda: audit_server_fin_delegation_self_and_ceiling_audit()),
        ("server_fin_invoice_match_flags_and_payment_audit", "Invoice Three-Way Match & PO Linkage Audit", "Finance & Procurement Controls", "/api/v1/compliance/server-fin-invoice-match-flags-and-payment-audit", lambda: audit_server_fin_invoice_match_flags_and_payment_audit()),
        ("server_fin_request_supply_chain_and_justification_audit", "Procurement Supply-Chain Screening & Justification Audit", "Supply-Chain & SCRM", "/api/v1/compliance/server-fin-request-supply-chain-and-justification-audit", lambda: audit_server_fin_request_supply_chain_and_justification_audit()),
        ("server_fin_order_vendor_and_charge_code_audit", "Purchase Order Vendor & Charge-Code Audit", "Finance & Procurement Controls", "/api/v1/compliance/server-fin-order-vendor-and-charge-code-audit", lambda: audit_server_fin_order_vendor_and_charge_code_audit()),
        ("server_fin_quote_expiry_and_selection_audit", "Vendor Quote Validity & Selection Audit", "Finance & Procurement Controls", "/api/v1/compliance/server-fin-quote-expiry-and-selection-audit", lambda: audit_server_fin_quote_expiry_and_selection_audit()),
        ("server_fin_request_line_coo_and_support_end_audit", "Procurement Line TAA/COO & Support-End Audit", "Supply-Chain & SCRM", "/api/v1/compliance/server-fin-request-line-coo-and-support-end-audit", lambda: audit_server_fin_request_line_coo_and_support_end_audit()),
        ("server_flow_exporter_asset_binding_and_activity_audit", "NetFlow/IPFIX Exporter Binding & Activity Audit", "Network Telemetry & Monitoring", "/api/v1/compliance/server-flow-exporter-asset-binding-and-activity-audit", lambda: audit_server_flow_exporter_asset_binding_and_activity_audit()),
        ("server_fortigate_patch_exec_tls_and_error_audit", "FortiGate Patch Execution TLS & Error Audit", "Patch & Firmware Governance", "/api/v1/compliance/server-fortigate-patch-exec-tls-and-error-audit", lambda: audit_server_fortigate_patch_exec_tls_and_error_audit()),
        ("server_framework_catalog_sha256_and_source_audit", "Compliance Framework Catalog Integrity Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-framework-catalog-sha256-and-source-audit", lambda: audit_server_framework_catalog_sha256_and_source_audit()),
        ("server_fw_analysis_change_ticket_and_findings_audit", "Firewall Rule Analysis Hygiene Audit", "Network & Firewall Governance", "/api/v1/compliance/server-fw-analysis-change-ticket-and-findings-audit", lambda: audit_server_fw_analysis_change_ticket_and_findings_audit()),
        ("server_fw_control_nist_mapping_and_digest_audit", "Benchmark Control NIST Mapping & Digest Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-fw-control-nist-mapping-and-digest-audit", lambda: audit_server_fw_control_nist_mapping_and_digest_audit()),
        ("server_fw_retrieval_failure_and_sha_audit", "Firewall Config Retrieval Failures & SHA Audit", "Network & Firewall Governance", "/api/v1/compliance/server-fw-retrieval-failure-and-sha-audit", lambda: audit_server_fw_retrieval_failure_and_sha_audit()),
        ("server_grc_impl_narrative_and_na_justification_audit", "SSP Control Implementation Narrative & N/A Audit", "GRC & Continuous Monitoring", "/api/v1/compliance/server-grc-impl-narrative-and-na-justification-audit", lambda: audit_server_grc_impl_narrative_and_na_justification_audit()),
    ]

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    pillars = []
    all_actions = []
    scores = []
    passing = 0
    warning = 0
    failing = 0
    total_crit_high = 0

    for key, label, family, endpoint, fn in pillar_specs:
        raw = fn()
        sc, items = _extract_pillar_metrics(raw)
        gr = _pillar_grade(sc)
        st = "pass" if sc >= 85 else ("warn" if sc >= 70 else "fail")
        if st == "pass":
            passing += 1
        elif st == "warn":
            warning += 1
        else:
            failing += 1
        crit_high = sum(1 for f in items if str(f.get("severity") or "").lower() in ("critical", "high"))
        total_crit_high += crit_high
        scores.append(sc)
        pillars.append({
            "key": key,
            "name": label,
            "control_family": family,
            "endpoint": endpoint,
            "score": sc,
            "grade": gr,
            "status": st,
            "findings_total": len(items),
            "critical_or_high": crit_high,
        })
        for f in items:
            sev = str(f.get("severity") or "medium").lower()
            all_actions.append({
                "pillar": label,
                "severity": sev,
                "code": str(f.get("code") or "FINDING"),
                "resource": str(f.get("resource") or key),
                "detail": str(f.get("detail") or f.get("message") or ""),
                "endpoint": endpoint,
                "_rank": sev_rank.get(sev, 3),
            })

    overall = int(round(sum(scores) / max(1, len(scores))))
    grade = _pillar_grade(overall)
    all_actions.sort(key=lambda x: (x["_rank"], x["pillar"], x["code"]))
    top_actions = [{k: v for k, v in a.items() if k != "_rank"} for a in all_actions[:limit_n]]

    return {
        "audited_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": [
            "NIST SP 800-53 Rev 5 (AC/AU/CA/CM/CP/IA/IR/PL/RA/SC/SI/SR)",
            "FedRAMP Moderate / High",
            "CMMC 2.0 Level 2",
            "SOC 2 Type II / ISO 27001 / ISO 22301",
            "OMB M-21-31 / DFARS 252.204-7012 / FIPS 140-3",
        ],
        "summary": {
            "overall_score": overall,
            "overall_grade": grade,
            "pillars_total": len(pillars),
            "pillars_passing": passing,
            "pillars_warning": warning,
            "pillars_failing": failing,
            "total_findings": len(all_actions),
            "critical_or_high_findings": total_crit_high,
        },
        "pillars": pillars,
        "top_remediation_actions": top_actions,
    }


def _enterprise_server_posture_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# 80-Pillar Enterprise Server & Compliance Executive Posture Scorecard",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Overall Enterprise Score:** {s['overall_score']}/100 (Grade {s['overall_grade']})",
        f"- **Pillar Status:** {s['pillars_passing']} Pass / {s['pillars_warning']} Warn / {s['pillars_failing']} Fail (of {s['pillars_total']})",
        f"- **Findings:** {s['total_findings']} total ({s['critical_or_high_findings']} Critical/High)",
        "",
        "## Pillar Scorecard",
        "",
        "| Pillar | Control Family | Score | Grade | Status | Crit/High | Findings |",
        "|---|---|---:|---|---|---:|---:|",
    ]
    for p in report["pillars"]:
        lines.append(
            f"| {p['name']} | {p['control_family']} | {p['score']} | {p['grade']} | {p['status'].upper()} | {p['critical_or_high']} | {p['findings_total']} |"
        )
    lines.extend(["", "## Top Prioritized Remediation Actions", "", "| Severity | Pillar | Code | Resource | Detail |", "|---|---|---|---|---|"])
    for a in report["top_remediation_actions"]:
        lines.append(f"| {a['severity']} | {a['pillar']} | {a['code']} | {a['resource']} | {a['detail']} |")
    if not report["top_remediation_actions"]:
        lines.append("| clean | all | CLEAN | enterprise | Zero open remediation findings across all 12 server compliance pillars |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/enterprise-server-posture")
def api_enterprise_server_posture(request: Request, top_n: int = 15, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_enterprise_server_posture(top_n=top_n)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_enterprise_server_posture_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def _dcim_circuit_derated_w(volts: float, amps: float, phase: int) -> float:
    import math as _math

    v = float(volts or 0.0)
    a = float(amps or 0.0)
    p = int(phase or 1)
    return round(v * a * 0.8 * (_math.sqrt(3.0) if p == 3 else 1.0), 1)


def _dcim_faces_overlap(f1: str, f2: str) -> bool:
    a = str(f1 or "full").strip().lower()
    b = str(f2 or "full").strip().lower()
    if a == "full" or b == "full":
        return True
    return a == b


def audit_dcim_physical_power(max_poll_age_hours: int = 24) -> dict:
    """NIST SP 800-53 PE-2/PE-3/PE-9/PE-10/PE-14, SOC 2 CC6.4/A1.2, ISO 27001 A.7.11 & Uptime Tier III/IV DCIM auditor."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_poll_age_hours = max(1, min(int(max_poll_age_hours or 24), 720))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    sites = _safe_rows("SELECT id, name, address FROM dcim_sites ORDER BY id")
    rooms = _safe_rows("SELECT id, site_id, name, cooling_kw FROM dcim_rooms ORDER BY id")
    rows = _safe_rows("SELECT id, room_id, name FROM dcim_rows ORDER BY id")
    racks = _safe_rows("SELECT id, row_id, name, u_height, power_kw FROM dcim_racks ORDER BY id")
    mounts = _safe_rows(
        "SELECT id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w FROM dcim_mounts ORDER BY id"
    )
    circuits = _safe_rows(
        "SELECT id, room_id, panel, name, volts, amps, phase FROM dcim_circuits ORDER BY id"
    )
    pdus = _safe_rows(
        "SELECT id, rack_id, circuit_id, name, feed, outlets, measured_w, asset_id FROM dcim_pdus ORDER BY id"
    )
    pdu_polls = _safe_rows(
        "SELECT pdu_id, ip, vendor, enabled, last_poll, last_w, error, alert_level FROM dcim_pdu_poll ORDER BY pdu_id"
    )

    site_map = {int(s["id"]): dict(s) for s in sites}
    room_map = {int(r["id"]): dict(r) for r in rooms}
    row_to_room = {int(r["id"]): int(r["room_id"]) for r in rows if r["room_id"] is not None}
    circuit_map = {int(c["id"]): dict(c) for c in circuits}
    poll_map = {int(p["pdu_id"]): dict(p) for p in pdu_polls}

    mounts_by_rack: dict[int, list] = {}
    for m in mounts:
        rid = m["rack_id"]
        if rid is not None:
            mounts_by_rack.setdefault(int(rid), []).append(dict(m))

    pdus_by_rack: dict[int, list] = {}
    for p in pdus:
        rid = p["rack_id"]
        if rid is not None:
            pdus_by_rack.setdefault(int(rid), []).append(dict(p))

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # Track measured/estimated load per circuit and per room
    circuit_load_w: dict[int, float] = {cid: 0.0 for cid in circuit_map}
    room_load_w: dict[int, float] = {rid: 0.0 for rid in room_map}
    room_has_active_racks: set[int] = set()

    rack_summaries: list[dict] = []
    dual_feed_racks = 0
    spof_racks = 0
    unlinked_mounts = 0
    u_collisions = 0
    u_oob = 0

    for rk in racks:
        rid = int(rk["id"])
        rname = str(rk["name"] or f"rack-{rid}")
        u_height = int(rk["u_height"] or 42)
        power_budget_w = float(rk["power_kw"] or 0.0) * 1000.0
        room_id = row_to_room.get(int(rk["row_id"])) if rk["row_id"] is not None else None
        rk_mounts = mounts_by_rack.get(rid, [])
        rk_pdus = pdus_by_rack.get(rid, [])

        device_mounts = [m for m in rk_mounts if str(m.get("kind") or "device").lower() == "device"]
        mount_power_w = sum(float(m.get("power_w") or 0.0) for m in rk_mounts)

        # Resolve per-PDU effective watts
        pdu_watts_total = 0.0
        has_measured_pdu = False
        pdu_effective: dict[int, float] = {}
        for p in rk_pdus:
            pid = int(p["id"])
            mw = p.get("measured_w")
            if mw is None and pid in poll_map and poll_map[pid].get("last_w") is not None:
                mw = poll_map[pid]["last_w"]
            if mw is not None and float(mw) > 0:
                has_measured_pdu = True
                w_val = float(mw)
            else:
                w_val = 0.0
            pdu_effective[pid] = w_val
            pdu_watts_total += w_val

        # If no measured PDU telemetry yet, apportion mounted power across rack PDUs
        if not has_measured_pdu and rk_pdus and mount_power_w > 0:
            share = mount_power_w / float(len(rk_pdus))
            for p in rk_pdus:
                pdu_effective[int(p["id"])] = share
            rack_load_w = mount_power_w
        else:
            rack_load_w = max(pdu_watts_total, mount_power_w if not has_measured_pdu else pdu_watts_total)

        for p in rk_pdus:
            cid = p.get("circuit_id")
            if cid is not None and int(cid) in circuit_load_w:
                circuit_load_w[int(cid)] += pdu_effective.get(int(p["id"]), 0.0)

        if room_id is not None and room_id in room_load_w:
            room_load_w[room_id] += rack_load_w
            if rk_mounts or rk_pdus:
                room_has_active_racks.add(room_id)

        # 1. A/B Redundancy & SPOF checks
        feeds = sorted({str(p.get("feed") or "A").strip().upper() for p in rk_pdus})
        feed_circuits: dict[str, set[int]] = {}
        for p in rk_pdus:
            f = str(p.get("feed") or "A").strip().upper()
            if p.get("circuit_id") is not None:
                feed_circuits.setdefault(f, set()).add(int(p["circuit_id"]))

        if device_mounts and not rk_pdus:
            spof_racks += 1
            _add(
                "high",
                "PE-9 / Uptime Tier III",
                "RACK_NO_PDU",
                rname,
                f"Rack {rname} has {len(device_mounts)} mounted device(s) but zero PDUs recorded.",
                "Assign redundant A/B metered PDUs on separate branch circuits to this rack.",
            )
        elif device_mounts and len(feeds) < 2:
            spof_racks += 1
            _add(
                "high",
                "PE-9 / Uptime Tier III",
                "RACK_SINGLE_FEED_SPOF",
                rname,
                f"Rack {rname} has {len(device_mounts)} device(s) on single power feed ({', '.join(feeds) or 'none'}).",
                "Install a second PDU on an independent B-feed panel/circuit to eliminate single-feed SPOF.",
            )
        elif len(feeds) >= 2:
            dual_feed_racks += 1
            # Check false redundancy: Feed A and Feed B sharing the exact same circuit_id
            a_cids = feed_circuits.get("A", set())
            b_cids = feed_circuits.get("B", set())
            shared = a_cids & b_cids
            if shared:
                spof_racks += 1
                _add(
                    "critical",
                    "PE-9 / SOC 2 A1.2",
                    "RACK_SHARED_CIRCUIT_SPOF",
                    rname,
                    f"Rack {rname} A-feed and B-feed PDUs share circuit ID(s) {sorted(shared)} (false redundancy).",
                    "Move Feed B PDU to a physically separate panel and branch circuit.",
                )
            else:
                # N+1 Failover Headroom: can a single surviving feed carry the entire rack load?
                feed_cap_w = {}
                for f, cids in feed_circuits.items():
                    cap = 0.0
                    for cid in cids:
                        c = circuit_map.get(cid)
                        if c:
                            cap += _dcim_circuit_derated_w(c["volts"], c["amps"], c["phase"])
                    if cap > 0:
                        feed_cap_w[f] = cap
                if len(feed_cap_w) >= 2 and rack_load_w > 0:
                    min_feed_cap = min(feed_cap_w.values())
                    if rack_load_w > min_feed_cap:
                        _add(
                            "high",
                            "PE-9 / Uptime Tier III",
                            "RACK_FAILOVER_BREAKER_RISK",
                            rname,
                            f"Rack {rname} combined load ({round(rack_load_w, 1)}W) exceeds single-feed NEC derated capacity ({round(min_feed_cap, 1)}W); losing one feed risks tripping the surviving breaker.",
                            "Rebalance high-draw servers across racks or upgrade branch circuits so combined load stays under single-feed derated capacity.",
                        )

        # 2. Rack Power Budget check
        if power_budget_w > 0 and rack_load_w > power_budget_w:
            _add(
                "high",
                "PE-9 / PE-10",
                "RACK_POWER_BUDGET_EXCEEDED",
                rname,
                f"Rack {rname} load ({round(rack_load_w / 1000.0, 2)} kW) exceeds rack power budget ({round(power_budget_w / 1000.0, 2)} kW).",
                "Shift workloads to under-utilized racks or increase rack power allocation and cooling.",
            )

        # 3. Elevation integrity: U-slot collisions, out-of-bounds, unlinked devices
        occupied: list[tuple[int, int, str, str]] = []
        for m in rk_mounts:
            mlabel = str(m.get("label") or f"mount-{m['id']}")
            u_start = int(m.get("u_start") or 0)
            u_size = max(1, int(m.get("u_size") or 1))
            u_end = u_start + u_size - 1
            face = str(m.get("face") or "full")

            if u_start < 1 or u_end > u_height:
                u_oob += 1
                _add(
                    "medium",
                    "CM-8 / PE-3",
                    "RACK_U_OUT_OF_BOUNDS",
                    f"{rname}:{mlabel}",
                    f"Mount {mlabel} occupies U{u_start}-U{u_end}, outside rack {rname} height (1-{u_height}U).",
                    "Correct rack elevation U-start/U-size to match physical placement.",
                )

            for prev_s, prev_e, prev_face, prev_label in occupied:
                if u_start <= prev_e and prev_s <= u_end and _dcim_faces_overlap(face, prev_face):
                    u_collisions += 1
                    _add(
                        "medium",
                        "CM-8 / PE-3",
                        "RACK_U_COLLISION",
                        f"{rname}:{mlabel}",
                        f"Mount {mlabel} (U{u_start}-U{u_end}, {face}) overlaps {prev_label} (U{prev_s}-U{prev_e}, {prev_face}) in rack {rname}.",
                        "Audit physical rack elevation and resolve overlapping U-slot records.",
                    )
                    break
            occupied.append((u_start, u_end, face, mlabel))

            if str(m.get("kind") or "device").lower() == "device" and m.get("asset_id") is None:
                unlinked_mounts += 1
                _add(
                    "low",
                    "CM-8 / SOC 2 CC6.4",
                    "DCIM_UNLINKED_MOUNT",
                    f"{rname}:{mlabel}",
                    f"Physical device mount {mlabel} in rack {rname} is not linked to a CMDB asset_id.",
                    "Link every rack-mounted device to its authoritative CMDB asset record.",
                )

        rack_summaries.append(
            {
                "rack_id": rid,
                "rack": rname,
                "u_height": u_height,
                "mount_count": len(rk_mounts),
                "pdu_count": len(rk_pdus),
                "feeds": feeds,
                "load_w": round(rack_load_w, 1),
                "power_budget_kw": round(float(rk["power_kw"] or 0.0), 2),
            }
        )

    # 4. NEC 80% Continuous-Load Circuit Utilization checks
    circuit_summaries: list[dict] = []
    overloaded_circuits = 0
    for c in circuits:
        cid = int(c["id"])
        cname = f"{c.get('panel') or 'panel'}/{c.get('name') or f'circuit-{cid}'}"
        derated_w = _dcim_circuit_derated_w(c["volts"], c["amps"], c["phase"])
        load_w = round(circuit_load_w.get(cid, 0.0), 1)
        util_pct = round((load_w / derated_w) * 100.0, 1) if derated_w > 0 else 0.0
        if derated_w > 0 and load_w > derated_w:
            overloaded_circuits += 1
            _add(
                "critical",
                "PE-9 / PE-10",
                "CIRCUIT_OVERLOADED",
                cname,
                f"Circuit {cname} load ({load_w}W) exceeds NEC 80% continuous derated capacity ({derated_w}W; {util_pct}%).",
                "Immediately redistribute PDU loads off this circuit to prevent breaker trip.",
            )
        elif derated_w > 0 and util_pct >= 80.0:
            _add(
                "medium",
                "PE-9",
                "CIRCUIT_HIGH_UTILIZATION",
                cname,
                f"Circuit {cname} is at {util_pct}% of NEC 80% derated capacity ({load_w}W / {derated_w}W).",
                "Plan load rebalancing before adding new rack equipment to this branch circuit.",
            )
        circuit_summaries.append(
            {
                "circuit_id": cid,
                "name": cname,
                "volts": float(c["volts"] or 0),
                "amps": float(c["amps"] or 0),
                "phase": int(c["phase"] or 1),
                "derated_capacity_w": derated_w,
                "load_w": load_w,
                "utilization_pct": util_pct,
            }
        )

    # 5. Room Thermal / Cooling Headroom checks (PE-14)
    room_summaries: list[dict] = []
    for r in rooms:
        room_id = int(r["id"])
        site_name = site_map.get(int(r["site_id"]), {}).get("name", "site") if r["site_id"] is not None else "site"
        rlabel = f"{site_name}/{r['name'] or f'room-{room_id}'}"
        cooling_kw = float(r.get("cooling_kw") or 0.0)
        load_kw = round(room_load_w.get(room_id, 0.0) / 1000.0, 2)
        cooling_pct = round((load_kw / cooling_kw) * 100.0, 1) if cooling_kw > 0 else 0.0

        if cooling_kw > 0 and load_kw > cooling_kw:
            _add(
                "critical",
                "PE-14 / ISO 27001 A.7.11",
                "ROOM_COOLING_EXCEEDED",
                rlabel,
                f"Room {rlabel} IT heat load ({load_kw} kW) exceeds rated cooling capacity ({cooling_kw} kW; {cooling_pct}%).",
                "Reduce thermal load or add CRAC/CRAH cooling capacity immediately.",
            )
        elif cooling_kw > 0 and cooling_pct >= 85.0:
            _add(
                "medium",
                "PE-14",
                "ROOM_COOLING_WARNING",
                rlabel,
                f"Room {rlabel} thermal load is at {cooling_pct}% of rated cooling capacity ({load_kw} kW / {cooling_kw} kW).",
                "Review hot/cold aisle containment and reserve N+1 cooling headroom.",
            )
        elif cooling_kw <= 0 and room_id in room_has_active_racks:
            _add(
                "low",
                "PE-14",
                "ROOM_COOLING_UNSPECIFIED",
                rlabel,
                f"Active server room {rlabel} has no cooling_kw capacity recorded (current IT load {load_kw} kW).",
                "Document CRAC/HVAC cooling capacity in DCIM room metadata for thermal planning.",
            )
        room_summaries.append(
            {
                "room_id": room_id,
                "name": rlabel,
                "cooling_kw": round(cooling_kw, 2),
                "it_load_kw": load_kw,
                "cooling_utilization_pct": cooling_pct,
            }
        )

    # 6. PDU Polling & Telemetry Health
    pdu_errors = 0
    pdu_stale = 0
    for pp in pdu_polls:
        if not int(pp.get("enabled") or 0):
            continue
        pid = int(pp["pdu_id"])
        plabel = f"pdu-{pid}"
        err = str(pp.get("error") or "").strip()
        if err or int(pp.get("alert_level") or 0) > 0:
            pdu_errors += 1
            _add(
                "medium",
                "AU-6 / PE-9",
                "PDU_POLL_ERROR",
                plabel,
                f"Metered PDU {plabel} ({pp.get('vendor') or 'unknown'}) reported poll error or alert: {err or 'alert_level=' + str(pp.get('alert_level'))}.",
                "Verify SNMPv3/Redfish reachability and credentials for PDU power telemetry.",
            )
        lp = str(pp.get("last_poll") or "").strip()
        if lp:
            try:
                dt = datetime.fromisoformat(lp.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_h = (now - dt).total_seconds() / 3600.0
                if age_h > max_poll_age_hours:
                    pdu_stale += 1
                    _add(
                        "low",
                        "PE-9",
                        "PDU_TELEMETRY_STALE",
                        plabel,
                        f"PDU {plabel} last telemetry poll was {round(age_h, 1)}h ago (threshold {max_poll_age_hours}h).",
                        "Confirm PDU poller schedule is running and network path is healthy.",
                    )
            except Exception:
                pass

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 PE-2/PE-3/PE-9/PE-10/PE-14",
            "SOC 2 CC6.4 / A1.2",
            "ISO/IEC 27001 A.7.11",
            "Uptime Institute Tier III/IV Power Redundancy",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "sites_total": len(sites),
            "rooms_total": len(rooms),
            "racks_total": len(racks),
            "dual_feed_racks": dual_feed_racks,
            "spof_racks": spof_racks,
            "circuits_total": len(circuits),
            "overloaded_circuits": overloaded_circuits,
            "pdus_total": len(pdus),
            "mounts_total": len(mounts),
            "u_collisions": u_collisions,
            "u_out_of_bounds": u_oob,
            "unlinked_mounts": unlinked_mounts,
            "pdu_poll_errors": pdu_errors,
            "pdu_stale": pdu_stale,
            "findings_count": len(findings),
            "severity_counts": sev_counts,
        },
        "racks": rack_summaries,
        "circuits": circuit_summaries,
        "rooms": room_summaries,
        "findings": findings,
    }


def _dcim_physical_power_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# DCIM Physical Infrastructure, Power Redundancy & Thermal Readiness Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Footprint:** {s['sites_total']} sites, {s['rooms_total']} rooms, {s['racks_total']} racks ({s['dual_feed_racks']} dual-feed, {s['spof_racks']} SPOF), {s['circuits_total']} circuits ({s['overloaded_circuits']} overloaded), {s['pdus_total']} PDUs, {s['mounts_total']} mounts",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | PE-9 / PE-14 | CLEAN | dcim | Zero DCIM physical, power redundancy, or thermal readiness findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/dcim-physical-power-audit")
def api_dcim_physical_power_audit(request: Request, max_poll_age_hours: int = 24, format: str = "json"):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_dcim_physical_power(max_poll_age_hours=max_poll_age_hours)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_dcim_physical_power_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_monitoring_availability(
    max_maint_hours: int = 72,
    max_self_backup_age_hours: int = 48,
) -> dict:
    """NIST SP 800-53 SI-4/AU-6/CA-7/CP-9, SOC 2 CC7.2/A1.2 & ISO 27001 A.8.13/A.8.16 Monitoring, Availability & Backup Resilience Auditor."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_maint_hours = max(1, min(int(max_maint_hours or 72), 720))
    max_self_backup_age_hours = max(1, min(int(max_self_backup_age_hours or 48), 720))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _parse_ts(val: str):
        s = str(val or "").strip()
        if not s:
            return None
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    watch_rows = _safe_rows("SELECT asset_id, names FROM asset_watch_services ORDER BY asset_id")
    svc_rows = _safe_rows("SELECT asset_id, name, status, start_type, last_seen FROM asset_services")
    thresholds = _safe_rows("SELECT id, metric, enabled FROM mon_thresholds WHERE enabled = 1")
    maint_rows = _safe_rows("SELECT id, name, start, end, enabled, reason FROM maint_windows WHERE enabled = 1 ORDER BY id")
    suppressions = _safe_rows("SELECT id, ts, asset_id, kind, severity, reason FROM alert_suppressions ORDER BY id DESC LIMIT 200")
    routes = _safe_rows("SELECT id, name, target_type, enabled FROM notify_routes WHERE enabled = 1")
    route_logs = _safe_rows("SELECT id, ts, route_id, kind, result FROM notify_route_log ORDER BY id DESC LIMIT 100")
    bk_sources = _safe_rows("SELECT id, name, vendor, verify_tls, enabled, last_error FROM backup_sources WHERE enabled = 1 ORDER BY id")
    bk_jobs = _safe_rows("SELECT id, source_id, name, target, status, last_run, last_success, rpo_hours, failing_since FROM backup_jobs ORDER BY id")
    sb_rows = _safe_rows("SELECT id, ts, kind, name, ok, note FROM sb_log ORDER BY id DESC LIMIT 25")

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # 1. Watched Critical Services & Availability (SI-4 / SOC 2 A1.2)
    svc_map: dict[tuple[int, str], dict] = {}
    for s in svc_rows:
        svc_map[(int(s["asset_id"]), str(s["name"] or "").strip().lower())] = dict(s)

    watched_total = 0
    watched_down = 0
    watched_missing = 0
    for wr in watch_rows:
        aid = int(wr["asset_id"])
        names = [n.strip() for n in str(wr.get("names") or "").replace(chr(10), ",").split(",") if n.strip()]
        for sname in names:
            watched_total += 1
            rec = svc_map.get((aid, sname.lower()))
            if not rec:
                watched_missing += 1
                _add(
                    "high",
                    "SI-4 / SOC 2 A1.2",
                    "WATCHED_SERVICE_MISSING",
                    f"asset-{aid}:{sname}",
                    f"Watched critical service {sname} on asset-{aid} is not reporting in asset_services inventory.",
                    "Confirm service name spelling and verify endpoint service monitoring agent telemetry.",
                )
            else:
                st = str(rec.get("status") or "").strip().lower()
                if st not in ("running", "active", "started", "ok", "up"):
                    watched_down += 1
                    _add(
                        "critical",
                        "SI-4 / SOC 2 A1.2",
                        "WATCHED_SERVICE_DOWN",
                        f"asset-{aid}:{sname}",
                        f"Watched critical service {sname} on asset-{aid} is in status '{st or 'unknown'}'.",
                        "Investigate service crash logs and restore the critical service immediately.",
                    )

    # 2. Alert Routing, Maintenance Windows & Suppression Governance (AU-6 / CA-7 / CC7.2)
    if thresholds and not routes:
        _add(
            "high",
            "AU-6 / SOC 2 CC7.2",
            "NOTIFY_ROUTES_MISSING",
            "monitoring",
            f"{len(thresholds)} active monitoring threshold(s) exist but zero enabled notification routes are configured.",
            "Configure at least one enabled alert notification route (email, Slack, Teams, PagerDuty, or webhook).",
        )

    notify_failures = 0
    for rl in route_logs:
        res_txt = str(rl.get("result") or "").strip().lower()
        if any(tok in res_txt for tok in ("err", "fail", "timeout", "denied", "500", "403", "401")):
            notify_failures += 1
    if notify_failures > 0:
        _add(
            "medium",
            "AU-6 / CC7.2",
            "NOTIFY_DELIVERY_FAILED",
            "notify_route_log",
            f"{notify_failures} recent alert notification delivery failure(s) recorded in notify_route_log.",
            "Check webhook/SMTP credentials and target reachability so operational alerts are not silently dropped.",
        )

    excessive_maint = 0
    for mw in maint_rows:
        s_dt = _parse_ts(mw.get("start"))
        e_dt = _parse_ts(mw.get("end"))
        if s_dt and e_dt and e_dt > s_dt:
            dur_h = (e_dt - s_dt).total_seconds() / 3600.0
            if dur_h > max_maint_hours:
                excessive_maint += 1
                _add(
                    "medium",
                    "SI-4 / CA-7",
                    "MAINT_WINDOW_EXCESSIVE",
                    str(mw.get("name") or f"maint-{mw['id']}"),
                    f"Maintenance window '{mw.get('name')}' spans {round(dur_h, 1)}h (threshold {max_maint_hours}h), suppressing operational alerts.",
                    "Shorten maintenance windows to approved change durations so monitoring blindness is avoided.",
                )

    recent_suppressions = 0
    for sp in suppressions:
        dt = _parse_ts(sp.get("ts"))
        if dt is None or (now - dt).total_seconds() <= 86400:
            recent_suppressions += 1
    if recent_suppressions >= 25:
        _add(
            "medium",
            "SI-4 / CC7.2",
            "EXCESSIVE_ALERT_SUPPRESSIONS",
            "alert_suppressions",
            f"{recent_suppressions} alerts suppressed in the last 24h; review for alert storm or overly broad suppression rules.",
            "Audit active maintenance windows and parent-child alert suppression rules.",
        )

    # 3. Enterprise Backup Sources, RPO SLA & Self-Backup Resilience (CP-9 / ISO 27001 A.8.13)
    tls_unverified_sources = 0
    source_errors = 0
    for bs in bk_sources:
        bname = str(bs.get("name") or f"backup-src-{bs['id']}")
        if not int(bs.get("verify_tls") or 0):
            tls_unverified_sources += 1
            _add(
                "high",
                "SC-8 / CP-9",
                "BACKUP_SOURCE_TLS_UNVERIFIED",
                bname,
                f"Backup source '{bname}' ({bs.get('vendor') or 'generic'}) has TLS certificate verification disabled.",
                "Install the backup appliance CA certificate and enable verify_tls=1.",
            )
        if str(bs.get("last_error") or "").strip():
            source_errors += 1
            _add(
                "medium",
                "CP-9",
                "BACKUP_SOURCE_POLL_ERROR",
                bname,
                f"Backup source '{bname}' reported poll error: {bs.get('last_error')}.",
                "Verify API credentials and connectivity to the backup management server.",
            )

    failed_bk_jobs = 0
    rpo_breached_jobs = 0
    for bj in bk_jobs:
        jname = str(bj.get("name") or f"backup-job-{bj['id']}")
        st = str(bj.get("status") or "").strip().lower()
        rpo_h = max(1, int(bj.get("rpo_hours") or 26))
        if st in ("failed", "error", "critical", "missed"):
            failed_bk_jobs += 1
            _add(
                "critical",
                "CP-9 / SOC 2 A1.2",
                "BACKUP_JOB_FAILED",
                jname,
                f"Backup job '{jname}' (target: {bj.get('target') or 'n/a'}) is in status '{st}'.",
                "Investigate backup job failure logs and run an immediate ad-hoc backup.",
            )
        ls_dt = _parse_ts(bj.get("last_success"))
        if ls_dt is None or (now - ls_dt).total_seconds() / 3600.0 > rpo_h:
            rpo_breached_jobs += 1
            age_txt = "never" if ls_dt is None else f"{round((now - ls_dt).total_seconds() / 3600.0, 1)}h ago"
            _add(
                "high",
                "CP-9 / ISO 27001 A.8.13",
                "BACKUP_RPO_BREACHED",
                jname,
                f"Backup job '{jname}' last succeeded {age_txt}, breaching its {rpo_h}h RPO SLA.",
                "Restore scheduled backup execution to return within RPO targets.",
            )

    sb_failed = 0
    sb_stale = False
    if sb_rows:
        latest_sb = sb_rows[0]
        if not int(latest_sb.get("ok") or 0):
            sb_failed += 1
            _add(
                "high",
                "CP-9",
                "SELF_BACKUP_FAILED",
                str(latest_sb.get("name") or "self-backup"),
                f"Latest MMIT platform self-backup failed ({latest_sb.get('note') or 'ok=0'}).",
                "Check backup destination disk space and permissions, then re-run self-backup.",
            )
        sb_dt = _parse_ts(latest_sb.get("ts"))
        if sb_dt is not None and (now - sb_dt).total_seconds() / 3600.0 > max_self_backup_age_hours:
            sb_stale = True
            _add(
                "medium",
                "CP-9",
                "SELF_BACKUP_STALE",
                str(latest_sb.get("name") or "self-backup"),
                f"Latest MMIT platform self-backup is {round((now - sb_dt).total_seconds() / 3600.0, 1)}h old (threshold {max_self_backup_age_hours}h).",
                "Confirm the scheduled self-backup timer/job is running cleanly.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 SI-4 / AU-6 / CA-7 / CP-9",
            "SOC 2 CC7.2 / CC7.3 / A1.2",
            "ISO/IEC 27001 A.8.13 / A.8.16",
        ],
        "thresholds": {
            "max_maint_hours": max_maint_hours,
            "max_self_backup_age_hours": max_self_backup_age_hours,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "watched_services_total": watched_total,
            "watched_services_down": watched_down,
            "watched_services_missing": watched_missing,
            "active_thresholds": len(thresholds),
            "enabled_notify_routes": len(routes),
            "notify_delivery_failures": notify_failures,
            "excessive_maint_windows": excessive_maint,
            "recent_suppressions_24h": recent_suppressions,
            "backup_sources_total": len(bk_sources),
            "backup_sources_tls_unverified": tls_unverified_sources,
            "backup_source_errors": source_errors,
            "backup_jobs_total": len(bk_jobs),
            "backup_jobs_failed": failed_bk_jobs,
            "backup_jobs_rpo_breached": rpo_breached_jobs,
            "self_backup_failed": sb_failed,
            "self_backup_stale": sb_stale,
            "findings_count": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _monitoring_availability_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Enterprise Monitoring, Service Availability & Backup Resilience Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Critical Services:** {s['watched_services_total']} watched ({s['watched_services_down']} down, {s['watched_services_missing']} missing)",
        f"- **Alerting & Governance:** {s['active_thresholds']} thresholds, {s['enabled_notify_routes']} notify routes, {s['notify_delivery_failures']} delivery failures, {s['excessive_maint_windows']} excessive maint windows",
        f"- **Backup Resilience:** {s['backup_jobs_total']} jobs ({s['backup_jobs_failed']} failed, {s['backup_jobs_rpo_breached']} RPO breached), {s['backup_sources_tls_unverified']} unverified TLS sources",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | SI-4/AU-6/CP-9 | CLEAN | operations | Zero monitoring, service availability, or backup resilience findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/monitoring-availability-audit")
def api_monitoring_availability_audit(
    request: Request,
    max_maint_hours: int = 72,
    max_self_backup_age_hours: int = 48,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_monitoring_availability(
        max_maint_hours=max_maint_hours,
        max_self_backup_age_hours=max_self_backup_age_hours,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_monitoring_availability_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_privacy_training_ato(
    ato_warning_days: int = 60,
    min_training_score_pct: int = 80,
) -> dict:
    """NIST SP 800-53 AT-2/AT-3/PT-2/CA-6, E-Gov Act Sec 208, GDPR Art 35 & SOC 2 CC1.4 Privacy, Training & ATO Readiness Auditor."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    ato_warning_days = max(1, min(int(ato_warning_days or 60), 365))
    min_training_score_pct = max(50, min(int(min_training_score_pct or 80), 100))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _parse_ts(val: str):
        s = str(val or "").strip()
        if not s:
            return None
        try:
            if len(s) == 10 and s[4] == "-" and s[7] == "-":
                return datetime.fromisoformat(s + "T23:59:59+00:00")
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    pias = _safe_rows(
        "SELECT id, pia_code, system_name, data_classes, encryption_at_rest, encryption_in_transit, privacy_risk_level, next_review_due, status, decided_by FROM pia_records ORDER BY id"
    )
    courses = _safe_rows(
        "SELECT id, course_code, title, control_id, required, status FROM training_courses WHERE LOWER(COALESCE(status, 'active')) = 'active' ORDER BY id"
    )
    completions = _safe_rows(
        "SELECT id, course_id, learner_name, completed_at, expires_at, score_pct FROM training_completions ORDER BY id"
    )
    systems = _safe_rows(
        "SELECT id, name, acronym, baseline, isso, ao, ato_date, ato_exp, state FROM grc_systems ORDER BY id"
    )
    impls = _safe_rows(
        "SELECT system_id, control_id, status FROM grc_impl"
    )

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # 1. Privacy Impact Assessment (PIA) Register (PT-2 / E-Gov Act Sec 208 / GDPR Art 35)
    pia_overdue = 0
    pia_unapproved_high = 0
    pia_unencrypted = 0
    for p in pias:
        pcode = str(p.get("pia_code") or f"pia-{p['id']}")
        sname = str(p.get("system_name") or pcode)
        st = str(p.get("status") or "in_review").strip().lower()
        risk = str(p.get("privacy_risk_level") or "medium").strip().lower()
        if st in ("retired", "archived"):
            continue
        if risk in ("high", "critical") and st != "approved":
            pia_unapproved_high += 1
            _add(
                "critical",
                "PT-2 / GDPR Art 35",
                "PIA_UNAPPROVED_HIGH_RISK",
                f"{pcode}:{sname}",
                f"High-risk privacy system '{sname}' ({p.get('data_classes')}) has PIA status '{st}' instead of approved.",
                "Complete privacy review and obtain Senior Agency Official for Privacy / DPO approval before processing PII.",
            )
        due_dt = _parse_ts(p.get("next_review_due"))
        if due_dt is not None and due_dt < now:
            pia_overdue += 1
            _add(
                "high",
                "PT-2 / OMB M-03-22",
                "PIA_REVIEW_OVERDUE",
                f"{pcode}:{sname}",
                f"PIA '{pcode}' for '{sname}' missed its periodic review date ({p.get('next_review_due')}).",
                "Conduct annual/triennial PIA review and update next_review_due.",
            )
        if str(p.get("encryption_at_rest") or "yes").strip().lower() in ("no", "false", "0", "none") or str(
            p.get("encryption_in_transit") or "yes"
        ).strip().lower() in ("no", "false", "0", "none"):
            pia_unencrypted += 1
            _add(
                "high",
                "SC-8 / SC-28 / PT-2",
                "PIA_PII_UNENCRYPTED",
                f"{pcode}:{sname}",
                f"System '{sname}' handles PII ({p.get('data_classes')}) with encryption_at_rest={p.get('encryption_at_rest')} / encryption_in_transit={p.get('encryption_in_transit')}.",
                "Enable FIPS-validated encryption at rest and TLS 1.2+/1.3 in transit for all PII stores.",
            )

    # 2. Security Awareness & Role-Based Training Compliance (AT-2 / AT-3 / SOC 2 CC1.4 / CMMC 3.2.1)
    comp_by_course: dict[int, list] = {}
    training_expired = 0
    training_low_score = 0
    for c in completions:
        cid = int(c["course_id"])
        comp_by_course.setdefault(cid, []).append(c)
        exp_dt = _parse_ts(c.get("expires_at"))
        if exp_dt is not None and exp_dt < now:
            training_expired += 1
            _add(
                "high",
                "AT-2 / CMMC 3.2.1",
                "TRAINING_COMPLETION_EXPIRED",
                f"course-{cid}:{c.get('learner_name') or 'learner'}",
                f"Security training completion for {c.get('learner_name')} (course #{cid}) expired on {c.get('expires_at')}.",
                "Reassign mandatory annual security awareness training and verify completion within 14 days.",
            )
        sc = c.get("score_pct")
        if sc is not None and int(sc) < min_training_score_pct:
            training_low_score += 1
            _add(
                "medium",
                "AT-2 / AT-3",
                "TRAINING_BELOW_PASSING_SCORE",
                f"course-{cid}:{c.get('learner_name') or 'learner'}",
                f"Learner {c.get('learner_name')} scored {sc}% on course #{cid} (minimum passing threshold {min_training_score_pct}%).",
                "Require retake until learner achieves passing compliance score.",
            )

    courses_zero_comp = 0
    for cr in courses:
        if int(cr.get("required") or 0) and not comp_by_course.get(int(cr["id"])):
            courses_zero_comp += 1
            _add(
                "medium",
                f"{cr.get('control_id') or 'AT-2'} / SOC 2 CC1.4",
                "TRAINING_COURSE_ZERO_COMPLETIONS",
                str(cr.get("course_code") or f"course-{cr['id']}"),
                f"Active mandatory course '{cr.get('title')}' has zero recorded completions.",
                "Assign course to target personnel and import completion certificates.",
            )

    # 3. ATO Authorization & System Control Implementation Readiness (CA-6 / PL-2 / FedRAMP)
    impl_by_sys: dict[int, list] = {}
    for im in impls:
        impl_by_sys.setdefault(int(im["system_id"]), []).append(im)

    ato_expired = 0
    ato_expiring_soon = 0
    ato_missing_roles = 0
    ato_low_coverage = 0
    for sys_rec in systems:
        sid = int(sys_rec["id"])
        st = str(sys_rec.get("state") or "operational").strip().lower()
        if st in ("retired", "decommissioned"):
            continue
        sname = str(sys_rec.get("acronym") or sys_rec.get("name") or f"sys-{sid}")
        exp_dt = _parse_ts(sys_rec.get("ato_exp"))
        if exp_dt is not None:
            days_left = (exp_dt - now).days
            if exp_dt < now:
                ato_expired += 1
                _add(
                    "critical",
                    "CA-6 / FedRAMP",
                    "ATO_EXPIRED",
                    sname,
                    f"Operational system '{sname}' ATO expired on {sys_rec.get('ato_exp')}.",
                    "Initiate immediate re-authorization package submission to the Authorizing Official.",
                )
            elif days_left <= ato_warning_days:
                ato_expiring_soon += 1
                _add(
                    "medium",
                    "CA-6",
                    "ATO_EXPIRING_SOON",
                    sname,
                    f"Operational system '{sname}' ATO expires in {days_left} day(s) ({sys_rec.get('ato_exp')}).",
                    "Schedule Security Assessment Report (SAR) and ATO renewal review.",
                )
        if not str(sys_rec.get("isso") or "").strip() or not str(sys_rec.get("ao") or "").strip():
            ato_missing_roles += 1
            _add(
                "medium",
                "CA-6 / PL-2",
                "ATO_MISSING_ISSO_OR_AO",
                sname,
                f"System '{sname}' is missing assigned ISSO or Authorizing Official (AO) in GRC register.",
                "Assign named ISSO and Authorizing Official for system accountability.",
            )
        sys_impls = impl_by_sys.get(sid, [])
        if not sys_impls:
            ato_low_coverage += 1
            _add(
                "high",
                "PL-2 / CA-2",
                "ATO_NO_CONTROLS_MAPPED",
                sname,
                f"Operational system '{sname}' ({sys_rec.get('baseline') or 'MODERATE'}) has zero security controls mapped in grc_impl.",
                "Import baseline control set and document control implementation narratives.",
            )
        else:
            done = sum(
                1
                for x in sys_impls
                if str(x.get("status") or "").strip().lower() in ("implemented", "alternative implementation", "not applicable")
            )
            pct = (done / float(len(sys_impls))) * 100.0
            if pct < 70.0:
                ato_low_coverage += 1
                _add(
                    "medium",
                    "PL-2 / CA-2",
                    "ATO_LOW_CONTROL_COVERAGE",
                    sname,
                    f"System '{sname}' has only {round(pct, 1)}% controls implemented ({done}/{len(sys_impls)}).",
                    "Close planned/partially implemented controls or track gaps on the system POA&M.",
                )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 AT-2 / AT-3 / PT-2 / CA-6 / PL-2",
            "E-Government Act Section 208 & OMB M-03-22",
            "GDPR Article 35 (DPIA)",
            "SOC 2 CC1.4 & CMMC AT.L2-3.2.1",
        ],
        "thresholds": {
            "ato_warning_days": ato_warning_days,
            "min_training_score_pct": min_training_score_pct,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "pia_total": len(pias),
            "pia_unapproved_high_risk": pia_unapproved_high,
            "pia_review_overdue": pia_overdue,
            "pia_unencrypted": pia_unencrypted,
            "training_courses_active": len(courses),
            "training_courses_zero_completions": courses_zero_comp,
            "training_completions_total": len(completions),
            "training_completions_expired": training_expired,
            "training_low_score": training_low_score,
            "ato_systems_total": len(systems),
            "ato_expired": ato_expired,
            "ato_expiring_soon": ato_expiring_soon,
            "ato_missing_roles": ato_missing_roles,
            "ato_low_coverage": ato_low_coverage,
            "findings_count": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _privacy_training_ato_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Privacy Impact Assessment (PIA), Security Training & ATO Readiness Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Privacy (PIA):** {s['pia_total']} records ({s['pia_unapproved_high_risk']} unapproved high-risk, {s['pia_review_overdue']} review overdue, {s['pia_unencrypted']} unencrypted PII)",
        f"- **Security Training:** {s['training_courses_active']} active courses ({s['training_courses_zero_completions']} zero completions), {s['training_completions_total']} completions ({s['training_completions_expired']} expired, {s['training_low_score']} below passing)",
        f"- **ATO & SSP Readiness:** {s['ato_systems_total']} systems ({s['ato_expired']} ATO expired, {s['ato_expiring_soon']} expiring soon, {s['ato_low_coverage']} low control coverage)",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | AT-2/PT-2/CA-6 | CLEAN | governance | Zero PIA, security training, or ATO readiness findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/privacy-training-ato-audit")
def api_privacy_training_ato_audit(
    request: Request,
    ato_warning_days: int = 60,
    min_training_score_pct: int = 80,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_privacy_training_ato(
        ato_warning_days=ato_warning_days,
        min_training_score_pct=min_training_score_pct,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_privacy_training_ato_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_api_token_webhook(
    max_token_ttl_days: int = 90,
    max_webhook_fail_rate_pct: int = 25,
) -> dict:
    """NIST SP 800-53 IA-5/SC-8/SC-23/AU-6, SOC 2 CC6.1/CC6.7 & OWASP API Security Top 10 API Token & Webhook Governance Auditor."""
    import time
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_ts = time.time()
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_token_ttl_days = max(1, min(int(max_token_ttl_days or 90), 3650))
    max_webhook_fail_rate_pct = max(1, min(int(max_webhook_fail_rate_pct or 25), 100))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    tokens = _safe_rows("SELECT token_hash, client_id, org_id, scopes, exp FROM api_tokens")
    hooks = _safe_rows("SELECT id, org_id, url, secret_enc, events, active FROM webhooks WHERE COALESCE(active, 1) = 1 ORDER BY id")
    deliveries = _safe_rows("SELECT id, hook_id, status, code FROM webhook_deliveries")
    inbound = _safe_rows("SELECT id, org_id, name, source, secret_enc, active, last_used FROM inbound_webhooks WHERE COALESCE(active, 1) = 1 ORDER BY id")

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # 1. API Token Lifecycle & Least-Privilege Scope Governance (IA-5 / AC-6 / OWASP API2)
    tokens_expired = 0
    tokens_excessive_ttl = 0
    tokens_wildcard_scope = 0
    for tk in tokens:
        cid = str(tk.get("client_id") or "unknown-client")
        scopes = str(tk.get("scopes") or "").strip()
        exp = tk.get("exp")
        if exp is None or float(exp) <= 0:
            tokens_excessive_ttl += 1
            _add(
                "high",
                "IA-5(1) / OWASP API2",
                "API_TOKEN_NO_EXPIRY",
                f"client:{cid}",
                f"API token for client '{cid}' has no expiration timestamp set.",
                "Rotate token and enforce <=90-day bounded TTL on all API credentials.",
            )
        else:
            exp_f = float(exp)
            if exp_f < now_ts:
                tokens_expired += 1
                _add(
                    "medium",
                    "IA-5 / AC-2",
                    "API_TOKEN_EXPIRED_STILL_STORED",
                    f"client:{cid}",
                    f"Expired API token for client '{cid}' remains in api_tokens store.",
                    "Purge expired API tokens on a scheduled hygiene job.",
                )
            elif (exp_f - now_ts) / 86400.0 > max_token_ttl_days:
                tokens_excessive_ttl += 1
                days_rem = int((exp_f - now_ts) / 86400.0)
                _add(
                    "high",
                    "IA-5(1)",
                    "API_TOKEN_EXCESSIVE_TTL",
                    f"client:{cid}",
                    f"API token for client '{cid}' remains valid for {days_rem} days (max allowed {max_token_ttl_days}d).",
                    "Reissue token with short-lived TTL and automated rotation.",
                )
        scope_parts = {p.strip().lower() for p in scopes.replace(",", " ").split() if p.strip()}
        if "*" in scope_parts or "all" in scope_parts or "admin:*" in scope_parts:
            tokens_wildcard_scope += 1
            _add(
                "high",
                "AC-6 / OWASP API5",
                "API_TOKEN_WILDCARD_SCOPE",
                f"client:{cid}",
                f"API token for client '{cid}' holds overly broad wildcard scope ('{scopes}').",
                "Restrict token to minimal resource:action scopes required by the integration.",
            )

    # 2. Outbound Webhook TLS, HMAC Signing & Delivery Health (SC-8 / SC-23 / AU-6)
    hooks_plaintext = 0
    hooks_unsigned = 0
    hooks_wildcard = 0
    deliv_by_hook: dict[int, list] = {}
    for d in deliveries:
        deliv_by_hook.setdefault(int(d["hook_id"]), []).append(d)

    hooks_high_fail = 0
    for hk in hooks:
        hid = int(hk["id"])
        url = str(hk.get("url") or "").strip()
        if url.lower().startswith("http://"):
            hooks_plaintext += 1
            _add(
                "critical",
                "SC-8 / SOC 2 CC6.7",
                "WEBHOOK_PLAINTEXT_HTTP",
                f"webhook-{hid}",
                f"Active outbound webhook #{hid} posts event payloads over unencrypted HTTP ({url}).",
                "Migrate webhook destination to HTTPS (TLS 1.2+/1.3).",
            )
        if not str(hk.get("secret_enc") or "").strip():
            hooks_unsigned += 1
            _add(
                "high",
                "SC-23 / SC-8",
                "WEBHOOK_UNSIGNED",
                f"webhook-{hid}",
                f"Active outbound webhook #{hid} has no HMAC signing secret configured.",
                "Configure a per-webhook HMAC-SHA256 signing secret so receivers can verify authenticity.",
            )
        if str(hk.get("events") or "*").strip() == "*":
            hooks_wildcard += 1
            _add(
                "medium",
                "AC-6 / AU-6",
                "WEBHOOK_WILDCARD_EVENTS",
                f"webhook-{hid}",
                f"Active outbound webhook #{hid} subscribes to all ('*') platform events.",
                "Scope webhook subscription to only the specific event types needed.",
            )
        hd = deliv_by_hook.get(hid, [])
        if hd:
            failed = sum(
                1
                for x in hd
                if str(x.get("status") or "").strip().lower() in ("failed", "error")
                or (x.get("code") is not None and int(x["code"]) >= 400)
            )
            fail_pct = (failed / float(len(hd))) * 100.0
            if fail_pct > max_webhook_fail_rate_pct:
                hooks_high_fail += 1
                _add(
                    "medium",
                    "AU-6 / SI-4",
                    "WEBHOOK_HIGH_FAILURE_RATE",
                    f"webhook-{hid}",
                    f"Outbound webhook #{hid} has a {round(fail_pct, 1)}% delivery failure rate ({failed}/{len(hd)}).",
                    "Verify receiver availability, credentials, and retry/dead-letter queue configuration.",
                )

    # 3. Inbound Webhook Signing & Replay Defense (SC-23 / IA-3)
    inbound_unsigned = 0
    for ih in inbound:
        if not str(ih.get("secret_enc") or "").strip():
            inbound_unsigned += 1
            _add(
                "critical",
                "SC-23 / IA-3",
                "INBOUND_WEBHOOK_UNSIGNED",
                f"inbound-{ih['id']}:{ih.get('name')}",
                f"Active inbound webhook '{ih.get('name')}' lacks an encrypted HMAC secret for signature verification.",
                "Generate and enforce a shared HMAC secret with timestamp/replay-window checks.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 IA-5 / AC-6 / SC-8 / SC-23 / AU-6",
            "SOC 2 CC6.1 & CC6.7",
            "OWASP API Security Top 10 (API2 / API5)",
        ],
        "thresholds": {
            "max_token_ttl_days": max_token_ttl_days,
            "max_webhook_fail_rate_pct": max_webhook_fail_rate_pct,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "api_tokens_total": len(tokens),
            "api_tokens_expired": tokens_expired,
            "api_tokens_excessive_ttl": tokens_excessive_ttl,
            "api_tokens_wildcard_scope": tokens_wildcard_scope,
            "webhooks_active": len(hooks),
            "webhooks_plaintext": hooks_plaintext,
            "webhooks_unsigned": hooks_unsigned,
            "webhooks_wildcard_events": hooks_wildcard,
            "webhooks_high_failure": hooks_high_fail,
            "inbound_webhooks_active": len(inbound),
            "inbound_webhooks_unsigned": inbound_unsigned,
            "findings_count": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _api_token_webhook_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# API Token Lifecycle & Webhook Security Governance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **API Tokens:** {s['api_tokens_total']} total ({s['api_tokens_expired']} expired, {s['api_tokens_excessive_ttl']} excessive/no TTL, {s['api_tokens_wildcard_scope']} wildcard scope)",
        f"- **Outbound Webhooks:** {s['webhooks_active']} active ({s['webhooks_plaintext']} plaintext HTTP, {s['webhooks_unsigned']} unsigned, {s['webhooks_wildcard_events']} wildcard events, {s['webhooks_high_failure']} high failure rate)",
        f"- **Inbound Webhooks:** {s['inbound_webhooks_active']} active ({s['inbound_webhooks_unsigned']} unsigned)",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | IA-5/SC-8/SC-23 | CLEAN | integrations | Zero API token or webhook governance findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/api-token-webhook-audit")
def api_token_webhook_audit(
    request: Request,
    max_token_ttl_days: int = 90,
    max_webhook_fail_rate_pct: int = 25,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_api_token_webhook(
        max_token_ttl_days=max_token_ttl_days,
        max_webhook_fail_rate_pct=max_webhook_fail_rate_pct,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_api_token_webhook_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_vuln_scan_hostkey(
    epss_threshold: float = 0.5,
) -> dict:
    """NIST SP 800-53 RA-5/SI-2/SC-13, CISA BOD 22-01 (KEV) & EPSS Vulnerability Scanner & SSH Host-Key Hygiene Auditor."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    try:
        epss_threshold = max(0.05, min(float(epss_threshold), 1.0))
    except Exception:
        epss_threshold = 0.5

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    vfindings = _safe_rows(
        "SELECT id, asset_id, cve, pkg, installed, fixed, cvss, epss, kev, status FROM vs_findings ORDER BY id"
    )
    vruns = _safe_rows(
        "SELECT id, started, finished, targets, ok, failed FROM vs_runs ORDER BY id DESC LIMIT 20"
    )
    hostkeys = _safe_rows(
        "SELECT host, keytype, fp, first_seen FROM vs_hostkeys ORDER BY host"
    )

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # 1. Open KEV, Critical CVSS & High-EPSS Vulnerability Findings (RA-5 / SI-2 / BOD 22-01)
    open_kev = 0
    open_crit = 0
    open_high_epss = 0
    for vf in vfindings:
        st = str(vf.get("status") or "Open").strip().lower()
        if st in ("closed", "fixed", "resolved", "mitigated", "false_positive", "accepted"):
            continue
        res_name = f"asset-{vf.get('asset_id')}:{vf.get('pkg')}/{vf.get('cve')}"
        cvss = float(vf.get("cvss") or 0.0)
        epss = float(vf.get("epss") or 0.0)
        kev = int(vf.get("kev") or 0)
        fix_txt = f" (fixed in {vf.get('fixed')})" if vf.get("fixed") else ""
        if kev:
            open_kev += 1
            _add(
                "critical",
                "RA-5 / CISA BOD 22-01",
                "VULN_OPEN_KEV",
                res_name,
                f"Open CISA KEV vulnerability {vf.get('cve')} on {vf.get('pkg')} {vf.get('installed')}{fix_txt}.",
                "Patch or isolate affected host immediately within BOD 22-01 remediation window.",
            )
        elif cvss >= 9.0:
            open_crit += 1
            _add(
                "critical",
                "RA-5 / SI-2",
                "VULN_OPEN_CRITICAL_CVSS",
                res_name,
                f"Open Critical vulnerability {vf.get('cve')} (CVSS {cvss}) on {vf.get('pkg')} {vf.get('installed')}{fix_txt}.",
                "Prioritize emergency patching within 15-day critical SLA.",
            )
        elif epss >= epss_threshold:
            open_high_epss += 1
            _add(
                "high",
                "RA-5 / EPSS",
                "VULN_HIGH_EPSS_EXPLOIT_RISK",
                res_name,
                f"Open vulnerability {vf.get('cve')} on {vf.get('pkg')} has high EPSS exploitation probability ({round(epss * 100, 1)}% >= {round(epss_threshold * 100, 1)}%).",
                "Accelerate remediation ahead of CVSS-only queue based on active exploit likelihood.",
            )

    # 2. Scanner Coverage & Run Failures (RA-5 / CA-7)
    runs_with_failures = 0
    for vr in vruns:
        failed_cnt = int(vr.get("failed") or 0)
        if failed_cnt > 0:
            runs_with_failures += 1
            _add(
                "medium",
                "RA-5 / CA-7",
                "VULN_SCAN_RUN_FAILURES",
                f"scan-run-{vr['id']}",
                f"Vulnerability scan run #{vr['id']} failed on {failed_cnt}/{vr.get('targets')} target(s).",
                "Verify SSH/agent credentials and network reachability for failed scan targets.",
            )

    # 3. SSH Host-Key Cryptographic Hygiene (SC-13 / CIS SSH Benchmark)
    weak_hostkeys = 0
    WEAK_KEYTYPES = ("ssh-dss", "dsa", "ssh-rsa", "rsa")
    for hk in hostkeys:
        kt = str(hk.get("keytype") or "").strip().lower()
        if kt in WEAK_KEYTYPES or "dss" in kt or kt == "ssh-rsa":
            weak_hostkeys += 1
            _add(
                "high",
                "SC-13 / SC-8",
                "SSH_HOSTKEY_WEAK_ALGO",
                f"host:{hk.get('host')}",
                f"Host '{hk.get('host')}' advertises deprecated/weak SSH host key type '{hk.get('keytype')}'.",
                "Regenerate SSH host keys using ssh-ed25519 (or rsa-sha2-512) and disable legacy DSA/SHA-1 host keys.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 RA-5 / SI-2 / SC-8 / SC-13 / CA-7",
            "CISA BOD 22-01 (Known Exploited Vulnerabilities)",
            "FIRST EPSS & CIS SSH Cryptographic Hardening",
        ],
        "thresholds": {
            "epss_threshold": epss_threshold,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "vuln_findings_total": len(vfindings),
            "open_kev": open_kev,
            "open_critical_cvss": open_crit,
            "open_high_epss": open_high_epss,
            "scan_runs_checked": len(vruns),
            "scan_runs_with_failures": runs_with_failures,
            "ssh_hostkeys_total": len(hostkeys),
            "ssh_hostkeys_weak": weak_hostkeys,
            "findings_count": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _vuln_scan_hostkey_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Vulnerability Scanner SLA (KEV/CVSS/EPSS) & SSH Host-Key Hygiene Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Open Vulnerabilities:** {s['vuln_findings_total']} tracked ({s['open_kev']} open KEV, {s['open_critical_cvss']} open critical CVSS, {s['open_high_epss']} high EPSS)",
        f"- **Scan Coverage:** {s['scan_runs_checked']} recent runs ({s['scan_runs_with_failures']} with failed targets)",
        f"- **SSH Host Keys:** {s['ssh_hostkeys_total']} observed ({s['ssh_hostkeys_weak']} weak/deprecated algorithms)",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | RA-5/SC-13 | CLEAN | vulnscan | Zero KEV/critical vulnerability, scan failure, or weak SSH host-key findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/vuln-scan-hostkey-audit")
def api_vuln_scan_hostkey_audit(
    request: Request,
    epss_threshold: float = 0.5,
    format: str = "json",
):
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    report = audit_vuln_scan_hostkey(epss_threshold=epss_threshold)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_vuln_scan_hostkey_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


def audit_siem_syslog_forwarding(
    max_lag_rows: int = 500,
) -> dict:
    """NIST SP 800-53 AU-4/AU-5/AU-6/AU-9(2), SC-8 & OMB M-21-31 SIEM Syslog Forwarding, TLS Transport & Audit Backlog Auditor."""
    from . import auditfwd as _afwd

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_lag_rows = max(1, min(int(max_lag_rows or 500), 1000000))

    try:
        cfg = _afwd.config()
    except Exception:
        cfg = {"enabled": False, "host": "", "port": 514, "proto": "tcp", "format": "rfc5424", "last_id": 0, "status": ""}

    enabled = bool(cfg.get("enabled"))
    host = str(cfg.get("host") or "").strip()
    proto = str(cfg.get("proto") or "tcp").strip().lower()
    fmt = str(cfg.get("format") or "rfc5424").strip().lower()
    last_id = int(cfg.get("last_id") or 0)
    status_str = str(cfg.get("status") or "").strip()

    try:
        r_max = q("SELECT COALESCE(MAX(id), 0) AS m FROM audit", one=True)
        max_audit_id = int((r_max or {}).get("m") or 0)
    except Exception:
        max_audit_id = 0

    lag_rows = max(0, max_audit_id - last_id) if enabled else 0

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    if enabled:
        if not host:
            _add(
                "high",
                "NIST AU-9(2) / M-21-31",
                "SIEM_FWD_MISSING_COLLECTOR_HOST",
                "audit_fwd:host",
                "SIEM audit forwarding is enabled but no collector host is configured.",
                "Configure a dedicated SIEM collector hostname/IP and verify TLS connectivity.",
            )
        if proto in ("udp", "tcp"):
            _add(
                "high",
                "NIST SC-8 / AU-9(2)",
                "SIEM_FWD_PLAINTEXT_TRANSPORT",
                f"audit_fwd:{proto}://{host or 'collector'}:{cfg.get('port', 514)}",
                f"SIEM audit forwarding uses unencrypted '{proto.upper()}' transport instead of TLS.",
                "Switch audit forwarding protocol to 'tls' (port 6514) with collector certificate verification.",
            )
        st_l = status_str.lower()
        if any(tok in st_l for tok in ("err", "fail", "refused", "timeout", "unreachable", "denied")):
            _add(
                "critical",
                "NIST AU-5 / M-21-31",
                "SIEM_FWD_DELIVERY_ERROR",
                f"audit_fwd:{host or 'collector'}",
                f"SIEM audit forwarder reported a delivery failure: '{status_str}'.",
                "Inspect collector reachability, firewall egress, and TLS trust chain to resume delivery.",
            )
        if lag_rows > max_lag_rows:
            _add(
                "high",
                "NIST AU-4 / AU-6",
                "SIEM_FWD_BACKLOG_LAG",
                f"audit_fwd:cursor-{last_id}",
                f"SIEM forwarder lags {lag_rows} audit rows behind latest audit id {max_audit_id} (max {max_lag_rows}).",
                "Investigate collector throughput or forwarder worker health to clear unshipped audit backlog.",
            )
    elif host:
        _add(
            "medium",
            "NIST AU-9(2) / M-21-31",
            "SIEM_FWD_CONFIGURED_BUT_DISABLED",
            f"audit_fwd:{host}",
            f"SIEM collector '{host}' is configured but audit forwarding is currently disabled.",
            "Re-enable audit forwarding so tamper-evident audit trails ship off-box continuously.",
        )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 AU-4 / AU-5 / AU-6 / AU-9(2) / SC-8",
            "OMB M-21-31 (Federal Event Logging Maturity)",
            "SOC 2 CC7.2 & ISO 27001 A.8.15",
        ],
        "thresholds": {
            "max_lag_rows": max_lag_rows,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "forwarding_enabled": enabled,
            "collector_host_set": bool(host),
            "transport_proto": proto,
            "wire_format": fmt,
            "last_forwarded_id": last_id,
            "max_audit_id": max_audit_id,
            "lag_rows": lag_rows,
            "findings_count": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _siem_syslog_forwarding_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# SIEM Syslog Forwarding, TLS Transport & Audit Backlog Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Forwarder:** enabled={s['forwarding_enabled']}, proto={s['transport_proto']}, format={s['wire_format']}, lag_rows={s['lag_rows']} (cursor {s['last_forwarded_id']}/{s['max_audit_id']})",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | AU-9(2) / M-21-31 | CLEAN | audit_fwd | Zero SIEM syslog forwarding, TLS transport, or audit backlog findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/siem-syslog-forwarding-audit")
def api_siem_syslog_forwarding_audit(
    request: Request,
    max_lag_rows: int = 500,
    format: str = "json",
):
    from fastapi.responses import PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_siem_syslog_forwarding(max_lag_rows=max_lag_rows)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_siem_syslog_forwarding_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


@router.get("/api/v1/compliance/ai-egress-governance-audit")
def api_ai_egress_governance_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import aiprov as _aiprov, apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = _aiprov.audit_ai_egress_governance()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_aiprov._ai_egress_governance_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


@router.get("/api/v1/compliance/pii-dlp-guardrail-audit")
def api_pii_dlp_guardrail_audit(request: Request, max_guard_hits: int = 10, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import pii_guard as _pii, apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = _pii.audit_pii_dlp_guardrail(max_guard_hits=max_guard_hits)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_pii._pii_dlp_guardrail_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)


# ── Pillar 179: IPAM Subnet Allocation & Switch-Port Hygiene ───────────────
def audit_ipam_switchport_hygiene() -> dict:
    from ..db import q as _q

    findings = []
    try:
        subnets = _q("SELECT id, site, vlan_id, cidr, gateway FROM subnets")
    except Exception:
        subnets = []
    try:
        ips = _q("SELECT id, ip, hostname, asset_id, status FROM ip_addrs")
    except Exception:
        ips = []
    try:
        ports = _q("SELECT id, asset_id, ifname, status, vlan, description FROM switch_ports")
    except Exception:
        ports = []

    vlan1_up = [
        p for p in ports
        if str(p.get("status") or "").strip().lower() in ("up", "active", "connected")
        and int(p.get("vlan") or 0) == 1
    ]
    orphan_ips = [
        i for i in ips
        if str(i.get("status") or "").strip().lower() == "allocated"
        and not str(i.get("hostname") or "").strip()
        and not i.get("asset_id")
    ]
    incomplete_subnets = [
        s for s in subnets
        if not str(s.get("cidr") or "").strip() or not str(s.get("gateway") or "").strip()
    ]
    undescribed_up_ports = [
        p for p in ports
        if str(p.get("status") or "").strip().lower() in ("up", "active", "connected")
        and not str(p.get("description") or "").strip()
    ]

    if vlan1_up:
        findings.append({
            "id": "IPAM-001", "severity": "high",
            "title": f"{len(vlan1_up)} active switch ports are assigned to default VLAN 1",
            "detail": f"Interfaces: {', '.join(str(p.get('ifname') or p.get('id')) for p in vlan1_up[:5])}",
            "recommendation": "Migrate active access/trunk ports off default VLAN 1 per DISA STIG / CIS Network benchmarks.",
        })
    if orphan_ips:
        findings.append({
            "id": "IPAM-002", "severity": "medium",
            "title": f"{len(orphan_ips)} allocated IPAM addresses have neither hostname nor CMDB asset_id",
            "detail": f"IPs: {', '.join(str(i.get('ip')) for i in orphan_ips[:5])}",
            "recommendation": "Reconcile orphan IP allocations with CMDB assets or reclaim unused leases.",
        })
    if incomplete_subnets:
        findings.append({
            "id": "IPAM-003", "severity": "medium",
            "title": f"{len(incomplete_subnets)} IPAM subnets lack CIDR or gateway definition",
            "detail": f"Subnet IDs: {', '.join(str(s.get('id')) for s in incomplete_subnets[:5])}",
            "recommendation": "Document CIDR and default gateway for every managed subnet.",
        })
    if undescribed_up_ports:
        findings.append({
            "id": "IPAM-004", "severity": "low",
            "title": f"{len(undescribed_up_ports)} active switch ports have no port description",
            "detail": f"Interfaces: {', '.join(str(p.get('ifname') or p.get('id')) for p in undescribed_up_ports[:5])}",
            "recommendation": "Label active switch ports with connected host/uplink descriptions.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "ipam_switchport_hygiene",
        "title": "IPAM Subnet Allocation & Switch-Port Hygiene",
        "framework": "DISA L2 Switch STIG / CIS Control 1 / IPAM",
        "score": score, "grade": grade,
        "summary": {
            "subnets_total": len(subnets),
            "active_vlan1_ports": len(vlan1_up),
            "orphan_allocated_ips": len(orphan_ips),
            "incomplete_subnets": len(incomplete_subnets),
            "undescribed_up_ports": len(undescribed_up_ports),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_ipam_switchport_hygiene_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. IPAM subnets, allocations, and switch ports are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/ipam-switchport-hygiene-audit")
def api_ipam_switchport_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_ipam_switchport_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_ipam_switchport_hygiene_md(res), media_type="text/markdown")
    return JSONResponse(res)


# ── Pillar 180: Telecom Circuit, Entitlement & Automation Run Hygiene ────────
def audit_circuit_entitlement_vendor_case() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        entitlements = _q("SELECT id, serial, level, expires FROM entitlements")
    except Exception:
        entitlements = []
    try:
        circuits = _q("SELECT id, carrier, circuit_id, bandwidth, a_site, z_site FROM circuits")
    except Exception:
        circuits = []
    try:
        cases = _q("SELECT id, case_no, status FROM vendor_cases")
    except Exception:
        cases = []
    try:
        jobs = _q("SELECT id, playbook, status FROM ansible_jobs ORDER BY id DESC LIMIT 50")
    except Exception:
        jobs = []

    expired_ent = [e for e in entitlements if str(e.get("expires") or "").strip() and str(e.get("expires"))[:10] < today]
    failed_jobs = [j for j in jobs if str(j.get("status") or "").strip().lower() in ("failed", "error")]
    incomplete_circuits = [
        c for c in circuits
        if not str(c.get("a_site") or "").strip() or not str(c.get("z_site") or "").strip() or not str(c.get("bandwidth") or "").strip()
    ]
    untracked_cases = [
        c for c in cases
        if str(c.get("status") or "open").strip().lower() not in ("closed", "resolved")
        and not str(c.get("case_no") or "").strip()
    ]

    if expired_ent:
        findings.append({
            "id": "CIRC-001", "severity": "high",
            "title": f"{len(expired_ent)} hardware/software vendor support entitlements are expired",
            "detail": f"Serials: {', '.join(str(e.get('serial') or e.get('id')) for e in expired_ent[:5])}",
            "recommendation": "Renew support entitlements or decommission unsupported assets to preserve security patch eligibility.",
        })
    if failed_jobs:
        findings.append({
            "id": "CIRC-002", "severity": "high",
            "title": f"{len(failed_jobs)} recent Ansible automation jobs ended in Failed status",
            "detail": f"Playbooks: {', '.join(str(j.get('playbook') or j.get('id')) for j in failed_jobs[:5])}",
            "recommendation": "Investigate failed automation runs so configuration drift does not accumulate.",
        })
    if incomplete_circuits:
        findings.append({
            "id": "CIRC-003", "severity": "medium",
            "title": f"{len(incomplete_circuits)} WAN/telecom circuits lack A/Z site endpoints or bandwidth metadata",
            "detail": f"Circuits: {', '.join(str(c.get('circuit_id') or c.get('id')) for c in incomplete_circuits[:5])}",
            "recommendation": "Complete A-site, Z-site, and committed bandwidth fields for capacity/DR planning.",
        })
    if untracked_cases:
        findings.append({
            "id": "CIRC-004", "severity": "medium",
            "title": f"{len(untracked_cases)} open vendor support/RMA cases lack a vendor case_no",
            "detail": f"Case IDs: {', '.join(str(c.get('id')) for c in untracked_cases[:5])}",
            "recommendation": "Record vendor TAC/RMA case numbers for SLA escalation tracking.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "circuit_entitlement_vendor_case",
        "title": "Telecom Circuit, Entitlement & Automation Run Hygiene",
        "framework": "NIST SA-22 / ITIL Supplier & Capacity Management",
        "score": score, "grade": grade,
        "summary": {
            "entitlements_total": len(entitlements),
            "expired_entitlements": len(expired_ent),
            "failed_ansible_jobs": len(failed_jobs),
            "incomplete_circuits": len(incomplete_circuits),
            "untracked_vendor_cases": len(untracked_cases),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_circuit_entitlement_vendor_case_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. Support entitlements, telecom circuits, vendor cases, and automation runs are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/circuit-entitlement-vendor-case-audit")
def api_circuit_entitlement_vendor_case_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_circuit_entitlement_vendor_case()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_circuit_entitlement_vendor_case_md(res), media_type="text/markdown")
    return JSONResponse(res)


# ── Pillar 181: Server TLS Certificate Expiration, Key Strength & Sig-Alg ───
def audit_server_tls_cert_inventory() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone, timedelta

    now_dt = datetime.now(timezone.utc)
    today = now_dt.strftime("%Y-%m-%d")
    warn_30d = (now_dt + timedelta(days=30)).strftime("%Y-%m-%d")
    findings = []

    try:
        certs = _q("SELECT id, name, host, key_type, key_size, sig_alg, not_after, auto_renew FROM certs")
    except Exception:
        certs = []

    expired = [c for c in certs if str(c.get("not_after") or "").strip() and str(c.get("not_after"))[:10] < today]
    expiring_soon = [
        c for c in certs
        if str(c.get("not_after") or "").strip()
        and today <= str(c.get("not_after"))[:10] <= warn_30d
        and not int(c.get("auto_renew") or 0)
    ]
    weak_keys = [
        c for c in certs
        if (str(c.get("key_type") or "").strip().upper() == "RSA" and int(c.get("key_size") or 0) < 2048)
        or "sha1" in str(c.get("sig_alg") or "").lower()
        or "md5" in str(c.get("sig_alg") or "").lower()
    ]

    if expired:
        findings.append({
            "id": "CERT-001", "severity": "critical",
            "title": f"{len(expired)} managed TLS certificates are already expired",
            "detail": f"Certs: {', '.join(str(c.get('name') or c.get('host') or c.get('id')) for c in expired[:5])}",
            "recommendation": "Renew and redeploy expired TLS certificates immediately via ACR/ACME.",
        })
    if weak_keys:
        findings.append({
            "id": "CERT-002", "severity": "high",
            "title": f"{len(weak_keys)} TLS certificates use weak RSA (<2048-bit) keys or SHA-1/MD5 signatures",
            "detail": f"Certs: {', '.join(str(c.get('name') or c.get('host') or c.get('id')) for c in weak_keys[:5])}",
            "recommendation": "Re-issue certificates with RSA >=2048 or ECDSA P-256/P-384 and SHA-256+ per NIST SP 800-52r2.",
        })
    if expiring_soon:
        findings.append({
            "id": "CERT-003", "severity": "medium",
            "title": f"{len(expiring_soon)} TLS certificates expire within 30 days without auto_renew enabled",
            "detail": f"Certs: {', '.join(str(c.get('name') or c.get('host') or c.get('id')) for c in expiring_soon[:5])}",
            "recommendation": "Enable automated certificate renewal (auto_renew=1) before expiration causes outages.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "server_tls_cert_inventory",
        "title": "Server TLS Certificate Expiration, Key Strength & Sig-Alg",
        "framework": "NIST SP 800-52r2 / FIPS 140-3 / ACME Lifecycle",
        "score": score, "grade": grade,
        "summary": {
            "certs_total": len(certs),
            "expired_certs": len(expired),
            "weak_crypto_certs": len(weak_keys),
            "expiring_30d_manual": len(expiring_soon),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_server_tls_cert_inventory_md(res: dict) -> str:
    lines = [f"# {res['title']}", f"- **Score:** {res['score']}/100 (Grade {res['grade']})", f"- **Framework:** {res['framework']}", "", "## Summary"]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines += ["", "## Findings"]
    if not res["findings"]:
        lines.append("- None. Managed server TLS certificate inventory is clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/server-tls-cert-inventory-audit")
def api_server_tls_cert_inventory_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_server_tls_cert_inventory()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_server_tls_cert_inventory_md(res), media_type="text/markdown")
    return JSONResponse(res)


# ── Pillar 182: CISA KEV Due-Date & Open Critical CVE Patch SLA ─────────────
def audit_server_cve_kev_sla() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        rows = _q(
            "SELECT ac.asset_id, ac.cve_id, ac.status, c.cvss, c.severity, c.kev, c.kev_due "
            "FROM asset_cves ac LEFT JOIN cves c ON c.cve_id = ac.cve_id"
        )
    except Exception:
        rows = []

    open_rows = [r for r in rows if str(r.get("status") or "Open").strip().lower() not in ("patched", "mitigated", "closed", "resolved")]
    overdue_kev = [
        r for r in open_rows
        if int(r.get("kev") or 0) == 1
        and str(r.get("kev_due") or "").strip() and str(r.get("kev_due"))[:10] < today
    ]
    open_crit = [
        r for r in open_rows
        if float(r.get("cvss") or 0) >= 9.0 or str(r.get("severity") or "").strip().lower() == "critical"
    ]
    open_high = [
        r for r in open_rows
        if 7.0 <= float(r.get("cvss") or 0) < 9.0 or str(r.get("severity") or "").strip().lower() == "high"
    ]

    if overdue_kev:
        findings.append({
            "id": "KEV-001", "severity": "critical",
            "title": f"{len(overdue_kev)} open CISA KEV vulnerabilities are past their BOD 22-01 due date",
            "detail": f"CVEs: {', '.join(sorted({str(r.get('cve_id')) for r in overdue_kev})[:5])}",
            "recommendation": "Remediate overdue CISA KEV findings immediately per CISA BOD 22-01.",
        })
    if open_crit:
        findings.append({
            "id": "KEV-002", "severity": "high",
            "title": f"{len(open_crit)} open Critical (CVSS >= 9.0) asset CVE exposures remain unpatched",
            "detail": f"CVEs: {', '.join(sorted({str(r.get('cve_id')) for r in open_crit})[:5])}",
            "recommendation": "Prioritize emergency patch windows for all Critical CVEs within 15 days.",
        })
    if open_high:
        findings.append({
            "id": "KEV-003", "severity": "medium",
            "title": f"{len(open_high)} open High (CVSS 7.0-8.9) asset CVE exposures require scheduled patching",
            "detail": f"CVEs: {', '.join(sorted({str(r.get('cve_id')) for r in open_high})[:5])}",
            "recommendation": "Track High CVEs to remediation within 30-day FedRAMP/NIST RA-5 SLA.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "server_cve_kev_sla",
        "title": "CISA KEV Due-Date & Open Critical CVE Patch SLA",
        "framework": "CISA BOD 22-01 / FedRAMP RA-5 / NIST SI-2",
        "score": score, "grade": grade,
        "summary": {
            "open_asset_cves": len(open_rows),
            "overdue_kev": len(overdue_kev),
            "open_critical_cves": len(open_crit),
            "open_high_cves": len(open_high),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_server_cve_kev_sla_md(res: dict) -> str:
    lines = [f"# {res['title']}", f"- **Score:** {res['score']}/100 (Grade {res['grade']})", f"- **Framework:** {res['framework']}", "", "## Summary"]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines += ["", "## Findings"]
    if not res["findings"]:
        lines.append("- None. CISA KEV and Critical/High CVE patch SLAs are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/server-cve-kev-sla-audit")
def api_server_cve_kev_sla_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_server_cve_kev_sla()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_server_cve_kev_sla_md(res), media_type="text/markdown")
    return JSONResponse(res)


# ── Pillar 183: CMDB Asset EOL Lifecycle & Server Resource Saturation ───────
def audit_cmdb_eol_resource_saturation() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        assets = _q("SELECT id, name, owner_group, eol_date, snmp_community, cpu, mem, disk FROM assets")
    except Exception:
        assets = []

    eol_assets = [a for a in assets if str(a.get("eol_date") or "").strip() and str(a.get("eol_date"))[:10] < today]
    default_snmp = [
        a for a in assets
        if str(a.get("snmp_community") or "").strip().lower() in ("public", "private")
    ]
    saturated = [
        a for a in assets
        if float(a.get("cpu") or 0) >= 90.0 or float(a.get("mem") or 0) >= 90.0 or float(a.get("disk") or 0) >= 90.0
    ]
    unowned = [a for a in assets if not str(a.get("owner_group") or "").strip()]

    if default_snmp:
        findings.append({
            "id": "CMDB-001", "severity": "critical",
            "title": f"{len(default_snmp)} CMDB assets use default SNMP community strings ('public'/'private')",
            "detail": f"Assets: {', '.join(str(a.get('name') or a.get('id')) for a in default_snmp[:5])}",
            "recommendation": "Migrate to SNMPv3 authPriv with unique per-device credentials immediately.",
        })
    if eol_assets:
        findings.append({
            "id": "CMDB-002", "severity": "high",
            "title": f"{len(eol_assets)} active CMDB assets are past vendor End-of-Life (eol_date)",
            "detail": f"Assets: {', '.join(str(a.get('name') or a.get('id')) for a in eol_assets[:5])}",
            "recommendation": "Replace or isolate EOL systems under compensating controls per NIST SA-22.",
        })
    if saturated:
        findings.append({
            "id": "CMDB-003", "severity": "high",
            "title": f"{len(saturated)} servers report >=90% CPU, memory, or disk saturation",
            "detail": f"Assets: {', '.join(str(a.get('name') or a.get('id')) for a in saturated[:5])}",
            "recommendation": "Expand capacity or rebalance workloads to prevent availability outages.",
        })
    if unowned:
        findings.append({
            "id": "CMDB-004", "severity": "medium",
            "title": f"{len(unowned)} CMDB assets lack an assigned owner_group",
            "detail": f"Assets: {', '.join(str(a.get('name') or a.get('id')) for a in unowned[:5])}",
            "recommendation": "Assign an accountable owner_group to every asset per CIS Control 1 / NIST CM-8.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "cmdb_eol_resource_saturation",
        "title": "CMDB Asset EOL Lifecycle & Server Resource Saturation",
        "framework": "NIST CM-8 / SA-22 / CIS Control 1",
        "score": score, "grade": grade,
        "summary": {
            "assets_total": len(assets),
            "default_snmp_assets": len(default_snmp),
            "eol_assets": len(eol_assets),
            "saturated_assets": len(saturated),
            "unowned_assets": len(unowned),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_cmdb_eol_resource_saturation_md(res: dict) -> str:
    lines = [f"# {res['title']}", f"- **Score:** {res['score']}/100 (Grade {res['grade']})", f"- **Framework:** {res['framework']}", "", "## Summary"]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines += ["", "## Findings"]
    if not res["findings"]:
        lines.append("- None. CMDB asset lifecycle, SNMP posture, and server capacity are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/cmdb-eol-resource-saturation-audit")
def api_cmdb_eol_resource_saturation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_cmdb_eol_resource_saturation()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_cmdb_eol_resource_saturation_md(res), media_type="text/markdown")
    return JSONResponse(res)


# ── Pillar 184: Multi-Cloud Account Sync, Orphan Resource & FinOps Hygiene ──
def audit_multicloud_account_finops() -> dict:
    from ..db import q as _q

    findings = []
    try:
        accts = _q("SELECT id, provider, name, owner_group, status FROM cloud_accounts")
    except Exception:
        accts = []
    try:
        resources = _q("SELECT id, rid, name, owner, project, attached, est_monthly FROM cloud_resources")
    except Exception:
        resources = []

    failed_accts = [a for a in accts if str(a.get("status") or "").strip().lower() in ("error", "failed", "disconnected")]
    unowned_accts = [a for a in accts if not str(a.get("owner_group") or "").strip()]
    unattached_res = [r for r in resources if int(r.get("attached") if r.get("attached") is not None else 1) == 0]
    untagged_res = [r for r in resources if not str(r.get("owner") or "").strip() or not str(r.get("project") or "").strip()]

    if failed_accts:
        findings.append({
            "id": "CLDF-001", "severity": "high",
            "title": f"{len(failed_accts)} cloud accounts are in Failed/Error/Disconnected sync status",
            "detail": f"Accounts: {', '.join(str(a.get('name') or a.get('id')) for a in failed_accts[:5])}",
            "recommendation": "Restore read-only IAM/SPN sync credentials so cloud inventory & posture stay current.",
        })
    if unattached_res:
        findings.append({
            "id": "CLDF-002", "severity": "medium",
            "title": f"{len(unattached_res)} unattached/orphan cloud resources (volumes/EIPs) are accruing waste",
            "detail": f"Resources: {', '.join(str(r.get('name') or r.get('rid')) for r in unattached_res[:5])}",
            "recommendation": "Snapshot and reclaim unattached disks/EIPs per FinOps waste-reduction policy.",
        })
    if untagged_res:
        findings.append({
            "id": "CLDF-003", "severity": "medium",
            "title": f"{len(untagged_res)} cloud resources lack owner or project cost-allocation tags",
            "detail": f"Resources: {', '.join(str(r.get('name') or r.get('rid')) for r in untagged_res[:5])}",
            "recommendation": "Enforce mandatory owner and project tags via SCP/Azure Policy for FinOps chargeback.",
        })
    if unowned_accts:
        findings.append({
            "id": "CLDF-004", "severity": "low",
            "title": f"{len(unowned_accts)} cloud accounts lack an owner_group assignment",
            "detail": f"Accounts: {', '.join(str(a.get('name') or a.get('id')) for a in unowned_accts[:5])}",
            "recommendation": "Assign an accountable owner_group to every cloud subscription/account.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "multicloud_account_finops",
        "title": "Multi-Cloud Account Sync, Orphan Resource & FinOps Hygiene",
        "framework": "FinOps FOCUS / CIS Cloud Foundations / NIST CM-8",
        "score": score, "grade": grade,
        "summary": {
            "cloud_accounts": len(accts),
            "failed_sync_accounts": len(failed_accts),
            "unattached_resources": len(unattached_res),
            "untagged_resources": len(untagged_res),
            "unowned_accounts": len(unowned_accts),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_multicloud_account_finops_md(res: dict) -> str:
    lines = [f"# {res['title']}", f"- **Score:** {res['score']}/100 (Grade {res['grade']})", f"- **Framework:** {res['framework']}", "", "## Summary"]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines += ["", "## Findings"]
    if not res["findings"]:
        lines.append("- None. Multi-cloud account sync and FinOps tagging hygiene are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/multicloud-account-finops-audit")
def api_multicloud_account_finops_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_multicloud_account_finops()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_multicloud_account_finops_md(res), media_type="text/markdown")
    return JSONResponse(res)


# ── Pillar 185: Core Platform User Auth, Ticket SLA & Audit Trail Hygiene ───
def audit_core_platform_auth_ticket() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    findings = []

    try:
        users = _q("SELECT id, username, pw_hash, email, source FROM users")
    except Exception:
        users = []
    try:
        tickets = _q("SELECT id, title, assignee, priority, status, due FROM tickets")
    except Exception:
        tickets = []
    try:
        audit_rows = _q("SELECT id, who, action FROM audit ORDER BY id DESC LIMIT 50")
    except Exception:
        audit_rows = []

    local_no_pw = [
        u for u in users
        if str(u.get("source") or "local").strip().lower() == "local"
        and not str(u.get("pw_hash") or "").strip()
    ]
    open_tickets = [t for t in tickets if str(t.get("status") or "Open").strip().lower() not in ("closed", "resolved", "done")]
    overdue_p1 = [
        t for t in open_tickets
        if str(t.get("priority") or "").strip().lower() in ("p1", "critical", "urgent", "high")
        and str(t.get("due") or "").strip() and str(t.get("due"))[:10] < today
    ]
    unassigned_tickets = [t for t in open_tickets if not str(t.get("assignee") or "").strip()]
    unattributed_audit = [a for a in audit_rows if not str(a.get("who") or "").strip()]

    if local_no_pw:
        findings.append({
            "id": "PLAT-001", "severity": "critical",
            "title": f"{len(local_no_pw)} local user accounts have an empty password hash",
            "detail": f"Users: {', '.join(str(u.get('username')) for u in local_no_pw[:5])}",
            "recommendation": "Set strong password hashes or disable/migrate accounts to SSO/OIDC.",
        })
    if overdue_p1:
        findings.append({
            "id": "PLAT-002", "severity": "high",
            "title": f"{len(overdue_p1)} open High/Critical IT service tickets are past SLA due date",
            "detail": f"Ticket IDs: {', '.join(str(t.get('id')) for t in overdue_p1[:5])}",
            "recommendation": "Escalate breached P1/High tickets to on-call engineering immediately.",
        })
    if unassigned_tickets:
        findings.append({
            "id": "PLAT-003", "severity": "medium",
            "title": f"{len(unassigned_tickets)} open service desk tickets have no assignee",
            "detail": f"Ticket IDs: {', '.join(str(t.get('id')) for t in unassigned_tickets[:5])}",
            "recommendation": "Triage and assign all open tickets to prevent silent queue aging.",
        })
    if unattributed_audit:
        findings.append({
            "id": "PLAT-004", "severity": "medium",
            "title": f"{len(unattributed_audit)} recent core platform audit log rows lack actor (who) attribution",
            "detail": f"Audit IDs: {', '.join(str(a.get('id')) for a in unattributed_audit[:5])}",
            "recommendation": "Ensure every privileged action logs authenticated actor identity per NIST AU-3.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "core_platform_auth_ticket",
        "title": "Core Platform User Auth, Ticket SLA & Audit Trail Hygiene",
        "framework": "NIST IA-5 / AU-3 / ITIL Incident SLA",
        "score": score, "grade": grade,
        "summary": {
            "users_total": len(users),
            "local_users_without_pw": len(local_no_pw),
            "overdue_high_tickets": len(overdue_p1),
            "unassigned_open_tickets": len(unassigned_tickets),
            "unattributed_audit_rows": len(unattributed_audit),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_core_platform_auth_ticket_md(res: dict) -> str:
    lines = [f"# {res['title']}", f"- **Score:** {res['score']}/100 (Grade {res['grade']})", f"- **Framework:** {res['framework']}", "", "## Summary"]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines += ["", "## Findings"]
    if not res["findings"]:
        lines.append("- None. Core platform auth, ticket SLAs, and audit trail are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/core-platform-auth-ticket-audit")
def api_core_platform_auth_ticket_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_core_platform_auth_ticket()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_platform_auth_ticket_md(res), media_type="text/markdown")
    return JSONResponse(res)


def audit_cab_change_approval_playbook() -> dict:
    """Audit core changes, CAB approvals, backout plans, and Ansible playbook jobs."""
    from ..db import q as _q
    findings = []
    changes = _q("SELECT id, title, change_type, risk, status, backout, ticket_id FROM changes")
    approvals = _q("SELECT id, change_id, decision FROM change_approvals")
    jobs = _q("SELECT id, change_id, playbook, status, finished FROM ansible_jobs")

    pending_by_chg = {}
    for a in approvals:
        if (a["decision"] or "").strip().lower() in ("pending", "rejected", ""):
            pending_by_chg[a["change_id"]] = pending_by_chg.get(a["change_id"], 0) + 1

    missing_backout = 0
    unapproved_active = 0
    for c in changes:
        risk = (c["risk"] or "").strip().lower()
        ctype = (c["change_type"] or "").strip().lower()
        status = (c["status"] or "").strip().lower()
        if risk in ("high", "critical") or ctype == "emergency":
            if not (c["backout"] or "").strip():
                missing_backout += 1
                findings.append({
                    "severity": "high",
                    "code": "CHANGE_MISSING_BACKOUT_PLAN",
                    "resource": f"change:{c['id']}",
                    "detail": f"High-risk/emergency change '{c['title']}' has no documented backout plan.",
                })
        if status in ("approved", "implemented", "completed", "in progress") and pending_by_chg.get(c["id"], 0) > 0:
            unapproved_active += 1
            findings.append({
                "severity": "high",
                "code": "CHANGE_PENDING_CAB_APPROVAL",
                "resource": f"change:{c['id']}",
                "detail": f"Change '{c['title']}' is '{c['status']}' with {pending_by_chg[c['id']]} pending/rejected CAB step(s).",
            })

    failed_jobs = 0
    for j in jobs:
        st = (j["status"] or "").strip().lower()
        if st in ("failed", "error", "aborted"):
            failed_jobs += 1
            findings.append({
                "severity": "medium",
                "code": "ANSIBLE_PLAYBOOK_JOB_FAILED",
                "resource": f"ansible_job:{j['id']}",
                "detail": f"Ansible playbook '{j['playbook']}' finished in status '{j['status']}'.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "cab_change_approval_playbook",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "changes_total": len(changes),
            "approvals_total": len(approvals),
            "ansible_jobs_total": len(jobs),
            "missing_backout": missing_backout,
            "unapproved_active": unapproved_active,
            "failed_jobs": failed_jobs,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_core_compliance_findings_remediation() -> dict:
    """Audit core compliance pass rates, scanner findings remediation, and control automation hooks."""
    from ..db import q as _q
    findings = []
    controls = _q("SELECT id, framework, control_id, title, severity, ansible_hook FROM controls")
    comp = _q("SELECT asset_id, control_pk, status FROM compliance")
    vuln_findings = _q("SELECT id, asset_id, title, severity, status, solution FROM findings")

    ctrl_map = {c["id"]: c for c in controls}
    failed_high_ctrl = 0
    for row in comp:
        if (row["status"] or "").strip().lower() in ("fail", "failed", "non-compliant"):
            ctrl = ctrl_map.get(row["control_pk"])
            sev = ((ctrl["severity"] if ctrl else "") or "").strip().lower()
            if sev in ("critical", "high"):
                failed_high_ctrl += 1
                findings.append({
                    "severity": "high",
                    "code": "COMPLIANCE_CRITICAL_CONTROL_FAIL",
                    "resource": f"asset:{row['asset_id']}:ctrl:{row['control_pk']}",
                    "detail": f"Asset {row['asset_id']} failed {sev} control '{ctrl['control_id'] if ctrl else row['control_pk']}'.",
                })

    open_no_solution = 0
    for vf in vuln_findings:
        st = (vf["status"] or "").strip().lower()
        sev = (vf["severity"] or "").strip().lower()
        if st in ("open", "active", "new", "") and sev in ("critical", "high"):
            if not (vf["solution"] or "").strip():
                open_no_solution += 1
                findings.append({
                    "severity": "high",
                    "code": "FINDING_MISSING_REMEDIATION_SOLUTION",
                    "resource": f"finding:{vf['id']}",
                    "detail": f"Open {sev} finding '{vf['title']}' has no documented remediation solution.",
                })

    controls_without_hook = sum(1 for c in controls if not (c["ansible_hook"] or "").strip())
    if controls and controls_without_hook == len(controls):
        findings.append({
            "severity": "low",
            "code": "CONTROLS_NO_AUTOMATION_HOOKS",
            "resource": "controls:catalog",
            "detail": f"All {len(controls)} compliance control(s) lack automated Ansible check hooks.",
        })

    ded = sum(18 if f["severity"] == "high" else (10 if f["severity"] == "medium" else 5) for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "core_compliance_findings_remediation",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "controls_total": len(controls),
            "assessments_total": len(comp),
            "scanner_findings_total": len(vuln_findings),
            "failed_high_ctrl": failed_high_ctrl,
            "open_no_solution": open_no_solution,
            "controls_without_hook": controls_without_hook,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_it_contract_vendor_budget_renewal() -> dict:
    """Audit core IT contracts renewal dates/owners, vendor contacts, and FY budget coverage."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    contracts = _q("SELECT id, name, vendor, category, cost, renewal_date, owner FROM contracts")
    vendors = _q("SELECT id, name, portal_url, phone, email FROM vendors")
    budgets = _q("SELECT fy, category, amount FROM budgets")

    today = date.today()
    horizon = today + timedelta(days=60)
    expiring_or_expired = 0
    unowned_contracts = 0
    spend_by_cat = {}
    for c in contracts:
        cat = (c["category"] or "").strip().lower()
        if cat:
            spend_by_cat[cat] = spend_by_cat.get(cat, 0.0) + float(c["cost"] or 0.0)
        if not (c["owner"] or "").strip():
            unowned_contracts += 1
            findings.append({
                "severity": "medium",
                "code": "IT_CONTRACT_MISSING_OWNER",
                "resource": f"contract:{c['id']}",
                "detail": f"IT contract '{c['name']}' has no assigned owner.",
            })
        rd = (c["renewal_date"] or "").strip()[:10]
        if rd:
            try:
                d = date.fromisoformat(rd)
                if d <= horizon:
                    expiring_or_expired += 1
                    findings.append({
                        "severity": "high" if d < today else "medium",
                        "code": "IT_CONTRACT_RENEWAL_DUE",
                        "resource": f"contract:{c['id']}",
                        "detail": f"IT contract '{c['name']}' renewal date is {rd}.",
                    })
            except ValueError:
                pass

    incomplete_vendors = 0
    for v in vendors:
        if not ((v["email"] or "").strip() or (v["phone"] or "").strip() or (v["portal_url"] or "").strip()):
            incomplete_vendors += 1
            findings.append({
                "severity": "low",
                "code": "VENDOR_MISSING_CONTACT_CHANNEL",
                "resource": f"vendor:{v['id']}",
                "detail": f"Vendor '{v['name']}' has no email, phone, or support portal URL.",
            })

    over_budget = 0
    for b in budgets:
        amt = float(b["amount"] or 0.0)
        cat = (b["category"] or "").strip().lower()
        if amt <= 0:
            over_budget += 1
            findings.append({
                "severity": "medium",
                "code": "BUDGET_NON_POSITIVE_ALLOCATION",
                "resource": f"budget:{b['fy']}:{b['category']}",
                "detail": f"FY{b['fy']} budget category '{b['category']}' has non-positive allocation ({amt}).",
            })
        elif cat in spend_by_cat and spend_by_cat[cat] > amt:
            over_budget += 1
            findings.append({
                "severity": "high",
                "code": "BUDGET_CATEGORY_EXCEEDED",
                "resource": f"budget:{b['fy']}:{b['category']}",
                "detail": f"Contract spend ({spend_by_cat[cat]:.2f}) exceeds FY{b['fy']} '{b['category']}' budget ({amt:.2f}).",
            })

    ded = sum(18 if f["severity"] == "high" else (10 if f["severity"] == "medium" else 5) for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "it_contract_vendor_budget_renewal",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "contracts_total": len(contracts),
            "vendors_total": len(vendors),
            "budgets_total": len(budgets),
            "expiring_or_expired": expiring_or_expired,
            "unowned_contracts": unowned_contracts,
            "incomplete_vendors": incomplete_vendors,
            "over_budget": over_budget,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_it_project_task_raci_delivery() -> dict:
    """Audit core IT projects, overdue WBS tasks, and RACI Accountable coverage."""
    from ..db import q as _q
    from datetime import date
    findings = []
    projects = _q("SELECT id, name, owner, finish, status FROM projects")
    tasks = _q("SELECT id, project_id, name, owner, finish, pct FROM tasks")
    raci = _q("SELECT project_id, task_id, grp, val FROM raci")

    today = date.today()
    accountable_projects = {r["project_id"] for r in raci if "a" in (r["val"] or "").lower()}

    overdue_projects = 0
    missing_raci_a = 0
    for pr in projects:
        st = (pr["status"] or "").strip().lower()
        if st in ("closed", "completed", "done", "cancelled", "canceled"):
            continue
        if not (pr["owner"] or "").strip():
            findings.append({
                "severity": "medium",
                "code": "PROJECT_MISSING_OWNER",
                "resource": f"project:{pr['id']}",
                "detail": f"Active IT project '{pr['name']}' has no assigned owner.",
            })
        fin = (pr["finish"] or "").strip()[:10]
        if fin:
            try:
                if date.fromisoformat(fin) < today:
                    overdue_projects += 1
                    findings.append({
                        "severity": "high",
                        "code": "PROJECT_PAST_FINISH_DATE",
                        "resource": f"project:{pr['id']}",
                        "detail": f"Active IT project '{pr['name']}' passed target finish date {fin}.",
                    })
            except ValueError:
                pass
        if pr["id"] not in accountable_projects:
            missing_raci_a += 1
            findings.append({
                "severity": "medium",
                "code": "PROJECT_MISSING_RACI_ACCOUNTABLE",
                "resource": f"project:{pr['id']}",
                "detail": f"Active IT project '{pr['name']}' has no Accountable (A) RACI assignment.",
            })

    overdue_tasks = 0
    for tk in tasks:
        pct = int(tk["pct"] or 0)
        fin = (tk["finish"] or "").strip()[:10]
        if pct < 100 and fin:
            try:
                if date.fromisoformat(fin) < today:
                    overdue_tasks += 1
                    findings.append({
                        "severity": "medium",
                        "code": "TASK_OVERDUE_INCOMPLETE",
                        "resource": f"task:{tk['id']}",
                        "detail": f"Task '{tk['name']}' is {pct}% complete past finish date {fin}.",
                    })
            except ValueError:
                pass

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "it_project_task_raci_delivery",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "projects_total": len(projects),
            "tasks_total": len(tasks),
            "raci_rows_total": len(raci),
            "overdue_projects": overdue_projects,
            "missing_raci_a": missing_raci_a,
            "overdue_tasks": overdue_tasks,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_alert_delivery_service_catalog_config() -> dict:
    """Audit operational alert delivery, service catalog governance, and core platform settings."""
    from ..db import q as _q
    findings = []
    alerts = _q("SELECT id, kind, severity, message, delivered FROM alerts")
    catalog = _q("SELECT id, name, group_name, priority, needs_change FROM catalog")
    settings = _q("SELECT k, v FROM settings")

    undelivered_alerts = 0
    for al in alerts:
        sev = (al["severity"] or "").strip().lower()
        deliv = (al["delivered"] or "").strip().lower()
        if sev in ("critical", "high", "error") and deliv in ("", "0", "false", "no", "failed", "pending"):
            undelivered_alerts += 1
            findings.append({
                "severity": "high",
                "code": "ALERT_UNDELIVERED_CRITICAL",
                "resource": f"alert:{al['id']}",
                "detail": f"{sev.title()} alert ({al['kind']}) has delivery state '{al['delivered'] or 'none'}'.",
            })

    catalog_gaps = 0
    for item in catalog:
        if not (item["group_name"] or "").strip():
            catalog_gaps += 1
            findings.append({
                "severity": "medium",
                "code": "CATALOG_ITEM_MISSING_ROUTING_GROUP",
                "resource": f"catalog:{item['id']}",
                "detail": f"Service catalog item '{item['name']}' has no fulfillment routing group.",
            })
        prio = (item["priority"] or "").strip().lower()
        if prio in ("critical", "high", "p1") and not int(item["needs_change"] or 0):
            catalog_gaps += 1
            findings.append({
                "severity": "medium",
                "code": "CATALOG_HIGH_PRIO_NO_CHANGE_GATE",
                "resource": f"catalog:{item['id']}",
                "detail": f"High-priority catalog item '{item['name']}' does not require change control.",
            })

    empty_settings = sum(1 for st in settings if not (st["v"] or "").strip())
    if empty_settings:
        findings.append({
            "severity": "low",
            "code": "PLATFORM_EMPTY_SETTINGS_KEYS",
            "resource": "settings:core",
            "detail": f"{empty_settings} core platform setting key(s) have blank values.",
        })

    ded = sum(18 if f["severity"] == "high" else (10 if f["severity"] == "medium" else 5) for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "alert_delivery_service_catalog_config",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "alerts_total": len(alerts),
            "catalog_total": len(catalog),
            "settings_total": len(settings),
            "undelivered_alerts": undelivered_alerts,
            "catalog_gaps": catalog_gaps,
            "empty_settings": empty_settings,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def _render_core_ops_md(title: str, data: dict) -> str:
    lines = [
        f"# {title}",
        "",
        f"- **Score:** {data['score']}/100 ({data['status'].upper()})",
        f"- **Findings:** {data['summary']['findings_count']}",
        "",
        "## Findings",
    ]
    if not data["findings"]:
        lines.append("- None (all checks passed).")
    else:
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}` ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/cab-change-approval-playbook-audit")
def api_cab_change_approval_playbook_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_cab_change_approval_playbook()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CAB Change Approval & Playbook Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/core-compliance-findings-remediation-audit")
def api_core_compliance_findings_remediation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_core_compliance_findings_remediation()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Core Compliance & Findings Remediation Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/it-contract-vendor-budget-renewal-audit")
def api_it_contract_vendor_budget_renewal_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_it_contract_vendor_budget_renewal()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("IT Contract, Vendor & Budget Renewal Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/it-project-task-raci-delivery-audit")
def api_it_project_task_raci_delivery_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_it_project_task_raci_delivery()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("IT Project, WBS Task & RACI Delivery Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/alert-delivery-service-catalog-config-audit")
def api_alert_delivery_service_catalog_config_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_alert_delivery_service_catalog_config()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Alert Delivery, Service Catalog & Settings Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_blast_radius_unpatched_kev() -> dict:
    """Correlate open CISA KEV assets against open remediation tickets and expired server TLS certs."""
    from ..db import q as _q
    from datetime import date
    findings = []
    kev_rows = _q(
        "SELECT ac.asset_id, ac.cve_id, c.kev_due, a.name AS asset_name "
        "FROM asset_cves ac JOIN cves c ON ac.cve_id = c.cve_id "
        "LEFT JOIN assets a ON a.id = ac.asset_id "
        "WHERE COALESCE(c.kev, 0) = 1 AND LOWER(COALESCE(ac.status, 'open')) IN ('open', 'active', 'new', '')"
    )
    open_tickets = _q("SELECT id, title, status FROM tickets WHERE LOWER(COALESCE(status, 'open')) NOT IN ('closed', 'resolved', 'done')")
    certs = _q("SELECT id, name, host, not_after FROM certs")

    today = date.today()
    expired_hosts = set()
    for cert in certs:
        na = (cert["not_after"] or "").strip()[:10]
        if na:
            try:
                if date.fromisoformat(na) < today:
                    expired_hosts.add((cert["host"] or "").strip().lower())
            except ValueError:
                pass

    unticketed_kev = 0
    compound_kev_cert = 0
    for row in kev_rows:
        cve_id = row["cve_id"]
        aname = (row["asset_name"] or f"asset-{row['asset_id']}").strip()
        has_ticket = any(cve_id.lower() in (t["title"] or "").lower() or aname.lower() in (t["title"] or "").lower() for t in open_tickets)
        if not has_ticket:
            unticketed_kev += 1
            findings.append({
                "severity": "high",
                "code": "KEV_ASSET_WITHOUT_REMEDIATION_TICKET",
                "resource": f"asset:{row['asset_id']}:{cve_id}",
                "detail": f"Asset '{aname}' has open CISA KEV {cve_id} with no matching open remediation ticket.",
            })
        if aname.lower() in expired_hosts:
            compound_kev_cert += 1
            findings.append({
                "severity": "high",
                "code": "KEV_AND_EXPIRED_TLS_COMPOUND_RISK",
                "resource": f"asset:{row['asset_id']}",
                "detail": f"Asset '{aname}' carries both open CISA KEV {cve_id} and an expired TLS certificate.",
            })

    ded = sum(20 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_blast_radius_unpatched_kev",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "open_kev_exposures": len(kev_rows),
            "unticketed_kev": unticketed_kev,
            "compound_kev_cert": compound_kev_cert,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_eol_compliance_exposure() -> dict:
    """Correlate EOL assets with failing compliance controls and unowned high/critical findings."""
    from ..db import q as _q
    from datetime import date
    findings = []
    assets = _q("SELECT id, name, owner_group, eol_date FROM assets")
    comp_fails = _q("SELECT asset_id, COUNT(*) AS cnt FROM compliance WHERE LOWER(COALESCE(status, '')) IN ('fail', 'failed', 'non-compliant') GROUP BY asset_id")
    open_crit = _q("SELECT asset_id, COUNT(*) AS cnt FROM findings WHERE LOWER(COALESCE(status, 'open')) IN ('open', 'active', 'new', '') AND LOWER(COALESCE(severity, '')) IN ('critical', 'high') GROUP BY asset_id")

    fail_map = {r["asset_id"]: r["cnt"] for r in comp_fails}
    crit_map = {r["asset_id"]: r["cnt"] for r in open_crit}
    today = date.today()

    eol_with_fails = 0
    unowned_high_risk = 0
    for a in assets:
        aid = a["id"]
        is_eol = False
        eol = (a["eol_date"] or "").strip()[:10]
        if eol:
            try:
                if date.fromisoformat(eol) < today:
                    is_eol = True
            except ValueError:
                pass
        fcnt = fail_map.get(aid, 0)
        ccnt = crit_map.get(aid, 0)
        if is_eol and (fcnt > 0 or ccnt > 0):
            eol_with_fails += 1
            findings.append({
                "severity": "high",
                "code": "EOL_ASSET_ACTIVE_COMPLIANCE_EXPOSURE",
                "resource": f"asset:{aid}",
                "detail": f"EOL asset '{a['name']}' ({eol}) has {fcnt} failing control(s) and {ccnt} open critical/high finding(s).",
            })
        if not (a["owner_group"] or "").strip() and ccnt > 0:
            unowned_high_risk += 1
            findings.append({
                "severity": "medium",
                "code": "UNOWNED_ASSET_OPEN_CRITICAL_FINDINGS",
                "resource": f"asset:{aid}",
                "detail": f"Asset '{a['name']}' has {ccnt} open critical/high finding(s) with no assigned owner group.",
            })

    ded = sum(20 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_eol_compliance_exposure",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "assets_total": len(assets),
            "eol_with_fails": eol_with_fails,
            "unowned_high_risk": unowned_high_risk,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_change_incident_correlation_stability() -> dict:
    """Correlate high-risk/emergency changes against linked tickets, failed Ansible jobs, and undelivered alerts."""
    from ..db import q as _q
    findings = []
    changes = _q("SELECT id, title, change_type, risk, status, ticket_id FROM changes")
    jobs = _q("SELECT id, change_id, playbook, status FROM ansible_jobs")
    undeliv = _q("SELECT COUNT(*) AS cnt FROM alerts WHERE LOWER(COALESCE(severity, '')) IN ('critical', 'high') AND LOWER(COALESCE(delivered, '')) IN ('', '0', 'false', 'no', 'failed', 'pending')")

    failed_by_chg = {}
    for j in jobs:
        if (j["status"] or "").strip().lower() in ("failed", "error", "aborted"):
            failed_by_chg[j["change_id"]] = failed_by_chg.get(j["change_id"], 0) + 1

    unticketed_emerg = 0
    failed_high_risk = 0
    for c in changes:
        ctype = (c["change_type"] or "").strip().lower()
        risk = (c["risk"] or "").strip().lower()
        if ctype == "emergency" and not c["ticket_id"]:
            unticketed_emerg += 1
            findings.append({
                "severity": "high",
                "code": "EMERGENCY_CHANGE_NO_INCIDENT_TICKET",
                "resource": f"change:{c['id']}",
                "detail": f"Emergency change '{c['title']}' has no linked incident/ticket_id.",
            })
        if risk in ("high", "critical") and failed_by_chg.get(c["id"], 0) > 0:
            failed_high_risk += 1
            findings.append({
                "severity": "high",
                "code": "HIGH_RISK_CHANGE_ANSIBLE_FAILURE",
                "resource": f"change:{c['id']}",
                "detail": f"High-risk change '{c['title']}' suffered {failed_by_chg[c['id']]} failed Ansible playbook run(s).",
            })

    undeliv_cnt = undeliv[0]["cnt"] if undeliv else 0
    if changes and undeliv_cnt > 0:
        findings.append({
            "severity": "medium",
            "code": "CHANGES_ACTIVE_WITH_UNDELIVERED_ALERTS",
            "resource": "alerts:pipeline",
            "detail": f"{undeliv_cnt} critical/high alert(s) failed delivery while {len(changes)} change(s) are tracked.",
        })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "change_incident_correlation_stability",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "changes_total": len(changes),
            "unticketed_emerg": unticketed_emerg,
            "failed_high_risk": failed_high_risk,
            "undelivered_alerts": undeliv_cnt,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_cloud_cost_orphan_contract_governance() -> dict:
    """Correlate orphan cloud spend, errored cloud accounts with active resources, and FY Cloud budget run-rate."""
    from ..db import q as _q
    findings = []
    accts = _q("SELECT id, provider, name, status FROM cloud_accounts")
    resources = _q("SELECT id, account_id, rid, name, attached, est_monthly FROM cloud_resources")
    budgets = _q("SELECT fy, category, amount FROM budgets WHERE LOWER(COALESCE(category, '')) LIKE '%cloud%'")

    acct_map = {a["id"]: a for a in accts}
    orphan_monthly = 0.0
    errored_acct_resources = 0
    total_monthly = 0.0
    for r in resources:
        cost = float(r["est_monthly"] or 0.0)
        total_monthly += cost
        if not int(r["attached"] or 0) and cost > 0:
            orphan_monthly += cost
            findings.append({
                "severity": "medium",
                "code": "ORPHAN_CLOUD_RESOURCE_BILLING",
                "resource": f"cloud_resource:{r['rid'] or r['id']}",
                "detail": f"Unattached cloud resource '{r['name']}' is incurring ${cost:.2f}/mo.",
            })
        acct = acct_map.get(r["account_id"])
        if acct and (acct["status"] or "").strip().lower() in ("error", "failed", "disconnected"):
            errored_acct_resources += 1
            findings.append({
                "severity": "high",
                "code": "ERRORED_CLOUD_ACCOUNT_ACTIVE_SPEND",
                "resource": f"cloud_account:{acct['id']}",
                "detail": f"Cloud account '{acct['name']}' is in status '{acct['status']}' with billed resource '{r['name']}'.",
            })

    annual_run_rate = total_monthly * 12.0
    for b in budgets:
        amt = float(b["amount"] or 0.0)
        if amt > 0 and annual_run_rate > amt:
            findings.append({
                "severity": "high",
                "code": "CLOUD_RUN_RATE_EXCEEDS_FY_BUDGET",
                "resource": f"budget:{b['fy']}:{b['category']}",
                "detail": f"Annualized cloud run-rate (${annual_run_rate:.2f}) exceeds FY{b['fy']} '{b['category']}' budget (${amt:.2f}).",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "cloud_cost_orphan_contract_governance",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "cloud_accounts_total": len(accts),
            "cloud_resources_total": len(resources),
            "orphan_monthly_usd": round(orphan_monthly, 2),
            "annual_run_rate_usd": round(annual_run_rate, 2),
            "errored_acct_resources": errored_acct_resources,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_privileged_access_audit_trail_integrity() -> dict:
    """Correlate local privileged accounts, unattributed audit events, and non-auto-renewing expiring TLS certs."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    users = _q("SELECT id, username, pw_hash, source FROM users")
    audit_rows = _q("SELECT id, who, action FROM audit")
    certs = _q("SELECT id, name, host, not_after, auto_renew FROM certs")

    weak_local_admins = 0
    for u in users:
        src = (u["source"] or "local").strip().lower()
        if src == "local" and not (u["pw_hash"] or "").strip():
            weak_local_admins += 1
            findings.append({
                "severity": "high",
                "code": "LOCAL_ADMIN_EMPTY_PASSWORD_HASH",
                "resource": f"user:{u['username'] or u['id']}",
                "detail": f"Local account '{u['username']}' has an empty password hash.",
            })

    unattributed_audit = sum(1 for a in audit_rows if not (a["who"] or "").strip())
    if unattributed_audit:
        findings.append({
            "severity": "high",
            "code": "AUDIT_LOG_UNATTRIBUTED_EVENTS",
            "resource": "audit:trail",
            "detail": f"{unattributed_audit} audit log event(s) have no recorded actor ('who').",
        })

    horizon = date.today() + timedelta(days=30)
    manual_expiring_certs = 0
    for c in certs:
        na = (c["not_after"] or "").strip()[:10]
        if na and not int(c["auto_renew"] or 0):
            try:
                if date.fromisoformat(na) <= horizon:
                    manual_expiring_certs += 1
                    findings.append({
                        "severity": "medium",
                        "code": "EXPIRING_CERT_WITHOUT_AUTO_RENEW",
                        "resource": f"cert:{c['id']}",
                        "detail": f"TLS certificate '{c['name']}' expires {na} with auto_renew disabled.",
                    })
            except ValueError:
                pass

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "privileged_access_audit_trail_integrity",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "users_total": len(users),
            "weak_local_admins": weak_local_admins,
            "unattributed_audit": unattributed_audit,
            "manual_expiring_certs": manual_expiring_certs,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-blast-radius-unpatched-kev-audit")
def api_server_blast_radius_unpatched_kev_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_blast_radius_unpatched_kev()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server CISA KEV Blast-Radius Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-eol-compliance-exposure-audit")
def api_server_eol_compliance_exposure_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_eol_compliance_exposure()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server EOL Compliance Exposure Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/change-incident-correlation-stability-audit")
def api_change_incident_correlation_stability_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_change_incident_correlation_stability()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Change-Incident Correlation & Stability Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/cloud-cost-orphan-contract-governance-audit")
def api_cloud_cost_orphan_contract_governance_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_cloud_cost_orphan_contract_governance()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Cloud Orphan Spend & Budget Run-Rate Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/privileged-access-audit-trail-integrity-audit")
def api_privileged_access_audit_trail_integrity_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_privileged_access_audit_trail_integrity()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Privileged Access & Audit Trail Integrity Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_subnet_ipam_asset_reconciliation() -> dict:
    """Correlate IPAM subnets, allocated IPs without CMDB asset linkage, and undocumented active switch ports."""
    from ..db import q as _q
    findings = []
    subnets = _q("SELECT id, site, vlan_id, cidr, gateway FROM subnets")
    ips = _q("SELECT id, subnet_id, ip, hostname, asset_id, status FROM ip_addrs")
    ports = _q("SELECT id, asset_id, ifname, status, vlan, description FROM switch_ports")

    incomplete_subnets = 0
    for sn in subnets:
        if not (sn["cidr"] or "").strip() or not (sn["gateway"] or "").strip():
            incomplete_subnets += 1
            findings.append({
                "severity": "medium",
                "code": "IPAM_SUBNET_MISSING_CIDR_OR_GATEWAY",
                "resource": f"subnet:{sn['id']}",
                "detail": f"Subnet {sn['id']} (site '{sn['site'] or 'unset'}') is missing CIDR or gateway metadata.",
            })

    unlinked_ips = 0
    for ip in ips:
        st = (ip["status"] or "allocated").strip().lower()
        if st in ("allocated", "active", "in-use") and not ip["asset_id"]:
            unlinked_ips += 1
            findings.append({
                "severity": "high",
                "code": "IPAM_ALLOCATED_IP_NO_CMDB_ASSET",
                "resource": f"ip:{ip['ip'] or ip['id']}",
                "detail": f"Allocated IP '{ip['ip']}' ({ip['hostname'] or 'no-host'}) has no linked CMDB asset_id.",
            })

    undoc_ports = 0
    for sp in ports:
        st = (sp["status"] or "").strip().lower()
        if st in ("up", "active", "connected") and not (sp["description"] or "").strip():
            undoc_ports += 1
            findings.append({
                "severity": "medium",
                "code": "SWITCH_PORT_UP_WITHOUT_DESCRIPTION",
                "resource": f"switch_port:{sp['id']}",
                "detail": f"Active switch port '{sp['ifname']}' on asset {sp['asset_id']} has no port description.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "subnet_ipam_asset_reconciliation",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "subnets_total": len(subnets),
            "ips_total": len(ips),
            "switch_ports_total": len(ports),
            "incomplete_subnets": incomplete_subnets,
            "unlinked_ips": unlinked_ips,
            "undoc_ports": undoc_ports,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_ticket_sla_vendor_escalation_hygiene() -> dict:
    """Correlate open high/critical overdue tickets with work notes and vendor support escalations."""
    from ..db import q as _q
    from datetime import date
    findings = []
    tickets = _q("SELECT id, title, priority, status, due FROM tickets")
    notes = _q("SELECT ticket_id, COUNT(*) AS cnt FROM ticket_notes GROUP BY ticket_id")
    vcases = _q("SELECT id, vendor_id, ticket_id, case_no, contact, severity, status FROM vendor_cases")

    note_map = {n["ticket_id"]: n["cnt"] for n in notes}
    today = date.today()
    silent_overdue = 0
    for tk in tickets:
        st = (tk["status"] or "open").strip().lower()
        prio = (tk["priority"] or "").strip().lower()
        if st not in ("closed", "resolved", "done") and prio in ("critical", "high", "p1"):
            due = (tk["due"] or "").strip()[:10]
            is_overdue = False
            if due:
                try:
                    if date.fromisoformat(due) < today:
                        is_overdue = True
                except ValueError:
                    pass
            if is_overdue and note_map.get(tk["id"], 0) == 0:
                silent_overdue += 1
                findings.append({
                    "severity": "high",
                    "code": "OVERDUE_CRITICAL_TICKET_NO_NOTES",
                    "resource": f"ticket:{tk['id']}",
                    "detail": f"Overdue {prio} ticket '{tk['title']}' (due {due}) has zero work notes.",
                })

    incomplete_vcases = 0
    for vc in vcases:
        st = (vc["status"] or "").strip().lower()
        if st not in ("closed", "resolved", "canceled", "cancelled"):
            if not (vc["case_no"] or "").strip() or not (vc["contact"] or "").strip():
                incomplete_vcases += 1
                findings.append({
                    "severity": "medium",
                    "code": "OPEN_VENDOR_CASE_MISSING_METADATA",
                    "resource": f"vendor_case:{vc['id']}",
                    "detail": f"Open vendor escalation case {vc['id']} is missing vendor case_no or contact.",
                })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "ticket_sla_vendor_escalation_hygiene",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "tickets_total": len(tickets),
            "vendor_cases_total": len(vcases),
            "silent_overdue": silent_overdue,
            "incomplete_vcases": incomplete_vcases,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_circuit_contract_capacity_alignment() -> dict:
    """Correlate WAN/DC circuit renewals and unlinked contracts with host CPU/RAM/disk saturation metrics."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    circuits = _q("SELECT id, carrier, circuit_id, monthly_cost, contract_id, renewal_date, status FROM circuits")
    metrics = _q("SELECT id, asset_id, cpu, mem, disk FROM metrics")

    today = date.today()
    horizon = today + timedelta(days=60)
    unlinked_circuits = 0
    expiring_circuits = 0
    for cir in circuits:
        if float(cir["monthly_cost"] or 0.0) > 0 and not cir["contract_id"]:
            unlinked_circuits += 1
            findings.append({
                "severity": "medium",
                "code": "BILLED_CIRCUIT_NO_CONTRACT_LINK",
                "resource": f"circuit:{cir['circuit_id'] or cir['id']}",
                "detail": f"Billed carrier circuit '{cir['carrier']}' (${float(cir['monthly_cost']):.2f}/mo) has no linked contract_id.",
            })
        rd = (cir["renewal_date"] or "").strip()[:10]
        if rd:
            try:
                if date.fromisoformat(rd) <= horizon:
                    expiring_circuits += 1
                    findings.append({
                        "severity": "high",
                        "code": "CIRCUIT_RENEWAL_IMMINENT_OR_LAPSED",
                        "resource": f"circuit:{cir['circuit_id'] or cir['id']}",
                        "detail": f"Carrier circuit '{cir['carrier']}' renewal date is {rd}.",
                    })
            except ValueError:
                pass

    saturated_metrics = 0
    for m in metrics:
        cpu = float(m["cpu"] or 0.0)
        mem = float(m["mem"] or 0.0)
        disk = float(m["disk"] or 0.0)
        if max(cpu, mem, disk) >= 95.0:
            saturated_metrics += 1
            findings.append({
                "severity": "high",
                "code": "HOST_TELEMETRY_CRITICAL_SATURATION",
                "resource": f"asset:{m['asset_id']}:metric:{m['id']}",
                "detail": f"Asset {m['asset_id']} telemetry hit critical saturation (CPU {cpu:.0f}%, RAM {mem:.0f}%, Disk {disk:.0f}%).",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "circuit_contract_capacity_alignment",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "circuits_total": len(circuits),
            "metrics_total": len(metrics),
            "unlinked_circuits": unlinked_circuits,
            "expiring_circuits": expiring_circuits,
            "saturated_metrics": saturated_metrics,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_entitlement_asset_license_trueup() -> dict:
    """Correlate hardware/software support entitlements for expiration, missing serials, and contract linkage."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    ents = _q("SELECT id, vendor_id, asset_id, serial, contract_id, level, expires FROM entitlements")

    today = date.today()
    horizon = today + timedelta(days=45)
    expiring_ents = 0
    missing_contract = 0
    missing_serial = 0
    for e in ents:
        exp = (e["expires"] or "").strip()[:10]
        if exp:
            try:
                d = date.fromisoformat(exp)
                if d <= horizon:
                    expiring_ents += 1
                    findings.append({
                        "severity": "high" if d < today else "medium",
                        "code": "ENTITLEMENT_EXPIRED_OR_EXPIRING",
                        "resource": f"entitlement:{e['id']}",
                        "detail": f"Support entitlement {e['id']} (level '{e['level'] or 'unset'}') expires {exp}.",
                    })
            except ValueError:
                pass
        if not (e["contract_id"] or "").strip():
            missing_contract += 1
            findings.append({
                "severity": "medium",
                "code": "ENTITLEMENT_MISSING_CONTRACT_REF",
                "resource": f"entitlement:{e['id']}",
                "detail": f"Entitlement {e['id']} for asset {e['asset_id']} has no contract_id reference.",
            })
        if not (e["serial"] or "").strip():
            missing_serial += 1
            findings.append({
                "severity": "low",
                "code": "ENTITLEMENT_MISSING_SERIAL_NUMBER",
                "resource": f"entitlement:{e['id']}",
                "detail": f"Entitlement {e['id']} has no recorded asset serial number.",
            })

    ded = sum(18 if f["severity"] == "high" else (10 if f["severity"] == "medium" else 5) for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "entitlement_asset_license_trueup",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "entitlements_total": len(ents),
            "expiring_ents": expiring_ents,
            "missing_contract": missing_contract,
            "missing_serial": missing_serial,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_executive_200p_server_posture_readiness() -> dict:
    """Executive 200-Pillar Server Readiness & Board-Level Cross-Domain Synthesis."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today_iso = date.today().isoformat()

    open_kev = _q(
        "SELECT COUNT(*) AS cnt FROM asset_cves ac JOIN cves c ON ac.cve_id = c.cve_id "
        "WHERE COALESCE(c.kev, 0) = 1 AND LOWER(COALESCE(ac.status, 'open')) IN ('open', 'active', 'new', '')"
    )[0]["cnt"]
    expired_certs = _q(
        "SELECT COUNT(*) AS cnt FROM certs WHERE COALESCE(not_after, '') != '' AND substr(not_after, 1, 10) < ?",
        (today_iso,),
    )[0]["cnt"]
    failed_comp = _q(
        "SELECT COUNT(*) AS cnt FROM compliance WHERE LOWER(COALESCE(status, '')) IN ('fail', 'failed', 'non-compliant')"
    )[0]["cnt"]
    undeliv_crit = _q(
        "SELECT COUNT(*) AS cnt FROM alerts WHERE LOWER(COALESCE(severity, '')) IN ('critical', 'high') "
        "AND LOWER(COALESCE(delivered, '')) IN ('', '0', 'false', 'no', 'failed', 'pending')"
    )[0]["cnt"]

    if open_kev > 0:
        findings.append({
            "severity": "high",
            "code": "EXEC_OPEN_CISA_KEV_EXPOSURE",
            "resource": "domain:patch_kev",
            "detail": f"Board alert: {open_kev} open CISA KEV exposure(s) remain unpatched across server assets.",
        })
    if expired_certs > 0:
        findings.append({
            "severity": "high",
            "code": "EXEC_EXPIRED_SERVER_TLS_CERTS",
            "resource": "domain:pki_tls",
            "detail": f"Board alert: {expired_certs} expired server TLS certificate(s) detected in inventory.",
        })
    if failed_comp > 0:
        findings.append({
            "severity": "medium",
            "code": "EXEC_FAILED_COMPLIANCE_CONTROLS",
            "resource": "domain:compliance",
            "detail": f"{failed_comp} failing server compliance control assessment(s) require remediation.",
        })
    if undeliv_crit > 0:
        findings.append({
            "severity": "high",
            "code": "EXEC_CRITICAL_ALERT_PIPELINE_DROP",
            "resource": "domain:alerting",
            "detail": f"{undeliv_crit} critical/high operational alert(s) failed delivery.",
        })

    ded = sum(20 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "executive_200p_server_posture_readiness",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "milestone_pillars": 200,
            "open_kev": open_kev,
            "expired_certs": expired_certs,
            "failed_comp": failed_comp,
            "undeliv_crit": undeliv_crit,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/subnet-ipam-asset-reconciliation-audit")
def api_subnet_ipam_asset_reconciliation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_subnet_ipam_asset_reconciliation()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Subnet IPAM & Switch-Port Reconciliation Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/ticket-sla-vendor-escalation-hygiene-audit")
def api_ticket_sla_vendor_escalation_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_ticket_sla_vendor_escalation_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Ticket SLA & Vendor Escalation Hygiene Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/circuit-contract-capacity-alignment-audit")
def api_circuit_contract_capacity_alignment_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_circuit_contract_capacity_alignment()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Circuit Contract & Host Saturation Telemetry Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/entitlement-asset-license-trueup-audit")
def api_entitlement_asset_license_trueup_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_entitlement_asset_license_trueup()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Entitlement & Asset License True-Up Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/executive-200p-server-posture-readiness-audit")
def api_executive_200p_server_posture_readiness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_executive_200p_server_posture_readiness()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Executive 200-Pillar Server Posture Readiness Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_backup_dr_rto_rpo_readiness() -> dict:
    """Correlate server disk saturation risking snapshots, backup/DR alerts, and storage changes lacking backout."""
    from ..db import q as _q
    findings = []
    metrics = _q("SELECT id, asset_id, disk FROM metrics WHERE COALESCE(disk, 0) >= 90.0")
    alerts = _q("SELECT id, kind, severity, message, delivered FROM alerts")
    changes = _q("SELECT id, title, backout FROM changes")

    for m in metrics:
        findings.append({
            "severity": "high",
            "code": "BACKUP_SNAPSHOT_DISK_PRESSURE",
            "resource": f"asset:{m['asset_id']}:metric:{m['id']}",
            "detail": f"Asset {m['asset_id']} disk usage is {float(m['disk']):.1f}% (>=90%), risking backup/snapshot failures.",
        })

    dr_alerts = 0
    for al in alerts:
        text = f"{al['kind'] or ''} {al['message'] or ''}".lower()
        if any(k in text for k in ("backup", "snapshot", "restore", "dr", "replication")):
            dr_alerts += 1
            findings.append({
                "severity": "high",
                "code": "BACKUP_DR_ACTIVE_ALERT",
                "resource": f"alert:{al['id']}",
                "detail": f"Backup/DR alert detected ({al['kind']}): {al['message']}.",
            })

    no_backout_storage = 0
    for c in changes:
        title = (c["title"] or "").lower()
        if any(k in title for k in ("backup", "storage", "san", "dr", "failover", "restore")) and not (c["backout"] or "").strip():
            no_backout_storage += 1
            findings.append({
                "severity": "medium",
                "code": "STORAGE_DR_CHANGE_NO_BACKOUT",
                "resource": f"change:{c['id']}",
                "detail": f"Storage/DR change '{c['title']}' has no documented backout plan.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_backup_dr_rto_rpo_readiness",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "high_disk_hosts": len(metrics),
            "dr_alerts": dr_alerts,
            "no_backout_storage": no_backout_storage,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_patch_window_maintenance_hygiene() -> dict:
    """Correlate assets with >=2 open Critical/High CVEs against scheduled patch changes and queued Ansible jobs."""
    from ..db import q as _q
    findings = []
    cve_counts = _q(
        "SELECT ac.asset_id, COUNT(*) AS cnt FROM asset_cves ac "
        "JOIN cves c ON ac.cve_id = c.cve_id "
        "WHERE LOWER(COALESCE(ac.status, 'open')) IN ('open', 'active', 'new', '') "
        "AND LOWER(COALESCE(c.severity, '')) IN ('critical', 'high') "
        "GROUP BY ac.asset_id HAVING COUNT(*) >= 2"
    )
    patch_changes = _q("SELECT id, title, status FROM changes WHERE LOWER(COALESCE(title, '')) LIKE '%patch%' OR LOWER(COALESCE(title, '')) LIKE '%cve%' OR LOWER(COALESCE(title, '')) LIKE '%upgrade%'")
    queued_jobs = _q("SELECT id, playbook, status FROM ansible_jobs WHERE LOWER(COALESCE(status, '')) IN ('queued', 'stalled', 'timeout')")

    if cve_counts and not patch_changes:
        for row in cve_counts:
            findings.append({
                "severity": "high",
                "code": "MULTI_CVE_ASSET_NO_PATCH_WINDOW",
                "resource": f"asset:{row['asset_id']}",
                "detail": f"Asset {row['asset_id']} has {row['cnt']} open Critical/High CVEs with no scheduled patch change.",
            })

    for j in queued_jobs:
        findings.append({
            "severity": "medium",
            "code": "ANSIBLE_PATCH_JOB_STALLED_IN_QUEUE",
            "resource": f"ansible_job:{j['id']}",
            "detail": f"Ansible playbook '{j['playbook']}' remains in status '{j['status']}'.",
        })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_patch_window_maintenance_hygiene",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "multi_cve_assets": len(cve_counts),
            "patch_changes_scheduled": len(patch_changes),
            "queued_jobs": len(queued_jobs),
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_capacity_budget_forecast_drift() -> dict:
    """Correlate dual CPU+RAM server pressure with upcoming contract renewals lacking FY budget coverage."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    dual_pressure = _q("SELECT id, asset_id, cpu, mem FROM metrics WHERE COALESCE(cpu, 0) >= 80.0 AND COALESCE(mem, 0) >= 80.0")
    contracts = _q("SELECT id, name, category, cost, renewal_date FROM contracts")
    budgets = _q("SELECT fy, category, amount FROM budgets")

    budget_cats = {(b["category"] or "").strip().lower() for b in budgets if float(b["amount"] or 0.0) > 0}
    today = date.today()
    horizon = today + timedelta(days=90)

    for m in dual_pressure:
        findings.append({
            "severity": "high",
            "code": "SERVER_DUAL_CPU_RAM_PRESSURE",
            "resource": f"asset:{m['asset_id']}:metric:{m['id']}",
            "detail": f"Asset {m['asset_id']} under dual resource pressure (CPU {float(m['cpu']):.0f}%, RAM {float(m['mem']):.0f}%).",
        })

    unbudgeted_renewals = 0
    for c in contracts:
        rd = (c["renewal_date"] or "").strip()[:10]
        cat = (c["category"] or "").strip().lower()
        if rd:
            try:
                if date.fromisoformat(rd) <= horizon and cat and cat not in budget_cats:
                    unbudgeted_renewals += 1
                    findings.append({
                        "severity": "medium",
                        "code": "RENEWAL_CATEGORY_MISSING_FY_BUDGET",
                        "resource": f"contract:{c['id']}",
                        "detail": f"Contract '{c['name']}' renewing {rd} in category '{c['category']}' has no positive FY budget line.",
                    })
            except ValueError:
                pass

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_capacity_budget_forecast_drift",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "dual_pressure_hosts": len(dual_pressure),
            "unbudgeted_renewals": unbudgeted_renewals,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_identity_rbac_session_audit() -> dict:
    """Correlate privileged audit events lacking actor attribution and overdue access-request tickets."""
    from ..db import q as _q
    from datetime import date
    findings = []
    audit_rows = _q("SELECT id, who, action FROM audit")
    tickets = _q("SELECT id, title, status, due FROM tickets")

    priv_unattrib = 0
    for a in audit_rows:
        act = (a["action"] or "").lower()
        if any(k in act for k in ("delete", "role", "grant", "secret", "password", "admin")) and not (a["who"] or "").strip():
            priv_unattrib += 1
            findings.append({
                "severity": "high",
                "code": "PRIVILEGED_AUDIT_EVENT_UNATTRIBUTED",
                "resource": f"audit:{a['id']}",
                "detail": f"Security-sensitive audit action '{a['action']}' has no recorded actor ('who').",
            })

    today = date.today()
    overdue_access = 0
    for tk in tickets:
        st = (tk["status"] or "open").strip().lower()
        title = (tk["title"] or "").lower()
        if st not in ("closed", "resolved", "done") and any(k in title for k in ("access", "rbac", "sudo", "ssh", "mfa", "revoke")):
            due = (tk["due"] or "").strip()[:10]
            if due:
                try:
                    if date.fromisoformat(due) < today:
                        overdue_access += 1
                        findings.append({
                            "severity": "high",
                            "code": "ACCESS_CONTROL_TICKET_PAST_SLA",
                            "resource": f"ticket:{tk['id']}",
                            "detail": f"Access/RBAC ticket '{tk['title']}' is open past due date {due}.",
                        })
                except ValueError:
                    pass

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_identity_rbac_session_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "priv_unattrib": priv_unattrib,
            "overdue_access": overdue_access,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_fleet_lifecycle_decommission_hygiene() -> dict:
    """Detect zombie/decommission-drift EOL servers still holding allocated IPs, active entitlements, or valid TLS certs."""
    from ..db import q as _q
    from datetime import date
    findings = []
    assets = _q("SELECT id, name, eol_date FROM assets")
    ips = _q("SELECT asset_id, ip FROM ip_addrs WHERE asset_id IS NOT NULL AND LOWER(COALESCE(status, 'allocated')) IN ('allocated', 'active', 'in-use')")
    ents = _q("SELECT asset_id, id, expires FROM entitlements WHERE asset_id IS NOT NULL")
    certs = _q("SELECT id, host, not_after FROM certs")

    today = date.today()
    ip_by_asset = {}
    for row in ips:
        ip_by_asset.setdefault(row["asset_id"], []).append(row["ip"])
    active_ent_assets = set()
    for e in ents:
        exp = (e["expires"] or "").strip()[:10]
        if not exp:
            active_ent_assets.add(e["asset_id"])
        else:
            try:
                if date.fromisoformat(exp) >= today:
                    active_ent_assets.add(e["asset_id"])
            except ValueError:
                pass
    valid_cert_hosts = set()
    for c in certs:
        na = (c["not_after"] or "").strip()[:10]
        if na:
            try:
                if date.fromisoformat(na) >= today:
                    valid_cert_hosts.add((c["host"] or "").strip().lower())
            except ValueError:
                pass

    zombie_ips = 0
    zombie_ents = 0
    zombie_certs = 0
    for a in assets:
        eol = (a["eol_date"] or "").strip()[:10]
        if not eol:
            continue
        try:
            if date.fromisoformat(eol) >= today:
                continue
        except ValueError:
            continue
        aid = a["id"]
        aname = (a["name"] or f"asset-{aid}").strip()
        if aid in ip_by_asset:
            zombie_ips += 1
            findings.append({
                "severity": "high",
                "code": "EOL_ZOMBIE_SERVER_HOLDS_ALLOCATED_IP",
                "resource": f"asset:{aid}",
                "detail": f"EOL asset '{aname}' ({eol}) still holds allocated IP(s): {', '.join(ip_by_asset[aid])}.",
            })
        if aid in active_ent_assets:
            zombie_ents += 1
            findings.append({
                "severity": "medium",
                "code": "EOL_ZOMBIE_SERVER_ACTIVE_ENTITLEMENT",
                "resource": f"asset:{aid}",
                "detail": f"EOL asset '{aname}' ({eol}) still carries an active paid support entitlement.",
            })
        if aname.lower() in valid_cert_hosts:
            zombie_certs += 1
            findings.append({
                "severity": "medium",
                "code": "EOL_ZOMBIE_SERVER_VALID_TLS_CERT",
                "resource": f"asset:{aid}",
                "detail": f"EOL asset '{aname}' ({eol}) still has an active unrevoked TLS certificate.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_fleet_lifecycle_decommission_hygiene",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "zombie_ips": zombie_ips,
            "zombie_ents": zombie_ents,
            "zombie_certs": zombie_certs,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-backup-dr-rto-rpo-readiness-audit")
def api_server_backup_dr_rto_rpo_readiness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_backup_dr_rto_rpo_readiness()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Backup & DR Readiness Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-patch-window-maintenance-hygiene-audit")
def api_server_patch_window_maintenance_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_patch_window_maintenance_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Patch Window & Playbook Queue Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-capacity-budget-forecast-drift-audit")
def api_server_capacity_budget_forecast_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_capacity_budget_forecast_drift()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Capacity & Budget Forecast Drift Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-identity-rbac-session-audit")
def api_server_identity_rbac_session_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_identity_rbac_session_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Identity, RBAC & Privileged Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-fleet-lifecycle-decommission-hygiene-audit")
def api_server_fleet_lifecycle_decommission_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fleet_lifecycle_decommission_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Zombie EOL Server Decommission Hygiene Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_snmp_monitoring_telemetry_coverage() -> dict:
    """Detect CMDB assets lacking metrics telemetry blind spots and legacy SNMPv1/v2c communities."""
    from ..db import q as _q
    findings = []
    assets = _q("SELECT id, name, snmp_community FROM assets")
    metric_assets = {r["asset_id"] for r in _q("SELECT DISTINCT asset_id FROM metrics")}

    blind_spots = 0
    legacy_snmp = 0
    for a in assets:
        if a["id"] not in metric_assets:
            blind_spots += 1
            findings.append({
                "severity": "medium",
                "code": "ASSET_MISSING_TELEMETRY_COVERAGE",
                "resource": f"asset:{a['id']}",
                "detail": f"CMDB asset '{a['name']}' has zero recorded telemetry metrics (monitoring blind spot).",
            })
        comm = (a["snmp_community"] or "").strip().lower()
        if comm in ("public", "private"):
            legacy_snmp += 1
            findings.append({
                "severity": "high",
                "code": "ASSET_DEFAULT_SNMP_COMMUNITY",
                "resource": f"asset:{a['id']}",
                "detail": f"CMDB asset '{a['name']}' uses default cleartext SNMP community '{comm}'.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_snmp_monitoring_telemetry_coverage",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "assets_total": len(assets),
            "blind_spots": blind_spots,
            "legacy_snmp": legacy_snmp,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_ansible_automation_drift_hygiene() -> dict:
    """Detect untracked live Ansible playbook runs without change_id and failed runs missing diagnostics."""
    from ..db import q as _q
    findings = []
    jobs = _q("SELECT id, change_id, playbook, status, check_mode, output FROM ansible_jobs")

    untracked_live = 0
    failed_no_output = 0
    for j in jobs:
        cm = int(j["check_mode"] or 0)
        if cm == 0 and not j["change_id"]:
            untracked_live += 1
            findings.append({
                "severity": "high",
                "code": "ANSIBLE_LIVE_RUN_WITHOUT_CHANGE_ID",
                "resource": f"ansible_job:{j['id']}",
                "detail": f"Live Ansible playbook '{j['playbook']}' (check_mode=0) ran with no linked change_id.",
            })
        if (j["status"] or "").strip().lower() in ("failed", "error") and not (j["output"] or "").strip():
            failed_no_output += 1
            findings.append({
                "severity": "medium",
                "code": "ANSIBLE_FAILED_JOB_NO_DIAGNOSTICS",
                "resource": f"ansible_job:{j['id']}",
                "detail": f"Failed Ansible playbook '{j['playbook']}' recorded empty diagnostic output.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_ansible_automation_drift_hygiene",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "jobs_total": len(jobs),
            "untracked_live": untracked_live,
            "failed_no_output": failed_no_output,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_vendor_sla_rma_escalation_audit() -> dict:
    """Correlate degraded/down circuits without open vendor cases and critical vendor cases missing RMA/contact."""
    from ..db import q as _q
    findings = []
    circuits = _q("SELECT id, carrier, circuit_id, status FROM circuits")
    vcases = _q("SELECT id, vendor_id, circuit_id, rma_no, severity, status FROM vendor_cases")
    vendors = {v["id"]: v for v in _q("SELECT id, name, phone, email FROM vendors")}

    open_case_circuits = {vc["circuit_id"] for vc in vcases if vc["circuit_id"] and (vc["status"] or "").strip().lower() not in ("closed", "resolved", "canceled")}
    untracked_down_circuits = 0
    for c in circuits:
        if (c["status"] or "").strip().lower() in ("down", "degraded", "outage") and c["id"] not in open_case_circuits:
            untracked_down_circuits += 1
            findings.append({
                "severity": "high",
                "code": "DOWN_CIRCUIT_NO_VENDOR_CASE",
                "resource": f"circuit:{c['circuit_id'] or c['id']}",
                "detail": f"Carrier circuit '{c['carrier']}' is '{c['status']}' with no open vendor escalation case.",
            })

    missing_vendor_contact = 0
    for vc in vcases:
        if (vc["status"] or "").strip().lower() in ("closed", "resolved", "canceled"):
            continue
        v = vendors.get(vc["vendor_id"])
        if v and not ((v["phone"] or "").strip() or (v["email"] or "").strip()):
            missing_vendor_contact += 1
            findings.append({
                "severity": "medium",
                "code": "VENDOR_CASE_MISSING_VENDOR_CONTACT",
                "resource": f"vendor_case:{vc['id']}",
                "detail": f"Open vendor case {vc['id']} references vendor '{v['name']}' with no phone or email.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_vendor_sla_rma_escalation_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "circuits_total": len(circuits),
            "vendor_cases_total": len(vcases),
            "untracked_down_circuits": untracked_down_circuits,
            "missing_vendor_contact": missing_vendor_contact,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_timekeeping_project_effort_integrity() -> dict:
    """Correlate WBS task estimated hours against logged time_entries for burn-rate overruns and blank actors."""
    from ..db import q as _q
    findings = []
    tasks = _q("SELECT id, name, pct, est_hours FROM tasks")
    entries = _q("SELECT id, task_id, who, hours FROM time_entries")

    hours_by_task = {}
    invalid_entries = 0
    for te in entries:
        h = float(te["hours"] or 0.0)
        hours_by_task[te["task_id"]] = hours_by_task.get(te["task_id"], 0.0) + h
        if h <= 0 or not (te["who"] or "").strip():
            invalid_entries += 1
            findings.append({
                "severity": "medium",
                "code": "TIME_ENTRY_INVALID_OR_UNATTRIBUTED",
                "resource": f"time_entry:{te['id']}",
                "detail": f"Time entry {te['id']} has non-positive hours ({h}) or missing actor.",
            })

    overrun_tasks = 0
    for tk in tasks:
        est = float(tk["est_hours"] or 0.0)
        actual = hours_by_task.get(tk["id"], 0.0)
        if est > 0 and actual >= est * 1.25:
            overrun_tasks += 1
            findings.append({
                "severity": "high",
                "code": "TASK_EFFORT_BURN_OVERRUN",
                "resource": f"task:{tk['id']}",
                "detail": f"Task '{tk['name']}' logged {actual:.1f}h vs {est:.1f}h estimate (>=125% overrun).",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_timekeeping_project_effort_integrity",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "tasks_total": len(tasks),
            "entries_total": len(entries),
            "overrun_tasks": overrun_tasks,
            "invalid_entries": invalid_entries,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_pki_key_crypto_hygiene_synthesis() -> dict:
    """Audit server PKI certs for weak crypto, auto_renew without deploy_hook, and imminent expiry."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    certs = _q("SELECT id, name, host, key_type, key_size, sig_alg, not_after, auto_renew, deploy_hook FROM certs")

    horizon = date.today() + timedelta(days=14)
    broken_acme = 0
    weak_crypto = 0
    imminent_expiry = 0
    for c in certs:
        kt = (c["key_type"] or "").strip().upper()
        ks = int(c["key_size"] or 0)
        sa = (c["sig_alg"] or "").strip().lower()
        if (kt == "RSA" and 0 < ks < 2048) or "sha1" in sa or "md5" in sa:
            weak_crypto += 1
            findings.append({
                "severity": "high",
                "code": "PKI_CERT_WEAK_CRYPTO_PARAMETERS",
                "resource": f"cert:{c['id']}",
                "detail": f"Certificate '{c['name']}' uses weak crypto ({kt} {ks}-bit, {c['sig_alg']}).",
            })
        if int(c["auto_renew"] or 0) == 1 and not (c["deploy_hook"] or "").strip():
            broken_acme += 1
            findings.append({
                "severity": "medium",
                "code": "ACME_AUTO_RENEW_MISSING_DEPLOY_HOOK",
                "resource": f"cert:{c['id']}",
                "detail": f"Certificate '{c['name']}' has auto_renew=1 but no configured deploy_hook.",
            })
        na = (c["not_after"] or "").strip()[:10]
        if na:
            try:
                if date.fromisoformat(na) <= horizon:
                    imminent_expiry += 1
                    findings.append({
                        "severity": "high",
                        "code": "PKI_CERT_IMMINENT_14D_EXPIRY",
                        "resource": f"cert:{c['id']}",
                        "detail": f"Certificate '{c['name']}' ({c['host']}) expires on {na} (<=14d window).",
                    })
            except ValueError:
                pass

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_pki_key_crypto_hygiene_synthesis",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "certs_total": len(certs),
            "weak_crypto": weak_crypto,
            "broken_acme": broken_acme,
            "imminent_expiry": imminent_expiry,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-snmp-monitoring-telemetry-coverage-audit")
def api_server_snmp_monitoring_telemetry_coverage_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_snmp_monitoring_telemetry_coverage()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Telemetry & SNMP Coverage Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-ansible-automation-drift-hygiene-audit")
def api_server_ansible_automation_drift_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ansible_automation_drift_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Ansible Automation Governance & Drift Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-vendor-sla-rma-escalation-audit")
def api_server_vendor_sla_rma_escalation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_vendor_sla_rma_escalation_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Vendor RMA & Circuit Escalation Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-timekeeping-project-effort-integrity-audit")
def api_server_timekeeping_project_effort_integrity_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_timekeeping_project_effort_integrity()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("IT Project Effort & Timekeeping Integrity Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-pki-key-crypto-hygiene-synthesis-audit")
def api_server_pki_key_crypto_hygiene_synthesis_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_pki_key_crypto_hygiene_synthesis()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server PKI Crypto & ACME Deploy-Hook Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_warranty_support_renewal_hygiene() -> dict:
    """Audit active CMDB assets for expired/imminent warranty/support without renewal_contract_id and undocumented public exposure."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    horizon = date.today() + timedelta(days=30)
    assets = _q("SELECT id, name, warranty_end, support_end, renewal_contract_id, public_exposed, exposure_note FROM assets")

    expired_or_soon = 0
    undocumented_public = 0
    for a in assets:
        for col, label in (("warranty_end", "warranty"), ("support_end", "support")):
            dt_s = (a[col] or "").strip()[:10]
            if dt_s and not a["renewal_contract_id"]:
                try:
                    if date.fromisoformat(dt_s) <= horizon:
                        expired_or_soon += 1
                        findings.append({
                            "severity": "high",
                            "code": "ASSET_SUPPORT_WARRANTY_RENEWAL_GAP",
                            "resource": f"asset:{a['id']}",
                            "detail": f"Asset '{a['name']}' {label} ends {dt_s} (<=30d) with no linked renewal_contract_id.",
                        })
                except ValueError:
                    pass
        if int(a["public_exposed"] or 0) == 1 and not (a["exposure_note"] or "").strip():
            undocumented_public += 1
            findings.append({
                "severity": "high",
                "code": "PUBLIC_EXPOSED_ASSET_MISSING_JUSTIFICATION",
                "resource": f"asset:{a['id']}",
                "detail": f"Publicly exposed asset '{a['name']}' has no documented exposure_note justification.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_warranty_support_renewal_hygiene",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "assets_total": len(assets),
            "expired_or_soon": expired_or_soon,
            "undocumented_public": undocumented_public,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_compliance_control_evidence_freshness() -> dict:
    """Audit open Critical/High findings for missing owner/ISSO status, overdue BOD 22-01 deadlines, and unautomated high controls."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today = date.today()
    open_f = _q("SELECT id, title, severity, status, owner, isso_status, bod_due FROM findings")
    controls = _q("SELECT id, control_id, severity, ansible_hook FROM controls")

    overdue_bod = 0
    unowned_high = 0
    for f in open_f:
        if (f["status"] or "").strip().lower() in ("closed", "fixed", "resolved", "remediated"):
            continue
        sev = (f["severity"] or "").strip().lower()
        if sev in ("critical", "high") and not ((f["owner"] or "").strip() and (f["isso_status"] or "").strip()):
            unowned_high += 1
            findings.append({
                "severity": "high",
                "code": "OPEN_HIGH_FINDING_UNOWNED_OR_NO_ISSO",
                "resource": f"finding:{f['id']}",
                "detail": f"Open {f['severity']} finding '{f['title']}' lacks owner or isso_status attribution.",
            })
        bd = (f["bod_due"] or "").strip()[:10]
        if bd:
            try:
                if date.fromisoformat(bd) < today:
                    overdue_bod += 1
                    findings.append({
                        "severity": "high",
                        "code": "CISA_BOD_REMEDIATION_OVERDUE",
                        "resource": f"finding:{f['id']}",
                        "detail": f"Open finding '{f['title']}' missed CISA BOD due date {bd}.",
                    })
            except ValueError:
                pass

    unautomated_controls = 0
    for c in controls:
        if (c["severity"] or "").strip().lower() in ("critical", "high") and not (c["ansible_hook"] or "").strip():
            unautomated_controls += 1
            findings.append({
                "severity": "medium",
                "code": "HIGH_CONTROL_MISSING_ANSIBLE_HOOK",
                "resource": f"control:{c['control_id'] or c['id']}",
                "detail": f"High/Critical control '{c['control_id']}' has no automated ansible_hook configured.",
            })

    ded = sum(18 if f["severity"] == "high" else 8 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_compliance_control_evidence_freshness",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "findings_checked": len(open_f),
            "unowned_high": unowned_high,
            "overdue_bod": overdue_bod,
            "unautomated_controls": unautomated_controls,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_cloud_spend_budget_envelope_audit() -> dict:
    """Correlate cloud_accounts sync health, orphaned cloud_costs, and Cloud FY budget envelopes."""
    from ..db import q as _q
    findings = []
    accts = _q("SELECT id, provider, name, status, last_sync FROM cloud_accounts")
    costs = _q("SELECT id, account_id, cost FROM cloud_costs")
    budgets = _q("SELECT fy, category, amount FROM budgets")

    acct_ids = {a["id"] for a in accts}
    unhealthy_accts = 0
    for a in accts:
        st = (a["status"] or "").strip().lower()
        if st in ("error", "failed", "disconnected") or not (a["last_sync"] or "").strip():
            unhealthy_accts += 1
            findings.append({
                "severity": "high",
                "code": "CLOUD_ACCOUNT_SYNC_UNHEALTHY",
                "resource": f"cloud_account:{a['id']}",
                "detail": f"Cloud account '{a['name']}' ({a['provider']}) has status='{a['status']}' or empty last_sync.",
            })

    orphan_costs = 0
    total_cloud_spend = 0.0
    for c in costs:
        total_cloud_spend += float(c["cost"] or 0.0)
        if c["account_id"] not in acct_ids:
            orphan_costs += 1
            findings.append({
                "severity": "medium",
                "code": "ORPHAN_CLOUD_COST_RECORD",
                "resource": f"cloud_cost:{c['id']}",
                "detail": f"Cloud cost row {c['id']} (${float(c['cost'] or 0):.2f}) references unknown account_id {c['account_id']}.",
            })

    cloud_budget = sum(float(b["amount"] or 0.0) for b in budgets if "cloud" in (b["category"] or "").strip().lower())
    budget_overrun = False
    if cloud_budget > 0 and total_cloud_spend > cloud_budget:
        budget_overrun = True
        findings.append({
            "severity": "high",
            "code": "CLOUD_SPEND_EXCEEDS_BUDGET_ENVELOPE",
            "resource": "budget:Cloud",
            "detail": f"Recorded cloud spend (${total_cloud_spend:,.2f}) exceeds Cloud budget envelope (${cloud_budget:,.2f}).",
        })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_cloud_spend_budget_envelope_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "accounts_total": len(accts),
            "unhealthy_accts": unhealthy_accts,
            "orphan_costs": orphan_costs,
            "total_cloud_spend": round(total_cloud_spend, 2),
            "cloud_budget": round(cloud_budget, 2),
            "budget_overrun": budget_overrun,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_snmpv3_exposure_and_inventory_hygiene() -> dict:
    """Audit SNMPv3 migration debt, SNMP login failures, and physical asset site/asset_tag DCIM completeness."""
    from ..db import q as _q
    findings = []
    assets = _q("SELECT id, name, site, is_virtual, asset_tag, snmp_v3, snmp_needs_v3, snmp_login_failed FROM assets")

    snmpv3_debt = 0
    snmp_login_fail = 0
    missing_dcim = 0
    for a in assets:
        if int(a["snmp_needs_v3"] or 0) == 1 and int(a["snmp_v3"] or 0) == 0:
            snmpv3_debt += 1
            findings.append({
                "severity": "high",
                "code": "ASSET_SNMPV3_MIGRATION_DEBT",
                "resource": f"asset:{a['id']}",
                "detail": f"Asset '{a['name']}' is flagged snmp_needs_v3=1 but SNMPv3 is not enabled.",
            })
        if int(a["snmp_login_failed"] or 0) == 1:
            snmp_login_fail += 1
            findings.append({
                "severity": "medium",
                "code": "ASSET_SNMP_LOGIN_FAILURE",
                "resource": f"asset:{a['id']}",
                "detail": f"Asset '{a['name']}' is reporting active SNMP authentication failures.",
            })
        if int(a["is_virtual"] or 0) == 0 and (not (a["site"] or "").strip() or not (a["asset_tag"] or "").strip()):
            missing_dcim += 1
            findings.append({
                "severity": "medium",
                "code": "PHYSICAL_ASSET_MISSING_DCIM_METADATA",
                "resource": f"asset:{a['id']}",
                "detail": f"Physical asset '{a['name']}' lacks site or asset_tag DCIM inventory metadata.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_snmpv3_exposure_and_inventory_hygiene",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "assets_total": len(assets),
            "snmpv3_debt": snmpv3_debt,
            "snmp_login_fail": snmp_login_fail,
            "missing_dcim": missing_dcim,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_alert_storm_and_webhook_delivery_hygiene() -> dict:
    """Detect unresolved alert storms (repeat_count>=5), unacked Critical/High alerts, and failed webhook deliveries."""
    from ..db import q as _q
    findings = []
    alerts = _q("SELECT id, kind, severity, message, resolved_ts, acked_by, repeat_count FROM alerts")
    deliveries = _q("SELECT id, hook_id, event, status, code FROM webhook_deliveries")

    alert_storms = 0
    unacked_high = 0
    for al in alerts:
        if (al["resolved_ts"] or "").strip():
            continue
        if int(al["repeat_count"] or 0) >= 5:
            alert_storms += 1
            findings.append({
                "severity": "high",
                "code": "UNRESOLVED_ALERT_STORM_REPEAT",
                "resource": f"alert:{al['id']}",
                "detail": f"Unresolved alert '{al['kind']}' has fired {al['repeat_count']} times without suppression.",
            })
        if (al["severity"] or "").strip().lower() in ("critical", "high") and not (al["acked_by"] or "").strip():
            unacked_high += 1
            findings.append({
                "severity": "medium",
                "code": "UNACKED_HIGH_SEVERITY_ALERT",
                "resource": f"alert:{al['id']}",
                "detail": f"Unresolved {al['severity']} alert '{al['kind']}' has not been acknowledged.",
            })

    failed_webhooks = 0
    for d in deliveries:
        code = int(d["code"] or 0)
        st = (d["status"] or "").strip().lower()
        if code >= 400 or st in ("failed", "error"):
            failed_webhooks += 1
            findings.append({
                "severity": "high",
                "code": "WEBHOOK_DELIVERY_FAILURE",
                "resource": f"webhook_delivery:{d['id']}",
                "detail": f"Webhook delivery {d['id']} for event '{d['event']}' failed (status={d['status']}, HTTP {code}).",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_alert_storm_and_webhook_delivery_hygiene",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "alerts_total": len(alerts),
            "alert_storms": alert_storms,
            "unacked_high": unacked_high,
            "failed_webhooks": failed_webhooks,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-warranty-support-renewal-hygiene-audit")
def api_server_warranty_support_renewal_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_warranty_support_renewal_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Warranty, Support & Public Exposure Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-compliance-control-evidence-freshness-audit")
def api_server_compliance_control_evidence_freshness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_compliance_control_evidence_freshness()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Compliance Control & Finding Evidence Freshness Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-cloud-spend-budget-envelope-audit")
def api_server_cloud_spend_budget_envelope_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cloud_spend_budget_envelope_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Cloud Spend & Budget Envelope Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-snmpv3-exposure-and-inventory-hygiene-audit")
def api_server_snmpv3_exposure_and_inventory_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_snmpv3_exposure_and_inventory_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("SNMPv3 Migration & DCIM Inventory Hygiene Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-alert-storm-and-webhook-delivery-hygiene-audit")
def api_server_alert_storm_and_webhook_delivery_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_alert_storm_and_webhook_delivery_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Alert Storm & Webhook Delivery Hygiene Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_ticket_sla_response_and_major_incident_audit() -> dict:
    """Audit open major incidents lacking incident_commander, unassigned High/Critical tickets, and missed response_due SLAs."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today = date.today()
    tickets = _q("SELECT id, title, priority, status, assignee, due, major, incident_commander, response_due, responded_ts FROM tickets")

    major_no_ic = 0
    unassigned_high = 0
    missed_due = 0
    for tk in tickets:
        if (tk["status"] or "").strip().lower() in ("closed", "resolved", "canceled"):
            continue
        if int(tk["major"] or 0) == 1 and not (tk["incident_commander"] or "").strip():
            major_no_ic += 1
            findings.append({
                "severity": "high",
                "code": "MAJOR_INCIDENT_MISSING_COMMANDER",
                "resource": f"ticket:{tk['id']}",
                "detail": f"Open major incident '{tk['title']}' has no assigned incident_commander.",
            })
        if (tk["priority"] or "").strip().lower() in ("critical", "high", "p1", "p2") and not (tk["assignee"] or "").strip():
            unassigned_high += 1
            findings.append({
                "severity": "high",
                "code": "HIGH_PRIORITY_TICKET_UNASSIGNED",
                "resource": f"ticket:{tk['id']}",
                "detail": f"Open {tk['priority']} ticket '{tk['title']}' has no assignee.",
            })
        rd = (tk["response_due"] or tk["due"] or "").strip()[:10]
        if rd and not (tk["responded_ts"] or "").strip():
            try:
                if date.fromisoformat(rd) < today:
                    missed_due += 1
                    findings.append({
                        "severity": "medium",
                        "code": "TICKET_RESPONSE_SLA_BREACHED",
                        "resource": f"ticket:{tk['id']}",
                        "detail": f"Open ticket '{tk['title']}' breached response/due SLA ({rd}).",
                    })
            except ValueError:
                pass

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_ticket_sla_response_and_major_incident_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "tickets_total": len(tickets),
            "major_no_ic": major_no_ic,
            "unassigned_high": unassigned_high,
            "missed_due": missed_due,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_change_cab_backout_and_pir_audit() -> dict:
    """Audit Emergency/High-risk changes for missing backout/test_plan, unapproved implementations, and missing PIR on retro changes."""
    from ..db import q as _q
    findings = []
    changes = _q("SELECT id, title, change_type, risk, status, backout, test_plan, approved_ts, pir_status, retro FROM changes")

    missing_backout = 0
    unapproved_impl = 0
    retro_no_pir = 0
    for ch in changes:
        ct = (ch["change_type"] or "").strip().lower()
        rk = (ch["risk"] or "").strip().lower()
        st = (ch["status"] or "").strip().lower()
        if (ct == "emergency" or rk in ("high", "critical")) and (not (ch["backout"] or "").strip() or not (ch["test_plan"] or "").strip()):
            missing_backout += 1
            findings.append({
                "severity": "high",
                "code": "HIGH_RISK_CHANGE_MISSING_BACKOUT_OR_TEST_PLAN",
                "resource": f"change:{ch['id']}",
                "detail": f"Change '{ch['title']}' ({ch['change_type']}/{ch['risk']}) lacks backout or test_plan.",
            })
        if st in ("implemented", "closed", "completed") and not (ch["approved_ts"] or "").strip():
            unapproved_impl += 1
            findings.append({
                "severity": "high",
                "code": "IMPLEMENTED_CHANGE_WITHOUT_CAB_APPROVAL_TS",
                "resource": f"change:{ch['id']}",
                "detail": f"Change '{ch['title']}' reached '{ch['status']}' with no recorded approved_ts.",
            })
        if int(ch["retro"] or 0) == 1 and (ch["pir_status"] or "").strip().lower() not in ("complete", "completed", "done"):
            retro_no_pir += 1
            findings.append({
                "severity": "medium",
                "code": "RETRO_CHANGE_MISSING_PIR",
                "resource": f"change:{ch['id']}",
                "detail": f"Retroactive change '{ch['title']}' has incomplete PIR status '{ch['pir_status']}'.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_change_cab_backout_and_pir_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "changes_total": len(changes),
            "missing_backout": missing_backout,
            "unapproved_impl": unapproved_impl,
            "retro_no_pir": retro_no_pir,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_contract_renewal_owner_and_tbm_audit() -> dict:
    """Audit IT contracts for imminent 45-day renewals without an owner, missing TBM tower classification, and zero cost."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    horizon = date.today() + timedelta(days=45)
    contracts = _q("SELECT id, name, vendor, cost, renewal_date, owner, tbm_tower FROM contracts")

    imminent_unowned = 0
    missing_tbm = 0
    for ct in contracts:
        rd = (ct["renewal_date"] or "").strip()[:10]
        if rd and not (ct["owner"] or "").strip():
            try:
                if date.fromisoformat(rd) <= horizon:
                    imminent_unowned += 1
                    findings.append({
                        "severity": "high",
                        "code": "IMMINENT_CONTRACT_RENEWAL_NO_OWNER",
                        "resource": f"contract:{ct['id']}",
                        "detail": f"Contract '{ct['name']}' ({ct['vendor']}) renews {rd} (<=45d) with no assigned owner.",
                    })
            except ValueError:
                pass
        if float(ct["cost"] or 0.0) > 0 and not (ct["tbm_tower"] or "").strip():
            missing_tbm += 1
            findings.append({
                "severity": "medium",
                "code": "PAID_CONTRACT_MISSING_TBM_TOWER",
                "resource": f"contract:{ct['id']}",
                "detail": f"Paid contract '{ct['name']}' (${float(ct['cost'] or 0):,.2f}) has no TBM tower classification.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_contract_renewal_owner_and_tbm_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "contracts_total": len(contracts),
            "imminent_unowned": imminent_unowned,
            "missing_tbm": missing_tbm,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_entitlement_expiry_and_orphan_audit() -> dict:
    """Audit entitlements for expired/imminent 30-day expirations and orphaned asset_id/contract_id links."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    horizon = date.today() + timedelta(days=30)
    ents = _q("SELECT id, vendor_id, asset_id, serial, contract_id, level, expires FROM entitlements")
    asset_ids = {r["id"] for r in _q("SELECT id FROM assets")}
    contract_ids = {r["id"] for r in _q("SELECT id FROM contracts")}

    expiring_soon = 0
    orphan_links = 0
    for e in ents:
        ex = (e["expires"] or "").strip()[:10]
        if ex:
            try:
                if date.fromisoformat(ex) <= horizon:
                    expiring_soon += 1
                    findings.append({
                        "severity": "high",
                        "code": "ENTITLEMENT_EXPIRED_OR_30D_EXPIRY",
                        "resource": f"entitlement:{e['id']}",
                        "detail": f"Entitlement {e['id']} (serial '{e['serial']}', level '{e['level']}') expires {ex}.",
                    })
            except ValueError:
                pass
        if (e["asset_id"] and e["asset_id"] not in asset_ids) or (e["contract_id"] and e["contract_id"] not in contract_ids):
            orphan_links += 1
            findings.append({
                "severity": "medium",
                "code": "ENTITLEMENT_ORPHAN_ASSET_OR_CONTRACT",
                "resource": f"entitlement:{e['id']}",
                "detail": f"Entitlement {e['id']} references nonexistent asset_id={e['asset_id']} or contract_id={e['contract_id']}.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_entitlement_expiry_and_orphan_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "entitlements_total": len(ents),
            "expiring_soon": expiring_soon,
            "orphan_links": orphan_links,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_executive_220p_server_milestone_13_synthesis() -> dict:
    """Milestone 13.0.0-beta.1 Executive Server Risk Convergence: correlates overdue KEV CVEs with multi-signal asset exposure."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today = date.today()
    kevs = _q("SELECT cve_id, severity, kev, kev_due FROM cves WHERE kev = 1")
    open_crit_findings = _q("SELECT asset_id, COUNT(*) AS cnt FROM findings WHERE LOWER(COALESCE(status,'')) NOT IN ('closed','fixed','resolved','remediated') AND LOWER(COALESCE(severity,'')) IN ('critical','high') GROUP BY asset_id")
    open_alerts = _q("SELECT asset_id, COUNT(*) AS cnt FROM alerts WHERE COALESCE(resolved_ts,'') = '' GROUP BY asset_id")

    overdue_kevs = 0
    for k in kevs:
        kd = (k["kev_due"] or "").strip()[:10]
        if kd:
            try:
                if date.fromisoformat(kd) < today:
                    overdue_kevs += 1
                    findings.append({
                        "severity": "high",
                        "code": "MILESTONE13_OVERDUE_KEV_EXPOSURE",
                        "resource": f"cve:{k['cve_id']}",
                        "detail": f"CISA KEV {k['cve_id']} ({k['severity']}) is past due date {kd}.",
                    })
            except ValueError:
                pass

    alert_map = {r["asset_id"]: r["cnt"] for r in open_alerts if r["asset_id"]}
    converged_hosts = 0
    for r in open_crit_findings:
        aid = r["asset_id"]
        if aid and r["cnt"] >= 1 and alert_map.get(aid, 0) >= 1:
            converged_hosts += 1
            findings.append({
                "severity": "high",
                "code": "MILESTONE13_MULTI_SIGNAL_HOST_CONVERGENCE",
                "resource": f"asset:{aid}",
                "detail": f"Asset {aid} has converged risk: {r['cnt']} open Critical/High findings + {alert_map[aid]} unresolved alerts.",
            })

    ded = sum(20 for _ in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "executive_220p_server_milestone_13_synthesis",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "milestone": "13.0.0-beta.1",
            "target_server_pillars": 220,
            "overdue_kevs": overdue_kevs,
            "converged_hosts": converged_hosts,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-ticket-sla-response-and-major-incident-audit")
def api_server_ticket_sla_response_and_major_incident_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ticket_sla_response_and_major_incident_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Major Incident & Ticket SLA Response Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-change-cab-backout-and-pir-audit")
def api_server_change_cab_backout_and_pir_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_change_cab_backout_and_pir_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CAB Change Backout, Test Plan & PIR Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-contract-renewal-owner-and-tbm-audit")
def api_server_contract_renewal_owner_and_tbm_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_contract_renewal_owner_and_tbm_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("IT Contract Renewal Owner & TBM Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-entitlement-expiry-and-orphan-audit")
def api_server_entitlement_expiry_and_orphan_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_entitlement_expiry_and_orphan_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Entitlement Expiry & Orphan Link Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/executive-220p-server-milestone-13-synthesis-audit")
def api_executive_220p_server_milestone_13_synthesis_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_executive_220p_server_milestone_13_synthesis()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Executive 220-Pillar Milestone 13 Server Risk Synthesis", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_webhook_security_and_tls_audit() -> dict:
    """Audit active outbound webhooks for cleartext HTTP URLs, missing HMAC secret_enc, and blank event subscriptions."""
    from ..db import q as _q
    findings = []
    hooks = _q("SELECT id, url, secret_enc, events, active FROM webhooks")

    insecure_http = 0
    unsigned_hooks = 0
    empty_events = 0
    for h in hooks:
        if int(h["active"] or 0) == 0:
            continue
        url = (h["url"] or "").strip()
        if url.lower().startswith("http://"):
            insecure_http += 1
            findings.append({
                "severity": "high",
                "code": "WEBHOOK_CLEARTEXT_HTTP_ENDPOINT",
                "resource": f"webhook:{h['id']}",
                "detail": f"Active webhook {h['id']} uses cleartext HTTP URL '{url}'.",
            })
        if not (h["secret_enc"] or "").strip():
            unsigned_hooks += 1
            findings.append({
                "severity": "high",
                "code": "WEBHOOK_MISSING_HMAC_SECRET",
                "resource": f"webhook:{h['id']}",
                "detail": f"Active webhook {h['id']} has no HMAC signing secret configured.",
            })
        if not (h["events"] or "").strip():
            empty_events += 1
            findings.append({
                "severity": "medium",
                "code": "WEBHOOK_EMPTY_EVENT_FILTER",
                "resource": f"webhook:{h['id']}",
                "detail": f"Active webhook {h['id']} has an empty events subscription filter.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_webhook_security_and_tls_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "webhooks_total": len(hooks),
            "insecure_http": insecure_http,
            "unsigned_hooks": unsigned_hooks,
            "empty_events": empty_events,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_maint_window_governance_audit() -> dict:
    """Audit enabled maintenance windows for missing reason/who attribution, invalid start/end ordering, and empty scoped asset_ids."""
    from ..db import q as _q
    findings = []
    wins = _q("SELECT id, name, scope, asset_ids, start, end, enabled, reason, who FROM maint_windows")

    unattributed = 0
    invalid_range = 0
    empty_scope = 0
    for w in wins:
        if int(w["enabled"] or 0) == 0:
            continue
        if not (w["reason"] or "").strip() or not (w["who"] or "").strip():
            unattributed += 1
            findings.append({
                "severity": "medium",
                "code": "MAINT_WINDOW_MISSING_ATTRIBUTION",
                "resource": f"maint_window:{w['id']}",
                "detail": f"Enabled maintenance window '{w['name']}' lacks reason or creator attribution.",
            })
        st = (w["start"] or "").strip()
        en = (w["end"] or "").strip()
        if st and en and en <= st:
            invalid_range += 1
            findings.append({
                "severity": "high",
                "code": "MAINT_WINDOW_INVALID_TIME_RANGE",
                "resource": f"maint_window:{w['id']}",
                "detail": f"Maintenance window '{w['name']}' has end ({en}) <= start ({st}).",
            })
        if (w["scope"] or "").strip().lower() not in ("", "all", "global") and not (w["asset_ids"] or "").strip():
            empty_scope += 1
            findings.append({
                "severity": "medium",
                "code": "MAINT_WINDOW_EMPTY_ASSET_SCOPE",
                "resource": f"maint_window:{w['id']}",
                "detail": f"Scoped maintenance window '{w['name']}' has empty asset_ids.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_maint_window_governance_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "windows_total": len(wins),
            "unattributed": unattributed,
            "invalid_range": invalid_range,
            "empty_scope": empty_scope,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_charge_code_billing_and_expiry_audit() -> dict:
    """Audit active/billable charge codes for expiration, missing contract_id, and active projects referencing expired charge codes."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today = date.today()
    codes = _q("SELECT id, code, end_date, valid_to, status, contract_id, billable FROM charge_codes")
    projs = _q("SELECT id, name, status, charge_code_id FROM projects")

    expired_ids = set()
    expired_active = 0
    unlinked_billable = 0
    for c in codes:
        st = (c["status"] or "").strip().lower()
        if st in ("closed", "inactive", "archived"):
            continue
        ed = (c["valid_to"] or c["end_date"] or "").strip()[:10]
        if ed:
            try:
                if date.fromisoformat(ed) < today:
                    expired_ids.add(c["id"])
                    expired_active += 1
                    findings.append({
                        "severity": "high",
                        "code": "ACTIVE_CHARGE_CODE_EXPIRED",
                        "resource": f"charge_code:{c['code'] or c['id']}",
                        "detail": f"Active charge code '{c['code']}' expired on {ed}.",
                    })
            except ValueError:
                pass
        if int(c["billable"] or 0) == 1 and not c["contract_id"]:
            unlinked_billable += 1
            findings.append({
                "severity": "medium",
                "code": "BILLABLE_CHARGE_CODE_NO_CONTRACT",
                "resource": f"charge_code:{c['code'] or c['id']}",
                "detail": f"Billable charge code '{c['code']}' has no linked contract_id.",
            })

    proj_on_expired = 0
    for p in projs:
        if (p["status"] or "").strip().lower() in ("closed", "completed", "canceled"):
            continue
        if p["charge_code_id"] and p["charge_code_id"] in expired_ids:
            proj_on_expired += 1
            findings.append({
                "severity": "high",
                "code": "ACTIVE_PROJECT_ON_EXPIRED_CHARGE_CODE",
                "resource": f"project:{p['id']}",
                "detail": f"Active project '{p['name']}' bills against expired charge_code_id {p['charge_code_id']}.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_charge_code_billing_and_expiry_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "charge_codes_total": len(codes),
            "expired_active": expired_active,
            "unlinked_billable": unlinked_billable,
            "proj_on_expired": proj_on_expired,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_audit_hash_chain_and_auth_failures_audit() -> dict:
    """Audit tamper-evident audit table rows for missing hash values, unattributed actors, and failed events lacking src_ip."""
    from ..db import q as _q
    findings = []
    rows = _q("SELECT id, who, action, prev_hash, hash, outcome, src_ip FROM audit")

    missing_hash = 0
    failed_no_ip = 0
    missing_actor = 0
    for r in rows:
        if not (r["hash"] or "").strip():
            missing_hash += 1
            findings.append({
                "severity": "high",
                "code": "AUDIT_LOG_MISSING_INTEGRITY_HASH",
                "resource": f"audit:{r['id']}",
                "detail": f"Audit row {r['id']} ('{r['action']}') has no tamper-evident integrity hash.",
            })
        if (r["outcome"] or "").strip().lower() in ("fail", "failed", "denied", "error") and not (r["src_ip"] or "").strip():
            failed_no_ip += 1
            findings.append({
                "severity": "medium",
                "code": "AUDIT_FAILURE_MISSING_SRC_IP",
                "resource": f"audit:{r['id']}",
                "detail": f"Failed audit event {r['id']} ('{r['action']}') recorded no src_ip.",
            })
        if not (r["who"] or "").strip():
            missing_actor += 1
            findings.append({
                "severity": "medium",
                "code": "AUDIT_EVENT_MISSING_ACTOR",
                "resource": f"audit:{r['id']}",
                "detail": f"Audit event {r['id']} ('{r['action']}') has empty actor (who).",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_audit_hash_chain_and_auth_failures_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "audit_rows_total": len(rows),
            "missing_hash": missing_hash,
            "failed_no_ip": failed_no_ip,
            "missing_actor": missing_actor,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_project_schedule_budget_health_audit() -> dict:
    """Audit active IT projects for past-due finish dates without closed_ts, missing owner/sponsor, and funded projects lacking WBS tasks."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today = date.today()
    projs = _q("SELECT id, name, owner, sponsor, finish, status, budget_total, closed_ts FROM projects")
    task_projs = {r["project_id"] for r in _q("SELECT DISTINCT project_id FROM tasks")}

    slipped = 0
    unowned = 0
    no_wbs = 0
    for p in projs:
        if (p["status"] or "").strip().lower() in ("closed", "completed", "canceled") or (p["closed_ts"] or "").strip():
            continue
        fin = (p["finish"] or "").strip()[:10]
        if fin:
            try:
                if date.fromisoformat(fin) < today:
                    slipped += 1
                    findings.append({
                        "severity": "high",
                        "code": "ACTIVE_PROJECT_SCHEDULE_SLIP",
                        "resource": f"project:{p['id']}",
                        "detail": f"Active project '{p['name']}' is past target finish date {fin}.",
                    })
            except ValueError:
                pass
        if not (p["owner"] or "").strip() or not (p["sponsor"] or "").strip():
            unowned += 1
            findings.append({
                "severity": "medium",
                "code": "PROJECT_MISSING_OWNER_OR_SPONSOR",
                "resource": f"project:{p['id']}",
                "detail": f"Active project '{p['name']}' lacks owner or executive sponsor.",
            })
        if float(p["budget_total"] or 0.0) > 0 and p["id"] not in task_projs:
            no_wbs += 1
            findings.append({
                "severity": "medium",
                "code": "FUNDED_PROJECT_NO_WBS_TASKS",
                "resource": f"project:{p['id']}",
                "detail": f"Funded project '{p['name']}' (${float(p['budget_total'] or 0):,.2f}) has zero WBS tasks.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_project_schedule_budget_health_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "projects_total": len(projs),
            "slipped": slipped,
            "unowned": unowned,
            "no_wbs": no_wbs,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-webhook-security-and-tls-audit")
def api_server_webhook_security_and_tls_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_webhook_security_and_tls_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Outbound Webhook TLS & HMAC Security Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-maint-window-governance-audit")
def api_server_maint_window_governance_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_maint_window_governance_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Maintenance Window Governance Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-charge-code-billing-and-expiry-audit")
def api_server_charge_code_billing_and_expiry_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_charge_code_billing_and_expiry_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Charge-Code Billing & Expiry Governance Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-audit-hash-chain-and-auth-failures-audit")
def api_server_audit_hash_chain_and_auth_failures_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_audit_hash_chain_and_auth_failures_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Audit Log Hash-Chain & Failure Attribution Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-project-schedule-budget-health-audit")
def api_server_project_schedule_budget_health_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_project_schedule_budget_health_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("IT Project Schedule, Sponsorship & WBS Health Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_pam_checkout_overdue_and_ticket_audit() -> dict:
    """Audit PAM credential checkouts for overdue active checkouts, missing ticket_id/reason, and excessive reveals."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today = date.today()
    rows = _q("SELECT id, cred_id, who, reason, ticket_id, due_ts, in_ts, status, reveals FROM pam_checkouts")

    overdue = 0
    no_ticket = 0
    excessive_reveals = 0
    for r in rows:
        active = not (r["in_ts"] or "").strip() and (r["status"] or "").strip().lower() not in ("closed", "returned", "revoked")
        if active:
            dt = (r["due_ts"] or "").strip()[:10]
            if dt:
                try:
                    if date.fromisoformat(dt) < today:
                        overdue += 1
                        findings.append({
                            "severity": "high",
                            "code": "PAM_CHECKOUT_OVERDUE_ACTIVE",
                            "resource": f"pam_checkout:{r['id']}",
                            "detail": f"PAM checkout {r['id']} by '{r['who']}' is past due_ts {dt} without check-in.",
                        })
                except ValueError:
                    pass
        if not r["ticket_id"] or not (r["reason"] or "").strip():
            no_ticket += 1
            findings.append({
                "severity": "medium",
                "code": "PAM_CHECKOUT_MISSING_TICKET_OR_REASON",
                "resource": f"pam_checkout:{r['id']}",
                "detail": f"PAM checkout {r['id']} by '{r['who']}' lacks ticket_id or justification reason.",
            })
        if int(r["reveals"] or 0) >= 5:
            excessive_reveals += 1
            findings.append({
                "severity": "high",
                "code": "PAM_CHECKOUT_EXCESSIVE_SECRET_REVEALS",
                "resource": f"pam_checkout:{r['id']}",
                "detail": f"PAM checkout {r['id']} recorded {r['reveals']} secret reveals (>=5 threshold).",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_pam_checkout_overdue_and_ticket_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "checkouts_total": len(rows),
            "overdue": overdue,
            "no_ticket": no_ticket,
            "excessive_reveals": excessive_reveals,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_api_token_expiry_and_wildcard_scope_audit() -> dict:
    """Audit active API tokens for wildcard scopes, missing allow_ips restrictions, and unrevoked expired tokens."""
    from ..db import q as _q
    import time
    findings = []
    now_ts = int(time.time())
    tokens = _q("SELECT token_hash, name, scopes, exp, allow_ips, revoked FROM api_tokens")

    wildcard = 0
    no_ip_allow = 0
    expired_unrevoked = 0
    for t in tokens:
        if int(t["revoked"] or 0) == 1:
            continue
        sc = (t["scopes"] or "").strip()
        if "*" in sc:
            wildcard += 1
            findings.append({
                "severity": "high",
                "code": "API_TOKEN_WILDCARD_SCOPE",
                "resource": f"api_token:{t['name'] or t['token_hash'][:8]}",
                "detail": f"Active API token '{t['name']}' holds wildcard scope '{sc}'.",
            })
        if not (t["allow_ips"] or "").strip():
            no_ip_allow += 1
            findings.append({
                "severity": "medium",
                "code": "API_TOKEN_MISSING_IP_ALLOWLIST",
                "resource": f"api_token:{t['name'] or t['token_hash'][:8]}",
                "detail": f"Active API token '{t['name']}' has no allow_ips CIDR restriction.",
            })
        exp = t["exp"]
        if exp is not None:
            try:
                if int(exp) > 0 and int(exp) < now_ts:
                    expired_unrevoked += 1
                    findings.append({
                        "severity": "high",
                        "code": "API_TOKEN_EXPIRED_NOT_REVOKED",
                        "resource": f"api_token:{t['name'] or t['token_hash'][:8]}",
                        "detail": f"API token '{t['name']}' is past expiration timestamp {exp} without revocation.",
                    })
            except (ValueError, TypeError):
                pass

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_api_token_expiry_and_wildcard_scope_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "tokens_total": len(tokens),
            "wildcard": wildcard,
            "no_ip_allow": no_ip_allow,
            "expired_unrevoked": expired_unrevoked,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_session_hijack_and_stale_admin_audit() -> dict:
    """Audit active user_sessions for missing IP/UA fingerprinting on admin sessions and locked sessions still marked active."""
    from ..db import q as _q
    findings = []
    sessions = _q("SELECT sid, uid, role, locked_at, ip, ua, state, ended FROM user_sessions")

    unfingerprinted_admin = 0
    locked_still_active = 0
    for s in sessions:
        if (s["ended"] or "").strip() or (s["state"] or "").strip().lower() in ("ended", "closed", "revoked"):
            continue
        if (s["role"] or "").strip().lower() in ("admin", "superadmin", "owner") and (not (s["ip"] or "").strip() or not (s["ua"] or "").strip()):
            unfingerprinted_admin += 1
            findings.append({
                "severity": "high",
                "code": "ADMIN_SESSION_MISSING_IP_OR_UA",
                "resource": f"session:{s['sid'][:8]}",
                "detail": f"Active admin session for uid={s['uid']} lacks IP or User-Agent fingerprint.",
            })
        if (s["locked_at"] or "").strip() and (s["state"] or "").strip().lower() == "active":
            locked_still_active += 1
            findings.append({
                "severity": "high",
                "code": "LOCKED_SESSION_STILL_ACTIVE",
                "resource": f"session:{s['sid'][:8]}",
                "detail": f"Session for uid={s['uid']} has locked_at={s['locked_at']} but state='active'.",
            })

    ded = sum(18 for _ in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_session_hijack_and_stale_admin_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "sessions_total": len(sessions),
            "unfingerprinted_admin": unfingerprinted_admin,
            "locked_still_active": locked_still_active,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_backup_run_failure_and_detail_audit() -> dict:
    """Audit backup_runs for failed/error executions and failed runs missing diagnostic detail."""
    from ..db import q as _q
    findings = []
    runs = _q("SELECT id, job_id, ts, status, detail FROM backup_runs")

    failed_runs = 0
    missing_detail = 0
    for r in runs:
        if (r["status"] or "").strip().lower() in ("fail", "failed", "error"):
            failed_runs += 1
            findings.append({
                "severity": "high",
                "code": "BACKUP_RUN_EXECUTION_FAILED",
                "resource": f"backup_run:{r['id']}",
                "detail": f"Backup job {r['job_id']} run {r['id']} failed at {r['ts']}.",
            })
            if not (r["detail"] or "").strip():
                missing_detail += 1
                findings.append({
                    "severity": "medium",
                    "code": "BACKUP_FAILURE_MISSING_DIAGNOSTIC_DETAIL",
                    "resource": f"backup_run:{r['id']}",
                    "detail": f"Failed backup run {r['id']} recorded empty diagnostic detail.",
                })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_backup_run_failure_and_detail_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "runs_total": len(runs),
            "failed_runs": failed_runs,
            "missing_detail": missing_detail,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_fim_critical_unreviewed_drift_audit() -> dict:
    """Audit fim_events for critical unreviewed file-integrity changes and unattributed FIM drift."""
    from ..db import q as _q
    findings = []
    events = _q("SELECT id, host_id, path, change, critical, status, who, reviewed FROM fim_events")

    unreviewed_crit = 0
    unattributed = 0
    for e in events:
        if int(e["critical"] or 0) == 1 and int(e["reviewed"] or 0) == 0:
            unreviewed_crit += 1
            findings.append({
                "severity": "high",
                "code": "FIM_CRITICAL_CHANGE_UNREVIEWED",
                "resource": f"fim_event:{e['id']}",
                "detail": f"Critical FIM {e['change']} on host {e['host_id']} path '{e['path']}' is unreviewed.",
            })
        if not (e["who"] or "").strip():
            unattributed += 1
            findings.append({
                "severity": "medium",
                "code": "FIM_EVENT_MISSING_ACTOR",
                "resource": f"fim_event:{e['id']}",
                "detail": f"FIM event {e['id']} on '{e['path']}' has no attributed actor (who).",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_fim_critical_unreviewed_drift_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "events_total": len(events),
            "unreviewed_crit": unreviewed_crit,
            "unattributed": unattributed,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-pam-checkout-overdue-and-ticket-audit")
def api_server_pam_checkout_overdue_and_ticket_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_pam_checkout_overdue_and_ticket_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("PAM Checkout Overdue & Ticket Attribution Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-api-token-expiry-and-wildcard-scope-audit")
def api_server_api_token_expiry_and_wildcard_scope_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_api_token_expiry_and_wildcard_scope_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("API Token Wildcard Scope & Expiry Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-session-hijack-and-stale-admin-audit")
def api_server_session_hijack_and_stale_admin_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_session_hijack_and_stale_admin_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Admin Session Fingerprinting & Stale-Lock Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-backup-run-failure-and-detail-audit")
def api_server_backup_run_failure_and_detail_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_backup_run_failure_and_detail_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Backup Run Failure & Diagnostic Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-fim-critical-unreviewed-drift-audit")
def api_server_fim_critical_unreviewed_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fim_critical_unreviewed_drift_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Critical FIM Unreviewed Drift Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_agent_fleet_enrollment_and_key_rotation_audit() -> dict:
    """Audit active agents for pending key rotations, unlinked CMDB asset_id, and missing heartbeat/version."""
    from ..db import q as _q
    findings = []
    agents = _q("SELECT id, asset_id, hostname, version, rotate_pending, last_seen, revoked FROM agents")

    pending_rot = 0
    unlinked = 0
    no_heartbeat = 0
    for a in agents:
        if int(a["revoked"] or 0) == 1:
            continue
        if int(a["rotate_pending"] or 0) == 1:
            pending_rot += 1
            findings.append({
                "severity": "high",
                "code": "AGENT_KEY_ROTATION_PENDING",
                "resource": f"agent:{a['hostname'] or a['id']}",
                "detail": f"Active agent '{a['hostname']}' has an unfinished key rotation pending.",
            })
        if not a["asset_id"]:
            unlinked += 1
            findings.append({
                "severity": "medium",
                "code": "AGENT_UNLINKED_FROM_CMDB_ASSET",
                "resource": f"agent:{a['hostname'] or a['id']}",
                "detail": f"Active agent '{a['hostname']}' has no linked CMDB asset_id.",
            })
        if not (a["last_seen"] or "").strip() or not (a["version"] or "").strip():
            no_heartbeat += 1
            findings.append({
                "severity": "medium",
                "code": "AGENT_MISSING_HEARTBEAT_OR_VERSION",
                "resource": f"agent:{a['hostname'] or a['id']}",
                "detail": f"Active agent '{a['hostname']}' lacks last_seen heartbeat or version string.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_agent_fleet_enrollment_and_key_rotation_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "agents_total": len(agents),
            "pending_rot": pending_rot,
            "unlinked": unlinked,
            "no_heartbeat": no_heartbeat,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_patch_job_failure_and_change_link_audit() -> dict:
    """Audit patch_jobs for failed/non-zero exit_code executions and live patch jobs lacking a linked change_id."""
    from ..db import q as _q
    findings = []
    jobs = _q("SELECT id, asset_id, kind, status, change_id, exit_code FROM patch_jobs")

    failed_jobs = 0
    no_change = 0
    for j in jobs:
        ec = j["exit_code"]
        st = (j["status"] or "").strip().lower()
        if st in ("fail", "failed", "error") or (ec is not None and int(ec) != 0):
            failed_jobs += 1
            findings.append({
                "severity": "high",
                "code": "PATCH_JOB_EXECUTION_FAILED",
                "resource": f"patch_job:{j['id']}",
                "detail": f"Patch job {j['id']} ({j['kind']}) on asset {j['asset_id']} failed (status={j['status']}, exit_code={ec}).",
            })
        if not j["change_id"]:
            no_change += 1
            findings.append({
                "severity": "medium",
                "code": "PATCH_JOB_MISSING_CHANGE_ID",
                "resource": f"patch_job:{j['id']}",
                "detail": f"Patch job {j['id']} ({j['kind']}) ran without a linked CAB change_id.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_patch_job_failure_and_change_link_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "patch_jobs_total": len(jobs),
            "failed_jobs": failed_jobs,
            "no_change": no_change,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_sbom_osv_kev_and_high_epss_audit() -> dict:
    """Audit sbom_osv_findings for CISA KEV package hits and high-EPSS (>=0.5) vulnerable packages."""
    from ..db import q as _q
    findings = []
    rows = _q("SELECT id, asset_id, ecosystem, pkg_name, pkg_version, vuln_count, max_epss, kev_hits FROM sbom_osv_findings")

    kev_pkgs = 0
    high_epss_pkgs = 0
    for r in rows:
        if int(r["kev_hits"] or 0) > 0:
            kev_pkgs += 1
            findings.append({
                "severity": "high",
                "code": "SBOM_PACKAGE_CISA_KEV_HIT",
                "resource": f"sbom_pkg:{r['pkg_name']}@{r['pkg_version']}",
                "detail": f"Asset {r['asset_id']} package '{r['pkg_name']}' ({r['ecosystem']}) has {r['kev_hits']} CISA KEV hits.",
            })
        if float(r["max_epss"] or 0.0) >= 0.5:
            high_epss_pkgs += 1
            findings.append({
                "severity": "high",
                "code": "SBOM_PACKAGE_HIGH_EPSS_SCORE",
                "resource": f"sbom_pkg:{r['pkg_name']}@{r['pkg_version']}",
                "detail": f"Asset {r['asset_id']} package '{r['pkg_name']}' carries max_epss={float(r['max_epss']):.2f} (>=0.50).",
            })

    ded = sum(18 for _ in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_sbom_osv_kev_and_high_epss_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "sbom_rows_total": len(rows),
            "kev_pkgs": kev_pkgs,
            "high_epss_pkgs": high_epss_pkgs,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_container_finding_critical_remediation_audit() -> dict:
    """Audit container_findings for open Critical/High issues and open findings missing remediation guidance."""
    from ..db import q as _q
    findings = []
    rows = _q("SELECT id, workload_id, rule_id, severity, title, remediation, status FROM container_findings")

    open_high = 0
    no_remed = 0
    for r in rows:
        if (r["status"] or "").strip().lower() in ("closed", "fixed", "resolved", "remediated", "suppressed"):
            continue
        if (r["severity"] or "").strip().lower() in ("critical", "high"):
            open_high += 1
            findings.append({
                "severity": "high",
                "code": "CONTAINER_OPEN_HIGH_SEVERITY_FINDING",
                "resource": f"container_finding:{r['id']}",
                "detail": f"Workload {r['workload_id']} has open {r['severity']} finding '{r['title']}' ({r['rule_id']}).",
            })
        if not (r["remediation"] or "").strip():
            no_remed += 1
            findings.append({
                "severity": "medium",
                "code": "CONTAINER_FINDING_MISSING_REMEDIATION",
                "resource": f"container_finding:{r['id']}",
                "detail": f"Open container finding {r['id']} ({r['rule_id']}) lacks remediation guidance.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_container_finding_critical_remediation_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "container_findings_total": len(rows),
            "open_high": open_high,
            "no_remed": no_remed,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_dr_exercise_rto_rpo_sla_and_evidence_audit() -> dict:
    """Audit dr_exercises for breached RTO/RPO SLA outcomes and missing SHA-256 evidence digests."""
    from ..db import q as _q
    findings = []
    rows = _q("SELECT id, target_id, exercise_type, actual_rto_minutes, actual_rpo_minutes, sla_status, outcome, evidence_sha256 FROM dr_exercises")

    sla_breaches = 0
    missing_digest = 0
    for r in rows:
        if (r["sla_status"] or "").strip().lower() in ("breach", "breached", "fail", "failed") or (r["outcome"] or "").strip().lower() in ("fail", "failed"):
            sla_breaches += 1
            findings.append({
                "severity": "high",
                "code": "DR_EXERCISE_SLA_OR_OUTCOME_FAILED",
                "resource": f"dr_exercise:{r['id']}",
                "detail": f"DR exercise {r['id']} ({r['exercise_type']}) failed SLA/outcome (RTO={r['actual_rto_minutes']}m, RPO={r['actual_rpo_minutes']}m).",
            })
        if not (r["evidence_sha256"] or "").strip():
            missing_digest += 1
            findings.append({
                "severity": "medium",
                "code": "DR_EXERCISE_MISSING_EVIDENCE_SHA256",
                "resource": f"dr_exercise:{r['id']}",
                "detail": f"DR exercise {r['id']} ({r['exercise_type']}) has no cryptographic evidence_sha256 digest.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_dr_exercise_rto_rpo_sla_and_evidence_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "dr_exercises_total": len(rows),
            "sla_breaches": sla_breaches,
            "missing_digest": missing_digest,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-agent-fleet-enrollment-and-key-rotation-audit")
def api_server_agent_fleet_enrollment_and_key_rotation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_agent_fleet_enrollment_and_key_rotation_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Agent Fleet Key Rotation & Enrollment Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-patch-job-failure-and-change-link-audit")
def api_server_patch_job_failure_and_change_link_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_patch_job_failure_and_change_link_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Patch Job Failure & Change-Link Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-sbom-osv-kev-and-high-epss-audit")
def api_server_sbom_osv_kev_and_high_epss_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_sbom_osv_kev_and_high_epss_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("SBOM OSV KEV & High-EPSS Package Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-container-finding-critical-remediation-audit")
def api_server_container_finding_critical_remediation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_container_finding_critical_remediation_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Container Workload Critical/High Findings Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-dr-exercise-rto-rpo-sla-and-evidence-audit")
def api_server_dr_exercise_rto_rpo_sla_and_evidence_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_dr_exercise_rto_rpo_sla_and_evidence_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DR Exercise RTO/RPO SLA & Evidence Integrity Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_poam_overdue_and_milestone_drift_audit() -> dict:
    """Audit open POA&M items for overdue scheduled_completion, chronic milestone changes (>=3), and missing POC."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today = date.today()
    rows = _q("SELECT id, item_key, weakness, poc, scheduled_completion, milestone_changes, risk_level, status FROM poam_items")

    overdue = 0
    chronic_slip = 0
    no_poc = 0
    for r in rows:
        if (r["status"] or "").strip().lower() in ("closed", "completed", "resolved", "remediated"):
            continue
        sc = (r["scheduled_completion"] or "").strip()[:10]
        if sc:
            try:
                if date.fromisoformat(sc) < today:
                    overdue += 1
                    findings.append({
                        "severity": "high",
                        "code": "POAM_ITEM_OVERDUE",
                        "resource": f"poam:{r['item_key'] or r['id']}",
                        "detail": f"Open POA&M '{r['item_key']}' missed scheduled_completion {sc}.",
                    })
            except ValueError:
                pass
        if int(r["milestone_changes"] or 0) >= 3:
            chronic_slip += 1
            findings.append({
                "severity": "medium",
                "code": "POAM_CHRONIC_MILESTONE_SLIP",
                "resource": f"poam:{r['item_key'] or r['id']}",
                "detail": f"Open POA&M '{r['item_key']}' has {r['milestone_changes']} milestone changes (>=3).",
            })
        if not (r["poc"] or "").strip():
            no_poc += 1
            findings.append({
                "severity": "medium",
                "code": "POAM_ITEM_MISSING_POC",
                "resource": f"poam:{r['item_key'] or r['id']}",
                "detail": f"Open POA&M '{r['item_key']}' has no assigned POC.",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_poam_overdue_and_milestone_drift_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "poam_total": len(rows),
            "overdue": overdue,
            "chronic_slip": chronic_slip,
            "no_poc": no_poc,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_risk_waiver_expiry_and_compensating_audit() -> dict:
    """Audit approved/active risk waivers for expired expires_at and missing compensating_controls/decided_by."""
    from ..db import q as _q
    from datetime import date
    findings = []
    today = date.today()
    rows = _q("SELECT id, waiver_code, title, risk_severity, compensating_controls, expires_at, status, decided_by FROM risk_waivers")

    expired = 0
    no_comp = 0
    for r in rows:
        st = (r["status"] or "").strip().lower()
        if st in ("closed", "revoked", "rejected", "expired_closed"):
            continue
        ex = (r["expires_at"] or "").strip()[:10]
        if ex:
            try:
                if date.fromisoformat(ex) < today:
                    expired += 1
                    findings.append({
                        "severity": "high",
                        "code": "RISK_WAIVER_EXPIRED_STILL_ACTIVE",
                        "resource": f"waiver:{r['waiver_code'] or r['id']}",
                        "detail": f"Risk waiver '{r['waiver_code']}' expired on {ex} while still '{r['status']}'.",
                    })
            except ValueError:
                pass
        if (r["risk_severity"] or "").strip().lower() in ("critical", "high") and (not (r["compensating_controls"] or "").strip() or not (r["decided_by"] or "").strip()):
            no_comp += 1
            findings.append({
                "severity": "high",
                "code": "HIGH_WAIVER_MISSING_COMPENSATING_OR_APPROVER",
                "resource": f"waiver:{r['waiver_code'] or r['id']}",
                "detail": f"High/Critical waiver '{r['waiver_code']}' lacks compensating_controls or decided_by.",
            })

    ded = sum(18 for _ in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_risk_waiver_expiry_and_compensating_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "waivers_total": len(rows),
            "expired": expired,
            "no_comp": no_comp,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_host_firewall_drift_and_permissive_mode_audit() -> dict:
    """Audit host_fw_hosts for local firewall ruleset drift, disabled/permissive modes, and sync failures."""
    from ..db import q as _q
    findings = []
    rows = _q("SELECT asset_id, mode, backend, last_status, drift FROM host_fw_hosts")

    drifted = 0
    permissive = 0
    sync_fail = 0
    for r in rows:
        if int(r["drift"] or 0) == 1:
            drifted += 1
            findings.append({
                "severity": "high",
                "code": "HOST_FIREWALL_RULESET_DRIFT",
                "resource": f"host_fw:asset:{r['asset_id']}",
                "detail": f"Asset {r['asset_id']} ({r['backend']}) has unapproved local host firewall ruleset drift.",
            })
        if (r["mode"] or "").strip().lower() in ("disabled", "permissive", "off", "audit"):
            permissive += 1
            findings.append({
                "severity": "high",
                "code": "HOST_FIREWALL_NON_ENFORCING_MODE",
                "resource": f"host_fw:asset:{r['asset_id']}",
                "detail": f"Asset {r['asset_id']} host firewall is in non-enforcing mode '{r['mode']}'.",
            })
        if (r["last_status"] or "").strip().lower() in ("fail", "failed", "error"):
            sync_fail += 1
            findings.append({
                "severity": "medium",
                "code": "HOST_FIREWALL_SYNC_FAILED",
                "resource": f"host_fw:asset:{r['asset_id']}",
                "detail": f"Asset {r['asset_id']} host firewall last sync failed ('{r['last_status']}').",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_host_firewall_drift_and_permissive_mode_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "host_fw_total": len(rows),
            "drifted": drifted,
            "permissive": permissive,
            "sync_fail": sync_fail,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_stig_rereview_and_open_cat1_audit() -> dict:
    """Audit stig_reviews for pending re-reviews and open STIG findings missing reviewer comments or attribution."""
    from ..db import q as _q
    findings = []
    rows = _q("SELECT id, asset_id, rule_ver, status, comments, who, needs_rereview FROM stig_reviews")

    needs_rr = 0
    unattributed_open = 0
    for r in rows:
        if int(r["needs_rereview"] or 0) == 1:
            needs_rr += 1
            findings.append({
                "severity": "high",
                "code": "STIG_REVIEW_NEEDS_REREVIEW",
                "resource": f"stig_review:{r['id']}",
                "detail": f"STIG review {r['id']} ({r['rule_ver']}) on asset {r['asset_id']} requires re-review.",
            })
        if (r["status"] or "").strip().lower() in ("open", "not_reviewed", "fail") and (not (r["comments"] or "").strip() or not (r["who"] or "").strip()):
            unattributed_open += 1
            findings.append({
                "severity": "medium",
                "code": "STIG_OPEN_FINDING_UNATTRIBUTED",
                "resource": f"stig_review:{r['id']}",
                "detail": f"Open STIG review {r['id']} ({r['rule_ver']}) lacks reviewer comments or actor (who).",
            })

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_stig_rereview_and_open_cat1_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "stig_reviews_total": len(rows),
            "needs_rr": needs_rr,
            "unattributed_open": unattributed_open,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


def audit_server_ct_log_shadow_cert_cmdb_gap_audit() -> dict:
    """Audit cert_ct_discoveries for shadow TLS certificates untracked in CMDB and 14-day expiring CT certs."""
    from ..db import q as _q
    from datetime import date, timedelta
    findings = []
    horizon = date.today() + timedelta(days=14)
    rows = _q("SELECT id, domain, common_name, issuer, not_after, tracked_in_cmdb FROM cert_ct_discoveries")

    shadow_certs = 0
    imminent = 0
    for r in rows:
        if int(r["tracked_in_cmdb"] or 0) == 0:
            shadow_certs += 1
            findings.append({
                "severity": "high",
                "code": "CT_LOG_SHADOW_CERT_UNTRACKED_IN_CMDB",
                "resource": f"ct_cert:{r['common_name'] or r['domain']}",
                "detail": f"CT-discovered certificate for '{r['common_name'] or r['domain']}' (issuer '{r['issuer']}') is untracked in CMDB.",
            })
        na = (r["not_after"] or "").strip()[:10]
        if na:
            try:
                if date.fromisoformat(na) <= horizon:
                    imminent += 1
                    findings.append({
                        "severity": "medium",
                        "code": "CT_LOG_CERT_IMMINENT_14D_EXPIRY",
                        "resource": f"ct_cert:{r['common_name'] or r['domain']}",
                        "detail": f"CT-discovered certificate for '{r['common_name'] or r['domain']}' expires {na} (<=14d).",
                    })
            except ValueError:
                pass

    ded = sum(18 if f["severity"] == "high" else 10 for f in findings)
    score = max(0, 100 - ded)
    return {
        "pillar": "server_ct_log_shadow_cert_cmdb_gap_audit",
        "score": score,
        "status": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "summary": {
            "ct_certs_total": len(rows),
            "shadow_certs": shadow_certs,
            "imminent": imminent,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-poam-overdue-and-milestone-drift-audit")
def api_server_poam_overdue_and_milestone_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_poam_overdue_and_milestone_drift_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("POA&M Overdue & Milestone Drift Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-risk-waiver-expiry-and-compensating-audit")
def api_server_risk_waiver_expiry_and_compensating_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_risk_waiver_expiry_and_compensating_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Risk Waiver Expiry & Compensating Controls Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-host-firewall-drift-and-permissive-mode-audit")
def api_server_host_firewall_drift_and_permissive_mode_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_host_firewall_drift_and_permissive_mode_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Host Firewall Drift & Permissive Mode Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-stig-rereview-and-open-cat1-audit")
def api_server_stig_rereview_and_open_cat1_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_stig_rereview_and_open_cat1_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DISA STIG Re-Review & Attribution Audit", data), media_type="text/markdown")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-ct-log-shadow-cert-cmdb-gap-audit")
def api_server_ct_log_shadow_cert_cmdb_gap_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ct_log_shadow_cert_cmdb_gap_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CT Log Shadow Certificate & CMDB Gap Audit", data), media_type="text/markdown")
    return JSONResponse(data)


def audit_server_vault_credential_rotation_and_sudo_pam_audit() -> dict:
    """Pillar 241: Audit vault_creds for overdue rotation, missing rotation policy & sudo credentials without PAM checkout/auto-rotate."""
    import datetime as _dt
    from ..db import q as _q
    today = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")
    rows = _q(
        "SELECT id, name, kind, username, sudo, rotate_days, rotation_due, checkout_required, rotate_on_checkin "
        "FROM vault_creds ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    overdue = no_policy = sudo_unprotected = 0
    for r in rows:
        cid = r["id"]
        name = (r["name"] or f"cred-{cid}").strip()
        due = (r["rotation_due"] or "").strip()[:10]
        rot_days = int(r["rotate_days"] or 0)
        is_sudo = int(r["sudo"] or 0)
        chk_req = int(r["checkout_required"] or 0)
        rot_chk = int(r["rotate_on_checkin"] or 0)
        if due and due < today:
            overdue += 1
            findings.append({
                "severity": "critical",
                "code": "VAULT_CRED_ROTATION_OVERDUE",
                "resource": name,
                "detail": f"Vault credential {name} rotation was due {due} (< {today})",
                "remediation": "Rotate the credential immediately and verify automated rotation schedule.",
            })
        elif rot_days <= 0:
            no_policy += 1
            findings.append({
                "severity": "medium",
                "code": "VAULT_CRED_NO_ROTATION_POLICY",
                "resource": name,
                "detail": f"Vault credential {name} has no periodic rotation interval (rotate_days={rot_days})",
                "remediation": "Configure rotate_days <= 90 (or <= 30 for privileged sudo credentials).",
            })
        if is_sudo and (not chk_req or not rot_chk):
            sudo_unprotected += 1
            findings.append({
                "severity": "high",
                "code": "VAULT_SUDO_CRED_WITHOUT_PAM_GUARD",
                "resource": name,
                "detail": f"Sudo-enabled vault credential {name} lacks checkout_required={chk_req} or rotate_on_checkin={rot_chk}",
                "remediation": "Enable checkout_required=1 and rotate_on_checkin=1 on all sudo-capable vault credentials.",
            })
    penalty = overdue * 20 + sudo_unprotected * 15 + no_policy * 6
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and overdue == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_vault_credential_rotation_and_sudo_pam_audit",
        "title": "Vault Credential Overdue Rotation & Sudo PAM Checkout",
        "framework": "NIST IA-5 / PAM Credential Governance",
        "score": score,
        "status": status,
        "summary": {
            "total_vault_creds": len(rows),
            "overdue_rotation": overdue,
            "missing_rotation_policy": no_policy,
            "sudo_unprotected": sudo_unprotected,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_agent_local_cert_expiry_and_selfsigned_audit() -> dict:
    """Pillar 242: Audit agent_local_certs for expired, expiring <= 30d, and self-signed endpoint TLS certificates."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, asset_id, path, subject, issuer, not_after, days_left "
        "FROM agent_local_certs ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    expired = expiring_soon = self_signed = 0
    for r in rows:
        res = f"asset-{r['asset_id']}:{r['path']}"
        dl = r["days_left"]
        subj = (r["subject"] or "").strip()
        iss = (r["issuer"] or "").strip()
        if dl is not None and int(dl) <= 0:
            expired += 1
            findings.append({
                "severity": "critical",
                "code": "AGENT_LOCAL_CERT_EXPIRED",
                "resource": res,
                "detail": f"Endpoint certificate at {res} is expired (days_left={dl}, not_after={r['not_after'] or ''})",
                "remediation": "Renew and deploy a CA-issued certificate on the host immediately.",
            })
        elif dl is not None and int(dl) <= 30:
            expiring_soon += 1
            findings.append({
                "severity": "high",
                "code": "AGENT_LOCAL_CERT_EXPIRING_30D",
                "resource": res,
                "detail": f"Endpoint certificate at {res} expires in {dl} day(s) (not_after={r['not_after'] or ''})",
                "remediation": "Trigger automated ACME/PKI renewal before the 30-day threshold.",
            })
        if subj and iss and subj.lower() == iss.lower():
            self_signed += 1
            findings.append({
                "severity": "medium",
                "code": "AGENT_LOCAL_CERT_SELF_SIGNED",
                "resource": res,
                "detail": f"Endpoint certificate at {res} is self-signed (subject=issuer={subj[:80]})",
                "remediation": "Replace self-signed certificates with enterprise CA-signed certificates.",
            })
    penalty = expired * 20 + expiring_soon * 12 + self_signed * 8
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and expired == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_agent_local_cert_expiry_and_selfsigned_audit",
        "title": "Endpoint Local TLS Cert Expiry & Self-Signed Hygiene",
        "framework": "NIST SC-12 / Endpoint PKI Lifecycle",
        "score": score,
        "status": status,
        "summary": {
            "total_local_certs": len(rows),
            "expired": expired,
            "expiring_30d": expiring_soon,
            "self_signed": self_signed,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_agent_script_job_approval_and_failure_audit() -> dict:
    """Pillar 243: Audit agent_script_jobs for high/critical scripts without dual-control approval, missing ticket_ref, or non-zero exit_code."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, asset_id, script_slug, risk_tier, ticket_ref, status, requested_by, approved_by, exit_code "
        "FROM agent_script_jobs ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    no_dual_approval = missing_ticket = failed_jobs = 0
    for r in rows:
        res = f"job-{r['id']}:{r['script_slug']}@asset-{r['asset_id']}"
        tier = (r["risk_tier"] or "").strip().lower()
        st = (r["status"] or "").strip().lower()
        req_by = (r["requested_by"] or "").strip().lower()
        app_by = (r["approved_by"] or "").strip().lower()
        ticket = (r["ticket_ref"] or "").strip()
        ec = r["exit_code"]
        if tier in ("high", "critical", "privileged") and st in ("dispatched", "running", "completed", "failed"):
            if not app_by or app_by == req_by:
                no_dual_approval += 1
                findings.append({
                    "severity": "critical",
                    "code": "AGENT_SCRIPT_MISSING_DUAL_APPROVAL",
                    "resource": res,
                    "detail": f"High-risk script job {res} (tier={tier}, status={st}) lacks independent dual-control approval",
                    "remediation": "Require an independent approver (approved_by != requested_by) before dispatching privileged scripts.",
                })
            if not ticket:
                missing_ticket += 1
                findings.append({
                    "severity": "medium",
                    "code": "AGENT_SCRIPT_MISSING_TICKET_REF",
                    "resource": res,
                    "detail": f"High-risk script job {res} has no linked change/incident ticket_ref",
                    "remediation": "Attach an authorized change or incident ticket reference to every privileged script execution.",
                })
        if st == "failed" or (ec is not None and int(ec) != 0):
            failed_jobs += 1
            findings.append({
                "severity": "high",
                "code": "AGENT_SCRIPT_JOB_FAILED",
                "resource": res,
                "detail": f"Remote script job {res} failed (status={st}, exit_code={ec})",
                "remediation": "Inspect stderr output, verify target host state, and re-run after fixing the root cause.",
            })
    penalty = no_dual_approval * 20 + failed_jobs * 12 + missing_ticket * 6
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and no_dual_approval == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_agent_script_job_approval_and_failure_audit",
        "title": "Remote Agent Script Dual-Control Approval & Exit Status",
        "framework": "NIST CM-3 / Privileged Automation Control",
        "score": score,
        "status": status,
        "summary": {
            "total_script_jobs": len(rows),
            "missing_dual_approval": no_dual_approval,
            "missing_ticket_ref": missing_ticket,
            "failed_jobs": failed_jobs,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_host_security_patch_backlog_and_reboot_audit() -> dict:
    """Pillar 244: Audit asset_patch_status for pending security updates, reboot_required hosts, and patch check errors."""
    from ..db import q as _q
    rows = _q(
        "SELECT asset_id, os_name, os_version, pending_total, pending_security, pending_error, reboot_required "
        "FROM asset_patch_status ORDER BY asset_id ASC LIMIT 2000"
    )
    findings = []
    sec_backlog = reboot_pending = check_errors = 0
    for r in rows:
        res = f"asset-{r['asset_id']} ({r['os_name'] or 'unknown'} {r['os_version'] or ''})".strip()
        psec = int(r["pending_security"] or 0)
        reb = int(r["reboot_required"] or 0)
        perr = (r["pending_error"] or "").strip()
        if psec > 0:
            sec_backlog += 1
            findings.append({
                "severity": "critical" if psec >= 5 else "high",
                "code": "HOST_SECURITY_PATCH_BACKLOG",
                "resource": res,
                "detail": f"Host {res} has {psec} pending security update(s) (total={int(r['pending_total'] or 0)})",
                "remediation": "Schedule and apply pending security updates within SLA.",
            })
        if reb:
            reboot_pending += 1
            findings.append({
                "severity": "medium",
                "code": "HOST_REBOOT_REQUIRED",
                "resource": res,
                "detail": f"Host {res} requires a reboot to activate patched kernel/libraries",
                "remediation": "Drain workload and reboot host during the next approved maintenance window.",
            })
        if perr:
            check_errors += 1
            findings.append({
                "severity": "high",
                "code": "HOST_PATCH_CHECK_ERROR",
                "resource": res,
                "detail": f"Host {res} patch inventory check failed: {perr[:120]}",
                "remediation": "Restore repository/agent connectivity and re-run patch inventory.",
            })
    penalty = sec_backlog * 15 + check_errors * 12 + reboot_pending * 6
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and sec_backlog == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_host_security_patch_backlog_and_reboot_audit",
        "title": "Host OS Security Patch Backlog, Reboot Pending & Errors",
        "framework": "CIS 7 / NIST SI-2 Flaw Remediation",
        "score": score,
        "status": status,
        "summary": {
            "total_hosts": len(rows),
            "hosts_with_security_backlog": sec_backlog,
            "hosts_reboot_required": reboot_pending,
            "hosts_with_check_error": check_errors,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_access_review_campaign_overdue_and_attestation_audit() -> dict:
    """Pillar 245: Audit access_review_campaigns for overdue open campaigns and completed campaigns missing SHA-256 report digest or evidence."""
    import datetime as _dt
    from ..db import q as _q
    today = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")
    rows = _q(
        "SELECT id, title, cadence, due_date, status, completed_by, evidence_artifact_id, report_sha256 "
        "FROM access_review_campaigns ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    overdue = missing_attestation = 0
    for r in rows:
        res = f"campaign-{r['id']}:{(r['title'] or '').strip()[:60]}"
        st = (r["status"] or "").strip().lower()
        due = (r["due_date"] or "").strip()[:10]
        sha = (r["report_sha256"] or "").strip()
        ev = r["evidence_artifact_id"]
        if st != "completed" and due and due < today:
            overdue += 1
            findings.append({
                "severity": "critical",
                "code": "ACCESS_REVIEW_CAMPAIGN_OVERDUE",
                "resource": res,
                "detail": f"Access review campaign {res} (status={st}) is overdue since {due} (< {today})",
                "remediation": "Complete manager/owner privilege attestations and revoke unapproved access immediately.",
            })
        elif st == "completed" and (not sha or ev is None):
            missing_attestation += 1
            findings.append({
                "severity": "high",
                "code": "ACCESS_REVIEW_MISSING_EVIDENCE_DIGEST",
                "resource": res,
                "detail": f"Completed access review {res} lacks immutable SHA-256 report digest or linked evidence_artifact_id",
                "remediation": "Generate and seal the signed SHA-256 access review attestation artifact.",
            })
    penalty = overdue * 20 + missing_attestation * 15
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and overdue == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_access_review_campaign_overdue_and_attestation_audit",
        "title": "Access Review Overdue Campaigns & SHA-256 Attestation",
        "framework": "SOC 2 CC6.2 / NIST AC-2(3) Access Reviews",
        "score": score,
        "status": status,
        "summary": {
            "total_campaigns": len(rows),
            "overdue_campaigns": overdue,
            "missing_attestation_evidence": missing_attestation,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-vault-credential-rotation-and-sudo-pam-audit")
async def api_server_vault_credential_rotation_and_sudo_pam_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_vault_credential_rotation_and_sudo_pam_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-agent-local-cert-expiry-and-selfsigned-audit")
async def api_server_agent_local_cert_expiry_and_selfsigned_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_agent_local_cert_expiry_and_selfsigned_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-agent-script-job-approval-and-failure-audit")
async def api_server_agent_script_job_approval_and_failure_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_agent_script_job_approval_and_failure_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-host-security-patch-backlog-and-reboot-audit")
async def api_server_host_security_patch_backlog_and_reboot_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_host_security_patch_backlog_and_reboot_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-access-review-campaign-overdue-and-attestation-audit")
async def api_server_access_review_campaign_overdue_and_attestation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_access_review_campaign_overdue_and_attestation_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


def audit_server_agent_exposed_wildcard_listeners_audit() -> dict:
    """Pillar 246: Audit agent_listeners for risky cleartext/DB/admin ports bound to wildcard interfaces and unattributed sockets."""
    from ..db import q as _q
    risky_ports = {21, 23, 69, 111, 445, 2375, 3306, 5432, 6379, 9200, 11211, 27017}
    rows = _q(
        "SELECT id, asset_id, proto, bind_addr, port, process_name, unit_name, state "
        "FROM agent_listeners ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    risky_wildcard = unattributed = 0
    for r in rows:
        ba = (r["bind_addr"] or "").strip()
        port = int(r["port"] or 0)
        proc = (r["process_name"] or "").strip()
        res = f"asset-{r['asset_id']}:{r['proto']}/{ba}:{port}"
        if ba in ("0.0.0.0", "::", "*") and port in risky_ports:
            risky_wildcard += 1
            findings.append({
                "severity": "critical" if port in (23, 2375, 6379, 11211, 27017) else "high",
                "code": "AGENT_RISKY_WILDCARD_LISTENER",
                "resource": res,
                "detail": f"Risky service port {port} ({proc or 'unknown'}) bound to wildcard {ba} on asset-{r['asset_id']}",
                "remediation": "Bind administrative/datastore sockets to loopback or a restricted management VLAN interface.",
            })
        if not proc:
            unattributed += 1
            findings.append({
                "severity": "medium",
                "code": "AGENT_UNATTRIBUTED_LISTENER",
                "resource": res,
                "detail": f"Listening socket {res} has no attributed process_name",
                "remediation": "Inspect socket ownership on the host and ensure agent telemetry captures process metadata.",
            })
    penalty = risky_wildcard * 20 + unattributed * 6
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and risky_wildcard == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_agent_exposed_wildcard_listeners_audit",
        "title": "Endpoint Risky Wildcard Listening Ports & Unattributed Sockets",
        "framework": "CIS 4 / NIST CM-7 Least Functionality",
        "score": score,
        "status": status,
        "summary": {
            "total_listeners": len(rows),
            "risky_wildcard_listeners": risky_wildcard,
            "unattributed_listeners": unattributed,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_agent_endpoint_hygiene_critical_findings_audit() -> dict:
    """Pillar 247: Audit agent_hygiene for critical and high endpoint host-hygiene findings."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, asset_id, kind, principal, detail, severity "
        "FROM agent_hygiene ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    crit = high = 0
    for r in rows:
        sev = (r["severity"] or "").strip().lower()
        res = f"asset-{r['asset_id']}:{r['kind']}:{r['principal'] or 'host'}"
        if sev in ("critical", "crit"):
            crit += 1
            findings.append({
                "severity": "critical",
                "code": "AGENT_HYGIENE_CRITICAL_FINDING",
                "resource": res,
                "detail": f"Critical endpoint hygiene finding on {res}: {(r['detail'] or '')[:140]}",
                "remediation": "Remediate the critical host hygiene defect and re-verify via endpoint agent scan.",
            })
        elif sev == "high":
            high += 1
            findings.append({
                "severity": "high",
                "code": "AGENT_HYGIENE_HIGH_FINDING",
                "resource": res,
                "detail": f"High endpoint hygiene finding on {res}: {(r['detail'] or '')[:140]}",
                "remediation": "Resolve the high-severity host configuration drift within SLA.",
            })
    penalty = crit * 20 + high * 12
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and crit == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_agent_endpoint_hygiene_critical_findings_audit",
        "title": "Endpoint Host Hygiene Critical & High Findings",
        "framework": "CIS 5 / NIST CM-6 Endpoint Hardening",
        "score": score,
        "status": status,
        "summary": {
            "total_hygiene_records": len(rows),
            "critical_findings": crit,
            "high_findings": high,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_ssp_control_narrative_evidence_and_poam_audit() -> dict:
    """Pillar 248: Audit ssp_control_narratives for implemented controls missing narrative/evidence and planned/partial controls missing POA&M."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, control_id, framework, implementation_status, narrative_text, linked_evidence_ids, linked_poam_ids "
        "FROM ssp_control_narratives ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    missing_narr = missing_ev = missing_poam = 0
    for r in rows:
        res = f"{r['framework']}:{r['control_id']}"
        st = (r["implementation_status"] or "").strip().lower()
        narr = (r["narrative_text"] or "").strip()
        ev = (r["linked_evidence_ids"] or "").strip()
        poam = (r["linked_poam_ids"] or "").strip()
        if st == "implemented":
            if not narr:
                missing_narr += 1
                findings.append({
                    "severity": "high",
                    "code": "SSP_IMPLEMENTED_MISSING_NARRATIVE",
                    "resource": res,
                    "detail": f"SSP control {res} is marked implemented but has an empty narrative_text",
                    "remediation": "Document the control implementation statement and responsible roles in the SSP.",
                })
            if ev in ("", "[]"):
                missing_ev += 1
                findings.append({
                    "severity": "medium",
                    "code": "SSP_IMPLEMENTED_MISSING_EVIDENCE",
                    "resource": res,
                    "detail": f"SSP control {res} is marked implemented with no linked_evidence_ids",
                    "remediation": "Attach automated or attested evidence artifacts to the SSP control.",
                })
        elif st in ("planned", "partially_implemented", "partial"):
            if poam in ("", "[]"):
                missing_poam += 1
                findings.append({
                    "severity": "high",
                    "code": "SSP_PLANNED_MISSING_POAM",
                    "resource": res,
                    "detail": f"SSP control {res} (status={st}) has no linked POA&M item",
                    "remediation": "Link an active POA&M milestone item to track remediation to completion.",
                })
    penalty = missing_narr * 15 + missing_poam * 15 + missing_ev * 8
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and missing_narr == 0 and missing_poam == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_ssp_control_narrative_evidence_and_poam_audit",
        "title": "SSP Control Narrative Completeness, Evidence & POA&M Links",
        "framework": "FedRAMP SSP / NIST PL-2 System Security Plan",
        "score": score,
        "status": status,
        "summary": {
            "total_ssp_controls": len(rows),
            "missing_narrative": missing_narr,
            "missing_evidence": missing_ev,
            "missing_poam": missing_poam,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_ad_directory_ldaps_tls_and_ca_pinning_audit() -> dict:
    """Pillar 249: Audit ad_dirs for cleartext ldap:// binds and ldaps:// binds missing a pinned CA bundle."""
    from ..db import q as _q
    rows = _q("SELECT id, name, url, ca_file FROM ad_dirs ORDER BY id DESC LIMIT 500")
    findings = []
    cleartext = unpinned_ca = 0
    for r in rows:
        res = f"ad-{r['id']}:{r['name']}"
        url = (r["url"] or "").strip()
        ca = (r["ca_file"] or "").strip()
        if url.lower().startswith("ldap://"):
            cleartext += 1
            findings.append({
                "severity": "critical",
                "code": "AD_DIRECTORY_CLEARTEXT_LDAP",
                "resource": res,
                "detail": f"Directory connector {res} uses cleartext LDAP URL ({url[:80]})",
                "remediation": "Switch directory connector to ldaps:// (TCP 636) with TLS 1.2+ and pinned enterprise CA.",
            })
        elif url.lower().startswith("ldaps://") and not ca:
            unpinned_ca += 1
            findings.append({
                "severity": "medium",
                "code": "AD_DIRECTORY_LDAPS_UNPINNED_CA",
                "resource": res,
                "detail": f"LDAPS directory connector {res} does not pin a dedicated ca_file",
                "remediation": "Configure ca_file with the enterprise Active Directory root/issuing CA certificate.",
            })
    penalty = cleartext * 25 + unpinned_ca * 8
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and cleartext == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_ad_directory_ldaps_tls_and_ca_pinning_audit",
        "title": "Active Directory LDAPS Transport Security & CA Pinning",
        "framework": "NIST SC-8 / Directory Bind Hardening",
        "score": score,
        "status": status,
        "summary": {
            "total_directories": len(rows),
            "cleartext_ldap": cleartext,
            "unpinned_ldaps_ca": unpinned_ca,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_aws_cloud_posture_critical_findings_audit() -> dict:
    """Pillar 250: Audit aws_posture_findings for failed critical and high cloud security posture checks."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, service, check_id, title, resource_id, status, severity, remediation "
        "FROM aws_posture_findings ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    crit_fail = high_fail = 0
    for r in rows:
        st = (r["status"] or "").strip().lower()
        sev = (r["severity"] or "").strip().lower()
        if st not in ("fail", "failed", "non_compliant", "open"):
            continue
        res = f"aws:{r['service']}:{r['check_id']}:{r['resource_id']}"
        if sev in ("critical", "crit"):
            crit_fail += 1
            findings.append({
                "severity": "critical",
                "code": "AWS_POSTURE_CRITICAL_FAIL",
                "resource": res,
                "detail": f"Critical AWS posture failure on {res}: {(r['title'] or '')[:120]}",
                "remediation": (r["remediation"] or "Apply AWS security baseline remediation immediately.")[:160],
            })
        elif sev == "high":
            high_fail += 1
            findings.append({
                "severity": "high",
                "code": "AWS_POSTURE_HIGH_FAIL",
                "resource": res,
                "detail": f"High AWS posture failure on {res}: {(r['title'] or '')[:120]}",
                "remediation": (r["remediation"] or "Remediate the AWS cloud posture misconfiguration within SLA.")[:160],
            })
    penalty = crit_fail * 20 + high_fail * 12
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and crit_fail == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_aws_cloud_posture_critical_findings_audit",
        "title": "AWS Cloud Posture Critical & High Failed Checks",
        "framework": "CIS AWS Foundations / NIST CM-6 Cloud Posture",
        "score": score,
        "status": status,
        "summary": {
            "total_aws_checks": len(rows),
            "critical_failures": crit_fail,
            "high_failures": high_fail,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-agent-exposed-wildcard-listeners-audit")
async def api_server_agent_exposed_wildcard_listeners_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_agent_exposed_wildcard_listeners_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-agent-endpoint-hygiene-critical-findings-audit")
async def api_server_agent_endpoint_hygiene_critical_findings_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_agent_endpoint_hygiene_critical_findings_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-ssp-control-narrative-evidence-and-poam-audit")
async def api_server_ssp_control_narrative_evidence_and_poam_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_ssp_control_narrative_evidence_and_poam_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-ad-directory-ldaps-tls-and-ca-pinning-audit")
async def api_server_ad_directory_ldaps_tls_and_ca_pinning_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_ad_directory_ldaps_tls_and_ca_pinning_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-aws-cloud-posture-critical-findings-audit")
async def api_server_aws_cloud_posture_critical_findings_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_aws_cloud_posture_critical_findings_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


def audit_server_agent_enrollment_token_hygiene_audit() -> dict:
    """Pillar 251: Audit agent_enrollments for unrevoked expired tokens, missing expiry, and unlimited/excessive max_uses."""
    import datetime as _dt
    from ..db import q as _q
    today = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")
    rows = _q(
        "SELECT id, name, platform, expires, max_uses, uses, revoked "
        "FROM agent_enrollments ORDER BY id DESC LIMIT 1000"
    )
    findings = []
    expired_active = no_expiry = excessive_uses = 0
    for r in rows:
        if int(r["revoked"] or 0):
            continue
        res = f"enroll-{r['id']}:{(r['name'] or 'token').strip()}"
        exp = (r["expires"] or "").strip()[:10]
        mu = int(r["max_uses"] or 0)
        if exp and exp < today:
            expired_active += 1
            findings.append({
                "severity": "high",
                "code": "AGENT_ENROLL_TOKEN_EXPIRED_UNREVOKED",
                "resource": res,
                "detail": f"Unrevoked agent enrollment token {res} expired on {exp} (< {today})",
                "remediation": "Revoke expired enrollment tokens immediately to prevent stale bootstrap reuse.",
            })
        elif not exp:
            no_expiry += 1
            findings.append({
                "severity": "critical",
                "code": "AGENT_ENROLL_TOKEN_NO_EXPIRY",
                "resource": res,
                "detail": f"Active agent enrollment token {res} has no expiration timestamp",
                "remediation": "Enforce short-lived TTL (<= 24h) on every agent enrollment token.",
            })
        if mu <= 0 or mu > 50:
            excessive_uses += 1
            findings.append({
                "severity": "high",
                "code": "AGENT_ENROLL_TOKEN_EXCESSIVE_MAX_USES",
                "resource": res,
                "detail": f"Active agent enrollment token {res} allows excessive or unlimited uses (max_uses={mu})",
                "remediation": "Scope enrollment tokens to single-use (max_uses=1) or bounded batch counts (<= 50).",
            })
    penalty = no_expiry * 20 + expired_active * 12 + excessive_uses * 12
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and no_expiry == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_agent_enrollment_token_hygiene_audit",
        "title": "Agent Enrollment Token Expiry, Revocation & Use-Cap Hygiene",
        "framework": "NIST IA-5 / Zero-Trust Agent Onboarding",
        "score": score,
        "status": status,
        "summary": {
            "total_enrollment_tokens": len(rows),
            "expired_unrevoked": expired_active,
            "missing_expiry": no_expiry,
            "excessive_max_uses": excessive_uses,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_asset_eol_lifecycle_and_unaccepted_drift_audit() -> dict:
    """Pillar 252: Audit asset_lifecycle for past EOL/EOS dates, upcoming 90-day EOL, and unaccepted lifecycle records."""
    import datetime as _dt
    from ..db import q as _q
    now = _dt.datetime.now(_dt.timezone.utc)
    today = now.strftime("%Y-%m-%d")
    cut90 = (now + _dt.timedelta(days=90)).strftime("%Y-%m-%d")
    rows = _q(
        "SELECT id, asset_id, scope, field, date, vendor_term, accepted_ts "
        "FROM asset_lifecycle ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    past_eol = upcoming_90d = unaccepted = 0
    for r in rows:
        res = f"asset-{r['asset_id']}:{r['scope']}:{r['field']}"
        dt_str = (r["date"] or "").strip()[:10]
        acc = (r["accepted_ts"] or "").strip()
        if dt_str and dt_str < today:
            past_eol += 1
            findings.append({
                "severity": "critical",
                "code": "ASSET_LIFECYCLE_PAST_EOL",
                "resource": res,
                "detail": f"Asset lifecycle {res} ({r['vendor_term'] or 'EOL'}) passed on {dt_str} (< {today})",
                "remediation": "Upgrade, replace, or isolate the end-of-life component under a formal compensating control.",
            })
        elif dt_str and dt_str <= cut90:
            upcoming_90d += 1
            findings.append({
                "severity": "high",
                "code": "ASSET_LIFECYCLE_EOL_WITHIN_90D",
                "resource": res,
                "detail": f"Asset lifecycle {res} reaches {r['vendor_term'] or 'EOL'} on {dt_str} (within 90 days)",
                "remediation": "Open a refresh/upgrade project and budget replacement before vendor support ends.",
            })
        if not acc:
            unaccepted += 1
            findings.append({
                "severity": "medium",
                "code": "ASSET_LIFECYCLE_UNACCEPTED",
                "resource": res,
                "detail": f"Asset lifecycle record {res} (date={dt_str or 'unset'}) has not been reviewed/accepted by an owner",
                "remediation": "Verify vendor lifecycle date and record owner acceptance.",
            })
    penalty = past_eol * 20 + upcoming_90d * 10 + unaccepted * 5
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and past_eol == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_asset_eol_lifecycle_and_unaccepted_drift_audit",
        "title": "Asset Hardware/OS EOL Lifecycle & Unaccepted Vendor Dates",
        "framework": "NIST SA-22 / Unsupported System Components",
        "score": score,
        "status": status,
        "summary": {
            "total_lifecycle_records": len(rows),
            "past_eol": past_eol,
            "upcoming_90d_eol": upcoming_90d,
            "unaccepted_records": unaccepted,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_asset_compliance_scan_score_and_staleness_audit() -> dict:
    """Pillar 253: Audit asset_scan for failing CIS/OSCAP benchmark scores (<70), degraded scores (<85), and scans stale >30 days."""
    import datetime as _dt
    from ..db import q as _q
    cutoff30 = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=30)).strftime("%Y-%m-%d")
    rows = _q(
        "SELECT asset_id, last_scan, os, profile, score "
        "FROM asset_scan ORDER BY asset_id ASC LIMIT 2000"
    )
    findings = []
    failing = degraded = stale = 0
    for r in rows:
        res = f"asset-{r['asset_id']} ({r['os'] or 'unknown'} / {r['profile'] or 'default'})"
        sc = r["score"]
        ls = (r["last_scan"] or "").strip()[:10]
        if sc is not None and int(sc) < 70:
            failing += 1
            findings.append({
                "severity": "critical",
                "code": "ASSET_COMPLIANCE_SCAN_FAILING_SCORE",
                "resource": res,
                "detail": f"Host {res} compliance benchmark score is {sc}/100 (< 70 threshold)",
                "remediation": "Apply CIS/STIG hardening remediation playbook and re-scan the host.",
            })
        elif sc is not None and int(sc) < 85:
            degraded += 1
            findings.append({
                "severity": "high",
                "code": "ASSET_COMPLIANCE_SCAN_DEGRADED_SCORE",
                "resource": res,
                "detail": f"Host {res} compliance benchmark score is {sc}/100 (< 85 target)",
                "remediation": "Review failed benchmark rules and close non-compliant items.",
            })
        if not ls or ls < cutoff30:
            stale += 1
            findings.append({
                "severity": "medium",
                "code": "ASSET_COMPLIANCE_SCAN_STALE_30D",
                "resource": res,
                "detail": f"Host {res} last compliance scan was {ls or 'never'} (< {cutoff30})",
                "remediation": "Trigger an on-demand compliance scan and verify scheduled scan cadence.",
            })
    penalty = failing * 20 + degraded * 10 + stale * 6
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and failing == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_asset_compliance_scan_score_and_staleness_audit",
        "title": "Host Compliance Benchmark Scan Score & 30-Day Staleness",
        "framework": "CIS Benchmarks / NIST CA-7 Continuous Monitoring",
        "score": score,
        "status": status,
        "summary": {
            "total_scanned_assets": len(rows),
            "failing_below_70": failing,
            "degraded_below_85": degraded,
            "stale_over_30d": stale,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_upstream_provider_outage_and_degradation_audit() -> dict:
    """Pillar 254: Audit sp_upstream_providers for critical/major outages and active upstream incidents."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, provider_key, provider_name, indicator, description, active_incidents "
        "FROM sp_upstream_providers ORDER BY id DESC LIMIT 500"
    )
    findings = []
    major_outage = minor_deg = 0
    for r in rows:
        res = f"provider:{r['provider_key']} ({r['provider_name']})"
        ind = (r["indicator"] or "").strip().lower()
        inc = int(r["active_incidents"] or 0)
        if ind in ("critical", "major") or inc >= 2:
            major_outage += 1
            findings.append({
                "severity": "critical",
                "code": "UPSTREAM_PROVIDER_MAJOR_OUTAGE",
                "resource": res,
                "detail": f"Upstream provider {res} reports indicator={ind}, active_incidents={inc}: {(r['description'] or '')[:120]}",
                "remediation": "Activate multi-region/provider failover runbook and notify affected service owners.",
            })
        elif ind in ("minor", "degraded", "maintenance") or inc == 1:
            minor_deg += 1
            findings.append({
                "severity": "medium",
                "code": "UPSTREAM_PROVIDER_DEGRADED",
                "resource": res,
                "detail": f"Upstream provider {res} reports indicator={ind}, active_incidents={inc}",
                "remediation": "Monitor upstream status page and prepare failover if impact escalates.",
            })
    penalty = major_outage * 20 + minor_deg * 8
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and major_outage == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_upstream_provider_outage_and_degradation_audit",
        "title": "Upstream Cloud/SaaS Provider Active Outages & Degradation",
        "framework": "ISO 22301 / Third-Party Availability Continuity",
        "score": score,
        "status": status,
        "summary": {
            "total_providers": len(rows),
            "major_outages": major_outage,
            "minor_degradations": minor_deg,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_threat_intel_high_risk_ioc_exposure_audit() -> dict:
    """Pillar 255: Audit threat_intel_cache for active high/critical/malicious IP indicators not yet expired."""
    import datetime as _dt
    from ..db import q as _q
    today = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")
    rows = _q(
        "SELECT id, ip, provider, risk_level, confidence_score, reports_or_pulses, summary, expires_at "
        "FROM threat_intel_cache ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    crit_ioc = high_ioc = 0
    for r in rows:
        exp = (r["expires_at"] or "").strip()[:10]
        if exp and exp < today:
            continue
        rl = (r["risk_level"] or "").strip().lower()
        conf = int(r["confidence_score"] or 0)
        res = f"ioc:{r['ip']} ({r['provider']})"
        if rl in ("critical", "malicious") or conf >= 85:
            crit_ioc += 1
            findings.append({
                "severity": "critical",
                "code": "THREAT_INTEL_CRITICAL_IOC_ACTIVE",
                "resource": res,
                "detail": f"Active critical threat-intel IOC {res} (risk={rl}, confidence={conf}, pulses={int(r['reports_or_pulses'] or 0)})",
                "remediation": "Block indicator at perimeter/host firewall and hunt logs for lateral or outbound sessions.",
            })
        elif rl == "high" or conf >= 65:
            high_ioc += 1
            findings.append({
                "severity": "high",
                "code": "THREAT_INTEL_HIGH_IOC_ACTIVE",
                "resource": res,
                "detail": f"Active high-risk threat-intel IOC {res} (risk={rl}, confidence={conf})",
                "remediation": "Review telemetry for connections involving this IP and add to watchlist/blocklist.",
            })
    penalty = crit_ioc * 20 + high_ioc * 10
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and crit_ioc == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_threat_intel_high_risk_ioc_exposure_audit",
        "title": "Threat Intel High-Risk & Malicious IP Indicator Exposure",
        "framework": "NIST SI-5 / Threat Intelligence & IOC Hygiene",
        "score": score,
        "status": status,
        "summary": {
            "total_cached_iocs": len(rows),
            "active_critical_iocs": crit_ioc,
            "active_high_iocs": high_ioc,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-agent-enrollment-token-hygiene-audit")
async def api_server_agent_enrollment_token_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_agent_enrollment_token_hygiene_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-asset-eol-lifecycle-and-unaccepted-drift-audit")
async def api_server_asset_eol_lifecycle_and_unaccepted_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_asset_eol_lifecycle_and_unaccepted_drift_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-asset-compliance-scan-score-and-staleness-audit")
async def api_server_asset_compliance_scan_score_and_staleness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_asset_compliance_scan_score_and_staleness_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-upstream-provider-outage-and-degradation-audit")
async def api_server_upstream_provider_outage_and_degradation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_upstream_provider_outage_and_degradation_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-threat-intel-high-risk-ioc-exposure-audit")
async def api_server_threat_intel_high_risk_ioc_exposure_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_threat_intel_high_risk_ioc_exposure_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


def audit_server_asset_exposed_cleartext_ports_audit() -> dict:
    """Pillar 256: Audit asset_ports for exposed cleartext and legacy high-risk administrative ports."""
    from ..db import q as _q
    critical_ports = {23, 69, 2375, 5900}
    high_ports = {21, 161, 389, 445, 3389}
    rows = _q(
        "SELECT asset_id, port, proto, service, product, version "
        "FROM asset_ports ORDER BY asset_id ASC, port ASC LIMIT 3000"
    )
    findings = []
    crit_exp = high_exp = 0
    for r in rows:
        port = int(r["port"] or 0)
        res = f"asset-{r['asset_id']}:{r['proto']}/{port} ({r['service'] or 'unknown'})"
        if port in critical_ports:
            crit_exp += 1
            findings.append({
                "severity": "critical",
                "code": "ASSET_CRITICAL_CLEARTEXT_PORT_EXPOSED",
                "resource": res,
                "detail": f"Critical legacy/unencrypted port {port} ({r['service'] or ''}) discovered on asset-{r['asset_id']}",
                "remediation": "Disable the cleartext/unauthenticated service and replace with SSH/TLS-protected administration.",
            })
        elif port in high_ports:
            high_exp += 1
            findings.append({
                "severity": "high",
                "code": "ASSET_HIGH_RISK_PORT_EXPOSED",
                "resource": res,
                "detail": f"High-risk administrative or cleartext port {port} ({r['service'] or ''}) discovered on asset-{r['asset_id']}",
                "remediation": "Restrict port access via host firewall/jump bastion or upgrade to encrypted protocol (LDAPS/SNMPv3/SFTP).",
            })
    penalty = crit_exp * 20 + high_exp * 10
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and crit_exp == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_asset_exposed_cleartext_ports_audit",
        "title": "Asset Discovered Cleartext & Legacy Admin Port Exposure",
        "framework": "CIS 4 / NIST CM-7 Port Surface Hardening",
        "score": score,
        "status": status,
        "summary": {
            "total_discovered_ports": len(rows),
            "critical_ports_exposed": crit_exp,
            "high_risk_ports_exposed": high_exp,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_asset_property_custodian_and_inventory_audit() -> dict:
    """Pillar 257: Audit asset_property for capitalized assets missing property_tag/custodian and annual inventory overdue >365d."""
    import datetime as _dt
    from ..db import q as _q
    cutoff365 = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=365)).strftime("%Y-%m-%d")
    rows = _q(
        "SELECT asset_id, property_tag, custodian, capitalized, disposition, last_inventory "
        "FROM asset_property ORDER BY asset_id ASC LIMIT 2000"
    )
    findings = []
    missing_tag_cust = overdue_inv = 0
    for r in rows:
        disp = (r["disposition"] or "").strip().lower()
        if disp in ("disposed", "retired", "excessed"):
            continue
        res = f"asset-{r['asset_id']}:{r['property_tag'] or 'untagged'}"
        cap = int(r["capitalized"] or 0)
        tag = (r["property_tag"] or "").strip()
        cust = (r["custodian"] or "").strip()
        li = (r["last_inventory"] or "").strip()[:10]
        if cap and (not tag or not cust):
            missing_tag_cust += 1
            findings.append({
                "severity": "high",
                "code": "CAPITALIZED_ASSET_MISSING_TAG_OR_CUSTODIAN",
                "resource": res,
                "detail": f"Capitalized asset-{r['asset_id']} lacks property_tag='{tag}' or custodian='{cust}'",
                "remediation": "Assign an official property tag and accountable custodian in the property register.",
            })
        if not li or li < cutoff365:
            overdue_inv += 1
            findings.append({
                "severity": "medium",
                "code": "ASSET_ANNUAL_INVENTORY_OVERDUE",
                "resource": res,
                "detail": f"Asset property record {res} last_inventory is '{li or 'never'}' (< {cutoff365})",
                "remediation": "Complete physical/electronic annual property verification and record inventoried_by.",
            })
    penalty = missing_tag_cust * 15 + overdue_inv * 8
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and missing_tag_cust == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_asset_property_custodian_and_inventory_audit",
        "title": "Capitalized Asset Property Tag, Custodian & Annual Inventory",
        "framework": "FAR 52.245 / Enterprise Property Accountability",
        "score": score,
        "status": status,
        "summary": {
            "total_property_records": len(rows),
            "missing_tag_or_custodian": missing_tag_cust,
            "annual_inventory_overdue": overdue_inv,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_ad_directory_audit_failures_and_mutations_audit() -> dict:
    """Pillar 258: Audit ad_audit for failed Active Directory admin actions and unattributed mutations."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, ts, actor, dir_id, action, target, result "
        "FROM ad_audit ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    failed_actions = unattributed = 0
    for r in rows:
        res = f"ad-audit-{r['id']}:{r['action'] or 'op'}->{r['target'] or 'unknown'}"
        act = (r["actor"] or "").strip()
        outcome = (r["result"] or "").strip().lower()
        if outcome and outcome not in ("ok", "success", "passed", "true"):
            failed_actions += 1
            findings.append({
                "severity": "high",
                "code": "AD_DIRECTORY_ACTION_FAILED",
                "resource": res,
                "detail": f"AD action {res} by '{act or 'unknown'}' failed with result='{r['result']}'",
                "remediation": "Investigate directory bind/permission failure and verify no unauthorized escalation attempt.",
            })
        if not act:
            unattributed += 1
            findings.append({
                "severity": "medium",
                "code": "AD_DIRECTORY_MUTATION_UNATTRIBUTED",
                "resource": res,
                "detail": f"AD audit event {res} has no recorded actor identity",
                "remediation": "Ensure all directory automation and admin calls carry an authenticated actor principal.",
            })
    penalty = failed_actions * 15 + unattributed * 8
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and failed_actions == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_ad_directory_audit_failures_and_mutations_audit",
        "title": "Active Directory Admin Action Failures & Unattributed Changes",
        "framework": "NIST AU-2 / Directory Change Accountability",
        "score": score,
        "status": status,
        "summary": {
            "total_ad_audit_events": len(rows),
            "failed_actions": failed_actions,
            "unattributed_events": unattributed,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_servicenow_sync_failure_and_error_audit() -> dict:
    """Pillar 259: Audit sn_log for failed ServiceNow ITSM/CMDB sync operations and HTTP 4xx/5xx responses."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, ts, conn_id, action, ref, ok, status, message "
        "FROM sn_log ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    failed_sync = 0
    for r in rows:
        ok = r["ok"]
        st = int(r["status"] or 0)
        if (ok is not None and int(ok) == 0) or st >= 400:
            failed_sync += 1
            res = f"sn-{r['id']}:conn-{r['conn_id']}:{r['action'] or 'sync'}:{r['ref'] or ''}"
            findings.append({
                "severity": "high" if st >= 500 or ok == 0 else "medium",
                "code": "SERVICENOW_SYNC_FAILURE",
                "resource": res,
                "detail": f"ServiceNow sync {res} failed (ok={ok}, http={st}): {(r['message'] or '')[:120]}",
                "remediation": "Verify ServiceNow OAuth/API credentials, table ACLs, and retry failed CMDB/incident sync.",
            })
    penalty = failed_sync * 15
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and failed_sync == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_servicenow_sync_failure_and_error_audit",
        "title": "ServiceNow ITSM/CMDB Integration Sync Failures & HTTP Errors",
        "framework": "ITIL 4 / CMDB Synchronization Integrity",
        "score": score,
        "status": status,
        "summary": {
            "total_sync_events": len(rows),
            "failed_sync_events": failed_sync,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


def audit_server_background_activity_job_failure_and_stall_audit() -> dict:
    """Pillar 260: Audit activity_jobs for failed background jobs and stalled running workers."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, kind, title, status, started, finished, detail "
        "FROM activity_jobs ORDER BY id DESC LIMIT 2000"
    )
    findings = []
    failed_jobs = stalled_jobs = 0
    for r in rows:
        res = f"activity-{r['id']}:{r['kind'] or 'job'}:{(r['title'] or '')[:50]}"
        st = (r["status"] or "").strip().lower()
        fin = (r["finished"] or "").strip()
        if st in ("failed", "error", "timeout"):
            failed_jobs += 1
            findings.append({
                "severity": "high",
                "code": "ACTIVITY_JOB_FAILED",
                "resource": res,
                "detail": f"Background job {res} ended with status={st}: {(r['detail'] or '')[:120]}",
                "remediation": "Inspect worker logs, resolve underlying error, and re-queue the failed job.",
            })
        elif st == "running" and not fin:
            stalled_jobs += 1
            findings.append({
                "severity": "medium",
                "code": "ACTIVITY_JOB_STALLED_RUNNING",
                "resource": res,
                "detail": f"Background job {res} remains in running state since {r['started'] or 'unknown'} with no finished timestamp",
                "remediation": "Verify worker health and terminate or re-dispatch orphaned running jobs.",
            })
    penalty = failed_jobs * 15 + stalled_jobs * 8
    score = max(0, 100 - min(100, penalty))
    status = "pass" if score >= 85 and failed_jobs == 0 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_background_activity_job_failure_and_stall_audit",
        "title": "Platform Background Activity Job Failures & Stalled Workers",
        "framework": "SRE Reliability / Automation Job Health",
        "score": score,
        "status": status,
        "summary": {
            "total_activity_jobs": len(rows),
            "failed_jobs": failed_jobs,
            "stalled_running_jobs": stalled_jobs,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-asset-exposed-cleartext-ports-audit")
async def api_server_asset_exposed_cleartext_ports_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_asset_exposed_cleartext_ports_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-asset-property-custodian-and-inventory-audit")
async def api_server_asset_property_custodian_and_inventory_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_asset_property_custodian_and_inventory_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-ad-directory-audit-failures-and-mutations-audit")
async def api_server_ad_directory_audit_failures_and_mutations_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_ad_directory_audit_failures_and_mutations_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-servicenow-sync-failure-and-error-audit")
async def api_server_servicenow_sync_failure_and_error_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_servicenow_sync_failure_and_error_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


@router.get("/api/v1/compliance/server-background-activity-job-failure-and-stall-audit")
async def api_server_background_activity_job_failure_and_stall_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    err = _ten.api_auth(request, "compliance:read")
    if isinstance(err, JSONResponse):
        return err
    data = audit_server_background_activity_job_failure_and_stall_audit()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 261: DR Backup Restore Schedule & Integrity Verification ──────────
def audit_server_backup_restore_dr_test_audit() -> dict:
    """Audit backup_restore_schedules and backup_restore_tests for disabled DR tests, failures, and broken integrity."""
    import datetime as _dt
    from ..db import q as _q

    now = _dt.datetime.now(_dt.timezone.utc)
    cutoff_30d = (now - _dt.timedelta(days=30)).isoformat()
    scheds = _q("SELECT org_id, enabled, cadence, alert_on_failure, last_run_at, last_status FROM backup_restore_schedules")
    tests = _q(
        "SELECT id, org_id, backup_name, status, integrity_ok, parity_status, audit_chain_status, created_at "
        "FROM backup_restore_tests ORDER BY id DESC LIMIT 100"
    )
    findings = []
    disabled_scheds = 0
    failed_tests = 0
    broken_integrity = 0

    for s in scheds:
        if not s.get("enabled"):
            disabled_scheds += 1
            findings.append({
                "severity": "high",
                "code": "DR_RESTORE_SCHEDULE_DISABLED",
                "resource": f"org:{s.get('org_id')}",
                "detail": f"Automated backup restore test schedule disabled (cadence={s.get('cadence') or 'disabled'}).",
                "remediation": "Enable recurring automated backup restore verification (NIST CP-9 / CP-10).",
            })
        elif (s.get("last_status") or "").lower() in ("failed", "fail", "error"):
            findings.append({
                "severity": "critical",
                "code": "DR_RESTORE_SCHEDULE_FAILED",
                "resource": f"org:{s.get('org_id')}",
                "detail": f"Last scheduled backup restore test failed (status={s.get('last_status')}).",
                "remediation": "Investigate restore failure and re-run DR integrity verification.",
            })
        elif s.get("last_run_at") and str(s.get("last_run_at")) < cutoff_30d:
            findings.append({
                "severity": "medium",
                "code": "DR_RESTORE_SCHEDULE_STALE",
                "resource": f"org:{s.get('org_id')}",
                "detail": f"Last backup restore test older than 30 days ({s.get('last_run_at')}).",
                "remediation": "Execute a fresh DR restore test within the 30-day cadence.",
            })
        if s.get("enabled") and not s.get("alert_on_failure"):
            findings.append({
                "severity": "medium",
                "code": "DR_RESTORE_ALERTING_OFF",
                "resource": f"org:{s.get('org_id')}",
                "detail": "Backup restore schedule has alert_on_failure disabled.",
                "remediation": "Enable failure alerting on backup restore schedules.",
            })

    for t in tests:
        st = (t.get("status") or "").lower()
        parity = (t.get("parity_status") or "").lower()
        chain = (t.get("audit_chain_status") or "").lower()
        if st not in ("passed", "pass", "ok", "success"):
            failed_tests += 1
            findings.append({
                "severity": "critical",
                "code": "DR_RESTORE_TEST_FAILED",
                "resource": t.get("backup_name") or f"test:{t.get('id')}",
                "detail": f"Backup restore test #{t.get('id')} status={t.get('status')} parity={parity} chain={chain}.",
                "remediation": "Verify backup archive integrity and remediate restore failure.",
            })
        elif not t.get("integrity_ok") or parity not in ("pass", "ok", "match") or chain in ("broken", "invalid", "fail"):
            broken_integrity += 1
            findings.append({
                "severity": "high",
                "code": "DR_RESTORE_INTEGRITY_MISMATCH",
                "resource": t.get("backup_name") or f"test:{t.get('id')}",
                "detail": f"Restore test #{t.get('id')} integrity_ok={t.get('integrity_ok')} parity={parity} chain={chain}.",
                "remediation": "Re-verify SQLite integrity, table parity, and audit log hash chain.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_backup_restore_dr_test_audit",
        "title": "DR Backup Restore Schedule & Integrity Verification Audit",
        "score": score,
        "status": status,
        "summary": {
            "schedules_checked": len(scheds),
            "tests_checked": len(tests),
            "disabled_schedules": disabled_scheds,
            "failed_tests": failed_tests,
            "broken_integrity": broken_integrity,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-backup-restore-dr-test-audit")
async def api_server_backup_restore_dr_test_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_backup_restore_dr_test_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 262: Ansible Automation Runner Execution & Playbook Failures ──────
def audit_server_ansible_runner_execution_and_drift_audit() -> dict:
    """Audit ansible_runner_configs and ansible_runner_runs for failed playbooks and non-zero return codes."""
    from ..db import q as _q

    cfgs = _q("SELECT id, org_id, enabled, playbook_root, default_timeout_sec FROM ansible_runner_configs")
    runs = _q(
        "SELECT id, org_id, playbook, status, rc, target_count, check_mode, actor, started_at, finished_at "
        "FROM ansible_runner_runs ORDER BY id DESC LIMIT 100"
    )
    findings = []
    failed_runs = 0
    nonzero_rc = 0

    for c in cfgs:
        if c.get("enabled") and not (c.get("playbook_root") or "").strip():
            findings.append({
                "severity": "medium",
                "code": "ANSIBLE_PLAYBOOK_ROOT_MISSING",
                "resource": f"org:{c.get('org_id')}",
                "detail": "Ansible runner enabled without a configured playbook_root.",
                "remediation": "Set a validated, version-controlled playbook_root directory (NIST CM-3).",
            })

    for r in runs:
        st = (r.get("status") or "").lower()
        rc = r.get("rc")
        is_apply = not bool(r.get("check_mode"))
        if st in ("failed", "error", "timeout", "aborted"):
            failed_runs += 1
            findings.append({
                "severity": "critical" if is_apply else "high",
                "code": "ANSIBLE_PLAYBOOK_RUN_FAILED",
                "resource": r.get("playbook") or f"run:{r.get('id')}",
                "detail": f"Run #{r.get('id')} status={r.get('status')} rc={rc} targets={r.get('target_count')} check_mode={r.get('check_mode')}.",
                "remediation": "Inspect playbook output, correct host drift or task error, and re-run in check mode first.",
            })
        elif rc is not None and int(rc) != 0:
            nonzero_rc += 1
            findings.append({
                "severity": "high" if is_apply else "medium",
                "code": "ANSIBLE_PLAYBOOK_NONZERO_RC",
                "resource": r.get("playbook") or f"run:{r.get('id')}",
                "detail": f"Run #{r.get('id')} exited with rc={rc} across {r.get('target_count')} target(s).",
                "remediation": "Review non-zero Ansible exit code and verify idempotent convergence.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_ansible_runner_execution_and_drift_audit",
        "title": "Ansible Automation Runner Execution & Playbook Failures Audit",
        "score": score,
        "status": status,
        "summary": {
            "configs_checked": len(cfgs),
            "runs_checked": len(runs),
            "failed_runs": failed_runs,
            "nonzero_rc": nonzero_rc,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-ansible-runner-execution-and-drift-audit")
async def api_server_ansible_runner_execution_and_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ansible_runner_execution_and_drift_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 263: Active Audit Window PBC Overdue & Evidence Gaps ──────────────
def audit_server_audit_pbc_overdue_and_window_readiness_audit() -> dict:
    """Audit active audit_window PBC items for overdue requests, missing evidence artifacts, and unassigned owners."""
    import datetime as _dt
    from ..db import q as _q

    today = _dt.datetime.now(_dt.timezone.utc).date().isoformat()
    windows = _q("SELECT id, title, status, ends_at FROM audit_window")
    active_ids = {w["id"] for w in windows if (w.get("status") or "").lower() not in ("closed", "archived", "cancelled")}
    items = _q(
        "SELECT id, window_id, ref_code, title, control_id, owner_username, due_date, status, evidence_artifact_id "
        "FROM audit_pbc_item"
    )
    findings = []
    overdue = 0
    missing_evidence = 0
    unassigned = 0

    for it in items:
        if active_ids and it.get("window_id") not in active_ids:
            continue
        st = (it.get("status") or "").lower()
        if st in ("accepted", "closed", "complete", "completed", "waived"):
            continue
        due = (it.get("due_date") or "").strip()
        if due and due < today:
            overdue += 1
            findings.append({
                "severity": "critical",
                "code": "AUDIT_PBC_ITEM_OVERDUE",
                "resource": it.get("ref_code") or f"pbc:{it.get('id')}",
                "detail": f"PBC '{it.get('title')}' (control={it.get('control_id') or 'n/a'}) overdue since {due} (status={st}).",
                "remediation": "Upload required audit evidence and mark PBC submitted for auditor review (NIST CA-2).",
            })
        if st in ("submitted", "in_review", "ready") and not it.get("evidence_artifact_id"):
            missing_evidence += 1
            findings.append({
                "severity": "high",
                "code": "AUDIT_PBC_EVIDENCE_MISSING",
                "resource": it.get("ref_code") or f"pbc:{it.get('id')}",
                "detail": f"PBC '{it.get('title')}' is in status '{st}' without a linked evidence_artifact_id.",
                "remediation": "Attach a hashed evidence artifact to the PBC item.",
            })
        if not (it.get("owner_username") or "").strip():
            unassigned += 1
            findings.append({
                "severity": "medium",
                "code": "AUDIT_PBC_OWNER_UNASSIGNED",
                "resource": it.get("ref_code") or f"pbc:{it.get('id')}",
                "detail": f"Open PBC '{it.get('title')}' has no assigned owner_username.",
                "remediation": "Assign a control owner responsible for evidence delivery.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_audit_pbc_overdue_and_window_readiness_audit",
        "title": "Active Audit Window PBC Overdue & Evidence Gaps Audit",
        "score": score,
        "status": status,
        "summary": {
            "windows_checked": len(windows),
            "pbc_items_checked": len(items),
            "overdue_items": overdue,
            "missing_evidence": missing_evidence,
            "unassigned_items": unassigned,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-audit-pbc-overdue-and-window-readiness-audit")
async def api_server_audit_pbc_overdue_and_window_readiness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_audit_pbc_overdue_and_window_readiness_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 264: Authentication Lockout Storms & AD Step-Up Failures ──────────
def audit_server_auth_lockout_and_stepup_failure_audit() -> dict:
    """Audit auth_lock active lockouts and ad_stepup_fail repeated MFA/step-up failures."""
    import time as _time
    from ..db import q as _q

    now_epoch = _time.time()
    locks = _q("SELECT scope, k, until, strikes, created, reason FROM auth_lock")
    stepups = _q("SELECT username, COUNT(*) AS cnt FROM ad_stepup_fail GROUP BY username")
    findings = []
    active_locks = 0
    repeat_stepup_users = 0

    for lk in locks:
        until = float(lk.get("until") or 0)
        strikes = int(lk.get("strikes") or 0)
        if until > now_epoch:
            active_locks += 1
            findings.append({
                "severity": "critical" if strikes >= 5 else "high",
                "code": "AUTH_LOCKOUT_ACTIVE",
                "resource": f"{lk.get('scope')}:{lk.get('k')}",
                "detail": f"Active lockout with {strikes} strike(s) (reason={lk.get('reason') or 'repeated_auth_failure'}).",
                "remediation": "Investigate source IP/account for brute-force or credential stuffing (NIST AC-7).",
            })
        elif strikes >= 5:
            findings.append({
                "severity": "medium",
                "code": "AUTH_REPEATED_STRIKES",
                "resource": f"{lk.get('scope')}:{lk.get('k')}",
                "detail": f"Historical lockout record with {strikes} strikes.",
                "remediation": "Review auth logs and confirm account/IP is not under ongoing attack.",
            })

    for su in stepups:
        cnt = int(su.get("cnt") or 0)
        if cnt >= 3:
            repeat_stepup_users += 1
            findings.append({
                "severity": "high" if cnt >= 5 else "medium",
                "code": "AD_STEPUP_FAILURE_SPIKE",
                "resource": su.get("username") or "unknown",
                "detail": f"Principal '{su.get('username')}' recorded {cnt} AD step-up authentication failures.",
                "remediation": "Verify MFA/step-up token health and check for unauthorized privilege escalation attempts (NIST IA-2).",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_auth_lockout_and_stepup_failure_audit",
        "title": "Authentication Lockout Storms & AD Step-Up Failures Audit",
        "score": score,
        "status": status,
        "summary": {
            "lock_records_checked": len(locks),
            "active_locks": active_locks,
            "stepup_principals_checked": len(stepups),
            "repeat_stepup_users": repeat_stepup_users,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-auth-lockout-and-stepup-failure-audit")
async def api_server_auth_lockout_and_stepup_failure_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_auth_lockout_and_stepup_failure_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 265: Vulnerability Scanner Target Health & High-CVSS Exposure ─────
def audit_server_vuln_scanner_target_and_high_cvss_audit() -> dict:
    """Audit vs_targets scan health/freshness and vs_vuln critical/high CVSS vulnerability exposure."""
    import datetime as _dt
    from ..db import q as _q

    cutoff_14d = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=14)).isoformat()
    targets = _q("SELECT id, asset_id, host, cred_id, enabled, os, last_scan, last_status, pkg_count FROM vs_targets")
    vulns = _q("SELECT id, cves, cvss, summary, fixed FROM vs_vuln WHERE cvss >= 7.0 ORDER BY cvss DESC LIMIT 100")
    findings = []
    failed_targets = 0
    stale_targets = 0
    critical_vulns = 0
    high_vulns = 0

    for t in targets:
        if not t.get("enabled"):
            continue
        st = (t.get("last_status") or "").lower()
        ls = (t.get("last_scan") or "").strip()
        host = t.get("host") or f"target:{t.get('id')}"
        if st in ("failed", "error", "unreachable", "timeout"):
            failed_targets += 1
            findings.append({
                "severity": "high",
                "code": "VULN_SCAN_TARGET_FAILED",
                "resource": host,
                "detail": f"Vulnerability scan target '{host}' last_status={t.get('last_status')}.",
                "remediation": "Restore scanner credential/reachability and re-scan host (NIST RA-5).",
            })
        elif not ls or ls < cutoff_14d:
            stale_targets += 1
            findings.append({
                "severity": "medium",
                "code": "VULN_SCAN_TARGET_STALE",
                "resource": host,
                "detail": f"Enabled target '{host}' has stale or missing last_scan ({ls or 'never'}).",
                "remediation": "Run authenticated package vulnerability scan within the 14-day SLA.",
            })

    for v in vulns:
        cvss = float(v.get("cvss") or 0.0)
        if cvss >= 9.0:
            critical_vulns += 1
            findings.append({
                "severity": "critical",
                "code": "VULN_CRITICAL_CVSS_OPEN",
                "resource": v.get("id") or "vuln",
                "detail": f"Critical vulnerability {v.get('id')} (CVSS {cvss:.1f}, fixed={v.get('fixed') or 'pending'}): {(v.get('summary') or '')[:120]}.",
                "remediation": "Prioritize emergency patching within critical SLA (NIST SI-2).",
            })
        else:
            high_vulns += 1
            findings.append({
                "severity": "high",
                "code": "VULN_HIGH_CVSS_OPEN",
                "resource": v.get("id") or "vuln",
                "detail": f"High vulnerability {v.get('id')} (CVSS {cvss:.1f}, fixed={v.get('fixed') or 'pending'}).",
                "remediation": "Schedule package upgrade to fixed version.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_vuln_scanner_target_and_high_cvss_audit",
        "title": "Vulnerability Scanner Target Health & High-CVSS Exposure Audit",
        "score": score,
        "status": status,
        "summary": {
            "targets_checked": len(targets),
            "failed_targets": failed_targets,
            "stale_targets": stale_targets,
            "critical_vulns": critical_vulns,
            "high_vulns": high_vulns,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-vuln-scanner-target-and-high-cvss-audit")
async def api_server_vuln_scanner_target_and_high_cvss_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_vuln_scanner_target_and_high_cvss_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 266: Audit Bundle Signing & Tamper-Evident Anchor Chain ───────────
def audit_server_audit_bundle_signing_and_anchor_audit() -> dict:
    """Audit audit_bundle_runs for unsigned bundles/missing digests and audit_anchors for unsigned or stale anchors."""
    import datetime as _dt
    from ..db import q as _q

    cutoff_30d = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=30)).isoformat()
    bundles = _q(
        "SELECT id, bundle_id, filename, bundle_sha256, manifest_sha256, signed, signer_fingerprint, created_at "
        "FROM audit_bundle_runs ORDER BY id DESC LIMIT 100"
    )
    anchors = _q("SELECT id, ts, last_id, head_hash, sig, alg FROM audit_anchors ORDER BY id DESC LIMIT 50")
    findings = []
    unsigned_bundles = 0
    unsigned_anchors = 0

    for b in bundles:
        if not b.get("signed") or not (b.get("signer_fingerprint") or "").strip():
            unsigned_bundles += 1
            findings.append({
                "severity": "high",
                "code": "AUDIT_BUNDLE_UNSIGNED",
                "resource": b.get("bundle_id") or b.get("filename") or f"bundle:{b.get('id')}",
                "detail": f"Audit bundle '{b.get('filename')}' exported without cryptographic signature.",
                "remediation": "Enable Ed25519 bundle signing for non-repudiation (NIST AU-10).",
            })
        if not (b.get("bundle_sha256") or "").strip() or not (b.get("manifest_sha256") or "").strip():
            findings.append({
                "severity": "high",
                "code": "AUDIT_BUNDLE_DIGEST_MISSING",
                "resource": b.get("bundle_id") or f"bundle:{b.get('id')}",
                "detail": f"Audit bundle '{b.get('filename')}' missing bundle_sha256 or manifest_sha256.",
                "remediation": "Compute and persist SHA-256 digests for every audit export.",
            })

    for a in anchors:
        if not (a.get("sig") or "").strip() or not (a.get("head_hash") or "").strip():
            unsigned_anchors += 1
            findings.append({
                "severity": "critical",
                "code": "AUDIT_ANCHOR_UNSIGNED",
                "resource": f"anchor:{a.get('id')}",
                "detail": f"Audit anchor #{a.get('id')} missing signature or head_hash (alg={a.get('alg') or 'none'}).",
                "remediation": "Re-sign tamper-evident audit anchor chain (NIST AU-9).",
            })
    if anchors and (anchors[0].get("ts") or "") < cutoff_30d:
        findings.append({
            "severity": "medium",
            "code": "AUDIT_ANCHOR_STALE",
            "resource": f"anchor:{anchors[0].get('id')}",
            "detail": f"Latest audit anchor timestamp is older than 30 days ({anchors[0].get('ts')}).",
            "remediation": "Rotate/emit a fresh tamper-evident audit anchor checkpoint.",
        })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_audit_bundle_signing_and_anchor_audit",
        "title": "Audit Bundle Signing & Tamper-Evident Anchor Chain Audit",
        "score": score,
        "status": status,
        "summary": {
            "bundles_checked": len(bundles),
            "anchors_checked": len(anchors),
            "unsigned_bundles": unsigned_bundles,
            "unsigned_anchors": unsigned_anchors,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-audit-bundle-signing-and-anchor-audit")
async def api_server_audit_bundle_signing_and_anchor_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_audit_bundle_signing_and_anchor_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 267: Vendor Attestation Expiry & Critical Risk Cadence ────────────
def audit_server_vendor_attestation_expiry_and_risk_audit() -> dict:
    """Audit vendor_attestations for expired SOC2/ISO reports and vendor_risk_profiles for overdue critical reviews."""
    import datetime as _dt
    from ..db import q as _q

    today = _dt.datetime.now(_dt.timezone.utc).date().isoformat()
    atts = _q(
        "SELECT id, vendor_id, attestation_type, issuer, expires_date, sha256 FROM vendor_attestations"
    )
    profs = _q(
        "SELECT id, vendor_name, criticality, owner_name, review_cadence_days, last_reviewed_at, status "
        "FROM vendor_risk_profiles"
    )
    findings = []
    expired_atts = 0
    overdue_critical = 0

    for a in atts:
        exp = (a.get("expires_date") or "").strip()
        if exp and exp < today:
            expired_atts += 1
            findings.append({
                "severity": "high",
                "code": "VENDOR_ATTESTATION_EXPIRED",
                "resource": f"vendor:{a.get('vendor_id')}:{a.get('attestation_type')}",
                "detail": f"Vendor #{a.get('vendor_id')} {a.get('attestation_type')} attestation expired on {exp}.",
                "remediation": "Collect renewed SOC 2 Type II / ISO 27001 attestation and bridge letter (NIST SR-6).",
            })
        if not (a.get("sha256") or "").strip():
            findings.append({
                "severity": "medium",
                "code": "VENDOR_ATTESTATION_UNHASHED",
                "resource": f"vendor:{a.get('vendor_id')}:{a.get('attestation_type')}",
                "detail": f"Vendor attestation #{a.get('id')} lacks SHA-256 integrity hash.",
                "remediation": "Store SHA-256 digest of uploaded attestation artifact.",
            })

    now_dt = _dt.datetime.now(_dt.timezone.utc).date()
    for p in profs:
        if (p.get("status") or "").lower() != "active":
            continue
        crit = (p.get("criticality") or "").lower()
        cadence = int(p.get("review_cadence_days") or 365)
        lr = (p.get("last_reviewed_at") or "").strip()[:10]
        is_overdue = not lr
        if lr:
            try:
                is_overdue = (now_dt - _dt.date.fromisoformat(lr)).days > cadence
            except Exception:
                is_overdue = True
        if is_overdue and crit in ("critical", "high"):
            overdue_critical += 1
            findings.append({
                "severity": "critical" if crit == "critical" else "high",
                "code": "VENDOR_RISK_REVIEW_OVERDUE",
                "resource": p.get("vendor_name") or f"vendor:{p.get('id')}",
                "detail": f"{crit.title()} vendor '{p.get('vendor_name')}' review overdue (last_reviewed_at={lr or 'never'}, cadence={cadence}d).",
                "remediation": "Complete annual third-party risk reassessment (NIST SA-9).",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_vendor_attestation_expiry_and_risk_audit",
        "title": "Vendor Attestation Expiry & Critical Risk Cadence Audit",
        "score": score,
        "status": status,
        "summary": {
            "attestations_checked": len(atts),
            "profiles_checked": len(profs),
            "expired_attestations": expired_atts,
            "overdue_critical_vendors": overdue_critical,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-vendor-attestation-expiry-and-risk-audit")
async def api_server_vendor_attestation_expiry_and_risk_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_vendor_attestation_expiry_and_risk_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 268: WebAuthn / FIDO2 Passkey Hygiene & Revocation ────────────────
def audit_server_webauthn_passkey_hygiene_and_revocation_audit() -> dict:
    """Audit webauthn_credentials for stale unused passkeys and uncleaned revoked keys."""
    import datetime as _dt
    from ..db import q as _q

    cutoff_180d = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=180)).isoformat()
    creds = _q(
        "SELECT id, user_id, cred_id, alg, sign_count, label, created_at, last_used_at, revoked_at "
        "FROM webauthn_credentials"
    )
    findings = []
    stale_keys = 0
    revoked_keys = 0

    for c in creds:
        label = c.get("label") or f"cred:{c.get('id')}"
        if c.get("revoked_at"):
            revoked_keys += 1
            continue
        lu = (c.get("last_used_at") or "").strip()
        ca = (c.get("created_at") or "").strip()
        if (lu and lu < cutoff_180d) or (not lu and ca and ca < cutoff_180d):
            stale_keys += 1
            findings.append({
                "severity": "medium",
                "code": "WEBAUTHN_PASSKEY_STALE",
                "resource": f"user:{c.get('user_id')}:{label}",
                "detail": f"Active FIDO2/WebAuthn passkey '{label}' unused for >180 days (last_used={lu or 'never'}).",
                "remediation": "Re-attest or revoke dormant hardware security keys (NIST IA-2(6)).",
            })
        if int(c.get("sign_count") or 0) == 0 and lu:
            findings.append({
                "severity": "high",
                "code": "WEBAUTHN_ZERO_SIGN_COUNT_USED",
                "resource": f"user:{c.get('user_id')}:{label}",
                "detail": f"Passkey '{label}' shows last_used_at={lu} with sign_count=0 (possible cloned or non-incrementing authenticator).",
                "remediation": "Verify authenticator attestation and replace non-compliant security key.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_webauthn_passkey_hygiene_and_revocation_audit",
        "title": "WebAuthn / FIDO2 Passkey Hygiene & Revocation Audit",
        "score": score,
        "status": status,
        "summary": {
            "credentials_checked": len(creds),
            "stale_keys": stale_keys,
            "revoked_keys": revoked_keys,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-webauthn-passkey-hygiene-and-revocation-audit")
async def api_server_webauthn_passkey_hygiene_and_revocation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_webauthn_passkey_hygiene_and_revocation_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 269: Agent Custom-Script Host Guardrails & NIC Link State ─────────
def audit_server_agent_script_host_allow_custom_and_nic_audit() -> dict:
    """Audit agent_script_hosts for unrestricted custom script execution/excessive timeouts and agent_nics link anomalies."""
    from ..db import q as _q

    hosts = _q("SELECT id, asset_id, enabled, allow_custom, max_timeout_sec, updated_by FROM agent_script_hosts")
    nics = _q("SELECT id, asset_id, iface, mac, state, mtu FROM agent_nics")
    findings = []
    custom_enabled = 0
    down_nics = 0

    for h in hosts:
        if h.get("enabled") and h.get("allow_custom"):
            custom_enabled += 1
            findings.append({
                "severity": "high",
                "code": "AGENT_CUSTOM_SCRIPT_EXEC_ENABLED",
                "resource": f"asset:{h.get('asset_id')}",
                "detail": f"Asset #{h.get('asset_id')} allows arbitrary custom agent script execution (allow_custom=1).",
                "remediation": "Restrict agent execution to signed/approved runbook catalog scripts (NIST CM-7 / AC-6).",
            })
        if h.get("enabled") and int(h.get("max_timeout_sec") or 0) > 600:
            findings.append({
                "severity": "medium",
                "code": "AGENT_SCRIPT_TIMEOUT_EXCESSIVE",
                "resource": f"asset:{h.get('asset_id')}",
                "detail": f"Asset #{h.get('asset_id')} max_timeout_sec={h.get('max_timeout_sec')} exceeds 600s guardrail.",
                "remediation": "Cap remote agent script timeout at <= 600 seconds.",
            })

    for n in nics:
        st = (n.get("state") or "").lower()
        iface = n.get("iface") or f"nic:{n.get('id')}"
        if st in ("down", "error", "lowerlayerdown") and iface != "lo":
            down_nics += 1
            findings.append({
                "severity": "medium",
                "code": "AGENT_HOST_NIC_DOWN",
                "resource": f"asset:{n.get('asset_id')}:{iface}",
                "detail": f"Host NIC '{iface}' on asset #{n.get('asset_id')} reports state={n.get('state')}.",
                "remediation": "Verify physical/virtual link redundancy or decommission unused NIC.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_agent_script_host_allow_custom_and_nic_audit",
        "title": "Agent Custom-Script Host Guardrails & NIC Link State Audit",
        "score": score,
        "status": status,
        "summary": {
            "script_hosts_checked": len(hosts),
            "nics_checked": len(nics),
            "custom_script_hosts": custom_enabled,
            "down_nics": down_nics,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-agent-script-host-allow-custom-and-nic-audit")
async def api_server_agent_script_host_allow_custom_and_nic_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_agent_script_host_allow_custom_and_nic_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 270: AI Golden-Set Evaluation, Citation & Regression ──────────────
def audit_server_ai_eval_golden_citation_and_regression_audit() -> dict:
    """Audit ai_golden_runs for failed evaluation suites, citation hallucinations, and agreement regressions."""
    from ..db import q as _q

    runs = _q(
        "SELECT id, family, ts, model, cases, agree, citation_fail, pass, who "
        "FROM ai_golden_runs ORDER BY id DESC LIMIT 100"
    )
    findings = []
    failed_suites = 0
    citation_failures = 0

    for r in runs:
        cases = int(r.get("cases") or 0)
        agree = int(r.get("agree") or 0)
        cfail = int(r.get("citation_fail") or 0)
        passed = int(r.get("pass") or 0)
        res = f"{r.get('family') or 'eval'}:{r.get('model') or 'model'}#{r.get('id')}"
        if not passed:
            failed_suites += 1
            findings.append({
                "severity": "critical",
                "code": "AI_GOLDEN_EVAL_FAILED",
                "resource": res,
                "detail": f"AI golden-set eval #{r.get('id')} failed (agree={agree}/{cases}, citation_fail={cfail}).",
                "remediation": "Block model/prompt promotion until golden-set evaluation passes (NIST AI RMF MEASURE).",
            })
        if cfail > 0:
            citation_failures += cfail
            findings.append({
                "severity": "high",
                "code": "AI_GOLDEN_CITATION_FAILURE",
                "resource": res,
                "detail": f"AI golden-set eval #{r.get('id')} recorded {cfail} citation failure(s).",
                "remediation": "Audit grounding citations and tighten retrieval/prompt constraints.",
            })
        elif cases > 0 and (agree / cases) < 0.8:
            findings.append({
                "severity": "medium",
                "code": "AI_GOLDEN_AGREEMENT_LOW",
                "resource": res,
                "detail": f"AI golden-set agreement {agree}/{cases} ({100.0 * agree / cases:.1f}%) below 80% threshold.",
                "remediation": "Calibrate rubric or model template before production rollout.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_ai_eval_golden_citation_and_regression_audit",
        "title": "AI Golden-Set Evaluation, Citation & Regression Audit",
        "score": score,
        "status": status,
        "summary": {
            "runs_checked": len(runs),
            "failed_suites": failed_suites,
            "citation_failures": citation_failures,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-ai-eval-golden-citation-and-regression-audit")
async def api_server_ai_eval_golden_citation_and_regression_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ai_eval_golden_citation_and_regression_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 271: Agency Checklist Open Findings & Unreviewed Controls ─────────
def audit_server_agency_checklist_open_findings_and_unreviewed_audit() -> dict:
    """Audit agency_checklist_items for open critical/high findings and unreviewed high-severity controls."""
    from ..db import q as _q

    items = _q(
        "SELECT id, checklist_id, control_id, title, severity, status, nist_controls "
        "FROM agency_checklist_items"
    )
    findings = []
    open_crit_high = 0
    unreviewed_high = 0

    for it in items:
        sev = (it.get("severity") or "medium").lower()
        st = (it.get("status") or "not_reviewed").lower()
        res = f"chk:{it.get('checklist_id')}:{it.get('control_id')}"
        if st in ("open", "fail", "failed", "non_compliant") and sev in ("critical", "high", "cat1"):
            open_crit_high += 1
            findings.append({
                "severity": "critical" if sev in ("critical", "cat1") else "high",
                "code": "AGENCY_CHECKLIST_OPEN_FINDING",
                "resource": res,
                "detail": f"Agency checklist control {it.get('control_id')} '{it.get('title')}' is {st} (severity={sev}).",
                "remediation": "Remediate open agency checklist control or document approved POA&M (NIST CA-2).",
            })
        elif st in ("not_reviewed", "pending") and sev in ("critical", "high", "cat1"):
            unreviewed_high += 1
            findings.append({
                "severity": "medium",
                "code": "AGENCY_CHECKLIST_UNREVIEWED_HIGH",
                "resource": res,
                "detail": f"High/critical checklist control {it.get('control_id')} remains '{st}'.",
                "remediation": "Complete assessor review and attach control evidence.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_agency_checklist_open_findings_and_unreviewed_audit",
        "title": "Agency Checklist Open Critical Findings & Unreviewed Controls Audit",
        "score": score,
        "status": status,
        "summary": {
            "items_checked": len(items),
            "open_crit_high": open_crit_high,
            "unreviewed_high": unreviewed_high,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-agency-checklist-open-findings-and-unreviewed-audit")
async def api_server_agency_checklist_open_findings_and_unreviewed_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_agency_checklist_open_findings_and_unreviewed_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 272: API Write-Toggle Scope Exposure & Attribution Governance ─────
def audit_server_api_write_toggle_exposure_and_governance_audit() -> dict:
    """Audit api_write_toggles for overly broad/privileged enabled write scopes and missing attribution."""
    from ..db import q as _q

    toggles = _q("SELECT org_id, scope, enabled, updated_by, updated_ts FROM api_write_toggles")
    high_risk = {"*", "admin:write", "iam:write", "secrets:write", "firewall:write", "system:write"}
    findings = []
    risky_enabled = 0
    unattributed = 0

    for t in toggles:
        if not t.get("enabled"):
            continue
        scope = (t.get("scope") or "").strip().lower()
        res = f"org:{t.get('org_id')}:{scope}"
        if scope in high_risk or scope.endswith(":*"):
            risky_enabled += 1
            findings.append({
                "severity": "critical" if scope == "*" else "high",
                "code": "API_WRITE_TOGGLE_HIGH_RISK_ENABLED",
                "resource": res,
                "detail": f"High-risk API write toggle '{scope}' is enabled for org {t.get('org_id')}.",
                "remediation": "Disable broad write toggles unless change-approved and time-boxed (NIST AC-6).",
            })
        if not (t.get("updated_by") or "").strip():
            unattributed += 1
            findings.append({
                "severity": "medium",
                "code": "API_WRITE_TOGGLE_UNATTRIBUTED",
                "resource": res,
                "detail": f"Enabled API write toggle '{scope}' has no updated_by actor attribution.",
                "remediation": "Record accountable administrator on every API write-toggle change.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_api_write_toggle_exposure_and_governance_audit",
        "title": "API Write-Toggle Scope Exposure & Attribution Governance Audit",
        "score": score,
        "status": status,
        "summary": {
            "toggles_checked": len(toggles),
            "risky_enabled": risky_enabled,
            "unattributed": unattributed,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-api-write-toggle-exposure-and-governance-audit")
async def api_server_api_write_toggle_exposure_and_governance_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_api_write_toggle_exposure_and_governance_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 273: AWS Cloud Posture Run Failures & STS Target Auth ─────────────
def audit_server_aws_posture_run_failure_and_target_auth_audit() -> dict:
    """Audit aws_posture_targets for weak STS config and aws_posture_runs for failed runs or critical failures."""
    from ..db import q as _q

    targets = _q(
        "SELECT id, label, region, auth_mode, role_arn, external_id, enabled FROM aws_posture_targets"
    )
    runs = _q(
        "SELECT id, target_id, account_id, region, status, critical_failed, high_failed, error "
        "FROM aws_posture_runs ORDER BY id DESC LIMIT 100"
    )
    findings = []
    weak_targets = 0
    failed_runs = 0

    for t in targets:
        if not t.get("enabled"):
            continue
        mode = (t.get("auth_mode") or "").lower()
        if mode in ("assume_role", "sts") and (not (t.get("role_arn") or "").strip() or not (t.get("external_id") or "").strip()):
            weak_targets += 1
            findings.append({
                "severity": "high",
                "code": "AWS_TARGET_MISSING_EXTERNAL_ID_OR_ROLE",
                "resource": t.get("label") or f"target:{t.get('id')}",
                "detail": f"AWS target '{t.get('label')}' uses {mode} without both role_arn and external_id (confused-deputy risk).",
                "remediation": "Configure both role_arn and a unique external_id for cross-account STS AssumeRole.",
            })

    for r in runs:
        st = (r.get("status") or "").lower()
        cf = int(r.get("critical_failed") or 0)
        hf = int(r.get("high_failed") or 0)
        res = f"aws:{r.get('account_id') or r.get('target_id')}:{r.get('region') or 'global'}#{r.get('id')}"
        if st in ("failed", "error", "timeout"):
            failed_runs += 1
            findings.append({
                "severity": "high",
                "code": "AWS_POSTURE_RUN_FAILED",
                "resource": res,
                "detail": f"AWS posture run #{r.get('id')} failed (error={(r.get('error') or 'unknown')[:100]}).",
                "remediation": "Verify IAM read-only permissions and re-run AWS posture collection (NIST CA-7).",
            })
        elif cf > 0:
            findings.append({
                "severity": "critical",
                "code": "AWS_POSTURE_CRITICAL_CHECKS_FAILED",
                "resource": res,
                "detail": f"AWS posture run #{r.get('id')} reported {cf} critical and {hf} high failed checks.",
                "remediation": "Remediate critical AWS CIS/Foundational Security findings immediately.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_aws_posture_run_failure_and_target_auth_audit",
        "title": "AWS Cloud Posture Run Failures & STS Target Auth Audit",
        "score": score,
        "status": status,
        "summary": {
            "targets_checked": len(targets),
            "runs_checked": len(runs),
            "weak_targets": weak_targets,
            "failed_runs": failed_runs,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-aws-posture-run-failure-and-target-auth-audit")
async def api_server_aws_posture_run_failure_and_target_auth_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_aws_posture_run_failure_and_target_auth_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 274: Automated Evidence Event Hashing & Artifact Linkage ──────────
def audit_server_auto_evidence_unlinked_and_unhashed_audit() -> dict:
    """Audit auto_evidence_events for missing SHA-256 hashes, unlinked artifacts, and unmapped controls."""
    from ..db import q as _q

    events = _q(
        "SELECT id, event_type, source_id, controls_json, title, sha256, evidence_artifact_id "
        "FROM auto_evidence_events ORDER BY id DESC LIMIT 200"
    )
    findings = []
    unhashed = 0
    unlinked = 0
    unmapped = 0

    for ev in events:
        res = f"{ev.get('event_type')}:{ev.get('source_id') or ev.get('id')}"
        if not (ev.get("sha256") or "").strip():
            unhashed += 1
            findings.append({
                "severity": "high",
                "code": "AUTO_EVIDENCE_SHA256_MISSING",
                "resource": res,
                "detail": f"Auto-evidence event #{ev.get('id')} '{ev.get('title')}' has an empty sha256 digest.",
                "remediation": "Compute SHA-256 integrity hash at evidence ingestion (NIST AU-9).",
            })
        if not ev.get("evidence_artifact_id"):
            unlinked += 1
            findings.append({
                "severity": "medium",
                "code": "AUTO_EVIDENCE_ARTIFACT_UNLINKED",
                "resource": res,
                "detail": f"Auto-evidence event #{ev.get('id')} has no linked evidence_artifact_id.",
                "remediation": "Persist immutable evidence artifact in the Evidence Vault.",
            })
        if (ev.get("controls_json") or "").strip() in ("", "[]", "null"):
            unmapped += 1
            findings.append({
                "severity": "medium",
                "code": "AUTO_EVIDENCE_CONTROLS_UNMAPPED",
                "resource": res,
                "detail": f"Auto-evidence event #{ev.get('id')} is not mapped to any compliance control.",
                "remediation": "Map automated evidence collectors to NIST/SOC2/CMMC control IDs.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_auto_evidence_unlinked_and_unhashed_audit",
        "title": "Automated Evidence Event Hashing & Artifact Linkage Audit",
        "score": score,
        "status": status,
        "summary": {
            "events_checked": len(events),
            "unhashed_events": unhashed,
            "unlinked_events": unlinked,
            "unmapped_events": unmapped,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-auto-evidence-unlinked-and-unhashed-audit")
async def api_server_auto_evidence_unlinked_and_unhashed_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_auto_evidence_unlinked_and_unhashed_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 275: Privileged Access Review Pending, Unapplied & SoD Audit ──────
def audit_server_access_review_privileged_pending_and_unapplied_audit() -> dict:
    """Audit access_review_items for pending privileged items, unapplied revocations, and self-approvals."""
    from ..db import q as _q

    items = _q(
        "SELECT id, campaign_id, subject_name, principal_username, role_or_scopes, is_privileged, "
        "decision, decided_by, applied FROM access_review_items"
    )
    findings = []
    pending_priv = 0
    unapplied_revokes = 0
    self_approvals = 0

    for it in items:
        dec = (it.get("decision") or "pending").lower()
        priv = bool(it.get("is_privileged"))
        princ = (it.get("principal_username") or "").strip().lower()
        decider = (it.get("decided_by") or "").strip().lower()
        res = f"camp:{it.get('campaign_id')}:{it.get('principal_username') or it.get('subject_name')}"

        if priv and dec == "pending":
            pending_priv += 1
            findings.append({
                "severity": "high",
                "code": "ACCESS_REVIEW_PRIVILEGED_PENDING",
                "resource": res,
                "detail": f"Privileged account '{it.get('principal_username')}' ({it.get('role_or_scopes')}) still pending recertification.",
                "remediation": "Complete privileged access review attestation (NIST AC-2).",
            })
        if dec in ("revoke", "revoked", "remove") and not it.get("applied"):
            unapplied_revokes += 1
            findings.append({
                "severity": "critical" if priv else "high",
                "code": "ACCESS_REVIEW_REVOKE_UNAPPLIED",
                "resource": res,
                "detail": f"Revocation decision for '{it.get('principal_username')}' has not been applied (applied=0).",
                "remediation": "Deprovision revoked entitlement and mark applied=1.",
            })
        if princ and decider and princ == decider and dec in ("approve", "approved", "keep", "retain"):
            self_approvals += 1
            findings.append({
                "severity": "critical",
                "code": "ACCESS_REVIEW_SELF_APPROVAL_SOD",
                "resource": res,
                "detail": f"Principal '{it.get('principal_username')}' self-approved their own access review item.",
                "remediation": "Enforce separation of duties so reviewers cannot approve their own access (NIST AC-5).",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_access_review_privileged_pending_and_unapplied_audit",
        "title": "Privileged Access Review Pending, Unapplied & SoD Audit",
        "score": score,
        "status": status,
        "summary": {
            "items_checked": len(items),
            "pending_privileged": pending_priv,
            "unapplied_revokes": unapplied_revokes,
            "self_approvals": self_approvals,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-access-review-privileged-pending-and-unapplied-audit")
async def api_server_access_review_privileged_pending_and_unapplied_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_access_review_privileged_pending_and_unapplied_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 276: Asset Tombstone Decommission & Custody Hygiene ───────────────
def audit_server_asset_tombstone_decommission_hygiene_audit() -> dict:
    """Audit asset_tombstones for decommissioned critical/high assets lacking serial, owner_group, or deleted_ts."""
    from ..db import q as _q

    tombs = _q(
        "SELECT id, name, type, serial, owner_group, criticality, deleted_ts FROM asset_tombstones"
    )
    findings = []
    missing_custody = 0
    missing_timestamp = 0

    for t in tombs:
        crit = (t.get("criticality") or "medium").lower()
        res = t.get("name") or f"tombstone:{t.get('id')}"
        if crit in ("critical", "high", "tier1") and (not (t.get("owner_group") or "").strip() or not (t.get("serial") or "").strip()):
            missing_custody += 1
            findings.append({
                "severity": "high",
                "code": "TOMBSTONE_CRITICAL_MISSING_CUSTODY",
                "resource": res,
                "detail": f"Decommissioned {crit} asset '{res}' missing owner_group or hardware serial.",
                "remediation": "Record custodian and serial/sanitization reference before asset disposal (NIST MP-6 / CM-8).",
            })
        if not (t.get("deleted_ts") or "").strip():
            missing_timestamp += 1
            findings.append({
                "severity": "medium",
                "code": "TOMBSTONE_MISSING_DELETED_TS",
                "resource": res,
                "detail": f"Asset tombstone '{res}' has no deleted_ts audit timestamp.",
                "remediation": "Ensure decommission workflow timestamps every asset tombstone.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_asset_tombstone_decommission_hygiene_audit",
        "title": "Asset Tombstone Decommission & Custody Hygiene Audit",
        "score": score,
        "status": status,
        "summary": {
            "tombstones_checked": len(tombs),
            "missing_custody": missing_custody,
            "missing_timestamp": missing_timestamp,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-asset-tombstone-decommission-hygiene-audit")
async def api_server_asset_tombstone_decommission_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_asset_tombstone_decommission_hygiene_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 277: Agent Host Default Route Multi-Homing & Drift ────────────────
def audit_server_agent_host_default_route_drift_audit() -> dict:
    """Audit agent_routes for dual/competing default routes (split-egress risk) and gateway-less default routes."""
    from ..db import q as _q

    routes = _q("SELECT id, asset_id, destination, gateway, iface, metric FROM agent_routes")
    defaults_by_asset = {}
    findings = []
    dual_default_hosts = 0
    gatewayless_defaults = 0

    for r in routes:
        dst = (r.get("destination") or "").strip().lower()
        if dst in ("0.0.0.0/0", "default", "::/0"):
            aid = r.get("asset_id")
            defaults_by_asset.setdefault(aid, []).append(r)
            if not (r.get("gateway") or "").strip():
                gatewayless_defaults += 1
                findings.append({
                    "severity": "medium",
                    "code": "HOST_DEFAULT_ROUTE_NO_GATEWAY",
                    "resource": f"asset:{aid}:{r.get('iface') or 'iface'}",
                    "detail": f"Default route {dst} on asset #{aid} has no explicit gateway IP.",
                    "remediation": "Verify on-link default route or configure an explicit egress gateway (NIST SC-7).",
                })

    for aid, rlist in defaults_by_asset.items():
        if len(rlist) > 1:
            dual_default_hosts += 1
            ifaces = ", ".join(sorted({str(x.get("iface") or "?") for x in rlist}))
            findings.append({
                "severity": "high",
                "code": "HOST_MULTIPLE_DEFAULT_ROUTES",
                "resource": f"asset:{aid}",
                "detail": f"Asset #{aid} has {len(rlist)} default routes across interfaces ({ifaces}), risking asymmetric egress or firewall bypass.",
                "remediation": "Consolidate to a single controlled default route and policy-route management interfaces.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_agent_host_default_route_drift_audit",
        "title": "Agent Host Default Route Multi-Homing & Drift Audit",
        "score": score,
        "status": status,
        "summary": {
            "routes_checked": len(routes),
            "dual_default_hosts": dual_default_hosts,
            "gatewayless_defaults": gatewayless_defaults,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-agent-host-default-route-drift-audit")
async def api_server_agent_host_default_route_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_agent_host_default_route_drift_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 278: API PII Disclosure Grant Governance & Staleness ──────────────
def audit_server_api_pii_grant_governance_and_staleness_audit() -> dict:
    """Audit api_pii_grants for stale (>90d) PII disclosure grants and missing granted_by attribution."""
    import datetime as _dt
    from ..db import q as _q

    cutoff_90d = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=90)).isoformat()
    grants = _q("SELECT kind, ref, granted_by, ts FROM api_pii_grants")
    findings = []
    stale_grants = 0
    unattributed_grants = 0

    for g in grants:
        res = f"{g.get('kind')}:{g.get('ref')}"
        if not (g.get("granted_by") or "").strip():
            unattributed_grants += 1
            findings.append({
                "severity": "high",
                "code": "API_PII_GRANT_UNATTRIBUTED",
                "resource": res,
                "detail": f"API PII grant '{res}' has no granted_by approver recorded.",
                "remediation": "Require named privacy/security approver on every PII disclosure grant (NIST PT-2).",
            })
        ts = (g.get("ts") or "").strip()
        if ts and ts < cutoff_90d:
            stale_grants += 1
            findings.append({
                "severity": "high",
                "code": "API_PII_GRANT_STALE_90D",
                "resource": res,
                "detail": f"API PII grant '{res}' granted at {ts} exceeds 90-day recertification window.",
                "remediation": "Revoke or re-approve standing API PII disclosure grants every 90 days.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_api_pii_grant_governance_and_staleness_audit",
        "title": "API PII Disclosure Grant Governance & Staleness Audit",
        "score": score,
        "status": status,
        "summary": {
            "grants_checked": len(grants),
            "stale_grants": stale_grants,
            "unattributed_grants": unattributed_grants,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-api-pii-grant-governance-and-staleness-audit")
async def api_server_api_pii_grant_governance_and_staleness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_api_pii_grant_governance_and_staleness_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 279: Vulnerability Remediation Due-Date Slip & SLA Extensions ─────
def audit_server_vuln_due_date_slip_and_sla_extension_audit() -> dict:
    """Audit vuln_due_hist for vulnerability SLA due-date extensions (new_due > old_due) and repeated slips."""
    from ..db import q as _q

    rows = _q(
        "SELECT id, ts, kind, item_id, asset_id, cve_id, old_due, new_due FROM vuln_due_hist ORDER BY id DESC LIMIT 200"
    )
    findings = []
    slipped_items = 0
    per_cve = {}

    for r in rows:
        od = (r.get("old_due") or "").strip()
        nd = (r.get("new_due") or "").strip()
        if od and nd and nd > od:
            slipped_items += 1
            cve = r.get("cve_id") or r.get("item_id") or f"row:{r.get('id')}"
            per_cve[cve] = per_cve.get(cve, 0) + 1
            findings.append({
                "severity": "high" if per_cve[cve] >= 2 else "medium",
                "code": "VULN_SLA_DUE_DATE_EXTENDED",
                "resource": f"asset:{r.get('asset_id')}:{cve}",
                "detail": f"Vulnerability {cve} due date extended from {od} to {nd} (slip #{per_cve[cve]}).",
                "remediation": "Require formal risk waiver/POA&M approval for any remediation SLA extension (NIST SI-2).",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_vuln_due_date_slip_and_sla_extension_audit",
        "title": "Vulnerability Remediation Due-Date Slip & SLA Extensions Audit",
        "score": score,
        "status": status,
        "summary": {
            "history_rows_checked": len(rows),
            "slipped_items": slipped_items,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-vuln-due-date-slip-and-sla-extension-audit")
async def api_server_vuln_due_date_slip_and_sla_extension_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_vuln_due_date_slip_and_sla_extension_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 280: Application CMDB Ownership & Asset Dependency Mapping ────────
def audit_server_application_cmdb_ownership_and_mapping_audit() -> dict:
    """Audit applications for missing owner_group or unmapped asset_ids in the CMDB."""
    from ..db import q as _q

    apps = _q("SELECT id, name, owner_group, roles, asset_ids FROM applications")
    findings = []
    unowned_apps = 0
    unmapped_apps = 0

    for a in apps:
        name = a.get("name") or f"app:{a.get('id')}"
        if not (a.get("owner_group") or "").strip():
            unowned_apps += 1
            findings.append({
                "severity": "high",
                "code": "CMDB_APP_MISSING_OWNER",
                "resource": name,
                "detail": f"Application '{name}' has no owner_group assigned in the CMDB.",
                "remediation": "Assign an accountable application owner group for change/incident routing (NIST CM-8).",
            })
        if (a.get("asset_ids") or "").strip() in ("", "[]", "null"):
            unmapped_apps += 1
            findings.append({
                "severity": "medium",
                "code": "CMDB_APP_NO_MAPPED_ASSETS",
                "resource": name,
                "detail": f"Application '{name}' is not mapped to any underlying infrastructure asset_ids.",
                "remediation": "Link application service record to its hosting server/container assets.",
            })

    pen = sum(20 if f["severity"] == "critical" else 12 if f["severity"] == "high" else 6 for f in findings)
    score = max(0, 100 - pen)
    status = "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_application_cmdb_ownership_and_mapping_audit",
        "title": "Application CMDB Ownership & Asset Dependency Mapping Audit",
        "score": score,
        "status": status,
        "summary": {
            "applications_checked": len(apps),
            "unowned_apps": unowned_apps,
            "unmapped_apps": unmapped_apps,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-application-cmdb-ownership-and-mapping-audit")
async def api_server_application_cmdb_ownership_and_mapping_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_application_cmdb_ownership_and_mapping_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 281: AI Inference Redaction & Model Provenance ────────────────────

def audit_server_ai_inference_redaction_and_provenance_audit() -> dict:
    """NIST AI RMF / SP 800-53 SI-12 & ISO/IEC 42001 AI Inference Redaction & Provenance Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q(
                """
                SELECT id, ts, provider, model, model_digest, prompt_sha,
                       prompt_redacted, state, reason, requested_by, tenant_id
                FROM ai_runs ORDER BY id DESC LIMIT 500
                """
            )
        ]
    except Exception:
        rows = []

    unredacted = unpinned = errored = 0
    for r in rows:
        rid = r.get("id")
        model = str(r.get("model") or "unknown")
        provider = str(r.get("provider") or "unknown")
        if int(r.get("prompt_redacted") or 0) == 0 or not str(r.get("prompt_sha") or "").strip():
            unredacted += 1
            findings.append({
                "id": f"AI-REDACT-{rid}",
                "code": f"AI-REDACT-{rid}",
                "resource": f"AI-REDACT-{rid}",
                "detail": f"AI inference run #{rid} ({provider}/{model}) lacks verified prompt redaction or SHA-256",
                "severity": "critical",
                "title": f"AI inference run #{rid} ({provider}/{model}) lacks verified prompt redaction or SHA-256",
                "control": "NIST SP 800-53 SI-12 / NIST AI RMF GOVERN-1.5 / ISO 42001",
                "remediation": "Enforce PII/secret prompt redaction and record prompt_sha before model invocation.",
            })
        if not str(r.get("model_digest") or "").strip():
            unpinned += 1
            findings.append({
                "id": f"AI-DIGEST-{rid}",
                "code": f"AI-DIGEST-{rid}",
                "resource": f"AI-DIGEST-{rid}",
                "detail": f"AI inference run #{rid} ({provider}/{model}) executed without pinned model_digest",
                "severity": "high",
                "title": f"AI inference run #{rid} ({provider}/{model}) executed without pinned model_digest",
                "control": "NIST AI RMF MAP-2.3 / SLSA Provenance / ISO 42001",
                "remediation": "Record cryptographic model_digest on every AI run for reproducible audit provenance.",
            })
        st = str(r.get("state") or "").lower()
        if st in ("error", "failed"):
            errored += 1
            findings.append({
                "id": f"AI-ERR-{rid}",
                "code": f"AI-ERR-{rid}",
                "resource": f"AI-ERR-{rid}",
                "detail": f"AI inference run #{rid} ({provider}/{model}) ended in state '{st}'",
                "severity": "medium",
                "title": f"AI inference run #{rid} ({provider}/{model}) ended in state '{st}'",
                "control": "NIST SP 800-53 SI-11 / AU-6",
                "remediation": "Investigate provider timeout/failure and verify fallback handling.",
            })

    score = max(0, 100 - unredacted * 25 - unpinned * 15 - errored * 5)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_ai_inference_redaction_and_provenance_audit",
        "title": "AI Inference Prompt Redaction & Model Provenance",
        "score": score,
        "status": status,
        "summary": {
            "runs_checked": len(rows),
            "unredacted_runs": unredacted,
            "unpinned_model_runs": unpinned,
            "errored_runs": errored,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-ai-inference-redaction-and-provenance-audit")
async def api_server_ai_inference_redaction_and_provenance_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ai_inference_redaction_and_provenance_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 282: API Gateway 5xx Error Burst, Auth Failures & Latency ─────────

def audit_server_api_gateway_error_burst_and_latency_audit() -> dict:
    """NIST SP 800-53 SI-4 / AU-6 & SOC 2 CC7.2 API Gateway Error Burst & Latency Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q("SELECT id, ts, client_id, method, path, status, ip, ms FROM api_requests ORDER BY id DESC LIMIT 500")
        ]
    except Exception:
        rows = []

    err_5xx = auth_fail = slow_req = 0
    for r in rows:
        rid = r.get("id")
        st = int(r.get("status") or 0)
        ms = int(r.get("ms") or 0)
        path = str(r.get("path") or "/")
        method = str(r.get("method") or "GET")
        if st >= 500:
            err_5xx += 1
            findings.append({
                "id": f"API-5XX-{rid}",
                "code": f"API-5XX-{rid}",
                "resource": f"API-5XX-{rid}",
                "detail": f"API server error {st} on {method} {path} (req #{rid})",
                "severity": "critical",
                "title": f"API server error {st} on {method} {path} (req #{rid})",
                "control": "NIST SP 800-53 SI-4 / SI-11 / SOC 2 A1.2",
                "remediation": "Inspect server stack trace and add circuit-breaker/input validation.",
            })
        elif st in (401, 403):
            auth_fail += 1
        if ms >= 5000:
            slow_req += 1
            findings.append({
                "id": f"API-SLOW-{rid}",
                "code": f"API-SLOW-{rid}",
                "resource": f"API-SLOW-{rid}",
                "detail": f"API latency spike ({ms} ms) on {method} {path} (req #{rid})",
                "severity": "high",
                "title": f"API latency spike ({ms} ms) on {method} {path} (req #{rid})",
                "control": "NIST SP 800-53 SC-5 / SOC 2 A1.2",
                "remediation": "Profile slow query or add pagination/timeout enforcement.",
            })
    if auth_fail >= 3:
        findings.append({
            "id": "API-AUTH-BURST",
                "code": "API-AUTH-BURST",
                "resource": "API-AUTH-BURST",
                "detail": f"Elevated API 401/403 authorization failures ({auth_fail} recent requests)",
            "severity": "high",
            "title": f"Elevated API 401/403 authorization failures ({auth_fail} recent requests)",
            "control": "NIST SP 800-53 AC-7 / SI-4",
            "remediation": "Review failing API tokens and block abusive client IPs.",
        })

    score = max(0, 100 - err_5xx * 20 - slow_req * 15 - (15 if auth_fail >= 3 else 0))
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_api_gateway_error_burst_and_latency_audit",
        "title": "API Gateway 5xx Error Burst, Auth Failures & Latency",
        "score": score,
        "status": status,
        "summary": {
            "requests_checked": len(rows),
            "server_5xx_count": err_5xx,
            "auth_401_403_count": auth_fail,
            "slow_requests_5s_plus": slow_req,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-api-gateway-error-burst-and-latency-audit")
async def api_server_api_gateway_error_burst_and_latency_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_api_gateway_error_burst_and_latency_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 283: Asset TLS Certificate Watch Coverage & Orphan Hygiene ────────

def audit_server_asset_tls_cert_watch_coverage_audit() -> dict:
    """NIST SP 800-53 SC-12 / SC-17 & PCI-DSS v4.0 4.2.1 Asset TLS Cert Watch Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        asset_ids = {int(r["id"]) for r in _q("SELECT id FROM assets")}
    except Exception:
        asset_ids = set()
    try:
        rows = [dict(r) for r in _q("SELECT asset_id, ports, paths FROM asset_cert_watch ORDER BY asset_id")]
    except Exception:
        rows = []

    empty_watch = orphaned = 0
    for r in rows:
        aid = int(r.get("asset_id") or 0)
        ports = str(r.get("ports") or "").strip()
        paths = str(r.get("paths") or "").strip()
        if aid not in asset_ids:
            orphaned += 1
            findings.append({
                "id": f"CERTWATCH-ORPHAN-{aid}",
                "code": f"CERTWATCH-ORPHAN-{aid}",
                "resource": f"CERTWATCH-ORPHAN-{aid}",
                "detail": f"TLS certificate watch references non-existent asset #{aid}",
                "severity": "high",
                "title": f"TLS certificate watch references non-existent asset #{aid}",
                "control": "NIST SP 800-53 CM-8 / SC-12",
                "remediation": "Remove stale certificate watch entry or restore the CMDB asset record.",
            })
        if (not ports or ports in ("[]", "{}")) and (not paths or paths in ("[]", "{}")):
            empty_watch += 1
            findings.append({
                "id": f"CERTWATCH-EMPTY-{aid}",
                "code": f"CERTWATCH-EMPTY-{aid}",
                "resource": f"CERTWATCH-EMPTY-{aid}",
                "detail": f"Asset #{aid} TLS cert watch has no ports or certificate paths configured",
                "severity": "critical",
                "title": f"Asset #{aid} TLS cert watch has no ports or certificate paths configured",
                "control": "NIST SP 800-53 SC-12 / SC-17 / PCI-DSS 4.2.1",
                "remediation": "Configure explicit TLS ports (e.g. 443) or PEM file paths for expiration monitoring.",
            })

    score = max(0, 100 - empty_watch * 25 - orphaned * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_asset_tls_cert_watch_coverage_audit",
        "title": "Asset TLS Certificate Watch Coverage & Orphan Hygiene",
        "score": score,
        "status": status,
        "summary": {
            "watches_checked": len(rows),
            "empty_watches": empty_watch,
            "orphaned_watches": orphaned,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-asset-tls-cert-watch-coverage-audit")
async def api_server_asset_tls_cert_watch_coverage_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_asset_tls_cert_watch_coverage_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 284: Asset Package SBOM Provenance & Inventory Staleness ──────────

def audit_server_asset_package_sbom_provenance_and_staleness_audit() -> dict:
    """NIST SP 800-53 CM-8 / SR-4 & EO 14028 Asset Package SBOM Provenance Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q("SELECT asset_id, name, version, kind, last_seen, publisher, arch, source FROM asset_packages ORDER BY asset_id, name LIMIT 500")
        ]
    except Exception:
        rows = []

    now_epoch = datetime.now(timezone.utc).timestamp()
    missing_prov = stale_pkg = 0
    for idx, r in enumerate(rows):
        aid = r.get("asset_id")
        name = str(r.get("name") or "unknown")
        ver = str(r.get("version") or "").strip()
        pub = str(r.get("publisher") or "").strip()
        if not ver or not pub:
            missing_prov += 1
            findings.append({
                "id": f"SBOM-PROV-{aid}-{idx}",
                "code": f"SBOM-PROV-{aid}-{idx}",
                "resource": f"SBOM-PROV-{aid}-{idx}",
                "detail": f"Package '{name}' on asset #{aid} missing version or publisher metadata",
                "severity": "high",
                "title": f"Package '{name}' on asset #{aid} missing version or publisher metadata",
                "control": "NIST SP 800-53 CM-8 / SR-4 / NTIA SBOM Minimum Elements",
                "remediation": "Collect full package version and publisher/supplier metadata in agent inventory.",
            })
        ls = r.get("last_seen")
        is_stale = False
        if isinstance(ls, (int, float)) and ls > 0 and (now_epoch - float(ls)) > 30 * 86400:
            is_stale = True
        elif isinstance(ls, str) and ls.strip():
            try:
                if ls.strip().isdigit() and (now_epoch - float(ls.strip())) > 30 * 86400:
                    is_stale = True
                else:
                    dt = datetime.fromisoformat(ls.strip().replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if (now_epoch - dt.timestamp()) > 30 * 86400:
                        is_stale = True
            except Exception:
                pass
        if is_stale:
            stale_pkg += 1
            findings.append({
                "id": f"SBOM-STALE-{aid}-{idx}",
                "code": f"SBOM-STALE-{aid}-{idx}",
                "resource": f"SBOM-STALE-{aid}-{idx}",
                "detail": f"Package '{name}' on asset #{aid} inventory is stale (>30 days since last_seen)",
                "severity": "medium",
                "title": f"Package '{name}' on asset #{aid} inventory is stale (>30 days since last_seen)",
                "control": "NIST SP 800-53 CM-8 / CA-7",
                "remediation": "Re-run endpoint package inventory collection to refresh SBOM accuracy.",
            })

    score = max(0, 100 - missing_prov * 20 - stale_pkg * 10)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_asset_package_sbom_provenance_and_staleness_audit",
        "title": "Asset Package SBOM Provenance & Inventory Staleness",
        "score": score,
        "status": status,
        "summary": {
            "packages_checked": len(rows),
            "missing_provenance": missing_prov,
            "stale_packages": stale_pkg,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-asset-package-sbom-provenance-and-staleness-audit")
async def api_server_asset_package_sbom_provenance_and_staleness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_asset_package_sbom_provenance_and_staleness_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 285: Auth Event Anomaly, Break-Glass & Attribution Hygiene ────────

def audit_server_auth_event_anomaly_and_breakglass_audit() -> dict:
    """NIST SP 800-53 AU-2 / AC-7 / AC-6 & OMB M-21-31 Auth Event & Break-Glass Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q("SELECT id, ts, kind, ip, username, detail FROM auth_event ORDER BY id DESC LIMIT 500")
        ]
    except Exception:
        rows = []

    missing_ip = breakglass = failures = 0
    for r in rows:
        eid = r.get("id")
        kind = str(r.get("kind") or "").lower()
        ip = str(r.get("ip") or "").strip()
        user = str(r.get("username") or "unknown")
        if not ip:
            missing_ip += 1
            findings.append({
                "id": f"AUTHEVT-NOIP-{eid}",
                "code": f"AUTHEVT-NOIP-{eid}",
                "resource": f"AUTHEVT-NOIP-{eid}",
                "detail": f"Auth event #{eid} ({kind}, user '{user}') missing source IP attribution",
                "severity": "high",
                "title": f"Auth event #{eid} ({kind}, user '{user}') missing source IP attribution",
                "control": "NIST SP 800-53 AU-3 / OMB M-21-31",
                "remediation": "Preserve client IP via trusted proxy headers in authentication telemetry.",
            })
        if "breakglass" in kind or "elevat" in kind or "emergency" in kind:
            breakglass += 1
            findings.append({
                "id": f"AUTHEVT-BG-{eid}",
                "code": f"AUTHEVT-BG-{eid}",
                "resource": f"AUTHEVT-BG-{eid}",
                "detail": f"Break-glass / emergency auth event #{eid} ({kind}) for user '{user}'",
                "severity": "critical",
                "title": f"Break-glass / emergency auth event #{eid} ({kind}) for user '{user}'",
                "control": "NIST SP 800-53 AC-6(2) / AU-6 / SOC 2 CC6.1",
                "remediation": "Verify break-glass ticket authorization and rotate emergency credentials immediately.",
            })
        if "fail" in kind or "denied" in kind or "lock" in kind:
            failures += 1
    if failures >= 5:
        findings.append({
            "id": "AUTHEVT-FAIL-SPIKE",
                "code": "AUTHEVT-FAIL-SPIKE",
                "resource": "AUTHEVT-FAIL-SPIKE",
                "detail": f"Repeated authentication failure burst ({failures} recent failure/denied events)",
            "severity": "high",
            "title": f"Repeated authentication failure burst ({failures} recent failure/denied events)",
            "control": "NIST SP 800-53 AC-7 / SI-4",
            "remediation": "Inspect source IPs for password-spray activity and enforce adaptive lockout.",
        })

    score = max(0, 100 - breakglass * 25 - missing_ip * 15 - (15 if failures >= 5 else 0))
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_auth_event_anomaly_and_breakglass_audit",
        "title": "Auth Event Anomaly, Break-Glass & Source IP Attribution",
        "score": score,
        "status": status,
        "summary": {
            "events_checked": len(rows),
            "missing_ip_events": missing_ip,
            "breakglass_events": breakglass,
            "failure_events": failures,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-auth-event-anomaly-and-breakglass-audit")
async def api_server_auth_event_anomaly_and_breakglass_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_auth_event_anomaly_and_breakglass_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 286: Certificate Renewal Milestone SLA & Ownership ────────────────

def audit_server_cert_renewal_milestone_sla_and_ownership_audit() -> dict:
    """NIST SP 800-53 SC-12 / SC-17 & CA/B Forum Short-Lived Cert Renewal SLA Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q(
                "SELECT id, cert_name, device_name, status, target_date, owner, ticket_ref FROM cert_renewal_milestones ORDER BY id DESC LIMIT 500"
            )
        ]
    except Exception:
        rows = []

    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    overdue = unowned = no_ticket = 0
    for r in rows:
        mid = r.get("id")
        cname = str(r.get("cert_name") or "unknown-cert")
        st = str(r.get("status") or "open").lower()
        if st in ("done", "completed", "closed", "renewed"):
            continue
        tdate = str(r.get("target_date") or "").strip()
        if tdate and tdate < today_str:
            overdue += 1
            findings.append({
                "id": f"CERTREN-OVERDUE-{mid}",
                "code": f"CERTREN-OVERDUE-{mid}",
                "resource": f"CERTREN-OVERDUE-{mid}",
                "detail": f"Certificate renewal milestone #{mid} ('{cname}') past target date {tdate}",
                "severity": "critical",
                "title": f"Certificate renewal milestone #{mid} ('{cname}') past target date {tdate}",
                "control": "NIST SP 800-53 SC-12 / SC-17 / PCI-DSS 4.2.1",
                "remediation": "Execute immediate certificate rotation or ACME/EST auto-enrollment.",
            })
        if not str(r.get("owner") or "").strip():
            unowned += 1
            findings.append({
                "id": f"CERTREN-OWNER-{mid}",
                "code": f"CERTREN-OWNER-{mid}",
                "resource": f"CERTREN-OWNER-{mid}",
                "detail": f"Certificate renewal milestone #{mid} ('{cname}') has no assigned owner",
                "severity": "high",
                "title": f"Certificate renewal milestone #{mid} ('{cname}') has no assigned owner",
                "control": "NIST SP 800-53 SC-12 / CM-3",
                "remediation": "Assign an accountable engineering owner to every active certificate renewal.",
            })
        if not str(r.get("ticket_ref") or "").strip():
            no_ticket += 1
            findings.append({
                "id": f"CERTREN-TICKET-{mid}",
                "code": f"CERTREN-TICKET-{mid}",
                "resource": f"CERTREN-TICKET-{mid}",
                "detail": f"Certificate renewal milestone #{mid} ('{cname}') lacks change ticket_ref",
                "severity": "medium",
                "title": f"Certificate renewal milestone #{mid} ('{cname}') lacks change ticket_ref",
                "control": "NIST SP 800-53 CM-3 / SOC 2 CC8.1",
                "remediation": "Link an approved ITSM change ticket to track renewal cutover.",
            })

    score = max(0, 100 - overdue * 25 - unowned * 15 - no_ticket * 10)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_cert_renewal_milestone_sla_and_ownership_audit",
        "title": "Certificate Renewal Milestone SLA & Ticket Ownership",
        "score": score,
        "status": status,
        "summary": {
            "milestones_checked": len(rows),
            "overdue_milestones": overdue,
            "unowned_milestones": unowned,
            "missing_ticket_milestones": no_ticket,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-cert-renewal-milestone-sla-and-ownership-audit")
async def api_server_cert_renewal_milestone_sla_and_ownership_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cert_renewal_milestone_sla_and_ownership_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 287: Config Export Destination TLS Verify & Secret Hygiene ────────

def audit_server_cfg_export_destination_tls_and_secret_hygiene_audit() -> dict:
    """NIST SP 800-53 SC-8 / CP-9 & ISO 27001 A.8.24 Config Export Destination Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q(
                "SELECT id, label, kind, enabled, tls_verify, last_test_ok, include_secrets FROM cfg_export_dests ORDER BY id"
            )
        ]
    except Exception:
        rows = []

    no_tls = leak_sec = test_fail = 0
    for r in rows:
        if int(r.get("enabled") or 0) == 0:
            continue
        did = r.get("id")
        lbl = str(r.get("label") or f"dest-{did}")
        if int(r.get("tls_verify") if r.get("tls_verify") is not None else 1) == 0:
            no_tls += 1
            findings.append({
                "id": f"CFGEXP-TLS-{did}",
                "code": f"CFGEXP-TLS-{did}",
                "resource": f"CFGEXP-TLS-{did}",
                "detail": f"Config export destination '{lbl}' (#{did}) has tls_verify disabled",
                "severity": "critical",
                "title": f"Config export destination '{lbl}' (#{did}) has tls_verify disabled",
                "control": "NIST SP 800-53 SC-8 / SC-13",
                "remediation": "Enable strict TLS certificate verification on all configuration export destinations.",
            })
        if int(r.get("include_secrets") or 0) == 1:
            leak_sec += 1
            findings.append({
                "id": f"CFGEXP-SEC-{did}",
                "code": f"CFGEXP-SEC-{did}",
                "resource": f"CFGEXP-SEC-{did}",
                "detail": f"Config export destination '{lbl}' (#{did}) exports unredacted secrets (include_secrets=1)",
                "severity": "critical",
                "title": f"Config export destination '{lbl}' (#{did}) exports unredacted secrets (include_secrets=1)",
                "control": "NIST SP 800-53 SC-28 / IA-5 / SOC 2 CC6.1",
                "remediation": "Disable include_secrets so exported device configs scrub passwords and keys.",
            })
        if r.get("last_test_ok") is not None and int(r.get("last_test_ok")) == 0:
            test_fail += 1
            findings.append({
                "id": f"CFGEXP-FAIL-{did}",
                "code": f"CFGEXP-FAIL-{did}",
                "resource": f"CFGEXP-FAIL-{did}",
                "detail": f"Config export destination '{lbl}' (#{did}) failed last connectivity test",
                "severity": "high",
                "title": f"Config export destination '{lbl}' (#{did}) failed last connectivity test",
                "control": "NIST SP 800-53 CP-9 / CM-3",
                "remediation": "Repair destination credentials/network path and re-verify export test.",
            })

    score = max(0, 100 - no_tls * 25 - leak_sec * 25 - test_fail * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_cfg_export_destination_tls_and_secret_hygiene_audit",
        "title": "Config Export Destination TLS Verify & Secret Hygiene",
        "score": score,
        "status": status,
        "summary": {
            "destinations_checked": len(rows),
            "tls_verify_disabled": no_tls,
            "include_secrets_enabled": leak_sec,
            "failed_test_destinations": test_fail,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-cfg-export-destination-tls-and-secret-hygiene-audit")
async def api_server_cfg_export_destination_tls_and_secret_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cfg_export_destination_tls_and_secret_hygiene_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 288: Config Backup Target Legacy SHA-1 SSH & TLS Verify ───────────

def audit_server_cfg_target_legacy_ssh_and_tls_verify_audit() -> dict:
    """NIST SP 800-53 SC-13 / CM-6 & FIPS 140-3 Config Backup Target Crypto Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q(
                "SELECT asset_id, vendor, method, host, verify_tls, enabled, last_status, legacy_sha1_kex FROM cfg_targets ORDER BY asset_id"
            )
        ]
    except Exception:
        rows = []

    sha1_cnt = no_tls = err_cnt = 0
    for r in rows:
        if int(r.get("enabled") or 0) == 0:
            continue
        aid = r.get("asset_id")
        host = str(r.get("host") or f"asset-{aid}")
        if int(r.get("legacy_sha1_kex") or 0) == 1:
            sha1_cnt += 1
            findings.append({
                "id": f"CFGTGT-SHA1-{aid}",
                "code": f"CFGTGT-SHA1-{aid}",
                "resource": f"CFGTGT-SHA1-{aid}",
                "detail": f"Config target {host} (asset #{aid}) permits deprecated legacy_sha1_kex SSH transport",
                "severity": "critical",
                "title": f"Config target {host} (asset #{aid}) permits deprecated legacy_sha1_kex SSH transport",
                "control": "NIST SP 800-53 SC-13 / FIPS 140-3 / RFC 9142",
                "remediation": "Upgrade device SSH KEX to curve25519-sha256 or ecdh-sha2-nistp256 and disable legacy_sha1_kex.",
            })
        if int(r.get("verify_tls") if r.get("verify_tls") is not None else 1) == 0:
            no_tls += 1
            findings.append({
                "id": f"CFGTGT-TLS-{aid}",
                "code": f"CFGTGT-TLS-{aid}",
                "resource": f"CFGTGT-TLS-{aid}",
                "detail": f"Config target {host} (asset #{aid}) has verify_tls disabled",
                "severity": "high",
                "title": f"Config target {host} (asset #{aid}) has verify_tls disabled",
                "control": "NIST SP 800-53 SC-8 / SC-12",
                "remediation": "Trust the device CA certificate and enforce verify_tls=1.",
            })
        st = str(r.get("last_status") or "").lower()
        if st in ("error", "failed", "timeout"):
            err_cnt += 1
            findings.append({
                "id": f"CFGTGT-ERR-{aid}",
                "code": f"CFGTGT-ERR-{aid}",
                "resource": f"CFGTGT-ERR-{aid}",
                "detail": f"Config target {host} (asset #{aid}) last backup pull ended in '{st}'",
                "severity": "medium",
                "title": f"Config target {host} (asset #{aid}) last backup pull ended in '{st}'",
                "control": "NIST SP 800-53 CP-9 / CM-3",
                "remediation": "Verify management reachability and credential rotation for config backup pulls.",
            })

    score = max(0, 100 - sha1_cnt * 25 - no_tls * 15 - err_cnt * 10)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_cfg_target_legacy_ssh_and_tls_verify_audit",
        "title": "Config Backup Target Legacy SHA-1 SSH & TLS Verify",
        "score": score,
        "status": status,
        "summary": {
            "targets_checked": len(rows),
            "legacy_sha1_kex_targets": sha1_cnt,
            "tls_verify_disabled": no_tls,
            "failed_pull_targets": err_cnt,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-cfg-target-legacy-ssh-and-tls-verify-audit")
async def api_server_cfg_target_legacy_ssh_and_tls_verify_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cfg_target_legacy_ssh_and_tls_verify_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 289: Standard Change Model Backout, Test Plan & Approval ──────────

def audit_server_change_model_approval_and_backout_governance_audit() -> dict:
    """NIST SP 800-53 CM-3 / CM-4 & SOC 2 CC8.1 Standard Change Model Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q(
                "SELECT id, name, backout, test_plan, owner_group, status, approved_by, esign_id FROM change_models ORDER BY id"
            )
        ]
    except Exception:
        rows = []

    no_backout = no_test = unapproved = 0
    for r in rows:
        st = str(r.get("status") or "active").lower()
        if st in ("retired", "archived", "disabled"):
            continue
        mid = r.get("id")
        name = str(r.get("name") or f"model-{mid}")
        if not str(r.get("backout") or "").strip():
            no_backout += 1
            findings.append({
                "id": f"CHGMOD-BACKOUT-{mid}",
                "code": f"CHGMOD-BACKOUT-{mid}",
                "resource": f"CHGMOD-BACKOUT-{mid}",
                "detail": f"Standard change model '{name}' (#{mid}) missing documented backout/rollback plan",
                "severity": "critical",
                "title": f"Standard change model '{name}' (#{mid}) missing documented backout/rollback plan",
                "control": "NIST SP 800-53 CM-3 / CM-4 / SOC 2 CC8.1",
                "remediation": "Document verified rollback steps before allowing pre-approved standard changes.",
            })
        if not str(r.get("test_plan") or "").strip():
            no_test += 1
            findings.append({
                "id": f"CHGMOD-TEST-{mid}",
                "code": f"CHGMOD-TEST-{mid}",
                "resource": f"CHGMOD-TEST-{mid}",
                "detail": f"Standard change model '{name}' (#{mid}) missing post-change verification test_plan",
                "severity": "high",
                "title": f"Standard change model '{name}' (#{mid}) missing post-change verification test_plan",
                "control": "NIST SP 800-53 CM-3(4) / SOC 2 CC8.1",
                "remediation": "Add explicit validation checks to confirm change success prior to closure.",
            })
        if not str(r.get("approved_by") or "").strip():
            unapproved += 1
            findings.append({
                "id": f"CHGMOD-APPR-{mid}",
                "code": f"CHGMOD-APPR-{mid}",
                "resource": f"CHGMOD-APPR-{mid}",
                "detail": f"Standard change model '{name}' (#{mid}) lacks CAB approved_by attribution",
                "severity": "high",
                "title": f"Standard change model '{name}' (#{mid}) lacks CAB approved_by attribution",
                "control": "NIST SP 800-53 CM-3 / ISO 27001 A.8.32",
                "remediation": "Require formal CAB sign-off and esign_id before activating standard change models.",
            })

    score = max(0, 100 - no_backout * 25 - no_test * 15 - unapproved * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_change_model_approval_and_backout_governance_audit",
        "title": "Standard Change Model Backout, Test Plan & Approval",
        "score": score,
        "status": status,
        "summary": {
            "models_checked": len(rows),
            "missing_backout": no_backout,
            "missing_test_plan": no_test,
            "unapproved_models": unapproved,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-change-model-approval-and-backout-governance-audit")
async def api_server_change_model_approval_and_backout_governance_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_change_model_approval_and_backout_governance_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 290: Cloud Inventory Connector Sync & Posture Evidence Hash ───────

def audit_server_cloud_inv_connector_sync_and_posture_findings_audit() -> dict:
    """NIST SP 800-53 CA-7 / CM-8 & FedRAMP Multi-Cloud Inventory & Posture Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        conns = [
            dict(r)
            for r in _q("SELECT id, provider, label, enabled, last_status, last_message FROM cloud_inv_connectors ORDER BY id")
        ]
    except Exception:
        conns = []
    try:
        pfinds = [
            dict(r)
            for r in _q(
                "SELECT id, provider, resource_id, rule_id, severity, status, evidence_hash FROM cloud_inv_posture_findings ORDER BY id DESC LIMIT 500"
            )
        ]
    except Exception:
        pfinds = []

    sync_fail = crit_open = no_hash = 0
    for c in conns:
        if int(c.get("enabled") or 0) == 0:
            continue
        st = str(c.get("last_status") or "").lower()
        if st in ("error", "failed", "auth_error"):
            sync_fail += 1
            findings.append({
                "id": f"CLDINV-SYNC-{c.get('id')}",
                "code": f"CLDINV-SYNC-{c.get('id')}",
                "resource": f"CLDINV-SYNC-{c.get('id')}",
                "detail": f"Cloud inventory connector '{c.get('label')}' ({c.get('provider')}) sync failed ('{st}')",
                "severity": "critical",
                "title": f"Cloud inventory connector '{c.get('label')}' ({c.get('provider')}) sync failed ('{st}')",
                "control": "NIST SP 800-53 CM-8 / CA-7",
                "remediation": "Restore read-only IAM/OIDC role trust and re-run cloud inventory sync.",
            })
    for f in pfinds:
        st = str(f.get("status") or "").lower()
        sev = str(f.get("severity") or "").lower()
        if st in ("fail", "failed", "open") and sev in ("critical", "high"):
            crit_open += 1
            findings.append({
                "id": f"CLDINV-FIND-{f.get('id')}",
                "code": f"CLDINV-FIND-{f.get('id')}",
                "resource": f"CLDINV-FIND-{f.get('id')}",
                "detail": f"Open {sev} cloud posture finding {f.get('rule_id')} on {f.get('provider')} resource '{f.get('resource_id')}'",
                "severity": sev,
                "title": f"Open {sev} cloud posture finding {f.get('rule_id')} on {f.get('provider')} resource '{f.get('resource_id')}'",
                "control": "NIST SP 800-53 CA-7 / CM-6",
                "remediation": "Remediate cloud misconfiguration via IaC and re-evaluate posture run.",
            })
        if not str(f.get("evidence_hash") or "").strip():
            no_hash += 1
            findings.append({
                "id": f"CLDINV-HASH-{f.get('id')}",
                "code": f"CLDINV-HASH-{f.get('id')}",
                "resource": f"CLDINV-HASH-{f.get('id')}",
                "detail": f"Cloud posture finding #{f.get('id')} ({f.get('rule_id')}) missing cryptographic evidence_hash",
                "severity": "medium",
                "title": f"Cloud posture finding #{f.get('id')} ({f.get('rule_id')}) missing cryptographic evidence_hash",
                "control": "NIST SP 800-53 AU-9 / CA-7",
                "remediation": "Compute and store SHA-256 evidence_hash for every evaluated cloud posture finding.",
            })

    score = max(0, 100 - sync_fail * 25 - crit_open * 15 - no_hash * 10)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_cloud_inv_connector_sync_and_posture_findings_audit",
        "title": "Cloud Inventory Connector Sync & Posture Evidence Hash",
        "score": score,
        "status": status,
        "summary": {
            "connectors_checked": len(conns),
            "posture_findings_checked": len(pfinds),
            "failed_sync_connectors": sync_fail,
            "open_high_crit_findings": crit_open,
            "missing_evidence_hash": no_hash,
            "findings_count": len(findings),
        },
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-cloud-inv-connector-sync-and-posture-findings-audit")
async def api_server_cloud_inv_connector_sync_and_posture_findings_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cloud_inv_connector_sync_and_posture_findings_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


def _mk_finding(code: str, severity: str, title: str, control: str, remediation: str) -> dict:
    return {
        "id": code,
        "code": code,
        "resource": code,
        "severity": severity,
        "title": title,
        "detail": title,
        "control": control,
        "remediation": remediation,
    }


# ── Pillar 291: CMDB Sync Run Failures & Reconciliation Errors ───────────────

def audit_server_cmdb_sync_run_errors_and_drift_audit() -> dict:
    """NIST SP 800-53 CM-8 / CA-7 CMDB Sync Run Reliability Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [dict(r) for r in _q("SELECT id, status, sources, assets, errors, summary FROM cmdb_sync_runs ORDER BY id DESC LIMIT 200")]
    except Exception:
        rows = []
    failed_runs = error_rows = 0
    for r in rows:
        rid = r.get("id")
        st = str(r.get("status") or "").lower()
        errs = int(r.get("errors") or 0)
        if st in ("error", "failed"):
            failed_runs += 1
            findings.append(_mk_finding(
                f"CMDB-SYNC-FAIL-{rid}", "critical",
                f"CMDB sync run #{rid} ({r.get('sources') or 'all'}) ended in '{st}'",
                "NIST SP 800-53 CM-8 / CA-7",
                "Inspect CMDB connector credentials and re-run asset reconciliation.",
            ))
        if errs > 0:
            error_rows += 1
            findings.append(_mk_finding(
                f"CMDB-SYNC-ERR-{rid}", "high",
                f"CMDB sync run #{rid} recorded {errs} asset reconciliation errors",
                "NIST SP 800-53 CM-8",
                "Resolve conflicting asset identifiers and re-sync failed CMDB records.",
            ))
    score = max(0, 100 - failed_runs * 25 - error_rows * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_cmdb_sync_run_errors_and_drift_audit",
        "title": "CMDB Sync Run Failures & Reconciliation Errors",
        "score": score,
        "status": status,
        "summary": {"runs_checked": len(rows), "failed_runs": failed_runs, "runs_with_errors": error_rows, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-cmdb-sync-run-errors-and-drift-audit")
async def api_server_cmdb_sync_run_errors_and_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmdb_sync_run_errors_and_drift_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 292: Evidence Event Tamper-Evident Hash Chain Integrity ───────────

def audit_server_evidence_event_hash_chain_integrity_audit() -> dict:
    """NIST SP 800-53 AU-9 / AU-10 Evidence Event Hash-Chain Integrity Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [dict(r) for r in _q("SELECT id, artifact_id, kind, prev_hash, hash FROM evidence_events ORDER BY id ASC LIMIT 500")]
    except Exception:
        rows = []
    missing_hash = broken_links = 0
    prev_seen = None
    for r in rows:
        eid = r.get("id")
        h = str(r.get("hash") or "").strip()
        ph = str(r.get("prev_hash") or "").strip()
        if not h:
            missing_hash += 1
            findings.append(_mk_finding(
                f"EVID-NOHASH-{eid}", "critical",
                f"Evidence event #{eid} (artifact #{r.get('artifact_id')}) missing cryptographic hash",
                "NIST SP 800-53 AU-9 / AU-10",
                "Re-seal evidence event log with SHA-256 hash chaining.",
            ))
        if prev_seen is not None and ph and ph != prev_seen:
            broken_links += 1
            findings.append(_mk_finding(
                f"EVID-CHAIN-{eid}", "critical",
                f"Evidence event #{eid} prev_hash does not match prior event hash (chain break)",
                "NIST SP 800-53 AU-9 / SOC 2 CC7.2",
                "Investigate potential evidence log tampering and verify immutable backup anchor.",
            ))
        if h:
            prev_seen = h
    score = max(0, 100 - missing_hash * 25 - broken_links * 30)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_evidence_event_hash_chain_integrity_audit",
        "title": "Evidence Event Tamper-Evident Hash Chain Integrity",
        "score": score,
        "status": status,
        "summary": {"events_checked": len(rows), "missing_hash": missing_hash, "broken_chain_links": broken_links, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-evidence-event-hash-chain-integrity-audit")
async def api_server_evidence_event_hash_chain_integrity_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_evidence_event_hash_chain_integrity_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 293: Evidence Vault Artifact SHA-256 & Verification ───────────────

def audit_server_evidence_vault_artifact_verification_audit() -> dict:
    """NIST SP 800-53 AU-9 / CA-2 Evidence Vault Artifact Integrity Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [dict(r) for r in _q("SELECT id, title, sha256, control_id, verified_ok FROM evidence_vault_artifacts ORDER BY id DESC LIMIT 500")]
    except Exception:
        rows = []
    no_sha = failed_ver = unlinked = 0
    for r in rows:
        aid = r.get("id")
        title = str(r.get("title") or f"artifact-{aid}")
        if not str(r.get("sha256") or "").strip():
            no_sha += 1
            findings.append(_mk_finding(
                f"EVAULT-SHA-{aid}", "critical",
                f"Evidence vault artifact '{title}' (#{aid}) missing SHA-256 digest",
                "NIST SP 800-53 AU-9 / FedRAMP",
                "Compute and store SHA-256 digest for every evidence vault artifact.",
            ))
        if r.get("verified_ok") is not None and int(r.get("verified_ok")) == 0:
            failed_ver += 1
            findings.append(_mk_finding(
                f"EVAULT-VER-{aid}", "critical",
                f"Evidence vault artifact '{title}' (#{aid}) failed integrity verification",
                "NIST SP 800-53 AU-9 / SI-7",
                "Quarantine corrupted artifact and re-upload verified evidence from source.",
            ))
        if not str(r.get("control_id") or "").strip():
            unlinked += 1
            findings.append(_mk_finding(
                f"EVAULT-CTRL-{aid}", "medium",
                f"Evidence vault artifact '{title}' (#{aid}) is not linked to a control_id",
                "NIST SP 800-53 CA-2 / SOC 2",
                "Map evidence artifact to its target compliance framework control_id.",
            ))
    score = max(0, 100 - no_sha * 25 - failed_ver * 25 - unlinked * 10)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_evidence_vault_artifact_verification_audit",
        "title": "Evidence Vault Artifact SHA-256 & Verification",
        "score": score,
        "status": status,
        "summary": {"artifacts_checked": len(rows), "missing_sha256": no_sha, "failed_verification": failed_ver, "unlinked_artifacts": unlinked, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-evidence-vault-artifact-verification-audit")
async def api_server_evidence_vault_artifact_verification_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_evidence_vault_artifact_verification_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 294: FIM Host Silent-Alert & Baseline File Coverage ───────────────

def audit_server_fim_host_silent_and_baseline_coverage_audit() -> dict:
    """NIST SP 800-53 SI-7 & PCI-DSS v4.0 11.5.2 FIM Host Coverage Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [dict(r) for r in _q("SELECT id, name, os, files, silent_alerted FROM fim_hosts ORDER BY id")]
    except Exception:
        rows = []
    silent = zero_files = 0
    for r in rows:
        hid = r.get("id")
        name = str(r.get("name") or f"host-{hid}")
        if int(r.get("silent_alerted") or 0) == 1:
            silent += 1
            findings.append(_mk_finding(
                f"FIM-SILENT-{hid}", "critical",
                f"FIM host '{name}' (#{hid}) has gone silent (silent_alerted=1)",
                "NIST SP 800-53 SI-7 / PCI-DSS 11.5.2",
                "Restore FIM agent heartbeat and verify host integrity against known-good baseline.",
            ))
        if int(r.get("files") or 0) == 0:
            zero_files += 1
            findings.append(_mk_finding(
                f"FIM-NOBAS-{hid}", "high",
                f"FIM host '{name}' (#{hid}) has 0 baselined critical files",
                "NIST SP 800-53 SI-7 / CIS Controls 3.14",
                "Initialize FIM baseline for /etc, /bin, /sbin, and system service binaries.",
            ))
    score = max(0, 100 - silent * 25 - zero_files * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_fim_host_silent_and_baseline_coverage_audit",
        "title": "FIM Host Silent-Alert & Baseline File Coverage",
        "score": score,
        "status": status,
        "summary": {"hosts_checked": len(rows), "silent_hosts": silent, "zero_baseline_hosts": zero_files, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-fim-host-silent-and-baseline-coverage-audit")
async def api_server_fim_host_silent_and_baseline_coverage_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fim_host_silent_and_baseline_coverage_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 295: Host Firewall Wildcard Exposure, Approval & Expiry ───────────

def audit_server_host_fw_rule_expiry_and_any_source_audit() -> dict:
    """NIST SP 800-53 SC-7 / CM-3 Host Firewall Rule Governance Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q(
                "SELECT id, asset_id, direction, action, protocol, port, remote_cidr, status, approved_by, expires_at FROM host_fw_rules ORDER BY id DESC LIMIT 500"
            )
        ]
    except Exception:
        rows = []
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    wildcard = unapproved = expired = 0
    for r in rows:
        st = str(r.get("status") or "active").lower()
        if st in ("deleted", "removed", "revoked", "disabled"):
            continue
        rid = r.get("id")
        act = str(r.get("action") or "").lower()
        cidr = str(r.get("remote_cidr") or "").strip()
        port = str(r.get("port") or "")
        if act in ("allow", "accept") and cidr in ("0.0.0.0/0", "::/0", "any") and port in ("22", "23", "3306", "5432", "6379", "3389", "5985", "any", "*"):
            wildcard += 1
            findings.append(_mk_finding(
                f"HOSTFW-ANY-{rid}", "critical",
                f"Host FW rule #{rid} (asset #{r.get('asset_id')}) allows {cidr} to sensitive port {port}",
                "NIST SP 800-53 SC-7 / PCI-DSS 1.2.1",
                "Restrict host firewall rule source CIDR to management/bastion subnets.",
            ))
        if not str(r.get("approved_by") or "").strip():
            unapproved += 1
            findings.append(_mk_finding(
                f"HOSTFW-APPR-{rid}", "high",
                f"Host FW rule #{rid} (asset #{r.get('asset_id')}) lacks approved_by change sign-off",
                "NIST SP 800-53 CM-3 / SC-7",
                "Require CAB or security approval before pushing host firewall rules.",
            ))
        exp = str(r.get("expires_at") or "").strip()
        if exp and exp[:10] < today_str:
            expired += 1
            findings.append(_mk_finding(
                f"HOSTFW-EXP-{rid}", "high",
                f"Temporary host FW rule #{rid} (asset #{r.get('asset_id')}) is past expires_at ({exp})",
                "NIST SP 800-53 SC-7 / AC-2",
                "Auto-revoke expired temporary host firewall exceptions.",
            ))
    score = max(0, 100 - wildcard * 25 - unapproved * 15 - expired * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_host_fw_rule_expiry_and_any_source_audit",
        "title": "Host Firewall Wildcard Exposure, Approval & Expiry",
        "score": score,
        "status": status,
        "summary": {"rules_checked": len(rows), "wildcard_sensitive_rules": wildcard, "unapproved_rules": unapproved, "expired_rules": expired, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-host-fw-rule-expiry-and-any-source-audit")
async def api_server_host_fw_rule_expiry_and_any_source_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_host_fw_rule_expiry_and_any_source_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 296: Host Firewall Sync Drift & Ruleset Hash Mismatch ─────────────

def audit_server_host_fw_sync_drift_and_hash_mismatch_audit() -> dict:
    """NIST SP 800-53 CM-3 / SC-7 Host Firewall Sync Drift Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q(
                "SELECT id, asset_id, backend, ruleset_hash, expected_hash, drift, status FROM host_fw_sync_runs ORDER BY id DESC LIMIT 300"
            )
        ]
    except Exception:
        rows = []
    drift_cnt = fail_cnt = 0
    for r in rows:
        sid = r.get("id")
        rh = str(r.get("ruleset_hash") or "").strip()
        eh = str(r.get("expected_hash") or "").strip()
        if int(r.get("drift") or 0) == 1 or (rh and eh and rh != eh):
            drift_cnt += 1
            findings.append(_mk_finding(
                f"HOSTFWSYNC-DRIFT-{sid}", "critical",
                f"Host FW sync #{sid} (asset #{r.get('asset_id')}, {r.get('backend')}) detected ruleset hash drift",
                "NIST SP 800-53 CM-3 / SC-7",
                "Re-apply authoritative host firewall ruleset and investigate out-of-band modification.",
            ))
        st = str(r.get("status") or "").lower()
        if st in ("error", "failed"):
            fail_cnt += 1
            findings.append(_mk_finding(
                f"HOSTFWSYNC-FAIL-{sid}", "high",
                f"Host FW sync #{sid} (asset #{r.get('asset_id')}) failed with status '{st}'",
                "NIST SP 800-53 CM-6 / SC-7",
                "Check nftables/ufw/firewalld backend status and re-run host firewall sync.",
            ))
    score = max(0, 100 - drift_cnt * 25 - fail_cnt * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_host_fw_sync_drift_and_hash_mismatch_audit",
        "title": "Host Firewall Sync Drift & Ruleset Hash Mismatch",
        "score": score,
        "status": status,
        "summary": {"runs_checked": len(rows), "drift_runs": drift_cnt, "failed_runs": fail_cnt, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-host-fw-sync-drift-and-hash-mismatch-audit")
async def api_server_host_fw_sync_drift_and_hash_mismatch_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_host_fw_sync_drift_and_hash_mismatch_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 297: Host Listening Ports Wildcard Bind & Attribution ─────────────

def audit_server_host_listening_ports_wildcard_exposure_audit() -> dict:
    """NIST SP 800-53 CM-7 / SC-7 Host Listening Port Surface Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q("SELECT id, asset_id, proto, port, bind_addr, process FROM host_listening_ports ORDER BY id DESC LIMIT 500")
        ]
    except Exception:
        rows = []
    risky_ports = {23, 3306, 5432, 6379, 27017, 3389, 5985, 2375, 9200}
    risky_wild = no_proc = 0
    for r in rows:
        pid = r.get("id")
        port = int(r.get("port") or 0)
        bind = str(r.get("bind_addr") or "").strip()
        proc = str(r.get("process") or "").strip()
        if bind in ("0.0.0.0", "::", "*") and port in risky_ports:
            risky_wild += 1
            findings.append(_mk_finding(
                f"LISTEN-WILD-{pid}", "critical",
                f"Asset #{r.get('asset_id')} exposes sensitive port {port}/{r.get('proto')} on wildcard {bind} ({proc or 'unknown'})",
                "NIST SP 800-53 CM-7 / SC-7 / CIS Benchmark",
                "Bind internal database/admin daemons to 127.0.0.1 or dedicated management interface.",
            ))
        if not proc:
            no_proc += 1
            findings.append(_mk_finding(
                f"LISTEN-PROC-{pid}", "medium",
                f"Asset #{r.get('asset_id')} listening port {port}/{r.get('proto')} lacks process attribution",
                "NIST SP 800-53 CM-7 / SI-4",
                "Run agent port collector with CAP_NET_ADMIN/root visibility to identify owning process.",
            ))
    score = max(0, 100 - risky_wild * 25 - no_proc * 10)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_host_listening_ports_wildcard_exposure_audit",
        "title": "Host Listening Ports Wildcard Bind & Attribution",
        "score": score,
        "status": status,
        "summary": {"ports_checked": len(rows), "risky_wildcard_ports": risky_wild, "unattributed_ports": no_proc, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-host-listening-ports-wildcard-exposure-audit")
async def api_server_host_listening_ports_wildcard_exposure_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_host_listening_ports_wildcard_exposure_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 298: Log Detection Rule Pattern & Ticket Routing Hygiene ──────────

def audit_server_log_detection_rule_coverage_and_hygiene_audit() -> dict:
    """NIST SP 800-53 SI-4 / AU-6 & OMB M-21-31 Log Detection Rule Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q("SELECT id, name, pattern, alert_sev, make_ticket, ticket_group, enabled FROM log_rules ORDER BY id")
        ]
    except Exception:
        rows = []
    bad_pat = no_grp = disabled_crit = 0
    for r in rows:
        rid = r.get("id")
        name = str(r.get("name") or f"rule-{rid}")
        en = int(r.get("enabled") or 0)
        sev = str(r.get("alert_sev") or "").lower()
        if en == 0 and sev in ("critical", "high"):
            disabled_crit += 1
            findings.append(_mk_finding(
                f"LOGRULE-DIS-{rid}", "high",
                f"High/critical log detection rule '{name}' (#{rid}) is disabled",
                "NIST SP 800-53 SI-4 / AU-6",
                "Re-enable critical detection rule or document approved suppression waiver.",
            ))
        if en == 1 and not str(r.get("pattern") or "").strip():
            bad_pat += 1
            findings.append(_mk_finding(
                f"LOGRULE-PAT-{rid}", "critical",
                f"Enabled log detection rule '{name}' (#{rid}) has empty match pattern",
                "NIST SP 800-53 SI-4",
                "Define a valid regex/substring match pattern for every active detection rule.",
            ))
        if en == 1 and int(r.get("make_ticket") or 0) == 1 and not str(r.get("ticket_group") or "").strip():
            no_grp += 1
            findings.append(_mk_finding(
                f"LOGRULE-GRP-{rid}", "medium",
                f"Auto-ticketing log rule '{name}' (#{rid}) lacks ticket_group routing queue",
                "NIST SP 800-53 IR-4 / SI-4",
                "Assign a SOC/ops ticket_group so triggered alerts route to on-call responders.",
            ))
    score = max(0, 100 - bad_pat * 25 - disabled_crit * 15 - no_grp * 10)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_log_detection_rule_coverage_and_hygiene_audit",
        "title": "Log Detection Rule Pattern & Ticket Routing Hygiene",
        "score": score,
        "status": status,
        "summary": {"rules_checked": len(rows), "empty_pattern_rules": bad_pat, "disabled_high_crit_rules": disabled_crit, "missing_ticket_group": no_grp, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-log-detection-rule-coverage-and-hygiene-audit")
async def api_server_log_detection_rule_coverage_and_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_log_detection_rule_coverage_and_hygiene_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 299: Domain DNSSEC, DMARC & BOD 18-01 Email Auth Posture ──────────

def audit_server_domain_email_auth_bod1801_posture_audit() -> dict:
    """CISA BOD 18-01 / NIST SP 800-53 SC-20 / SC-8 Domain DNSSEC & DMARC Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q("SELECT domain, dnssec_valid, dmarc_policy, bod_18_01_compliant, score FROM net_intel_domain_posture_cache ORDER BY domain")
        ]
    except Exception:
        rows = []
    non_bod = no_dnssec = weak_dmarc = 0
    for r in rows:
        dom = str(r.get("domain") or "unknown")
        if int(r.get("bod_18_01_compliant") if r.get("bod_18_01_compliant") is not None else 1) == 0:
            non_bod += 1
            findings.append(_mk_finding(
                f"DOM-BOD1801-{dom}", "critical",
                f"Domain '{dom}' is non-compliant with CISA BOD 18-01 email/web trust baseline",
                "CISA BOD 18-01 / NIST SP 800-53 SC-8",
                "Enforce DMARC p=reject, STARTTLS/MTA-STS, and HTTPS-only HSTS on domain.",
            ))
        if int(r.get("dnssec_valid") if r.get("dnssec_valid") is not None else 1) == 0:
            no_dnssec += 1
            findings.append(_mk_finding(
                f"DOM-DNSSEC-{dom}", "high",
                f"Domain '{dom}' lacks valid DNSSEC signing (dnssec_valid=0)",
                "NIST SP 800-53 SC-20 / SC-21",
                "Enable DNSSEC zone signing and publish DS records at the parent registrar.",
            ))
        dp = str(r.get("dmarc_policy") or "").lower()
        if dp not in ("reject", "quarantine"):
            weak_dmarc += 1
            findings.append(_mk_finding(
                f"DOM-DMARC-{dom}", "high",
                f"Domain '{dom}' DMARC policy is '{dp or 'none'}' (must be quarantine or reject)",
                "CISA BOD 18-01 / RFC 7489",
                "Transition DMARC policy from p=none to p=reject after verifying SPF/DKIM alignment.",
            ))
    score = max(0, 100 - non_bod * 25 - no_dnssec * 15 - weak_dmarc * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_domain_email_auth_bod1801_posture_audit",
        "title": "Domain DNSSEC, DMARC & BOD 18-01 Email Auth Posture",
        "score": score,
        "status": status,
        "summary": {"domains_checked": len(rows), "non_bod1801_domains": non_bod, "no_dnssec_domains": no_dnssec, "weak_dmarc_domains": weak_dmarc, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-domain-email-auth-bod1801-posture-audit")
async def api_server_domain_email_auth_bod1801_posture_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_domain_email_auth_bod1801_posture_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


# ── Pillar 300: HTTP Security Headers HSTS, CSP & OWASP Baseline ─────────────

def audit_server_http_security_headers_owasp_baseline_audit() -> dict:
    """OWASP Secure Headers / NIST SP 800-53 SC-8 / SI-10 HTTP Header Baseline Auditor."""
    from ..db import q as _q
    findings: list[dict] = []
    try:
        rows = [
            dict(r)
            for r in _q("SELECT host, hsts, csp_present, x_content_type_options, owasp_baseline_pass FROM net_intel_http_headers_cache ORDER BY host")
        ]
    except Exception:
        rows = []
    fail_owasp = no_hsts = no_csp = 0
    for r in rows:
        host = str(r.get("host") or "unknown")
        if int(r.get("owasp_baseline_pass") if r.get("owasp_baseline_pass") is not None else 1) == 0:
            fail_owasp += 1
            findings.append(_mk_finding(
                f"HTTP-OWASP-{host}", "critical",
                f"Web host '{host}' fails OWASP Secure Headers baseline",
                "OWASP ASVS 14.4 / NIST SP 800-53 SC-8",
                "Configure HSTS, strict Content-Security-Policy, X-Content-Type-Options, and Referrer-Policy.",
            ))
        if not str(r.get("hsts") or "").strip():
            no_hsts += 1
            findings.append(_mk_finding(
                f"HTTP-HSTS-{host}", "high",
                f"Web host '{host}' missing Strict-Transport-Security (HSTS) header",
                "CISA BOD 18-01 / NIST SP 800-53 SC-8",
                "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
            ))
        if int(r.get("csp_present") if r.get("csp_present") is not None else 1) == 0:
            no_csp += 1
            findings.append(_mk_finding(
                f"HTTP-CSP-{host}", "high",
                f"Web host '{host}' missing Content-Security-Policy header",
                "OWASP ASVS 14.4.3 / NIST SP 800-53 SI-10",
                "Deploy strict Content-Security-Policy without unsafe-inline scripts.",
            ))
    score = max(0, 100 - fail_owasp * 25 - no_hsts * 15 - no_csp * 15)
    status = "pass" if score >= 80 else ("warn" if score >= 60 else "fail")
    return {
        "pillar": "server_http_security_headers_owasp_baseline_audit",
        "title": "HTTP Security Headers HSTS, CSP & OWASP Baseline",
        "score": score,
        "status": status,
        "summary": {"hosts_checked": len(rows), "owasp_failed_hosts": fail_owasp, "missing_hsts_hosts": no_hsts, "missing_csp_hosts": no_csp, "findings_count": len(findings)},
        "findings": findings[:50],
    }


@router.get("/api/v1/compliance/server-http-security-headers-owasp-baseline-audit")
async def api_server_http_security_headers_owasp_baseline_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_http_security_headers_owasp_baseline_audit()
    if format == "md":
        return PlainTextResponse(_render_core_ops_md(data["title"], data), media_type="text/markdown; charset=utf-8")
    return JSONResponse(data)


def audit_server_config_baseline_pinning_and_attestation_audit() -> dict:
    """Pillar 301: Audit config_baselines for SHA-256 pinning, owner attribution, cadence, and attestation."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, name, target_type, pinned_sha256, owner_name, review_cadence_days, last_attested_at, status "
        "FROM config_baselines ORDER BY id DESC LIMIT 500"
    )
    findings = []
    score = 100
    for r in rows:
        bid = r["id"]
        name = str(r["name"] or f"baseline-{bid}")
        if str(r["status"] or "active").lower() != "active":
            continue
        sha = str(r["pinned_sha256"] or "").strip()
        owner = str(r["owner_name"] or "").strip()
        cadence = int(r["review_cadence_days"] or 0)
        attested = str(r["last_attested_at"] or "").strip()
        if len(sha) < 32:
            findings.append({"severity": "high", "code": "CONFIG_BASELINE_PIN_MISSING", "resource": f"config_baseline:{bid}:{name}", "detail": f"Active config baseline '{name}' has missing or truncated pinned_sha256."})
            score -= 15
        if not owner:
            findings.append({"severity": "medium", "code": "CONFIG_BASELINE_OWNER_MISSING", "resource": f"config_baseline:{bid}:{name}", "detail": f"Active config baseline '{name}' lacks owner_name attribution."})
            score -= 8
        if cadence <= 0 or cadence > 90:
            findings.append({"severity": "medium", "code": "CONFIG_BASELINE_CADENCE_EXCESSIVE", "resource": f"config_baseline:{bid}:{name}", "detail": f"Active config baseline '{name}' review_cadence_days={cadence} exceeds 90-day standard."})
            score -= 8
        if not attested:
            findings.append({"severity": "medium", "code": "CONFIG_BASELINE_UNATTESTED", "resource": f"config_baseline:{bid}:{name}", "detail": f"Active config baseline '{name}' has never been attested (last_attested_at empty)."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_config_baseline_pinning_and_attestation_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"baselines_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-config-baseline-pinning-and-attestation-audit")
async def api_server_config_baseline_pinning_and_attestation_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_config_baseline_pinning_and_attestation_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Config Baseline SHA-256 Pinning & Attestation Audit", data), media_type="text/markdown")
    return data


def audit_server_config_baseline_drift_ack_hygiene_audit() -> dict:
    """Pillar 302: Audit config_baseline_checks for unacknowledged drift and missing observed hashes."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, baseline_id, observed_sha256, drift_status, ack_reason, ack_by, checked_at "
        "FROM config_baseline_checks ORDER BY id DESC LIMIT 500"
    )
    findings = []
    score = 100
    for r in rows:
        cid = r["id"]
        bid = r["baseline_id"]
        obs = str(r["observed_sha256"] or "").strip()
        drift = str(r["drift_status"] or "aligned").lower()
        ack_by = str(r["ack_by"] or "").strip()
        ack_reason = str(r["ack_reason"] or "").strip()
        if not obs:
            findings.append({"severity": "medium", "code": "CONFIG_BASELINE_CHECK_HASH_MISSING", "resource": f"config_baseline_check:{cid}:baseline={bid}", "detail": f"Baseline check {cid} (baseline {bid}) recorded empty observed_sha256."})
            score -= 10
        if drift not in ("aligned", "pass", "ok", "clean") and (not ack_by or not ack_reason):
            findings.append({"severity": "high", "code": "CONFIG_BASELINE_DRIFT_UNACKED", "resource": f"config_baseline_check:{cid}:baseline={bid}", "detail": f"Baseline check {cid} (baseline {bid}) reports drift_status='{drift}' without ack_by and ack_reason."})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_config_baseline_drift_ack_hygiene_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"checks_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-config-baseline-drift-ack-hygiene-audit")
async def api_server_config_baseline_drift_ack_hygiene_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_config_baseline_drift_ack_hygiene_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Config Baseline Drift & Ack Hygiene Audit", data), media_type="text/markdown")
    return data


def audit_server_ir_runbook_steps_and_ownership_audit() -> dict:
    """Pillar 303: Audit ir_runbooks for owner attribution, actionable steps_json, and high-severity descriptions."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, slug, title, severity, dfars_72h_applicable, owner, description, steps_json "
        "FROM ir_runbooks ORDER BY id DESC LIMIT 500"
    )
    findings = []
    score = 100
    for r in rows:
        rid = r["id"]
        title = str(r["title"] or f"runbook-{rid}")
        sev = str(r["severity"] or "high").lower()
        owner = str(r["owner"] or "").strip()
        desc = str(r["description"] or "").strip()
        steps_raw = str(r["steps_json"] or "[]").strip()
        try:
            steps = json.loads(steps_raw) if steps_raw else []
        except Exception:
            steps = None
        if not owner:
            findings.append({"severity": "medium", "code": "IR_RUNBOOK_OWNER_MISSING", "resource": f"ir_runbook:{rid}:{title}", "detail": f"IR runbook '{title}' lacks an assigned owner."})
            score -= 10
        if not isinstance(steps, list) or len(steps) == 0:
            findings.append({"severity": "high", "code": "IR_RUNBOOK_STEPS_EMPTY", "resource": f"ir_runbook:{rid}:{title}", "detail": f"IR runbook '{title}' has empty or invalid steps_json."})
            score -= 15
        if sev in ("critical", "high") and not desc:
            findings.append({"severity": "low", "code": "IR_RUNBOOK_DESCRIPTION_MISSING", "resource": f"ir_runbook:{rid}:{title}", "detail": f"High/critical IR runbook '{title}' is missing an operational description."})
            score -= 5
    score = max(0, score)
    return {
        "pillar": "server_ir_runbook_steps_and_ownership_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"runbooks_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-ir-runbook-steps-and-ownership-audit")
async def api_server_ir_runbook_steps_and_ownership_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ir_runbook_steps_and_ownership_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server IR Runbook Completeness & Ownership Audit", data), media_type="text/markdown")
    return data


def audit_server_ir_exercise_aar_and_evidence_hash_audit() -> dict:
    """Pillar 304: Audit ir_exercises for AAR completion, SHA-256 report hashes, and DFARS 72h deadlines."""
    from ..db import q as _q
    rows = _q(
        "SELECT id, title, run_type, status, dfars_72h_applicable, dfars_deadline_at, aar_summary, evidence_artifact_id, report_sha256 "
        "FROM ir_exercises ORDER BY id DESC LIMIT 500"
    )
    findings = []
    score = 100
    for r in rows:
        eid = r["id"]
        title = str(r["title"] or f"exercise-{eid}")
        status = str(r["status"] or "in_progress").lower()
        dfars = int(r["dfars_72h_applicable"] or 0)
        deadline = str(r["dfars_deadline_at"] or "").strip()
        aar = str(r["aar_summary"] or "").strip()
        art_id = r["evidence_artifact_id"]
        sha = str(r["report_sha256"] or "").strip()
        if dfars == 1 and not deadline:
            findings.append({"severity": "high", "code": "IR_EXERCISE_DFARS_DEADLINE_MISSING", "resource": f"ir_exercise:{eid}:{title}", "detail": f"DFARS 72h applicable IR exercise '{title}' is missing dfars_deadline_at."})
            score -= 15
        if status in ("completed", "closed", "done"):
            if not aar:
                findings.append({"severity": "medium", "code": "IR_EXERCISE_AAR_MISSING", "resource": f"ir_exercise:{eid}:{title}", "detail": f"Completed IR exercise '{title}' is missing aar_summary."})
                score -= 10
            if not sha or not art_id:
                findings.append({"severity": "high", "code": "IR_EXERCISE_EVIDENCE_MISSING", "resource": f"ir_exercise:{eid}:{title}", "detail": f"Completed IR exercise '{title}' lacks evidence_artifact_id or report_sha256."})
                score -= 15
    score = max(0, score)
    return {
        "pillar": "server_ir_exercise_aar_and_evidence_hash_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"exercises_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-ir-exercise-aar-and-evidence-hash-audit")
async def api_server_ir_exercise_aar_and_evidence_hash_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ir_exercise_aar_and_evidence_hash_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server IR Exercise AAR & Evidence Hash Audit", data), media_type="text/markdown")
    return data


def audit_server_mcp_inbound_readonly_and_allowlist_audit() -> dict:
    """Pillar 305: Audit mcp_inbound_config for read-only guardrails and explicit tool allowlists."""
    from ..db import q as _q
    rows = _q("SELECT org_id, enabled, read_only, allowed_tools_json, updated_at FROM mcp_inbound_config ORDER BY org_id ASC LIMIT 200")
    findings = []
    score = 100
    for r in rows:
        oid = r["org_id"]
        if int(r["enabled"] or 0) != 1:
            continue
        read_only = int(r["read_only"] if r["read_only"] is not None else 1)
        raw_tools = str(r["allowed_tools_json"] or "[]").strip()
        try:
            tools = json.loads(raw_tools) if raw_tools else []
        except Exception:
            tools = None
        if read_only == 0:
            findings.append({"severity": "high", "code": "MCP_INBOUND_WRITE_EXPOSED", "resource": f"mcp_inbound_config:org={oid}", "detail": f"Org {oid} has inbound MCP enabled with read_only=0 (write-capable surface)."})
            score -= 20
        if not isinstance(tools, list) or len(tools) == 0 or "*" in tools or "all" in [str(x).lower() for x in tools]:
            findings.append({"severity": "high", "code": "MCP_INBOUND_ALLOWLIST_UNRESTRICTED", "resource": f"mcp_inbound_config:org={oid}", "detail": f"Org {oid} inbound MCP allowed_tools_json is empty, invalid, or contains wildcard."})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_mcp_inbound_readonly_and_allowlist_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"configs_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-mcp-inbound-readonly-and-allowlist-audit")
async def api_server_mcp_inbound_readonly_and_allowlist_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_mcp_inbound_readonly_and_allowlist_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Inbound MCP Read-Only & Tool Allowlist Audit", data), media_type="text/markdown")
    return data


def audit_server_mcp_inbound_token_expiry_and_scope_audit() -> dict:
    """Pillar 306: Audit mcp_inbound_tokens for missing expiry, expired active tokens, and over-privileged scopes."""
    from ..db import q as _q
    rows = _q("SELECT id, label, scopes, revoked, expires_at, created_by FROM mcp_inbound_tokens ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for r in rows:
        tid = r["id"]
        label = str(r["label"] or f"mcp-token-{tid}")
        if int(r["revoked"] or 0) == 1:
            continue
        exp = str(r["expires_at"] or "").strip()
        scopes = str(r["scopes"] or "read").lower()
        if not exp:
            findings.append({"severity": "high", "code": "MCP_TOKEN_NO_EXPIRY", "resource": f"mcp_inbound_token:{tid}:{label}", "detail": f"Active MCP inbound token '{label}' has no expires_at timestamp."})
            score -= 15
        elif exp < now_iso:
            findings.append({"severity": "medium", "code": "MCP_TOKEN_EXPIRED_UNREVOKED", "resource": f"mcp_inbound_token:{tid}:{label}", "detail": f"MCP inbound token '{label}' expired at {exp} but revoked=0."})
            score -= 10
        if any(k in scopes for k in ("admin", "write", "*")):
            findings.append({"severity": "high", "code": "MCP_TOKEN_PRIVILEGED_SCOPE", "resource": f"mcp_inbound_token:{tid}:{label}", "detail": f"Active MCP inbound token '{label}' grants broad scope '{scopes}'."})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_mcp_inbound_token_expiry_and_scope_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"tokens_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-mcp-inbound-token-expiry-and-scope-audit")
async def api_server_mcp_inbound_token_expiry_and_scope_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_mcp_inbound_token_expiry_and_scope_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Inbound MCP Token Expiry & Scope Audit", data), media_type="text/markdown")
    return data


def audit_server_mcp_outbound_server_tls_and_auth_audit() -> dict:
    """Pillar 307: Audit mcp_outbound_servers for cleartext HTTP transport, auth_type='none', and failing sync status."""
    from ..db import q as _q
    rows = _q("SELECT id, name, endpoint_url, auth_type, enabled, last_status FROM mcp_outbound_servers ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        sid = r["id"]
        name = str(r["name"] or f"mcp-server-{sid}")
        if int(r["enabled"] or 0) != 1:
            continue
        url = str(r["endpoint_url"] or "").strip().lower()
        auth = str(r["auth_type"] or "none").strip().lower()
        st = str(r["last_status"] or "").strip().lower()
        if not url.startswith("https://"):
            findings.append({"severity": "high", "code": "MCP_OUTBOUND_CLEARTEXT_TRANSPORT", "resource": f"mcp_outbound_server:{sid}:{name}", "detail": f"Enabled outbound MCP server '{name}' does not use https:// transport."})
            score -= 20
        if auth in ("", "none"):
            findings.append({"severity": "high", "code": "MCP_OUTBOUND_UNAUTHENTICATED", "resource": f"mcp_outbound_server:{sid}:{name}", "detail": f"Enabled outbound MCP server '{name}' is configured with auth_type='{auth or 'none'}'."})
            score -= 15
        if any(k in st for k in ("err", "fail", "timeout")):
            findings.append({"severity": "medium", "code": "MCP_OUTBOUND_SYNC_FAILED", "resource": f"mcp_outbound_server:{sid}:{name}", "detail": f"Enabled outbound MCP server '{name}' last_status='{st}'."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_mcp_outbound_server_tls_and_auth_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"servers_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-mcp-outbound-server-tls-and-auth-audit")
async def api_server_mcp_outbound_server_tls_and_auth_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_mcp_outbound_server_tls_and_auth_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Outbound MCP Server TLS & Auth Audit", data), media_type="text/markdown")
    return data


def audit_server_mcp_pull_run_failure_and_error_audit() -> dict:
    """Pillar 308: Audit mcp_pull_runs for failed pull runs and recorded error messages."""
    from ..db import q as _q
    rows = _q("SELECT id, server_id, tool_name, status, record_count, error_msg FROM mcp_pull_runs ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        rid = r["id"]
        sid = r["server_id"]
        tool = str(r["tool_name"] or "unknown")
        st = str(r["status"] or "ok").strip().lower()
        err = str(r["error_msg"] or "").strip()
        if st not in ("ok", "success", "completed") or err:
            findings.append({"severity": "high" if st in ("error", "failed", "fail") else "medium", "code": "MCP_PULL_RUN_FAILED", "resource": f"mcp_pull_run:{rid}:server={sid}:{tool}", "detail": f"MCP pull run {rid} (server {sid}, tool '{tool}') ended with status='{st}' error='{err[:120]}'."})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_mcp_pull_run_failure_and_error_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"runs_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-mcp-pull-run-failure-and-error-audit")
async def api_server_mcp_pull_run_failure_and_error_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_mcp_pull_run_failure_and_error_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Outbound MCP Pull Run Failure Audit", data), media_type="text/markdown")
    return data


def audit_server_seg_matrix_policy_rationale_and_ports_audit() -> dict:
    """Pillar 309: Audit seg_matrix_policies for wildcard allow ports and missing rationale."""
    from ..db import q as _q
    rows = _q("SELECT id, src_zone, dst_zone, action, allowed_ports, severity, rationale, enabled FROM seg_matrix_policies ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        pid = r["id"]
        if int(r["enabled"] or 0) != 1:
            continue
        src_z = str(r["src_zone"] or "").strip()
        dst_z = str(r["dst_zone"] or "").strip()
        action = str(r["action"] or "forbid").strip().lower()
        ports = str(r["allowed_ports"] or "").strip().lower()
        rationale = str(r["rationale"] or "").strip()
        if not src_z or not dst_z:
            findings.append({"severity": "medium", "code": "SEG_MATRIX_ZONE_EMPTY", "resource": f"seg_matrix_policy:{pid}", "detail": f"Segmentation policy {pid} has empty src_zone or dst_zone."})
            score -= 10
        if action in ("allow", "permit") and ports in ("", "*", "any", "all", "1-65535", "0-65535"):
            findings.append({"severity": "high", "code": "SEG_MATRIX_WILDCARD_ALLOW_PORTS", "resource": f"seg_matrix_policy:{pid}:{src_z}->{dst_z}", "detail": f"Segmentation allow policy {src_z}->{dst_z} permits wildcard ports '{ports or 'empty'}'."})
            score -= 15
        if not rationale:
            findings.append({"severity": "medium", "code": "SEG_MATRIX_RATIONALE_MISSING", "resource": f"seg_matrix_policy:{pid}:{src_z}->{dst_z}", "detail": f"Segmentation policy {src_z}->{dst_z} lacks documented business/security rationale."})
            score -= 8
    score = max(0, score)
    return {
        "pillar": "server_seg_matrix_policy_rationale_and_ports_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"policies_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-seg-matrix-policy-rationale-and-ports-audit")
async def api_server_seg_matrix_policy_rationale_and_ports_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_seg_matrix_policy_rationale_and_ports_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Segmentation Matrix Policy Rationale & Ports Audit", data), media_type="text/markdown")
    return data


def audit_server_seg_matrix_audit_verdict_and_evidence_audit() -> dict:
    """Pillar 310: Audit seg_matrix_audits for failing verdicts, open violations, and missing evidence hashes."""
    from ..db import q as _q
    rows = _q("SELECT id, policy_count, devices_audited, violations_count, verdict, evidence_artifact_id, report_sha256 FROM seg_matrix_audits ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        aid = r["id"]
        verdict = str(r["verdict"] or "pass").strip().lower()
        viols = int(r["violations_count"] or 0)
        art_id = r["evidence_artifact_id"]
        sha = str(r["report_sha256"] or "").strip()
        if verdict != "pass" or viols > 0:
            findings.append({"severity": "high", "code": "SEG_MATRIX_AUDIT_VIOLATIONS", "resource": f"seg_matrix_audit:{aid}", "detail": f"Segmentation matrix audit {aid} reported verdict='{verdict}' with {viols} violation(s)."})
            score -= 20
        if not sha or not art_id:
            findings.append({"severity": "medium", "code": "SEG_MATRIX_AUDIT_EVIDENCE_MISSING", "resource": f"seg_matrix_audit:{aid}", "detail": f"Segmentation matrix audit {aid} lacks evidence_artifact_id or report_sha256."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_seg_matrix_audit_verdict_and_evidence_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"audits_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-seg-matrix-audit-verdict-and-evidence-audit")
async def api_server_seg_matrix_audit_verdict_and_evidence_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_seg_matrix_audit_verdict_and_evidence_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Segmentation Matrix Audit Verdict & Evidence Audit", data), media_type="text/markdown")
    return data


def audit_server_agent_script_sha256_and_timeout_audit() -> dict:
    """Pillar 311: Audit agent_scripts for SHA-256 pinning, timeout bounds, and high-risk descriptions."""
    from ..db import q as _q
    rows = _q("SELECT id, slug, name, risk_tier, description, sha256, timeout_sec FROM agent_scripts ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        sid = r["id"]
        name = str(r["name"] or r["slug"] or f"script-{sid}")
        sha = str(r["sha256"] or "").strip()
        timeout = int(r["timeout_sec"] or 0)
        tier = str(r["risk_tier"] or "low").strip().lower()
        desc = str(r["description"] or "").strip()
        if len(sha) < 32:
            findings.append({"severity": "high", "code": "AGENT_SCRIPT_SHA256_MISSING", "resource": f"agent_script:{sid}:{name}", "detail": f"Agent script '{name}' has missing or truncated sha256 digest."})
            score -= 15
        if timeout <= 0 or timeout > 600:
            findings.append({"severity": "medium", "code": "AGENT_SCRIPT_TIMEOUT_OUT_OF_BOUNDS", "resource": f"agent_script:{sid}:{name}", "detail": f"Agent script '{name}' timeout_sec={timeout} is outside safe 1..600s bounds."})
            score -= 10
        if tier in ("high", "critical") and not desc:
            findings.append({"severity": "medium", "code": "AGENT_SCRIPT_HIGH_RISK_UNDOCUMENTED", "resource": f"agent_script:{sid}:{name}", "detail": f"High/critical risk agent script '{name}' lacks operational description."})
            score -= 8
    score = max(0, score)
    return {
        "pillar": "server_agent_script_sha256_and_timeout_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"scripts_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-agent-script-sha256-and-timeout-audit")
async def api_server_agent_script_sha256_and_timeout_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_agent_script_sha256_and_timeout_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Agent Script SHA-256 & Timeout Guardrails Audit", data), media_type="text/markdown")
    return data


def audit_server_mcp_audit_log_errors_and_denials_audit() -> dict:
    """Pillar 312: Audit mcp_audit_log for denied/failed tool executions and unattributed actors."""
    from ..db import q as _q
    rows = _q("SELECT id, direction, actor, tool_name, status, detail FROM mcp_audit_log ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        lid = r["id"]
        actor = str(r["actor"] or "").strip()
        tool = str(r["tool_name"] or "unknown")
        st = str(r["status"] or "ok").strip().lower()
        if not actor:
            findings.append({"severity": "medium", "code": "MCP_AUDIT_ACTOR_MISSING", "resource": f"mcp_audit_log:{lid}:{tool}", "detail": f"MCP audit event {lid} for tool '{tool}' lacks actor attribution."})
            score -= 8
        if any(k in st for k in ("err", "fail", "deny", "denied", "forbid", "unauth")):
            findings.append({"severity": "high", "code": "MCP_AUDIT_EXECUTION_DENIED_OR_ERROR", "resource": f"mcp_audit_log:{lid}:{tool}", "detail": f"MCP audit event {lid} (actor='{actor or 'unknown'}', tool='{tool}') recorded status='{st}'."})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_mcp_audit_log_errors_and_denials_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"events_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-mcp-audit-log-errors-and-denials-audit")
async def api_server_mcp_audit_log_errors_and_denials_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_mcp_audit_log_errors_and_denials_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server MCP Audit Log Errors & Denials Audit", data), media_type="text/markdown")
    return data


def audit_server_policy_diff_run_regressions_and_risk_audit() -> dict:
    """Pillar 313: Audit policy_diff_runs for new exposures, regressions, risk spikes, and failing verdicts."""
    from ..db import q as _q
    rows = _q("SELECT id, run_id, device_name, verdict, new_exposures_count, new_regressions_count, risk_delta FROM policy_diff_runs ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        did = r["id"]
        dev = str(r["device_name"] or r["run_id"] or f"diff-{did}")
        verdict = str(r["verdict"] or "pass").strip().lower()
        exposures = int(r["new_exposures_count"] or 0)
        regressions = int(r["new_regressions_count"] or 0)
        delta = float(r["risk_delta"] or 0)
        if exposures > 0:
            findings.append({"severity": "high", "code": "POLICY_DIFF_NEW_EXPOSURES", "resource": f"policy_diff_run:{did}:{dev}", "detail": f"Policy diff run {did} on '{dev}' introduced {exposures} new exposure(s)."})
            score -= 15
        if regressions > 0:
            findings.append({"severity": "high", "code": "POLICY_DIFF_REGRESSIONS", "resource": f"policy_diff_run:{did}:{dev}", "detail": f"Policy diff run {did} on '{dev}' introduced {regressions} regression(s)."})
            score -= 15
        if delta > 0 or verdict in ("fail", "block", "reject"):
            findings.append({"severity": "medium", "code": "POLICY_DIFF_RISK_INCREASED", "resource": f"policy_diff_run:{did}:{dev}", "detail": f"Policy diff run {did} on '{dev}' verdict='{verdict}' risk_delta={delta}."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_policy_diff_run_regressions_and_risk_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"diff_runs_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-policy-diff-run-regressions-and-risk-audit")
async def api_server_policy_diff_run_regressions_and_risk_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_policy_diff_run_regressions_and_risk_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Policy Diff Runs Regression & Risk Audit", data), media_type="text/markdown")
    return data


def audit_server_pia_review_event_actor_and_trail_audit() -> dict:
    """Pillar 314: Audit pia_review_events for actor accountability and rationale on adverse decisions."""
    from ..db import q as _q
    rows = _q("SELECT id, pia_id, event_type, actor, details FROM pia_review_events ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        eid = r["id"]
        pid = r["pia_id"]
        etype = str(r["event_type"] or "").strip().lower()
        actor = str(r["actor"] or "").strip()
        details = str(r["details"] or "").strip()
        if not actor:
            findings.append({"severity": "high", "code": "PIA_EVENT_ACTOR_MISSING", "resource": f"pia_review_event:{eid}:pia={pid}", "detail": f"PIA review event {eid} (PIA {pid}) lacks actor attribution."})
            score -= 15
        if not etype:
            findings.append({"severity": "medium", "code": "PIA_EVENT_TYPE_MISSING", "resource": f"pia_review_event:{eid}:pia={pid}", "detail": f"PIA review event {eid} (PIA {pid}) has empty event_type."})
            score -= 8
        if any(k in etype for k in ("reject", "escalat", "revoke", "fail")) and not details:
            findings.append({"severity": "medium", "code": "PIA_ADVERSE_EVENT_UNDOCUMENTED", "resource": f"pia_review_event:{eid}:pia={pid}", "detail": f"Adverse PIA event {eid} ('{etype}') is missing justification details."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_pia_review_event_actor_and_trail_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"events_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-pia-review-event-actor-and-trail-audit")
async def api_server_pia_review_event_actor_and_trail_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_pia_review_event_actor_and_trail_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server PIA Review Event Accountability Audit", data), media_type="text/markdown")
    return data


def audit_server_risk_waiver_event_audit_trail_audit() -> dict:
    """Pillar 315: Audit risk_waiver_events for actor attribution and documented details on revocation/expiry."""
    from ..db import q as _q
    rows = _q("SELECT id, waiver_id, event_type, actor, details FROM risk_waiver_events ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        eid = r["id"]
        wid = r["waiver_id"]
        etype = str(r["event_type"] or "").strip().lower()
        actor = str(r["actor"] or "").strip()
        details = str(r["details"] or "").strip()
        if not actor:
            findings.append({"severity": "high", "code": "RISK_WAIVER_EVENT_ACTOR_MISSING", "resource": f"risk_waiver_event:{eid}:waiver={wid}", "detail": f"Risk waiver event {eid} (waiver {wid}) lacks actor attribution."})
            score -= 15
        if any(k in etype for k in ("expir", "revok", "reject", "extend")) and not details:
            findings.append({"severity": "medium", "code": "RISK_WAIVER_EVENT_DETAILS_MISSING", "resource": f"risk_waiver_event:{eid}:waiver={wid}", "detail": f"Risk waiver event {eid} ('{etype}') is missing rationale details."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_risk_waiver_event_audit_trail_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"events_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-risk-waiver-event-audit-trail-audit")
async def api_server_risk_waiver_event_audit_trail_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_risk_waiver_event_audit_trail_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Risk Waiver Lifecycle Event Audit Trail", data), media_type="text/markdown")
    return data


def audit_server_ssp_narrative_revision_governance_audit() -> dict:
    """Pillar 316: Audit ssp_narrative_revisions for responsible_roles, change_summary, and narrative completeness."""
    from ..db import q as _q
    rows = _q("SELECT id, control_id, version, responsible_roles, narrative_text, edited_by, change_summary FROM ssp_narrative_revisions ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        rid = r["id"]
        cid = str(r["control_id"] or f"rev-{rid}")
        roles = str(r["responsible_roles"] or "").strip()
        text = str(r["narrative_text"] or "").strip()
        summary = str(r["change_summary"] or "").strip()
        if not text:
            findings.append({"severity": "high", "code": "SSP_NARRATIVE_TEXT_EMPTY", "resource": f"ssp_narrative_revision:{rid}:{cid}", "detail": f"SSP narrative revision {rid} for control '{cid}' has empty narrative_text."})
            score -= 15
        if not roles:
            findings.append({"severity": "medium", "code": "SSP_NARRATIVE_ROLES_MISSING", "resource": f"ssp_narrative_revision:{rid}:{cid}", "detail": f"SSP narrative revision {rid} for control '{cid}' lacks responsible_roles."})
            score -= 10
        if not summary:
            findings.append({"severity": "low", "code": "SSP_NARRATIVE_CHANGE_SUMMARY_MISSING", "resource": f"ssp_narrative_revision:{rid}:{cid}", "detail": f"SSP narrative revision {rid} for control '{cid}' lacks change_summary."})
            score -= 5
    score = max(0, score)
    return {
        "pillar": "server_ssp_narrative_revision_governance_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"revisions_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-ssp-narrative-revision-governance-audit")
async def api_server_ssp_narrative_revision_governance_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ssp_narrative_revision_governance_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server SSP Narrative Revision Governance Audit", data), media_type="text/markdown")
    return data


def audit_server_ssp_system_profile_boundary_and_isso_audit() -> dict:
    """Pillar 317: Audit ssp_system_profiles for impact_level, authorization_boundary, system_owner, and isso_owner."""
    from ..db import q as _q
    rows = _q("SELECT id, system_name, impact_level, authorization_boundary, system_owner, isso_owner FROM ssp_system_profiles ORDER BY id DESC LIMIT 200")
    findings = []
    score = 100
    for r in rows:
        sid = r["id"]
        name = str(r["system_name"] or f"system-{sid}")
        impact = str(r["impact_level"] or "").strip()
        boundary = str(r["authorization_boundary"] or "").strip()
        owner = str(r["system_owner"] or "").strip()
        isso = str(r["isso_owner"] or "").strip()
        if not impact:
            findings.append({"severity": "high", "code": "SSP_IMPACT_LEVEL_MISSING", "resource": f"ssp_system_profile:{sid}:{name}", "detail": f"SSP system profile '{name}' lacks FIPS 199 impact_level."})
            score -= 15
        if not boundary:
            findings.append({"severity": "high", "code": "SSP_AUTH_BOUNDARY_MISSING", "resource": f"ssp_system_profile:{sid}:{name}", "detail": f"SSP system profile '{name}' lacks documented authorization_boundary."})
            score -= 15
        if not owner or not isso:
            findings.append({"severity": "medium", "code": "SSP_OWNER_OR_ISSO_MISSING", "resource": f"ssp_system_profile:{sid}:{name}", "detail": f"SSP system profile '{name}' is missing system_owner or isso_owner."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_ssp_system_profile_boundary_and_isso_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"profiles_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-ssp-system-profile-boundary-and-isso-audit")
async def api_server_ssp_system_profile_boundary_and_isso_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ssp_system_profile_boundary_and_isso_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server SSP System Profile Boundary & ISSO Audit", data), media_type="text/markdown")
    return data


def audit_server_training_import_run_sha256_and_skips_audit() -> dict:
    """Pillar 318: Audit training_import_runs for SHA-256 verification, actor attribution, and skipped rows."""
    from ..db import q as _q
    rows = _q("SELECT id, filename, rows_imported, rows_skipped, sha256, actor FROM training_import_runs ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        tid = r["id"]
        fn = str(r["filename"] or f"import-{tid}")
        sha = str(r["sha256"] or "").strip()
        actor = str(r["actor"] or "").strip()
        skipped = int(r["rows_skipped"] or 0)
        if len(sha) < 32:
            findings.append({"severity": "high", "code": "TRAINING_IMPORT_SHA256_MISSING", "resource": f"training_import_run:{tid}:{fn}", "detail": f"Training import run {tid} ('{fn}') lacks SHA-256 file integrity hash."})
            score -= 15
        if not actor:
            findings.append({"severity": "medium", "code": "TRAINING_IMPORT_ACTOR_MISSING", "resource": f"training_import_run:{tid}:{fn}", "detail": f"Training import run {tid} ('{fn}') lacks actor attribution."})
            score -= 8
        if skipped > 0:
            findings.append({"severity": "medium", "code": "TRAINING_IMPORT_ROWS_SKIPPED", "resource": f"training_import_run:{tid}:{fn}", "detail": f"Training import run {tid} ('{fn}') skipped {skipped} row(s)."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_training_import_run_sha256_and_skips_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"imports_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-training-import-run-sha256-and-skips-audit")
async def api_server_training_import_run_sha256_and_skips_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_training_import_run_sha256_and_skips_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Training Import Run SHA-256 & Skips Audit", data), media_type="text/markdown")
    return data


def audit_server_vendor_risk_review_evidence_and_score_audit() -> dict:
    """Pillar 319: Audit vendor_risk_reviews for high risk scores, adverse decisions, and evidence SHA-256 binding."""
    from ..db import q as _q
    rows = _q("SELECT id, vendor_id, reviewer, decision, risk_score, evidence_artifact_id, evidence_sha256 FROM vendor_risk_reviews ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        rid = r["id"]
        vid = r["vendor_id"]
        dec = str(r["decision"] or "").strip().lower()
        rscore = float(r["risk_score"] or 0)
        art_id = r["evidence_artifact_id"]
        sha = str(r["evidence_sha256"] or "").strip()
        if rscore >= 70 or any(k in dec for k in ("reject", "escalat", "fail", "high")):
            findings.append({"severity": "high", "code": "VENDOR_REVIEW_HIGH_RISK", "resource": f"vendor_risk_review:{rid}:vendor={vid}", "detail": f"Vendor risk review {rid} (vendor {vid}) scored risk_score={rscore} decision='{dec}'."})
            score -= 15
        if not sha or not art_id:
            findings.append({"severity": "medium", "code": "VENDOR_REVIEW_EVIDENCE_MISSING", "resource": f"vendor_risk_review:{rid}:vendor={vid}", "detail": f"Vendor risk review {rid} (vendor {vid}) lacks evidence_artifact_id or evidence_sha256."})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_vendor_risk_review_evidence_and_score_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"reviews_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-vendor-risk-review-evidence-and-score-audit")
async def api_server_vendor_risk_review_evidence_and_score_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_vendor_risk_review_evidence_and_score_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Vendor Risk Review Evidence & Score Audit", data), media_type="text/markdown")
    return data


def audit_server_agency_checklist_sha256_and_mapping_audit() -> dict:
    """Pillar 320: Audit agency_checklists for SHA-256 integrity, non-zero item counts, and importer attribution."""
    from ..db import q as _q
    rows = _q("SELECT id, name, agency_label, sha256, imported_by, item_count FROM agency_checklists ORDER BY id DESC LIMIT 500")
    findings = []
    score = 100
    for r in rows:
        cid = r["id"]
        name = str(r["name"] or f"checklist-{cid}")
        sha = str(r["sha256"] or "").strip()
        imp = str(r["imported_by"] or "").strip()
        cnt = int(r["item_count"] or 0)
        if len(sha) < 32:
            findings.append({"severity": "high", "code": "AGENCY_CHECKLIST_SHA256_MISSING", "resource": f"agency_checklist:{cid}:{name}", "detail": f"Agency checklist '{name}' lacks SHA-256 integrity digest."})
            score -= 15
        if cnt <= 0:
            findings.append({"severity": "medium", "code": "AGENCY_CHECKLIST_EMPTY", "resource": f"agency_checklist:{cid}:{name}", "detail": f"Agency checklist '{name}' has item_count={cnt}."})
            score -= 10
        if not imp:
            findings.append({"severity": "low", "code": "AGENCY_CHECKLIST_IMPORTER_MISSING", "resource": f"agency_checklist:{cid}:{name}", "detail": f"Agency checklist '{name}' lacks imported_by attribution."})
            score -= 5
    score = max(0, score)
    return {
        "pillar": "server_agency_checklist_sha256_and_mapping_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"checklists_evaluated": len(rows), "findings_count": len(findings)},
        "findings": findings,
    }


@router.get("/api/v1/compliance/server-agency-checklist-sha256-and-mapping-audit")
async def api_server_agency_checklist_sha256_and_mapping_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_agency_checklist_sha256_and_mapping_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Agency Checklist SHA-256 & Mapping Audit", data), media_type="text/markdown")
    return data


def audit_server_mcp_pull_record_integrity_and_url_audit() -> dict:
    """Pillar 321: Audit mcp_pull_records for insecure http:// URLs, missing external_id/title, or empty raw_json."""
    from ..db import q as _q
    rows = _q("SELECT id, external_id, title, url, raw_json FROM mcp_pull_records")
    findings = []
    score = 100
    for row in rows:
        rid = row["id"]
        ext = (row["external_id"] or "").strip()
        title = (row["title"] or "").strip()
        url = (row["url"] or "").strip()
        raw = (row["raw_json"] or "").strip()
        if url.lower().startswith("http://"):
            findings.append({"severity": "high", "code": "MCP_PULL_RECORD_INSECURE_HTTP_URL", "resource": f"mcp_pull_record:{rid}", "detail": f"MCP pull record {rid} uses cleartext HTTP URL {url}"})
            score -= 15
        if not ext or not title:
            findings.append({"severity": "medium", "code": "MCP_PULL_RECORD_MISSING_IDENTITY", "resource": f"mcp_pull_record:{rid}", "detail": f"MCP pull record {rid} is missing external_id or title"})
            score -= 10
        if not raw or raw == "{}":
            findings.append({"severity": "low", "code": "MCP_PULL_RECORD_EMPTY_RAW_JSON", "resource": f"mcp_pull_record:{rid}", "detail": f"MCP pull record {rid} has empty raw_json payload"})
            score -= 5
    score = max(0, score)
    return {
        "pillar": "server_mcp_pull_record_integrity_and_url_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"records_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SI-7", "NIST SP 800-53 SC-8", "CIS v8 16.4"],
    }


@router.get("/api/v1/compliance/server-mcp-pull-record-integrity-and-url-audit")
async def api_server_mcp_pull_record_integrity_and_url_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_mcp_pull_record_integrity_and_url_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server MCP Pull Record Integrity & URL Audit", data), media_type="text/markdown")
    return data


def audit_server_auth_fail_bruteforce_burst_audit() -> dict:
    """Pillar 322: Audit auth_fail for recent brute-force / credential-stuffing failure bursts."""
    from ..db import q as _q
    now_ts = datetime.now(timezone.utc).timestamp()
    rows = _q("SELECT scope, k, COUNT(*) AS cnt, MAX(ts) AS last_ts FROM auth_fail GROUP BY scope, k")
    findings = []
    score = 100
    for row in rows:
        scope = (row["scope"] or "").strip() or "unknown"
        key = (row["k"] or "").strip() or "unknown"
        cnt = int(row["cnt"] or 0)
        last_ts = float(row["last_ts"] or 0.0)
        recent = (now_ts - last_ts) <= 86400
        if cnt >= 20 and recent:
            findings.append({"severity": "critical", "code": "AUTH_FAIL_BRUTEFORCE_BURST", "resource": f"auth_fail:{scope}:{key}", "detail": f"{cnt} auth failures recorded for {scope}/{key} within 24h"})
            score -= 25
        elif cnt >= 5 and recent:
            findings.append({"severity": "high", "code": "AUTH_FAIL_ELEVATED_BURST", "resource": f"auth_fail:{scope}:{key}", "detail": f"{cnt} auth failures recorded for {scope}/{key} within 24h"})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_auth_fail_bruteforce_burst_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"buckets_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 AC-7", "CIS v8 6.2", "PCI-DSS 8.3.4"],
    }


@router.get("/api/v1/compliance/server-auth-fail-bruteforce-burst-audit")
async def api_server_auth_fail_bruteforce_burst_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_auth_fail_bruteforce_burst_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Auth-Fail Brute-Force Burst Audit", data), media_type="text/markdown")
    return data


def audit_server_bod2602_eos_list_freshness_audit() -> dict:
    """Pillar 323: Audit bod2602_list (CISA BOD 26-02 End-of-Support catalog) for past EOS dates and missing provenance."""
    from ..db import q as _q
    today_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rows = _q("SELECT id, vendor, product, version, eos_date, src, imported_ts FROM bod2602_list")
    findings = []
    score = 100
    for row in rows:
        rid = row["id"]
        label = f"{row['vendor'] or 'unknown'}:{row['product'] or 'unknown'}:{row['version'] or ''}"
        eos = (row["eos_date"] or "").strip()
        src = (row["src"] or "").strip()
        if not eos:
            findings.append({"severity": "high", "code": "BOD2602_MISSING_EOS_DATE", "resource": f"bod2602:{rid}", "detail": f"BOD 26-02 entry {label} is missing eos_date"})
            score -= 15
        elif eos[:10] <= today_iso:
            findings.append({"severity": "high", "code": "BOD2602_PAST_EOS_DATE", "resource": f"bod2602:{rid}", "detail": f"BOD 26-02 entry {label} reached end-of-support on {eos}"})
            score -= 15
        if not src or not (row["imported_ts"] or "").strip():
            findings.append({"severity": "medium", "code": "BOD2602_MISSING_PROVENANCE", "resource": f"bod2602:{rid}", "detail": f"BOD 26-02 entry {label} lacks src or imported_ts provenance"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_bod2602_eos_list_freshness_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"entries_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["CISA BOD 26-02", "NIST SP 800-53 SA-22", "CIS v8 2.2"],
    }


@router.get("/api/v1/compliance/server-bod2602-eos-list-freshness-audit")
async def api_server_bod2602_eos_list_freshness_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_bod2602_eos_list_freshness_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server CISA BOD 26-02 EOS List Freshness Audit", data), media_type="text/markdown")
    return data


def audit_server_bod2602_remediation_plan_overdue_audit() -> dict:
    """Pillar 324: Audit bod2602_plan for overdue/unscheduled EOS remediation plans and incomplete closure evidence."""
    from ..db import q as _q
    today_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rows = _q("SELECT asset_id, status, plan_date, done_date, reported_ts FROM bod2602_plan")
    findings = []
    score = 100
    for row in rows:
        aid = row["asset_id"]
        st = (row["status"] or "").strip().lower()
        pdate = (row["plan_date"] or "").strip()
        ddate = (row["done_date"] or "").strip()
        rep = (row["reported_ts"] or "").strip()
        if st not in ("done", "completed", "closed", "remediated"):
            if not pdate:
                findings.append({"severity": "high", "code": "BOD2602_PLAN_MISSING_DATE", "resource": f"bod2602_plan:{aid}", "detail": f"Open BOD 26-02 plan for asset {aid} has no target plan_date"})
                score -= 15
            elif pdate[:10] < today_iso:
                findings.append({"severity": "critical", "code": "BOD2602_PLAN_OVERDUE", "resource": f"bod2602_plan:{aid}", "detail": f"BOD 26-02 plan for asset {aid} is overdue (target {pdate}, status {st or 'open'})"})
                score -= 25
        else:
            if not ddate or not rep:
                findings.append({"severity": "medium", "code": "BOD2602_PLAN_INCOMPLETE_CLOSURE", "resource": f"bod2602_plan:{aid}", "detail": f"Closed BOD 26-02 plan for asset {aid} is missing done_date or reported_ts"})
                score -= 10
    score = max(0, score)
    return {
        "pillar": "server_bod2602_remediation_plan_overdue_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"plans_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["CISA BOD 26-02", "NIST SP 800-53 PM-4", "NIST SP 800-53 SA-22"],
    }


@router.get("/api/v1/compliance/server-bod2602-remediation-plan-overdue-audit")
async def api_server_bod2602_remediation_plan_overdue_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_bod2602_remediation_plan_overdue_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server CISA BOD 26-02 Remediation Plan Overdue Audit", data), media_type="text/markdown")
    return data


def audit_server_catfulfill_access_grant_expiry_and_priv_audit() -> dict:
    """Pillar 325: Audit catfulfill_access_grants for standing privileged grants without expiry or missing approver."""
    from ..db import q as _q
    today_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rows = _q("SELECT id, username, system, role, until, granted_by FROM catfulfill_access_grants")
    findings = []
    score = 100
    priv_words = ("admin", "root", "owner", "superuser", "domain", "wheel", "sudo")
    for row in rows:
        gid = row["id"]
        role = (row["role"] or "").strip()
        until = (row["until"] or "").strip()
        gby = (row["granted_by"] or "").strip()
        is_priv = any(w in role.lower() for w in priv_words)
        if is_priv and not until:
            findings.append({"severity": "critical", "code": "CATFULFILL_PRIV_GRANT_NO_EXPIRY", "resource": f"access_grant:{gid}", "detail": f"Privileged grant {gid} ({row['username']} -> {row['system']}:{role}) has no expiration"})
            score -= 25
        elif until and until[:10] < today_iso:
            findings.append({"severity": "high", "code": "CATFULFILL_GRANT_EXPIRED_STILL_ACTIVE", "resource": f"access_grant:{gid}", "detail": f"Access grant {gid} ({row['username']} -> {row['system']}) expired on {until}"})
            score -= 15
        if not gby:
            findings.append({"severity": "medium", "code": "CATFULFILL_GRANT_MISSING_APPROVER", "resource": f"access_grant:{gid}", "detail": f"Access grant {gid} ({row['username']} -> {row['system']}) has no granted_by actor"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_catfulfill_access_grant_expiry_and_priv_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"grants_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 AC-2", "NIST SP 800-53 AC-6", "CIS v8 5.4"],
    }


@router.get("/api/v1/compliance/server-catfulfill-access-grant-expiry-and-priv-audit")
async def api_server_catfulfill_access_grant_expiry_and_priv_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_catfulfill_access_grant_expiry_and_priv_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Access Grant Expiry & Privilege Audit", data), media_type="text/markdown")
    return data


def audit_server_catfulfill_ca_profile_tls_and_cred_audit() -> dict:
    """Pillar 326: Audit catfulfill_ca_profiles for cleartext http:// CA endpoints and missing encrypted credentials."""
    from ..db import q as _q
    rows = _q("SELECT id, name, kind, endpoint, cred_enc, enabled FROM catfulfill_ca_profiles")
    findings = []
    score = 100
    for row in rows:
        cid = row["id"]
        if not row["enabled"]:
            continue
        ep = (row["endpoint"] or "").strip()
        cred = (row["cred_enc"] or "").strip()
        name = (row["name"] or f"ca-{cid}").strip()
        if ep.lower().startswith("http://"):
            findings.append({"severity": "critical", "code": "CA_PROFILE_CLEARTEXT_HTTP_ENDPOINT", "resource": f"ca_profile:{cid}", "detail": f"Enabled CA profile {name} uses cleartext HTTP endpoint {ep}"})
            score -= 25
        if not ep:
            findings.append({"severity": "high", "code": "CA_PROFILE_MISSING_ENDPOINT", "resource": f"ca_profile:{cid}", "detail": f"Enabled CA profile {name} has no endpoint configured"})
            score -= 15
        if not cred:
            findings.append({"severity": "high", "code": "CA_PROFILE_MISSING_CREDENTIAL", "resource": f"ca_profile:{cid}", "detail": f"Enabled CA profile {name} has no encrypted credential (cred_enc)"})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_catfulfill_ca_profile_tls_and_cred_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"profiles_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SC-8", "NIST SP 800-53 SC-12", "CIS v8 3.10"],
    }


@router.get("/api/v1/compliance/server-catfulfill-ca-profile-tls-and-cred-audit")
async def api_server_catfulfill_ca_profile_tls_and_cred_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_catfulfill_ca_profile_tls_and_cred_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server CA Profile TLS & Credential Audit", data), media_type="text/markdown")
    return data


def audit_server_catfulfill_dns_internal_ttl_and_wildcard_audit() -> dict:
    """Pillar 327: Audit catfulfill_dns_internal for wildcard records, excessive/missing TTL, or empty record values."""
    from ..db import q as _q
    rows = _q("SELECT id, name, rtype, value, ttl FROM catfulfill_dns_internal")
    findings = []
    score = 100
    for row in rows:
        did = row["id"]
        name = (row["name"] or "").strip()
        val = (row["value"] or "").strip()
        ttl = row["ttl"]
        if "*" in name:
            findings.append({"severity": "high", "code": "DNS_INTERNAL_WILDCARD_RECORD", "resource": f"dns_internal:{did}", "detail": f"Internal DNS record {name} ({row['rtype']}) uses wildcard matching"})
            score -= 15
        if not val:
            findings.append({"severity": "high", "code": "DNS_INTERNAL_EMPTY_VALUE", "resource": f"dns_internal:{did}", "detail": f"Internal DNS record {name} ({row['rtype']}) has an empty value"})
            score -= 15
        if ttl is None or int(ttl) <= 0 or int(ttl) > 86400:
            findings.append({"severity": "medium", "code": "DNS_INTERNAL_ABNORMAL_TTL", "resource": f"dns_internal:{did}", "detail": f"Internal DNS record {name} has abnormal TTL ({ttl})"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_catfulfill_dns_internal_ttl_and_wildcard_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"records_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SC-20", "NIST SP 800-53 CM-6", "CIS v8 4.1"],
    }


@router.get("/api/v1/compliance/server-catfulfill-dns-internal-ttl-and-wildcard-audit")
async def api_server_catfulfill_dns_internal_ttl_and_wildcard_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_catfulfill_dns_internal_ttl_and_wildcard_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Internal DNS TTL & Wildcard Audit", data), media_type="text/markdown")
    return data


def audit_server_catfulfill_dns_zone_verification_and_cred_audit() -> dict:
    """Pillar 328: Audit catfulfill_dns_zones for unverified zones, missing credentials on writable external zones, and writable DC zones."""
    from ..db import q as _q
    rows = _q("SELECT id, provider, zone, verified, read_only, is_dc, cred_enc FROM catfulfill_dns_zones")
    findings = []
    score = 100
    for row in rows:
        zid = row["id"]
        zone = (row["zone"] or f"zone-{zid}").strip()
        if not row["verified"]:
            findings.append({"severity": "high", "code": "DNS_ZONE_UNVERIFIED", "resource": f"dns_zone:{zid}", "detail": f"DNS zone {zone} ({row['provider']}) is not verified"})
            score -= 15
        if not row["read_only"] and not (row["cred_enc"] or "").strip() and (row["provider"] or "").lower() != "internal":
            findings.append({"severity": "high", "code": "DNS_ZONE_WRITABLE_NO_CRED", "resource": f"dns_zone:{zid}", "detail": f"Writable external DNS zone {zone} ({row['provider']}) lacks encrypted credentials"})
            score -= 15
        if row["is_dc"] and not row["read_only"]:
            findings.append({"severity": "medium", "code": "DNS_ZONE_DC_WRITABLE", "resource": f"dns_zone:{zid}", "detail": f"Domain Controller DNS zone {zone} is configured writable instead of read_only"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_catfulfill_dns_zone_verification_and_cred_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"zones_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SC-20", "NIST SP 800-53 AC-6", "CIS v8 4.8"],
    }


@router.get("/api/v1/compliance/server-catfulfill-dns-zone-verification-and-cred-audit")
async def api_server_catfulfill_dns_zone_verification_and_cred_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_catfulfill_dns_zone_verification_and_cred_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server DNS Zone Verification & Credential Audit", data), media_type="text/markdown")
    return data


def audit_server_catfulfill_pqc_ca_winrm_tls_and_auth_audit() -> dict:
    """Pillar 329: Audit catfulfill_pqc_ca for cleartext WinRM (use_https=0), unverified TLS (verify_tls=0), and missing auth."""
    from ..db import q as _q
    rows = _q("SELECT id, name, host, port, use_https, password_enc, credential_id, verify_tls, enabled FROM catfulfill_pqc_ca")
    findings = []
    score = 100
    for row in rows:
        pid = row["id"]
        if not row["enabled"]:
            continue
        name = (row["name"] or row["host"] or f"pqc-ca-{pid}").strip()
        if not row["use_https"]:
            findings.append({"severity": "critical", "code": "PQC_CA_CLEARTEXT_WINRM", "resource": f"pqc_ca:{pid}", "detail": f"Enabled PQC CA {name} ({row['host']}:{row['port']}) has use_https=0 (cleartext WinRM)"})
            score -= 25
        if not row["verify_tls"]:
            findings.append({"severity": "high", "code": "PQC_CA_TLS_VERIFY_DISABLED", "resource": f"pqc_ca:{pid}", "detail": f"Enabled PQC CA {name} ({row['host']}) has verify_tls=0"})
            score -= 15
        if not (row["password_enc"] or "").strip() and not row["credential_id"]:
            findings.append({"severity": "high", "code": "PQC_CA_MISSING_AUTH", "resource": f"pqc_ca:{pid}", "detail": f"Enabled PQC CA {name} has neither password_enc nor credential_id bound"})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_catfulfill_pqc_ca_winrm_tls_and_auth_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"pqc_cas_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SC-8", "NIST SP 800-53 SC-12", "CNSA 2.0"],
    }


@router.get("/api/v1/compliance/server-catfulfill-pqc-ca-winrm-tls-and-auth-audit")
async def api_server_catfulfill_pqc_ca_winrm_tls_and_auth_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_catfulfill_pqc_ca_winrm_tls_and_auth_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server PQC CA WinRM TLS & Auth Audit", data), media_type="text/markdown")
    return data


def audit_server_catfulfill_server_cred_binding_hygiene_audit() -> dict:
    """Pillar 330: Audit catfulfill_server_creds for invalid cred_id, orphaned asset_id, or missing binding timestamp."""
    from ..db import q as _q
    rows = _q("SELECT asset_id, cred_id, ts FROM catfulfill_server_creds")
    findings = []
    score = 100
    for row in rows:
        aid = row["asset_id"]
        cid = row["cred_id"]
        ts = (row["ts"] or "").strip()
        if cid is None or int(cid) <= 0:
            findings.append({"severity": "high", "code": "SERVER_CRED_INVALID_CRED_ID", "resource": f"server_cred:asset:{aid}", "detail": f"Server credential binding for asset {aid} has invalid cred_id ({cid})"})
            score -= 15
        if aid is None or int(aid) <= 0:
            findings.append({"severity": "high", "code": "SERVER_CRED_ORPHAN_ASSET", "resource": f"server_cred:cred:{cid}", "detail": f"Server credential binding for cred {cid} has invalid asset_id ({aid})"})
            score -= 15
        if not ts:
            findings.append({"severity": "low", "code": "SERVER_CRED_MISSING_TIMESTAMP", "resource": f"server_cred:asset:{aid}", "detail": f"Server credential binding for asset {aid} has no binding timestamp"})
            score -= 5
    score = max(0, score)
    return {
        "pillar": "server_catfulfill_server_cred_binding_hygiene_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"bindings_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 IA-5", "NIST SP 800-53 CM-8", "CIS v8 5.2"],
    }


@router.get("/api/v1/compliance/server-catfulfill-server-cred-binding-hygiene-audit")
async def api_server_catfulfill_server_cred_binding_hygiene_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_catfulfill_server_cred_binding_hygiene_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Credential Binding Hygiene Audit", data), media_type="text/markdown")
    return data

def audit_server_certauto_profile_cred_and_settings_audit() -> dict:
    """Pillar 331: Audit certauto_profiles for missing cred_id, empty settings, or missing creator."""
    from ..db import q as _q
    rows = _q("SELECT id, name, kind, settings, cred_id, created_by FROM certauto_profiles")
    findings = []
    score = 100
    for row in rows:
        pid = row["id"]
        name = (row["name"] or f"profile-{pid}").strip()
        if not row["cred_id"]:
            findings.append({"severity": "high", "code": "CERTAUTO_PROFILE_MISSING_CRED", "resource": f"certauto_profile:{pid}", "detail": f"CertAuto profile {name} ({row['kind']}) has no cred_id bound"})
            score -= 15
        if not (row["settings"] or "").strip() or (row["settings"] or "").strip() == "{}":
            findings.append({"severity": "medium", "code": "CERTAUTO_PROFILE_EMPTY_SETTINGS", "resource": f"certauto_profile:{pid}", "detail": f"CertAuto profile {name} has empty settings JSON"})
            score -= 10
        if not (row["created_by"] or "").strip():
            findings.append({"severity": "low", "code": "CERTAUTO_PROFILE_MISSING_OWNER", "resource": f"certauto_profile:{pid}", "detail": f"CertAuto profile {name} has no created_by owner"})
            score -= 5
    score = max(0, score)
    return {
        "pillar": "server_certauto_profile_cred_and_settings_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"profiles_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SC-12", "CIS v8 3.10"],
    }


@router.get("/api/v1/compliance/server-certauto-profile-cred-and-settings-audit")
async def api_server_certauto_profile_cred_and_settings_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_certauto_profile_cred_and_settings_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server CertAuto Profile Credential & Settings Audit", data), media_type="text/markdown")
    return data


def audit_server_certauto_push_failure_and_sha256_audit() -> dict:
    """Pillar 332: Audit certauto_pushes for failed pushes, rollbacks, missing SHA-256, or unlinked changes."""
    from ..db import q as _q
    rows = _q("SELECT id, asset_id, change_id, object_name, sha256, status, rolled_back_ts FROM certauto_pushes")
    findings = []
    score = 100
    for row in rows:
        pid = row["id"]
        st = (row["status"] or "").strip().lower()
        sha = (row["sha256"] or "").strip()
        if st in ("failed", "error", "aborted"):
            findings.append({"severity": "high", "code": "CERTAUTO_PUSH_FAILED", "resource": f"certauto_push:{pid}", "detail": f"CertAuto push {pid} ({row['object_name']}) failed with status {st}"})
            score -= 15
        if len(sha) != 64:
            findings.append({"severity": "medium", "code": "CERTAUTO_PUSH_MISSING_SHA256", "resource": f"certauto_push:{pid}", "detail": f"CertAuto push {pid} lacks a valid 64-char SHA-256 fingerprint"})
            score -= 10
        if not row["change_id"]:
            findings.append({"severity": "medium", "code": "CERTAUTO_PUSH_UNLINKED_CHANGE", "resource": f"certauto_push:{pid}", "detail": f"CertAuto push {pid} has no change_id ticket link"})
            score -= 10
        if (row["rolled_back_ts"] or "").strip():
            findings.append({"severity": "low", "code": "CERTAUTO_PUSH_ROLLED_BACK", "resource": f"certauto_push:{pid}", "detail": f"CertAuto push {pid} required rollback at {row['rolled_back_ts']}"})
            score -= 5
    score = max(0, score)
    return {
        "pillar": "server_certauto_push_failure_and_sha256_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"pushes_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 CM-3", "NIST SP 800-53 SC-12"],
    }


@router.get("/api/v1/compliance/server-certauto-push-failure-and-sha256-audit")
async def api_server_certauto_push_failure_and_sha256_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_certauto_push_failure_and_sha256_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server CertAuto Push Failure & SHA-256 Audit", data), media_type="text/markdown")
    return data


def audit_server_certauto_run_verdict_and_change_link_audit() -> dict:
    """Pillar 333: Audit certauto_runs for failing verdicts, failed status, or missing change-ticket linkage."""
    from ..db import q as _q
    rows = _q("SELECT id, host, port, verdict, status, change_id FROM certauto_runs")
    findings = []
    score = 100
    for row in rows:
        rid = row["id"]
        verdict = (row["verdict"] or "").strip().lower()
        st = (row["status"] or "").strip().lower()
        if verdict in ("fail", "failed", "error", "deny") or st in ("failed", "error"):
            findings.append({"severity": "high", "code": "CERTAUTO_RUN_FAILED", "resource": f"certauto_run:{rid}", "detail": f"CertAuto run {rid} ({row['host']}:{row['port']}) ended with verdict={verdict} status={st}"})
            score -= 15
        if not row["change_id"]:
            findings.append({"severity": "medium", "code": "CERTAUTO_RUN_NO_CHANGE_ID", "resource": f"certauto_run:{rid}", "detail": f"CertAuto run {rid} ({row['host']}) is not linked to a change_id"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_certauto_run_verdict_and_change_link_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"runs_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 CM-3", "NIST SP 800-53 SC-12"],
    }


@router.get("/api/v1/compliance/server-certauto-run-verdict-and-change-link-audit")
async def api_server_certauto_run_verdict_and_change_link_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_certauto_run_verdict_and_change_link_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server CertAuto Run Verdict & Change-Link Audit", data), media_type="text/markdown")
    return data


def audit_server_certauto_signed_chain_and_sha256_audit() -> dict:
    """Pillar 334: Audit certauto_signed for missing chain PEM, invalid SHA-256, or unattributed signer."""
    from ..db import q as _q
    rows = _q("SELECT cert_id, profile_id, method, chain_pem, sha256, who FROM certauto_signed")
    findings = []
    score = 100
    for row in rows:
        cid = row["cert_id"]
        chain = (row["chain_pem"] or "").strip()
        sha = (row["sha256"] or "").strip()
        if "BEGIN CERTIFICATE" not in chain:
            findings.append({"severity": "high", "code": "CERTAUTO_SIGNED_MISSING_CHAIN", "resource": f"certauto_signed:{cid}", "detail": f"Signed cert {cid} is missing a valid PEM certificate chain"})
            score -= 15
        if len(sha) != 64:
            findings.append({"severity": "medium", "code": "CERTAUTO_SIGNED_BAD_SHA256", "resource": f"certauto_signed:{cid}", "detail": f"Signed cert {cid} is missing a valid 64-char SHA-256 digest"})
            score -= 10
        if not (row["who"] or "").strip():
            findings.append({"severity": "low", "code": "CERTAUTO_SIGNED_MISSING_ACTOR", "resource": f"certauto_signed:{cid}", "detail": f"Signed cert {cid} has no signing actor recorded"})
            score -= 5
    score = max(0, score)
    return {
        "pillar": "server_certauto_signed_chain_and_sha256_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"signed_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SC-12", "NIST SP 800-53 AU-3"],
    }


@router.get("/api/v1/compliance/server-certauto-signed-chain-and-sha256-audit")
async def api_server_certauto_signed_chain_and_sha256_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_certauto_signed_chain_and_sha256_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server CertAuto Signed Chain & SHA-256 Audit", data), media_type="text/markdown")
    return data


def audit_server_container_checkin_findings_and_env_scrub_audit() -> dict:
    """Pillar 335: Audit container_checkins for high finding counts and scrubbed env secret exposure."""
    from ..db import q as _q
    rows = _q("SELECT id, cluster_name, runtime, workloads_count, findings_count, scrubbed_env_count FROM container_checkins")
    findings = []
    score = 100
    for row in rows:
        cid = row["id"]
        fc = int(row["findings_count"] or 0)
        scrub = int(row["scrubbed_env_count"] or 0)
        if fc >= 10:
            findings.append({"severity": "high", "code": "CONTAINER_CHECKIN_HIGH_FINDINGS", "resource": f"container_checkin:{cid}", "detail": f"Container check-in {cid} ({row['cluster_name']}/{row['runtime']}) reported {fc} findings"})
            score -= 15
        if scrub > 0:
            findings.append({"severity": "high", "code": "CONTAINER_CHECKIN_SECRET_ENV_DETECTED", "resource": f"container_checkin:{cid}", "detail": f"Container check-in {cid} ({row['cluster_name']}) had {scrub} secret env vars scrubbed"})
            score -= 15
    score = max(0, score)
    return {
        "pillar": "server_container_checkin_findings_and_env_scrub_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"checkins_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-190", "CIS Docker Benchmark", "CIS Kubernetes Benchmark"],
    }


@router.get("/api/v1/compliance/server-container-checkin-findings-and-env-scrub-audit")
async def api_server_container_checkin_findings_and_env_scrub_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_container_checkin_findings_and_env_scrub_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Container Check-In Findings & Env-Scrub Audit", data), media_type="text/markdown")
    return data


def audit_server_container_workload_priv_root_and_digest_audit() -> dict:
    """Pillar 336: Audit container_workloads for privileged mode, run_as_root, host networking, and unpinned image digests."""
    from ..db import q as _q
    rows = _q("SELECT id, namespace, pod_name, container_name, image, image_digest, network_mode, privileged, run_as_root, restart_count FROM container_workloads")
    findings = []
    score = 100
    for row in rows:
        wid = row["id"]
        label = f"{row['namespace']}/{row['pod_name'] or row['container_name'] or wid}"
        if row["privileged"]:
            findings.append({"severity": "critical", "code": "CONTAINER_WORKLOAD_PRIVILEGED", "resource": f"container_workload:{wid}", "detail": f"Container workload {label} runs in privileged mode"})
            score -= 25
        if row["run_as_root"]:
            findings.append({"severity": "high", "code": "CONTAINER_WORKLOAD_RUN_AS_ROOT", "resource": f"container_workload:{wid}", "detail": f"Container workload {label} runs as UID 0 (root)"})
            score -= 15
        if (row["network_mode"] or "").strip().lower() == "host":
            findings.append({"severity": "high", "code": "CONTAINER_WORKLOAD_HOST_NETWORK", "resource": f"container_workload:{wid}", "detail": f"Container workload {label} uses host network namespace"})
            score -= 15
        if not (row["image_digest"] or "").strip().startswith("sha256:"):
            findings.append({"severity": "medium", "code": "CONTAINER_WORKLOAD_UNPINNED_DIGEST", "resource": f"container_workload:{wid}", "detail": f"Container workload {label} ({row['image']}) is not pinned to a sha256 digest"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_container_workload_priv_root_and_digest_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"workloads_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-190", "CIS Kubernetes Benchmark 5.2", "NSA/CISA K8s Hardening"],
    }


@router.get("/api/v1/compliance/server-container-workload-priv-root-and-digest-audit")
async def api_server_container_workload_priv_root_and_digest_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_container_workload_priv_root_and_digest_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Container Workload Privileged/Root/Digest Audit", data), media_type="text/markdown")
    return data


def audit_server_falcon_edr_host_containment_and_vulns_audit() -> dict:
    """Pillar 337: Audit falcon_hosts (CrowdStrike Falcon EDR) for contained hosts, high Spotlight vulns, and missing sensor version."""
    from ..db import q as _q
    rows = _q("SELECT id, device_id, hostname, sensor_version, containment_status, spotlight_vulns FROM falcon_hosts")
    findings = []
    score = 100
    for row in rows:
        fid = row["id"]
        host = (row["hostname"] or row["device_id"] or f"falcon-{fid}").strip()
        cs = (row["containment_status"] or "normal").strip().lower()
        vulns = int(row["spotlight_vulns"] or 0)
        if cs not in ("normal", "lifted"):
            findings.append({"severity": "critical", "code": "FALCON_HOST_CONTAINED", "resource": f"falcon_host:{fid}", "detail": f"Falcon EDR host {host} is in containment_status={cs}"})
            score -= 25
        if vulns >= 10:
            findings.append({"severity": "high", "code": "FALCON_HOST_HIGH_SPOTLIGHT_VULNS", "resource": f"falcon_host:{fid}", "detail": f"Falcon EDR host {host} has {vulns} open Spotlight vulnerabilities"})
            score -= 15
        if not (row["sensor_version"] or "").strip():
            findings.append({"severity": "medium", "code": "FALCON_HOST_MISSING_SENSOR_VERSION", "resource": f"falcon_host:{fid}", "detail": f"Falcon EDR host {host} is missing sensor_version telemetry"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_falcon_edr_host_containment_and_vulns_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"hosts_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SI-3", "NIST SP 800-53 RA-5", "CIS v8 10.1"],
    }


@router.get("/api/v1/compliance/server-falcon-edr-host-containment-and-vulns-audit")
async def api_server_falcon_edr_host_containment_and_vulns_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_falcon_edr_host_containment_and_vulns_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Falcon EDR Containment & Spotlight Vulns Audit", data), media_type="text/markdown")
    return data


def audit_server_device_cred_tls_sha1_and_test_health_audit() -> dict:
    """Pillar 338: Audit device_creds for verify_tls=0, legacy_sha1_kex=1, and failed last_ok health checks."""
    from ..db import q as _q
    rows = _q("SELECT id, host, method, verify_tls, enabled, last_ok, legacy_sha1_kex FROM device_creds")
    findings = []
    score = 100
    for row in rows:
        did = row["id"]
        if not row["enabled"]:
            continue
        host = (row["host"] or f"dev-{did}").strip()
        if not row["verify_tls"]:
            findings.append({"severity": "high", "code": "DEVICE_CRED_TLS_VERIFY_DISABLED", "resource": f"device_cred:{did}", "detail": f"Enabled device credential {host} ({row['method']}) has verify_tls=0"})
            score -= 15
        if row["legacy_sha1_kex"]:
            findings.append({"severity": "high", "code": "DEVICE_CRED_LEGACY_SHA1_KEX", "resource": f"device_cred:{did}", "detail": f"Enabled device credential {host} allows legacy SSH SHA-1 KEX"})
            score -= 15
        if row["last_ok"] == 0:
            findings.append({"severity": "medium", "code": "DEVICE_CRED_LAST_TEST_FAILED", "resource": f"device_cred:{did}", "detail": f"Enabled device credential {host} failed its last connectivity test"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_device_cred_tls_sha1_and_test_health_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"creds_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SC-8", "NIST SP 800-53 IA-5", "FIPS 140-3"],
    }


@router.get("/api/v1/compliance/server-device-cred-tls-sha1-and-test-health-audit")
async def api_server_device_cred_tls_sha1_and_test_health_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_device_cred_tls_sha1_and_test_health_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Device Credential TLS/SHA-1 & Health Audit", data), media_type="text/markdown")
    return data


def audit_server_inbound_webhook_replay_burst_audit() -> dict:
    """Pillar 339: Audit inbound_webhook_replays for recent webhook replay bursts or missing idempotency keys."""
    from ..db import q as _q
    now_ts = datetime.now(timezone.utc).timestamp()
    rows = _q("SELECT org_id, sig_hash, idem_key, ts FROM inbound_webhook_replays")
    findings = []
    score = 100
    recent = [r for r in rows if (now_ts - float(r["ts"] or 0.0)) <= 86400]
    if len(recent) >= 10:
        findings.append({"severity": "high", "code": "WEBHOOK_REPLAY_BURST_24H", "resource": "inbound_webhook_replays", "detail": f"{len(recent)} inbound webhook replay entries recorded in the last 24h"})
        score -= 20
    missing_idem = [r for r in rows if not (r["idem_key"] or "").strip()]
    if missing_idem:
        findings.append({"severity": "medium", "code": "WEBHOOK_REPLAY_MISSING_IDEM_KEY", "resource": "inbound_webhook_replays", "detail": f"{len(missing_idem)} webhook replay records lack an idem_key"})
        score -= 10
    score = max(0, score)
    return {
        "pillar": "server_inbound_webhook_replay_burst_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"replays_total": len(rows), "recent_24h": len(recent), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 SC-23", "OWASP API Security"],
    }


@router.get("/api/v1/compliance/server-inbound-webhook-replay-burst-audit")
async def api_server_inbound_webhook_replay_burst_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_inbound_webhook_replay_burst_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server Inbound Webhook Replay Burst Audit", data), media_type="text/markdown")
    return data


def audit_server_ipam_dns_audit_drift_and_ptr_mismatch_audit() -> dict:
    """Pillar 340: Audit ipam_dns_audit for forward A/AAAA or reverse PTR mismatches and failing status."""
    from ..db import q as _q
    rows = _q("SELECT ip_id, fqdn, a_result, ptr_result, status FROM ipam_dns_audit")
    findings = []
    score = 100
    for row in rows:
        iid = row["ip_id"]
        fqdn = (row["fqdn"] or f"ip-{iid}").strip()
        st = (row["status"] or "").strip().lower()
        ares = (row["a_result"] or "").strip().lower()
        pres = (row["ptr_result"] or "").strip().lower()
        if st in ("mismatch", "fail", "failed", "drift", "error"):
            findings.append({"severity": "high", "code": "IPAM_DNS_AUDIT_DRIFT", "resource": f"ipam_dns:{iid}", "detail": f"IPAM DNS audit for {fqdn} reported status={st} (A={ares}, PTR={pres})"})
            score -= 15
        elif "mismatch" in pres or "missing" in pres or "fail" in pres:
            findings.append({"severity": "medium", "code": "IPAM_DNS_PTR_MISMATCH", "resource": f"ipam_dns:{iid}", "detail": f"IPAM DNS reverse PTR check for {fqdn} reported {pres}"})
            score -= 10
    score = max(0, score)
    return {
        "pillar": "server_ipam_dns_audit_drift_and_ptr_mismatch_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"records_total": len(rows), "findings_count": len(findings)},
        "findings": findings,
        "standards": ["NIST SP 800-53 CM-8", "NIST SP 800-53 SC-20", "CIS v8 1.1"],
    }


@router.get("/api/v1/compliance/server-ipam-dns-audit-drift-and-ptr-mismatch-audit")
async def api_server_ipam_dns_audit_drift_and_ptr_mismatch_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_ipam_dns_audit_drift_and_ptr_mismatch_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Server IPAM-to-DNS Drift & PTR Mismatch Audit", data), media_type="text/markdown")
    return data

def audit_server_agent_sbom_snapshot_freshness_and_coverage_audit() -> dict:
    """Pillar 341: Agent SBOM Snapshot Freshness & Package Coverage Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, org_id, asset_id, pkg_manager, pkg_count, top_packages_json, collected_ts FROM agent_sbom_snapshots ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        rid = r["id"]
        asset_id = r["asset_id"]
        pkg_cnt = int(r["pkg_count"] or 0)
        top_json = (r["top_packages_json"] or "").strip()
        ts = (r["collected_ts"] or "").strip()
        if pkg_cnt <= 0:
            findings.append({"code": "AGENT_SBOM_EMPTY_PACKAGES", "severity": "medium", "resource": f"sbom:{rid}:asset:{asset_id}", "detail": f"SBOM snapshot {rid} reports 0 packages for manager {r['pkg_manager'] or 'unknown'}."})
        if not top_json or top_json in ("[]", "{}"):
            findings.append({"code": "AGENT_SBOM_MISSING_TOP_PACKAGES", "severity": "low", "resource": f"sbom:{rid}:asset:{asset_id}", "detail": f"SBOM snapshot {rid} lacks serialized top_packages_json inventory."})
        if not ts:
            findings.append({"code": "AGENT_SBOM_MISSING_TIMESTAMP", "severity": "low", "resource": f"sbom:{rid}:asset:{asset_id}", "detail": f"SBOM snapshot {rid} has no collected_ts timestamp."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_agent_sbom_snapshot_freshness_and_coverage_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"snapshots_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-8", "EO 14028 SBOM", "CIS v8 2.1"],
    }


@router.get("/api/v1/compliance/server-agent-sbom-snapshot-freshness-and-coverage-audit")
async def api_server_agent_sbom_snapshot_freshness_and_coverage_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_agent_sbom_snapshot_freshness_and_coverage_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Agent SBOM Snapshot Freshness & Coverage Audit", data), media_type="text/markdown")
    return data


def audit_server_alert_suppression_critical_and_unwindowed_audit() -> dict:
    """Pillar 342: Alert Suppression Critical-Severity & Unwindowed Guard Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, ts, org_id, asset_id, kind, severity, message, reason, window_id, parent_id FROM alert_suppressions ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        rid = r["id"]
        sev = (r["severity"] or "").lower()
        reason = (r["reason"] or "").strip()
        win_id = r["window_id"]
        if sev in ("critical", "high") and not win_id:
            findings.append({"code": "ALERT_SUPPRESSION_UNWINDOWED_HIGH_SEV", "severity": "high", "resource": f"suppression:{rid}", "detail": f"High/critical alert suppression {rid} ({r['kind']}) has no maintenance window_id."})
        if not reason:
            findings.append({"code": "ALERT_SUPPRESSION_MISSING_REASON", "severity": "medium", "resource": f"suppression:{rid}", "detail": f"Alert suppression {rid} lacks an operator justification reason."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_alert_suppression_critical_and_unwindowed_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"suppressions_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SI-4", "NIST SP 800-53 AU-6", "CIS v8 8.11"],
    }


@router.get("/api/v1/compliance/server-alert-suppression-critical-and-unwindowed-audit")
async def api_server_alert_suppression_critical_and_unwindowed_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_alert_suppression_critical_and_unwindowed_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Alert Suppression Critical & Unwindowed Guard Audit", data), media_type="text/markdown")
    return data


def audit_server_api_client_secret_rotation_and_wildcard_scope_audit() -> dict:
    """Pillar 343: API Client Secret Rotation & Wildcard Scope Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, org_id, name, client_id, scopes, disabled, prev_secret_hash, prev_until, rotated_ts, last_used FROM api_clients ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        if r["disabled"]:
            continue
        cid = r["client_id"] or f"id:{r['id']}"
        scopes = (r["scopes"] or "").strip()
        if "*" in scopes or "admin:all" in scopes.lower():
            findings.append({"code": "API_CLIENT_WILDCARD_SCOPE", "severity": "high", "resource": f"api_client:{cid}", "detail": f"Active API client {r['name']} ({cid}) holds wildcard or admin:all scope."})
        if not (r["rotated_ts"] or "").strip():
            findings.append({"code": "API_CLIENT_NEVER_ROTATED", "severity": "medium", "resource": f"api_client:{cid}", "detail": f"Active API client {r['name']} ({cid}) has no recorded secret rotation timestamp."})
        if (r["prev_secret_hash"] or "").strip() and not (r["prev_until"] or "").strip():
            findings.append({"code": "API_CLIENT_UNBOUNDED_DUAL_SECRET", "severity": "medium", "resource": f"api_client:{cid}", "detail": f"API client {r['name']} retains prev_secret_hash without a prev_until expiry."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_api_client_secret_rotation_and_wildcard_scope_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"clients_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 IA-5", "NIST SP 800-53 AC-6", "CIS v8 5.4"],
    }


@router.get("/api/v1/compliance/server-api-client-secret-rotation-and-wildcard-scope-audit")
async def api_server_api_client_secret_rotation_and_wildcard_scope_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_api_client_secret_rotation_and_wildcard_scope_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("API Client Secret Rotation & Wildcard Scope Audit", data), media_type="text/markdown")
    return data


def audit_server_asset_service_stopped_auto_and_alert_drift_audit() -> dict:
    """Pillar 344: Asset Service Stopped-Auto & Unacknowledged Alert Drift Audit."""
    from ..db import q as _q
    rows = _q("SELECT asset_id, name, display, status, start_type, last_seen, alert_id FROM asset_services LIMIT 500")
    findings = []
    for r in rows:
        st = (r["status"] or "").lower()
        start_t = (r["start_type"] or "").lower()
        svc = r["name"] or "unknown"
        res = f"asset:{r['asset_id']}:svc:{svc}"
        if start_t in ("auto", "automatic", "enabled") and st in ("stopped", "failed", "dead", "inactive"):
            findings.append({"code": "ASSET_SERVICE_AUTO_STOPPED", "severity": "high", "resource": res, "detail": f"Auto-start service {svc} on asset {r['asset_id']} is in state {st}."})
        if r["alert_id"]:
            findings.append({"code": "ASSET_SERVICE_ACTIVE_ALERT", "severity": "medium", "resource": res, "detail": f"Service {svc} on asset {r['asset_id']} has linked active alert {r['alert_id']}."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_asset_service_stopped_auto_and_alert_drift_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"services_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-7", "NIST SP 800-53 SI-4", "CIS v8 4.8"],
    }


@router.get("/api/v1/compliance/server-asset-service-stopped-auto-and-alert-drift-audit")
async def api_server_asset_service_stopped_auto_and_alert_drift_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_asset_service_stopped_auto_and_alert_drift_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Asset Service Stopped-Auto & Alert Drift Audit", data), media_type="text/markdown")
    return data


def audit_server_backup_job_rpo_breach_and_failure_ticket_audit() -> dict:
    """Pillar 345: Backup Job RPO Breach & Unticketed Failure Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, name, target, asset_id, status, last_run, last_success, rpo_hours, failing_since, ticket_id FROM backup_jobs ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        jid = r["id"]
        st = (r["status"] or "").lower()
        res = f"backup_job:{jid}:{r['name'] or 'unnamed'}"
        if st in ("failed", "error", "missed", "warning"):
            findings.append({"code": "BACKUP_JOB_FAILED", "severity": "high", "resource": res, "detail": f"Backup job {r['name']} is in status {st}."})
            if not r["ticket_id"]:
                findings.append({"code": "BACKUP_JOB_FAILURE_UNTICKETED", "severity": "medium", "resource": res, "detail": f"Failed backup job {r['name']} has no linked remediation ticket_id."})
        if (r["failing_since"] or "").strip() and not (r["last_success"] or "").strip():
            findings.append({"code": "BACKUP_JOB_NO_SUCCESS_HISTORY", "severity": "high", "resource": res, "detail": f"Backup job {r['name']} has failing_since set with no recorded last_success."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_backup_job_rpo_breach_and_failure_ticket_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"jobs_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CP-9", "ISO 27001 A.8.13", "CIS v8 11.2"],
    }


@router.get("/api/v1/compliance/server-backup-job-rpo-breach-and-failure-ticket-audit")
async def api_server_backup_job_rpo_breach_and_failure_ticket_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_backup_job_rpo_breach_and_failure_ticket_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Backup Job RPO Breach & Unticketed Failure Audit", data), media_type="text/markdown")
    return data


def audit_server_backup_source_tls_verify_and_poll_error_audit() -> dict:
    """Pillar 346: Backup Source TLS Verification & Poll Health Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, name, vendor, url, cred_id, verify_tls, enabled, last_error FROM backup_sources ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        if not r["enabled"]:
            continue
        res = f"backup_source:{r['id']}:{r['name'] or 'unnamed'}"
        if not r["verify_tls"]:
            findings.append({"code": "BACKUP_SOURCE_TLS_VERIFY_DISABLED", "severity": "high", "resource": res, "detail": f"Enabled backup source {r['name']} ({r['vendor']}) disables TLS certificate verification."})
        if (r["last_error"] or "").strip():
            findings.append({"code": "BACKUP_SOURCE_POLL_ERROR", "severity": "medium", "resource": res, "detail": f"Backup source {r['name']} reported poll error: {(r['last_error'] or '')[:120]}."})
        if not r["cred_id"]:
            findings.append({"code": "BACKUP_SOURCE_MISSING_CRED", "severity": "medium", "resource": res, "detail": f"Enabled backup source {r['name']} has no cred_id bound."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_backup_source_tls_verify_and_poll_error_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"sources_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CP-9", "NIST SP 800-53 SC-8", "CIS v8 11.3"],
    }


@router.get("/api/v1/compliance/server-backup-source-tls-verify-and-poll-error-audit")
async def api_server_backup_source_tls_verify_and_poll_error_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_backup_source_tls_verify_and_poll_error_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Backup Source TLS Verification & Poll Health Audit", data), media_type="text/markdown")
    return data


def audit_server_capture_task_overdue_and_missing_evidence_audit() -> dict:
    """Pillar 347: Evidence Capture Task Overdue & Missing Artifact Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, framework_key, ctrl_id, assignee, due, state, artifact_ids, required FROM capture_tasks ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        tid = r["id"]
        st = (r["state"] or "").lower()
        due = (r["due"] or "").strip()
        arts = (r["artifact_ids"] or "").strip()
        res = f"capture_task:{tid}:{r['framework_key']}:{r['ctrl_id']}"
        if st not in ("done", "completed", "closed", "waived") and due and due < now_iso:
            findings.append({"code": "CAPTURE_TASK_OVERDUE", "severity": "high", "resource": res, "detail": f"Evidence capture task {tid} ({r['ctrl_id']}) is past due ({due}) in state {st}."})
        if st in ("done", "completed") and r["required"] and (not arts or arts in ("[]", "")):
            findings.append({"code": "CAPTURE_TASK_COMPLETED_WITHOUT_ARTIFACTS", "severity": "medium", "resource": res, "detail": f"Required capture task {tid} marked {st} without linked artifact_ids."})
        if st not in ("done", "completed", "closed") and not (r["assignee"] or "").strip():
            findings.append({"code": "CAPTURE_TASK_UNASSIGNED", "severity": "low", "resource": res, "detail": f"Open capture task {tid} has no assigned owner."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_capture_task_overdue_and_missing_evidence_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"tasks_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CA-2", "NIST SP 800-53 CA-7", "SOC 2 CC3.1"],
    }


@router.get("/api/v1/compliance/server-capture-task-overdue-and-missing-evidence-audit")
async def api_server_capture_task_overdue_and_missing_evidence_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_capture_task_overdue_and_missing_evidence_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Evidence Capture Task Overdue & Artifact Audit", data), media_type="text/markdown")
    return data


def audit_server_catalog_fulfillment_failure_and_change_link_audit() -> dict:
    """Pillar 348: Catalog Fulfillment Failure & Change-Record Linkage Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, item_key, handler_key, status, change_id, idempotency_key, error, actor FROM catalog_fulfillments ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        fid = r["id"]
        st = (r["status"] or "").lower()
        res = f"catalog_fulfillment:{fid}:{r['item_key'] or 'unknown'}"
        if st in ("failed", "error", "aborted") or (r["error"] or "").strip():
            findings.append({"code": "CATALOG_FULFILLMENT_FAILED", "severity": "high", "resource": res, "detail": f"Catalog fulfillment {fid} ({r['item_key']}) failed with status {st}."})
        if not r["change_id"]:
            findings.append({"code": "CATALOG_FULFILLMENT_NO_CHANGE_ID", "severity": "medium", "resource": res, "detail": f"Catalog fulfillment {fid} executed without a linked change_id."})
        if not (r["idempotency_key"] or "").strip():
            findings.append({"code": "CATALOG_FULFILLMENT_NO_IDEMPOTENCY_KEY", "severity": "low", "resource": res, "detail": f"Catalog fulfillment {fid} lacks an idempotency_key."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_catalog_fulfillment_failure_and_change_link_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"fulfillments_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-3", "ITIL 4 Change Enablement", "SOC 2 CC8.1"],
    }


@router.get("/api/v1/compliance/server-catalog-fulfillment-failure-and-change-link-audit")
async def api_server_catalog_fulfillment_failure_and_change_link_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_catalog_fulfillment_failure_and_change_link_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Catalog Fulfillment Failure & Change Linkage Audit", data), media_type="text/markdown")
    return data


def audit_server_catalog_org_settings_audit_trail_and_disable_audit() -> dict:
    """Pillar 349: Catalog Org Settings Audit Trail & Disabled-Catalog Hygiene Audit."""
    from ..db import q as _q
    rows = _q("SELECT org_id, catalog_id, enabled, updated_by, updated_ts FROM catalog_org_settings LIMIT 500")
    findings = []
    for r in rows:
        res = f"org:{r['org_id']}:catalog:{r['catalog_id']}"
        if not (r["updated_by"] or "").strip():
            findings.append({"code": "CATALOG_ORG_SETTING_NO_ACTOR", "severity": "low", "resource": res, "detail": f"Catalog org setting {res} lacks updated_by attribution."})
        if not (r["updated_ts"] or "").strip():
            findings.append({"code": "CATALOG_ORG_SETTING_NO_TIMESTAMP", "severity": "low", "resource": res, "detail": f"Catalog org setting {res} lacks updated_ts timestamp."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_catalog_org_settings_audit_trail_and_disable_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"settings_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-3", "NIST SP 800-53 AU-3", "SOC 2 CC8.1"],
    }


@router.get("/api/v1/compliance/server-catalog-org-settings-audit-trail-and-disable-audit")
async def api_server_catalog_org_settings_audit_trail_and_disable_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_catalog_org_settings_audit_trail_and_disable_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Catalog Org Settings Audit Trail Hygiene Audit", data), media_type="text/markdown")
    return data


def audit_server_certauto_facts_staleness_and_payload_audit() -> dict:
    """Pillar 350: CertAuto Host Facts Payload & Attribution Audit."""
    from ..db import q as _q
    rows = _q("SELECT asset_id, org_id, kind, facts, who, ts FROM certauto_facts LIMIT 500")
    findings = []
    for r in rows:
        res = f"asset:{r['asset_id']}:certauto_facts:{r['kind'] or 'default'}"
        facts = (r["facts"] or "").strip()
        if not facts or facts in ("{}", "[]"):
            findings.append({"code": "CERTAUTO_FACTS_EMPTY_PAYLOAD", "severity": "medium", "resource": res, "detail": f"CertAuto facts record {res} has empty JSON payload."})
        if not (r["who"] or "").strip():
            findings.append({"code": "CERTAUTO_FACTS_MISSING_ACTOR", "severity": "low", "resource": res, "detail": f"CertAuto facts record {res} has no collector actor attribution."})
        if not (r["ts"] or "").strip():
            findings.append({"code": "CERTAUTO_FACTS_MISSING_TIMESTAMP", "severity": "low", "resource": res, "detail": f"CertAuto facts record {res} has no collection timestamp."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_certauto_facts_staleness_and_payload_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"facts_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SC-12", "NIST SP 800-53 CM-8", "CIS v8 3.10"],
    }


@router.get("/api/v1/compliance/server-certauto-facts-staleness-and-payload-audit")
async def api_server_certauto_facts_staleness_and_payload_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_certauto_facts_staleness_and_payload_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CertAuto Host Facts Payload & Attribution Audit", data), media_type="text/markdown")
    return data

def audit_server_cfg_change_check_unapproved_and_sha_audit() -> dict:
    """Pillar 351: Config Change Check Unapproved Drift & SHA Integrity Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, asset_id, status, change_id, decided_by, version_sha, prev_sha FROM cfg_change_checks ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cfg_change_check:{r['id']}:asset:{r['asset_id']}"
        st = (r["status"] or "").lower()
        if st in ("unapproved", "unauthorized", "open", "flagged") and not r["change_id"]:
            findings.append({"code": "CFG_CHANGE_CHECK_UNAPPROVED_NO_CHANGE", "severity": "high", "resource": res, "detail": f"Config change check {r['id']} is {st} with no linked change_id."})
        if not (r["version_sha"] or "").strip():
            findings.append({"code": "CFG_CHANGE_CHECK_MISSING_SHA", "severity": "medium", "resource": res, "detail": f"Config change check {r['id']} lacks version_sha hash."})
        if st in ("approved", "rejected", "authorized", "acknowledged") and not (r["decided_by"] or "").strip():
            findings.append({"code": "CFG_CHANGE_CHECK_MISSING_DECIDER", "severity": "low", "resource": res, "detail": f"Decided config change check {r['id']} lacks decided_by attribution."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cfg_change_check_unapproved_and_sha_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"checks_reviewed": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-3", "NIST SP 800-53 SI-7", "CIS v8 4.1"],
    }


@router.get("/api/v1/compliance/server-cfg-change-check-unapproved-and-sha-audit")
async def api_server_cfg_change_check_unapproved_and_sha_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cfg_change_check_unapproved_and_sha_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Config Change Check Unapproved Drift & SHA Audit", data), media_type="text/markdown")
    return data


def audit_server_cfg_copy_failed_and_unverified_sha_audit() -> dict:
    """Pillar 352: Off-Box Config Copy Failure & Unverified SHA-256 Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, asset_id, dest_id, status, attempts, last_error, verified_sha FROM cfg_copies ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cfg_copy:{r['id']}:asset:{r['asset_id']}"
        st = (r["status"] or "").lower()
        if st in ("failed", "error", "dead") or (r["last_error"] or "").strip():
            findings.append({"code": "CFG_COPY_FAILED", "severity": "high", "resource": res, "detail": f"Off-box config copy {r['id']} failed (attempts={r['attempts']})."})
        if st in ("done", "ok", "uploaded", "completed") and len((r["verified_sha"] or "").strip()) < 32:
            findings.append({"code": "CFG_COPY_UNVERIFIED_SHA", "severity": "medium", "resource": res, "detail": f"Completed config copy {r['id']} lacks a verified SHA digest."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cfg_copy_failed_and_unverified_sha_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"copies_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CP-9", "NIST SP 800-53 SI-7", "CIS v8 11.2"],
    }


@router.get("/api/v1/compliance/server-cfg-copy-failed-and-unverified-sha-audit")
async def api_server_cfg_copy_failed_and_unverified_sha_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cfg_copy_failed_and_unverified_sha_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Off-Box Config Copy Failure & SHA Verification Audit", data), media_type="text/markdown")
    return data


def audit_server_cfg_destination_tls_verify_and_test_health_audit() -> dict:
    """Pillar 353: Config Archive Destination TLS Verification & Test Health Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, label, kind, endpoint, tls_verify, enabled, last_test_ok FROM cfg_destinations ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        if not r["enabled"]:
            continue
        res = f"cfg_dest:{r['id']}:{r['label'] or 'unnamed'}"
        if not r["tls_verify"]:
            findings.append({"code": "CFG_DEST_TLS_VERIFY_DISABLED", "severity": "high", "resource": res, "detail": f"Enabled config destination {r['label']} ({r['kind']}) disables TLS verification."})
        if r["last_test_ok"] == 0:
            findings.append({"code": "CFG_DEST_LAST_TEST_FAILED", "severity": "medium", "resource": res, "detail": f"Enabled config destination {r['label']} failed its last connectivity test."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_cfg_destination_tls_verify_and_test_health_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"destinations_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SC-8", "NIST SP 800-53 CP-9", "CIS v8 11.3"],
    }


@router.get("/api/v1/compliance/server-cfg-destination-tls-verify-and-test-health-audit")
async def api_server_cfg_destination_tls_verify_and_test_health_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cfg_destination_tls_verify_and_test_health_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Config Archive Destination TLS & Health Audit", data), media_type="text/markdown")
    return data


def audit_server_cfg_drift_unresolved_and_unexpected_audit() -> dict:
    """Pillar 354: Config Baseline Drift Unresolved & Unexpected Change Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, asset_id, status, change_id, expected, resolved_ts FROM cfg_drift ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cfg_drift:{r['id']}:asset:{r['asset_id']}"
        st = (r["status"] or "").lower()
        if st in ("open", "active", "unacknowledged", "drift") and not (r["resolved_ts"] or "").strip():
            findings.append({"code": "CFG_DRIFT_UNRESOLVED", "severity": "medium", "resource": res, "detail": f"Config drift event {r['id']} on asset {r['asset_id']} remains unresolved."})
        if not r["expected"] and not r["change_id"]:
            findings.append({"code": "CFG_DRIFT_UNEXPECTED_NO_CHANGE", "severity": "high", "resource": res, "detail": f"Unexpected config drift {r['id']} on asset {r['asset_id']} has no linked change_id."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cfg_drift_unresolved_and_unexpected_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"drift_events_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-3", "NIST SP 800-53 CM-6", "CIS v8 4.1"],
    }


@router.get("/api/v1/compliance/server-cfg-drift-unresolved-and-unexpected-audit")
async def api_server_cfg_drift_unresolved_and_unexpected_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cfg_drift_unresolved_and_unexpected_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Config Baseline Drift Unresolved & Unexpected Audit", data), media_type="text/markdown")
    return data


def audit_server_cfg_export_run_errors_and_commit_audit() -> dict:
    """Pillar 355: Config Git/Object Export Run Errors & Commit Integrity Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, dest_label, kind, status, errors, error_summary, commit_id FROM cfg_export_runs ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cfg_export_run:{r['id']}:{r['dest_label'] or 'dest'}"
        st = (r["status"] or "").lower()
        errs = int(r["errors"] or 0)
        if st in ("failed", "error") or errs > 0:
            findings.append({"code": "CFG_EXPORT_RUN_ERRORS", "severity": "high", "resource": res, "detail": f"Config export run {r['id']} reported status={st}, errors={errs}."})
        if (r["kind"] or "").lower() == "git" and st in ("ok", "done", "success") and not (r["commit_id"] or "").strip():
            findings.append({"code": "CFG_EXPORT_GIT_MISSING_COMMIT", "severity": "medium", "resource": res, "detail": f"Git config export run {r['id']} completed without a commit_id."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cfg_export_run_errors_and_commit_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"runs_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-3", "NIST SP 800-53 CP-9", "CIS v8 11.2"],
    }


@router.get("/api/v1/compliance/server-cfg-export-run-errors-and-commit-audit")
async def api_server_cfg_export_run_errors_and_commit_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cfg_export_run_errors_and_commit_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Config Export Run Errors & Commit Integrity Audit", data), media_type="text/markdown")
    return data


def audit_server_change_org_policy_customer_approval_audit() -> dict:
    """Pillar 356: Change Org Policy Customer-Approval & Risk-Tier Governance Audit."""
    from ..db import q as _q
    rows = _q("SELECT org_id, require_customer_approval, customer_approval_risks, updated_by, updated_ts FROM change_org_policy LIMIT 500")
    findings = []
    for r in rows:
        res = f"change_org_policy:org:{r['org_id']}"
        if not r["require_customer_approval"]:
            findings.append({"code": "CHANGE_ORG_POLICY_NO_CUSTOMER_APPROVAL", "severity": "medium", "resource": res, "detail": f"Org {r['org_id']} disables customer approval for change requests."})
        if r["require_customer_approval"] and not (r["customer_approval_risks"] or "").strip():
            findings.append({"code": "CHANGE_ORG_POLICY_EMPTY_RISK_TIERS", "severity": "low", "resource": res, "detail": f"Org {r['org_id']} requires customer approval without defining risk tiers."})
        if not (r["updated_by"] or "").strip():
            findings.append({"code": "CHANGE_ORG_POLICY_NO_ACTOR", "severity": "low", "resource": res, "detail": f"Org {r['org_id']} change policy lacks updated_by attribution."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_change_org_policy_customer_approval_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"policies_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-3", "ITIL 4 Change Enablement", "SOC 2 CC8.1"],
    }


@router.get("/api/v1/compliance/server-change-org-policy-customer-approval-audit")
async def api_server_change_org_policy_customer_approval_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_change_org_policy_customer_approval_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Change Org Policy Customer-Approval Audit", data), media_type="text/markdown")
    return data


def audit_server_chatops_delivery_failure_and_retry_audit() -> dict:
    """Pillar 357: ChatOps Delivery Failure, HTTP Error & Retry Exhaustion Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, provider, event_type, severity, status, http_status, attempts FROM chatops_deliveries ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"chatops_delivery:{r['id']}:{r['provider'] or 'unknown'}"
        st = (r["status"] or "").lower()
        code = int(r["http_status"] or 0)
        if st in ("failed", "error", "dead") or code >= 400:
            sev = "high" if (r["severity"] or "").lower() in ("critical", "high") else "medium"
            findings.append({"code": "CHATOPS_DELIVERY_FAILED", "severity": sev, "resource": res, "detail": f"ChatOps delivery {r['id']} ({r['event_type']}) failed with status={st}, http={code}."})
        if int(r["attempts"] or 0) >= 3 and st not in ("ok", "sent", "delivered"):
            findings.append({"code": "CHATOPS_DELIVERY_RETRY_EXHAUSTED", "severity": "medium", "resource": res, "detail": f"ChatOps delivery {r['id']} exhausted {r['attempts']} retries."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_chatops_delivery_failure_and_retry_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"deliveries_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 IR-6", "NIST SP 800-53 AU-5", "SOC 2 CC7.3"],
    }


@router.get("/api/v1/compliance/server-chatops-delivery-failure-and-retry-audit")
async def api_server_chatops_delivery_failure_and_retry_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_chatops_delivery_failure_and_retry_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("ChatOps Delivery Failure & Retry Audit", data), media_type="text/markdown")
    return data


def audit_server_chatops_target_private_egress_and_health_audit() -> dict:
    """Pillar 358: ChatOps Target Private-Egress SSRF & Test Health Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, provider, name, enabled, allow_private_egress, webhook_secret_enc, last_test_ok FROM chatops_targets ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        if not r["enabled"]:
            continue
        res = f"chatops_target:{r['id']}:{r['name'] or 'unnamed'}"
        if r["allow_private_egress"]:
            findings.append({"code": "CHATOPS_TARGET_PRIVATE_EGRESS_ALLOWED", "severity": "high", "resource": res, "detail": f"Enabled ChatOps target {r['name']} permits private-network egress (SSRF risk)."})
        if not (r["webhook_secret_enc"] or "").strip():
            findings.append({"code": "CHATOPS_TARGET_MISSING_WEBHOOK_SECRET", "severity": "medium", "resource": res, "detail": f"Enabled ChatOps target {r['name']} lacks an encrypted webhook signing secret."})
        if r["last_test_ok"] == 0:
            findings.append({"code": "CHATOPS_TARGET_TEST_FAILED", "severity": "medium", "resource": res, "detail": f"Enabled ChatOps target {r['name']} failed its last health test."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_chatops_target_private_egress_and_health_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"targets_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SC-7", "OWASP A10 SSRF", "NIST SP 800-53 IA-3"],
    }


@router.get("/api/v1/compliance/server-chatops-target-private-egress-and-health-audit")
async def api_server_chatops_target_private_egress_and_health_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_chatops_target_private_egress_and_health_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("ChatOps Target Private-Egress & Health Audit", data), media_type="text/markdown")
    return data


def audit_server_cis_attestation_expiry_and_esign_audit() -> dict:
    """Pillar 359: CIS Control Attestation Expiry, Evidence Hash & E-Sign Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, asset_id, ctrl_id, state, evidence_sha, esign_id, expires FROM cis_attest ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"cis_attest:{r['id']}:{r['ctrl_id'] or 'ctrl'}"
        st = (r["state"] or "").lower()
        exp = (r["expires"] or "").strip()
        if st in ("approved", "accepted") and exp and exp < now_iso:
            findings.append({"code": "CIS_ATTEST_EXPIRED", "severity": "high", "resource": res, "detail": f"Approved CIS attestation {r['id']} ({r['ctrl_id']}) expired on {exp}."})
        if st in ("approved", "accepted") and not r["esign_id"]:
            findings.append({"code": "CIS_ATTEST_MISSING_ESIGN", "severity": "medium", "resource": res, "detail": f"Approved CIS attestation {r['id']} ({r['ctrl_id']}) lacks cryptographic esign_id."})
        if st in ("approved", "accepted") and not (r["evidence_sha"] or "").strip():
            findings.append({"code": "CIS_ATTEST_MISSING_EVIDENCE_SHA", "severity": "medium", "resource": res, "detail": f"Approved CIS attestation {r['id']} lacks evidence_sha hash."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cis_attestation_expiry_and_esign_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"attestations_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["CIS Controls v8", "NIST SP 800-53 CA-2", "NIST SP 800-53 AU-10"],
    }


@router.get("/api/v1/compliance/server-cis-attestation-expiry-and-esign-audit")
async def api_server_cis_attestation_expiry_and_esign_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cis_attestation_expiry_and_esign_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CIS Attestation Expiry & E-Sign Integrity Audit", data), media_type="text/markdown")
    return data


def audit_server_class_c_capture_overdue_and_artifact_audit() -> dict:
    """Pillar 360: Class-C Manual Evidence Capture Overdue & Artifact Hygiene Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, framework_key, control_id, owner, next_due_ts, artifact_ids_json FROM class_c_captures ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"class_c_capture:{r['id']}:{r['framework_key']}:{r['control_id']}"
        due = (r["next_due_ts"] or "").strip()
        arts = (r["artifact_ids_json"] or "").strip()
        if due and due[:10] < now_iso:
            findings.append({"code": "CLASS_C_CAPTURE_OVERDUE", "severity": "high", "resource": res, "detail": f"Class-C capture {r['id']} ({r['control_id']}) is past next_due_ts ({due})."})
        if not (r["owner"] or "").strip():
            findings.append({"code": "CLASS_C_CAPTURE_NO_OWNER", "severity": "medium", "resource": res, "detail": f"Class-C capture {r['id']} has no assigned owner."})
        if not arts or arts in ("[]", "{}"):
            findings.append({"code": "CLASS_C_CAPTURE_NO_ARTIFACTS", "severity": "medium", "resource": res, "detail": f"Class-C capture {r['id']} has no linked evidence artifact_ids_json."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_class_c_capture_overdue_and_artifact_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"captures_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CA-7", "ISO 27001 Clause 9.1", "SOC 2 CC3.1"],
    }


@router.get("/api/v1/compliance/server-class-c-capture-overdue-and-artifact-audit")
async def api_server_class_c_capture_overdue_and_artifact_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_class_c_capture_overdue_and_artifact_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Class-C Capture Overdue & Artifact Hygiene Audit", data), media_type="text/markdown")
    return data

def audit_server_cisco_connection_tls_verify_and_health_audit() -> dict:
    """Pillar 361: Cisco Controller Connection TLS Verification & Sync Health Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, kind, scope_key, enabled, verify_tls, last_test_ok, secret_enc FROM cisco_connections ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        if not r["enabled"]:
            continue
        res = f"cisco_conn:{r['id']}:{r['kind']}:{r['scope_key']}"
        if not r["verify_tls"]:
            findings.append({"code": "CISCO_CONN_TLS_VERIFY_DISABLED", "severity": "high", "resource": res, "detail": f"Enabled Cisco connection {res} disables TLS verification."})
        if r["last_test_ok"] == 0:
            findings.append({"code": "CISCO_CONN_LAST_TEST_FAILED", "severity": "medium", "resource": res, "detail": f"Enabled Cisco connection {res} failed its last connectivity test."})
        if not (r["secret_enc"] or "").strip():
            findings.append({"code": "CISCO_CONN_MISSING_SECRET", "severity": "medium", "resource": res, "detail": f"Enabled Cisco connection {res} has no encrypted credential secret."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_cisco_connection_tls_verify_and_health_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"connections_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SC-8", "NIST SP 800-53 IA-5", "CIS v8 12.6"],
    }


@router.get("/api/v1/compliance/server-cisco-connection-tls-verify-and-health-audit")
async def api_server_cisco_connection_tls_verify_and_health_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cisco_connection_tls_verify_and_health_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Cisco Controller Connection TLS & Health Audit", data), media_type="text/markdown")
    return data


def audit_server_cloud_inv_posture_run_critical_and_evidence_audit() -> dict:
    """Pillar 362: Cloud Inventory Posture Run Critical Failures & Evidence Hash Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, org_id, critical_failed, high_failed, evidence_artifact_id, evidence_sha256 FROM cloud_inv_posture_runs ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cloud_inv_run:{r['id']}:org:{r['org_id']}"
        if int(r["critical_failed"] or 0) > 0:
            findings.append({"code": "CLOUD_INV_RUN_CRITICAL_FAILURES", "severity": "high", "resource": res, "detail": f"Cloud inventory posture run {r['id']} recorded {r['critical_failed']} critical failures."})
        if int(r["high_failed"] or 0) >= 5:
            findings.append({"code": "CLOUD_INV_RUN_HIGH_FAILURES", "severity": "medium", "resource": res, "detail": f"Cloud inventory posture run {r['id']} recorded {r['high_failed']} high failures."})
        if not (r["evidence_sha256"] or "").strip():
            findings.append({"code": "CLOUD_INV_RUN_MISSING_EVIDENCE_SHA", "severity": "low", "resource": res, "detail": f"Cloud inventory posture run {r['id']} lacks evidence_sha256 integrity hash."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_cloud_inv_posture_run_critical_and_evidence_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"runs_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CA-7", "CIS Cloud Benchmarks", "SOC 2 CC7.1"],
    }


@router.get("/api/v1/compliance/server-cloud-inv-posture-run-critical-and-evidence-audit")
async def api_server_cloud_inv_posture_run_critical_and_evidence_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cloud_inv_posture_run_critical_and_evidence_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Cloud Inventory Posture Run Critical & Evidence Audit", data), media_type="text/markdown")
    return data


def audit_server_cloud_posture_finding_critical_and_mapping_audit() -> dict:
    """Pillar 363: Cloud Posture Finding Critical Failures & Control-Mapping Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, provider, service, check_id, resource_id, status, severity, nist_controls, remediation FROM cloud_posture_findings ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        st = (r["status"] or "").lower()
        sev = (r["severity"] or "").lower()
        res = f"cloud_finding:{r['id']}:{r['provider']}:{r['check_id']}"
        if st in ("fail", "failed", "open") and sev in ("critical", "high"):
            findings.append({"code": "CLOUD_POSTURE_CRITICAL_OPEN", "severity": "high", "resource": res, "detail": f"Open {sev} cloud posture finding {r['check_id']} on {r['resource_id']}."})
        if st in ("fail", "failed", "open") and not (r["remediation"] or "").strip():
            findings.append({"code": "CLOUD_POSTURE_MISSING_REMEDIATION", "severity": "low", "resource": res, "detail": f"Cloud posture finding {r['check_id']} lacks remediation guidance."})
        if not (r["nist_controls"] or "").strip():
            findings.append({"code": "CLOUD_POSTURE_UNMAPPED_NIST", "severity": "low", "resource": res, "detail": f"Cloud posture finding {r['check_id']} has no NIST control mapping."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cloud_posture_finding_critical_and_mapping_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"findings_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-6", "CIS Cloud Benchmarks", "CSA CCM"],
    }


@router.get("/api/v1/compliance/server-cloud-posture-finding-critical-and-mapping-audit")
async def api_server_cloud_posture_finding_critical_and_mapping_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cloud_posture_finding_critical_and_mapping_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Cloud Posture Finding Critical & Control-Mapping Audit", data), media_type="text/markdown")
    return data


def audit_server_cloud_posture_run_failure_and_error_audit() -> dict:
    """Pillar 364: Cloud Posture Scan Run Failures & Critical-Count Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, target_id, provider, status, critical_failed, error, finished_at FROM cloud_posture_runs ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cloud_posture_run:{r['id']}:{r['provider']}"
        st = (r["status"] or "").lower()
        if st in ("failed", "error", "aborted") or (r["error"] or "").strip():
            findings.append({"code": "CLOUD_POSTURE_RUN_ERROR", "severity": "high", "resource": res, "detail": f"Cloud posture run {r['id']} ({r['provider']}) ended in status={st}."})
        if int(r["critical_failed"] or 0) > 0:
            findings.append({"code": "CLOUD_POSTURE_RUN_CRITICAL_FAILED", "severity": "high", "resource": res, "detail": f"Cloud posture run {r['id']} reported {r['critical_failed']} critical check failures."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_cloud_posture_run_failure_and_error_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"runs_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CA-7", "NIST SP 800-53 SI-4", "CIS v8 13.1"],
    }


@router.get("/api/v1/compliance/server-cloud-posture-run-failure-and-error-audit")
async def api_server_cloud_posture_run_failure_and_error_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cloud_posture_run_failure_and_error_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Cloud Posture Scan Run Failure & Error Audit", data), media_type="text/markdown")
    return data


def audit_server_cloud_posture_target_cred_and_scope_audit() -> dict:
    """Pillar 365: Cloud Posture Target Credential Binding & Scope Governance Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, provider, label, scope_id, auth_mode, vault_cred_id, cloud_account_id, enabled FROM cloud_posture_targets ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        if not r["enabled"]:
            continue
        res = f"cloud_target:{r['id']}:{r['provider']}:{r['label']}"
        if not r["vault_cred_id"] and not r["cloud_account_id"]:
            findings.append({"code": "CLOUD_TARGET_MISSING_CRED_OR_ACCOUNT", "severity": "high", "resource": res, "detail": f"Enabled cloud posture target {r['label']} has neither vault_cred_id nor cloud_account_id."})
        if not (r["scope_id"] or "").strip():
            findings.append({"code": "CLOUD_TARGET_MISSING_SCOPE", "severity": "medium", "resource": res, "detail": f"Enabled cloud posture target {r['label']} lacks an explicit scope_id."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_cloud_posture_target_cred_and_scope_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"targets_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 IA-5", "NIST SP 800-53 CM-8", "CIS v8 1.1"],
    }


@router.get("/api/v1/compliance/server-cloud-posture-target-cred-and-scope-audit")
async def api_server_cloud_posture_target_cred_and_scope_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cloud_posture_target_cred_and_scope_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Cloud Posture Target Credential & Scope Audit", data), media_type="text/markdown")
    return data


def audit_server_cmdb_sync_result_failure_and_latency_audit() -> dict:
    """Pillar 366: CMDB Sync Result Failures & Slow-Sync Latency Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, asset_id, asset_name, source, status, duration_ms, message FROM cmdb_sync_results ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cmdb_sync:{r['id']}:{r['source'] or 'src'}:{r['asset_name'] or r['asset_id']}"
        st = (r["status"] or "").lower()
        if st in ("failed", "error", "timeout"):
            findings.append({"code": "CMDB_SYNC_RESULT_FAILED", "severity": "high", "resource": res, "detail": f"CMDB sync {r['id']} from {r['source']} failed: {(r['message'] or '')[:100]}."})
        if int(r["duration_ms"] or 0) > 60000:
            findings.append({"code": "CMDB_SYNC_SLOW_DURATION", "severity": "low", "resource": res, "detail": f"CMDB sync {r['id']} took {r['duration_ms']}ms (>60s threshold)."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cmdb_sync_result_failure_and_latency_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"sync_results_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-8", "ITIL 4 Service Config Mgmt", "CIS v8 1.1"],
    }


@router.get("/api/v1/compliance/server-cmdb-sync-result-failure-and-latency-audit")
async def api_server_cmdb_sync_result_failure_and_latency_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmdb_sync_result_failure_and_latency_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CMDB Sync Result Failure & Latency Audit", data), media_type="text/markdown")
    return data


def audit_server_cmmc_affirmation_expiry_and_esign_audit() -> dict:
    """Pillar 367: CMMC Annual Affirmation Expiry, SPRS Ref & E-Sign Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, assessment_id, affirming_official, next_due, sprs_entry_ref, esign_id FROM cmmc_affirmations ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"cmmc_affirmation:{r['id']}:assessment:{r['assessment_id']}"
        due = (r["next_due"] or "").strip()
        if due and due[:10] < now_iso:
            findings.append({"code": "CMMC_AFFIRMATION_OVERDUE", "severity": "high", "resource": res, "detail": f"CMMC annual affirmation {r['id']} is past next_due ({due})."})
        if not r["esign_id"]:
            findings.append({"code": "CMMC_AFFIRMATION_MISSING_ESIGN", "severity": "medium", "resource": res, "detail": f"CMMC affirmation {r['id']} lacks senior-official esign_id."})
        if not (r["sprs_entry_ref"] or "").strip():
            findings.append({"code": "CMMC_AFFIRMATION_MISSING_SPRS_REF", "severity": "medium", "resource": res, "detail": f"CMMC affirmation {r['id']} lacks an SPRS entry reference."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_cmmc_affirmation_expiry_and_esign_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"affirmations_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["32 CFR Part 170 CMMC", "DFARS 252.204-7021", "NIST SP 800-171"],
    }


@router.get("/api/v1/compliance/server-cmmc-affirmation-expiry-and-esign-audit")
async def api_server_cmmc_affirmation_expiry_and_esign_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmmc_affirmation_expiry_and_esign_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CMMC Annual Affirmation Expiry & E-Sign Audit", data), media_type="text/markdown")
    return data


def audit_server_cmmc_assessment_ssp_and_closeout_audit() -> dict:
    """Pillar 368: CMMC Assessment SSP Presence & 180-Day POA&M Closeout Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, system_id, name, level, has_ssp, status, closeout_due FROM cmmc_assessments ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"cmmc_assessment:{r['id']}:{r['name'] or r['system_id']}"
        if not r["has_ssp"]:
            findings.append({"code": "CMMC_ASSESSMENT_MISSING_SSP", "severity": "high", "resource": res, "detail": f"CMMC assessment {r['id']} ({r['level']}) has has_ssp=0."})
        due = (r["closeout_due"] or "").strip()
        st = (r["status"] or "").lower()
        if st not in ("final", "closed", "certified", "completed") and due and due[:10] < now_iso:
            findings.append({"code": "CMMC_ASSESSMENT_CLOSEOUT_OVERDUE", "severity": "high", "resource": res, "detail": f"CMMC conditional assessment {r['id']} missed 180-day closeout_due ({due})."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_cmmc_assessment_ssp_and_closeout_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"assessments_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["32 CFR Part 170.21", "NIST SP 800-171 3.12.4", "DFARS 252.204-7019"],
    }


@router.get("/api/v1/compliance/server-cmmc-assessment-ssp-and-closeout-audit")
async def api_server_cmmc_assessment_ssp_and_closeout_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmmc_assessment_ssp_and_closeout_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CMMC Assessment SSP & 180-Day Closeout Audit", data), media_type="text/markdown")
    return data


def audit_server_cmp_capa_overdue_and_verification_audit() -> dict:
    """Pillar 369: Compliance CAPA Overdue & Effectiveness Verification Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, capa_key, title, root_cause, owner, due_date, status, verifier, verified_ts FROM cmp_capa ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"cmp_capa:{r['id']}:{r['capa_key'] or r['title']}"
        st = (r["status"] or "").lower()
        due = (r["due_date"] or "").strip()
        if st not in ("closed", "verified", "done") and due and due[:10] < now_iso:
            findings.append({"code": "CMP_CAPA_OVERDUE", "severity": "high", "resource": res, "detail": f"CAPA {r['capa_key'] or r['id']} is past due ({due}) in status {st}."})
        if st in ("closed", "done") and not (r["verified_ts"] or "").strip():
            findings.append({"code": "CMP_CAPA_UNVERIFIED_CLOSURE", "severity": "medium", "resource": res, "detail": f"Closed CAPA {r['capa_key'] or r['id']} lacks effectiveness verification timestamp."})
        if not (r["root_cause"] or "").strip():
            findings.append({"code": "CMP_CAPA_MISSING_ROOT_CAUSE", "severity": "low", "resource": res, "detail": f"CAPA {r['capa_key'] or r['id']} lacks documented root_cause."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cmp_capa_overdue_and_verification_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"capas_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["ISO 27001 Clause 10.2", "NIST SP 800-53 CA-5", "SOC 2 CC4.2"],
    }


@router.get("/api/v1/compliance/server-cmp-capa-overdue-and-verification-audit")
async def api_server_cmp_capa_overdue_and_verification_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmp_capa_overdue_and_verification_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Compliance CAPA Overdue & Effectiveness Verification Audit", data), media_type="text/markdown")
    return data


def audit_server_cmp_dr_test_failure_and_witness_audit() -> dict:
    """Pillar 370: Disaster Recovery Test Failures, Witness & CAPA Linkage Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, plan_id, test_date, test_type, result, capa_id, poam_id, witness FROM cmp_dr_tests ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cmp_dr_test:{r['id']}:plan:{r['plan_id']}"
        res_v = (r["result"] or "").lower()
        if res_v in ("fail", "failed", "partial"):
            findings.append({"code": "CMP_DR_TEST_FAILED", "severity": "high", "resource": res, "detail": f"DR test {r['id']} for plan {r['plan_id']} ended with result={res_v}."})
            if not r["capa_id"] and not r["poam_id"]:
                findings.append({"code": "CMP_DR_TEST_FAIL_NO_REMEDIATION", "severity": "medium", "resource": res, "detail": f"Failed DR test {r['id']} has neither capa_id nor poam_id linked."})
        if not (r["witness"] or "").strip():
            findings.append({"code": "CMP_DR_TEST_NO_WITNESS", "severity": "low", "resource": res, "detail": f"DR test {r['id']} lacks an independent witness attribution."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cmp_dr_test_failure_and_witness_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"dr_tests_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CP-4", "ISO 22301 Clause 8.5", "SOC 2 A1.3"],
    }


@router.get("/api/v1/compliance/server-cmp-dr-test-failure-and-witness-audit")
async def api_server_cmp_dr_test_failure_and_witness_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmp_dr_test_failure_and_witness_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DR Test Failures, Witness & CAPA Linkage Audit", data), media_type="text/markdown")
    return data

def audit_server_cmp_ar_campaign_overdue_and_esign_audit() -> dict:
    """Pillar 371: Access Review Campaign Overdue & E-Sign Closure Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, name, period, due_date, status, completed_ts, esign_id FROM cmp_ar_campaigns ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"cmp_ar_campaign:{r['id']}:{r['name']}"
        st = (r["status"] or "").lower()
        due = (r["due_date"] or "").strip()
        if st not in ("completed", "closed", "done") and due and due[:10] < now_iso:
            findings.append({"code": "CMP_AR_CAMPAIGN_OVERDUE", "severity": "high", "resource": res, "detail": f"Access review campaign {r['name']} is past due ({due})."})
        if st in ("completed", "closed") and not r["esign_id"]:
            findings.append({"code": "CMP_AR_CAMPAIGN_MISSING_ESIGN", "severity": "medium", "resource": res, "detail": f"Completed access review campaign {r['name']} lacks esign_id attestation."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_cmp_ar_campaign_overdue_and_esign_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"campaigns_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 AC-2", "SOC 2 CC6.2", "ISO 27001 A.5.18"],
    }


@router.get("/api/v1/compliance/server-cmp-ar-campaign-overdue-and-esign-audit")
async def api_server_cmp_ar_campaign_overdue_and_esign_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmp_ar_campaign_overdue_and_esign_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Access Review Campaign Overdue & E-Sign Audit", data), media_type="text/markdown")
    return data


def audit_server_cmp_ar_item_undecided_and_terminated_audit() -> dict:
    """Pillar 372: Access Review Item Terminated-User Retention & Undecided Review Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, campaign_id, username, person_status, decision, decided_by FROM cmp_ar_items ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cmp_ar_item:{r['id']}:{r['username'] or 'user'}"
        pstat = (r["person_status"] or "").lower()
        dec = (r["decision"] or "").lower()
        if pstat in ("terminated", "separated", "inactive", "offboarded") and dec in ("", "approve", "approved", "keep"):
            findings.append({"code": "CMP_AR_TERMINATED_USER_NOT_REVOKED", "severity": "high", "resource": res, "detail": f"Access review item {r['id']} for {pstat} user {r['username']} has decision={dec or 'pending'}."})
        if not dec:
            findings.append({"code": "CMP_AR_ITEM_UNDECIDED", "severity": "medium", "resource": res, "detail": f"Access review item {r['id']} for {r['username']} has no reviewer decision."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cmp_ar_item_undecided_and_terminated_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"items_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 AC-2(3)", "SOC 2 CC6.2", "CIS v8 5.3"],
    }


@router.get("/api/v1/compliance/server-cmp-ar-item-undecided-and-terminated-audit")
async def api_server_cmp_ar_item_undecided_and_terminated_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmp_ar_item_undecided_and_terminated_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Access Review Item Terminated-User & Decision Audit", data), media_type="text/markdown")
    return data


def audit_server_cmp_cdrl_overdue_and_acceptance_audit() -> dict:
    """Pillar 373: GovCon CDRL Deliverable Overdue & Customer Acceptance E-Sign Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, cdrl_no, title, due_date, owner, status, accepted_ts, esign_id FROM cmp_cdrl ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"cmp_cdrl:{r['id']}:{r['cdrl_no']}"
        st = (r["status"] or "").lower()
        due = (r["due_date"] or "").strip()
        if st not in ("accepted", "submitted", "closed") and due and due[:10] < now_iso:
            findings.append({"code": "CMP_CDRL_OVERDUE", "severity": "high", "resource": res, "detail": f"CDRL {r['cdrl_no']} ({r['title']}) is past due ({due}) in status {st}."})
        if st == "accepted" and not r["esign_id"]:
            findings.append({"code": "CMP_CDRL_ACCEPTED_MISSING_ESIGN", "severity": "medium", "resource": res, "detail": f"Accepted CDRL {r['cdrl_no']} lacks customer/PM esign_id."})
        if not (r["owner"] or "").strip():
            findings.append({"code": "CMP_CDRL_MISSING_OWNER", "severity": "low", "resource": res, "detail": f"CDRL {r['cdrl_no']} has no assigned owner."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cmp_cdrl_overdue_and_acceptance_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"cdrls_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["DFARS CDRL DD-1423", "FAR 46.103", "ISO 9001 Clause 8.5"],
    }


@router.get("/api/v1/compliance/server-cmp-cdrl-overdue-and-acceptance-audit")
async def api_server_cmp_cdrl_overdue_and_acceptance_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmp_cdrl_overdue_and_acceptance_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("GovCon CDRL Overdue & Acceptance E-Sign Audit", data), media_type="text/markdown")
    return data


def audit_server_cmp_dr_plan_review_and_rto_rpo_audit() -> dict:
    """Pillar 374: DR Plan Annual Review, Failover Steps & RTO/RPO Definition Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, name, rto_min, rpo_min, failover_steps, owner, last_reviewed FROM cmp_dr_plans ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"cmp_dr_plan:{r['id']}:{r['name']}"
        if r["rto_min"] is None or r["rpo_min"] is None:
            findings.append({"code": "CMP_DR_PLAN_MISSING_RTO_RPO", "severity": "high", "resource": res, "detail": f"DR plan {r['name']} is missing RTO or RPO targets."})
        if not (r["failover_steps"] or "").strip():
            findings.append({"code": "CMP_DR_PLAN_MISSING_FAILOVER_STEPS", "severity": "medium", "resource": res, "detail": f"DR plan {r['name']} has no documented failover_steps."})
        if not (r["last_reviewed"] or "").strip():
            findings.append({"code": "CMP_DR_PLAN_NEVER_REVIEWED", "severity": "medium", "resource": res, "detail": f"DR plan {r['name']} has never been reviewed."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cmp_dr_plan_review_and_rto_rpo_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"dr_plans_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CP-2", "ISO 22301 Clause 8.4", "SOC 2 A1.2"],
    }


@router.get("/api/v1/compliance/server-cmp-dr-plan-review-and-rto-rpo-audit")
async def api_server_cmp_dr_plan_review_and_rto_rpo_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmp_dr_plan_review_and_rto_rpo_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DR Plan Review, Failover Steps & RTO/RPO Audit", data), media_type="text/markdown")
    return data


def audit_server_cmp_poam_overdue_and_high_severity_audit() -> dict:
    """Pillar 375: POA&M Overdue Milestones, High-Severity Risk & Owner Attribution Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, poam_key, title, severity, owner, scheduled_completion, status FROM cmp_poam ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"cmp_poam:{r['id']}:{r['poam_key'] or r['title']}"
        st = (r["status"] or "").lower()
        sched = (r["scheduled_completion"] or "").strip()
        sev = (r["severity"] or "").lower()
        if st not in ("closed", "completed", "done"):
            if sched and sched[:10] < now_iso:
                findings.append({"code": "CMP_POAM_OVERDUE", "severity": "high", "resource": res, "detail": f"Open POA&M {r['poam_key'] or r['id']} ({sev}) is past scheduled_completion ({sched})."})
            if not (r["owner"] or "").strip():
                findings.append({"code": "CMP_POAM_MISSING_OWNER", "severity": "medium", "resource": res, "detail": f"Open POA&M {r['poam_key'] or r['id']} has no assigned owner."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_cmp_poam_overdue_and_high_severity_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"poams_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CA-5", "FedRAMP POA&M", "32 CFR Part 170.21"],
    }


@router.get("/api/v1/compliance/server-cmp-poam-overdue-and-high-severity-audit")
async def api_server_cmp_poam_overdue_and_high_severity_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_cmp_poam_overdue_and_high_severity_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("POA&M Overdue Milestones & Owner Attribution Audit", data), media_type="text/markdown")
    return data


def audit_server_conmon_dr_pending_and_justification_audit() -> dict:
    """Pillar 376: ConMon Deviation Request Pending Approval & Justification Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, system_id, dr_type, justification, status, decided_by FROM conmon_dr ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"conmon_dr:{r['id']}:sys:{r['system_id']}"
        st = (r["status"] or "").lower()
        if st == "pending":
            findings.append({"code": "CONMON_DR_PENDING_DECISION", "severity": "medium", "resource": res, "detail": f"ConMon deviation request {r['id']} ({r['dr_type']}) is still pending approval."})
        if not (r["justification"] or "").strip():
            findings.append({"code": "CONMON_DR_MISSING_JUSTIFICATION", "severity": "high", "resource": res, "detail": f"ConMon deviation request {r['id']} lacks written risk justification."})
        if st == "approved" and not (r["decided_by"] or "").strip():
            findings.append({"code": "CONMON_DR_APPROVED_WITHOUT_DECIDER", "severity": "high", "resource": res, "detail": f"Approved ConMon deviation request {r['id']} has no decided_by attribution."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_conmon_dr_pending_and_justification_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"deviation_requests_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["FedRAMP ConMon DR", "NIST SP 800-53 CA-7", "NIST SP 800-53 RA-5"],
    }


@router.get("/api/v1/compliance/server-conmon-dr-pending-and-justification-audit")
async def api_server_conmon_dr_pending_and_justification_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_conmon_dr_pending_and_justification_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("ConMon Deviation Request & Justification Audit", data), media_type="text/markdown")
    return data


def audit_server_conmon_sla_policy_threshold_and_autopromote_audit() -> dict:
    """Pillar 377: ConMon Vulnerability SLA Thresholds & Auto-Promote Governance Audit."""
    from ..db import q as _q
    rows = _q("SELECT org_id, critical_days, high_days, medium_days, auto_promote_enabled FROM conmon_sla_policies ORDER BY org_id ASC LIMIT 500")
    findings = []
    for r in rows:
        res = f"conmon_sla_policy:org:{r['org_id']}"
        if int(r["critical_days"] or 0) > 15:
            findings.append({"code": "CONMON_SLA_CRITICAL_EXCEEDS_15D", "severity": "high", "resource": res, "detail": f"Org {r['org_id']} critical_days={r['critical_days']} exceeds 15-day CISA BOD 22-01/FedRAMP ceiling."})
        if int(r["high_days"] or 0) > 30:
            findings.append({"code": "CONMON_SLA_HIGH_EXCEEDS_30D", "severity": "high", "resource": res, "detail": f"Org {r['org_id']} high_days={r['high_days']} exceeds 30-day FedRAMP High ceiling."})
        if not r["auto_promote_enabled"]:
            findings.append({"code": "CONMON_SLA_AUTOPROMOTE_DISABLED", "severity": "low", "resource": res, "detail": f"Org {r['org_id']} disables auto_promote_enabled for overdue ConMon findings."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_conmon_sla_policy_threshold_and_autopromote_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"policies_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["CISA BOD 22-01", "FedRAMP ConMon", "NIST SP 800-53 RA-5"],
    }


@router.get("/api/v1/compliance/server-conmon-sla-policy-threshold-and-autopromote-audit")
async def api_server_conmon_sla_policy_threshold_and_autopromote_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_conmon_sla_policy_threshold_and_autopromote_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("ConMon SLA Threshold & Auto-Promote Audit", data), media_type="text/markdown")
    return data


def audit_server_control_eval_failed_and_expired_audit() -> dict:
    """Pillar 378: Control Evaluation Failures, Needs-Evidence & Expired Attestations Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, framework_key, ctrl_id, method, result, state, expires FROM control_eval ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        if (r["state"] or "").lower() in ("rejected", "superseded"):
            continue
        res = f"control_eval:{r['id']}:{r['framework_key']}:{r['ctrl_id']}"
        rv = (r["result"] or "").lower()
        if rv == "fail":
            findings.append({"code": "CONTROL_EVAL_FAILED", "severity": "high", "resource": res, "detail": f"Control evaluation {r['framework_key']} {r['ctrl_id']} evaluated to fail."})
        elif rv in ("insufficient", "needs_evidence"):
            findings.append({"code": "CONTROL_EVAL_NEEDS_EVIDENCE", "severity": "medium", "resource": res, "detail": f"Control evaluation {r['framework_key']} {r['ctrl_id']} has result={rv}."})
        exp = (r["expires"] or "").strip()
        if exp and exp[:10] < now_iso:
            findings.append({"code": "CONTROL_EVAL_EXPIRED", "severity": "medium", "resource": res, "detail": f"Control evaluation {r['framework_key']} {r['ctrl_id']} expired on {exp}."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_control_eval_failed_and_expired_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"evals_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CA-2", "NIST SP 800-53 CA-7", "ISO 27001 Clause 9.1"],
    }


@router.get("/api/v1/compliance/server-control-eval-failed-and-expired-audit")
async def api_server_control_eval_failed_and_expired_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_control_eval_failed_and_expired_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Control Evaluation Failures & Expiry Audit", data), media_type="text/markdown")
    return data


def audit_server_crosswalk_attestation_expiry_and_sha_audit() -> dict:
    """Pillar 379: Crosswalk Attestation Expiry & Evidence SHA-256 Integrity Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, org_id, pack_key, req_id, status, evidence_sha256, expires FROM crosswalk_attestations ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"crosswalk_attest:{r['id']}:{r['pack_key']}:{r['req_id']}"
        exp = (r["expires"] or "").strip()
        if exp and exp[:10] < now_iso:
            findings.append({"code": "CROSSWALK_ATTESTATION_EXPIRED", "severity": "high", "resource": res, "detail": f"Crosswalk attestation {r['pack_key']} {r['req_id']} expired on {exp}."})
        if (r["status"] or "").lower() in ("pass", "attested", "compliant") and not (r["evidence_sha256"] or "").strip():
            findings.append({"code": "CROSSWALK_ATTESTATION_MISSING_SHA", "severity": "medium", "resource": res, "detail": f"Crosswalk attestation {r['pack_key']} {r['req_id']} lacks evidence_sha256 hash."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_crosswalk_attestation_expiry_and_sha_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"attestations_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CA-2", "SOC 2 CC2.1", "ISO 27001 Clause 7.5"],
    }


@router.get("/api/v1/compliance/server-crosswalk-attestation-expiry-and-sha-audit")
async def api_server_crosswalk_attestation_expiry_and_sha_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_crosswalk_attestation_expiry_and_sha_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Crosswalk Attestation Expiry & Evidence SHA Audit", data), media_type="text/markdown")
    return data


def audit_server_crypto_rotation_failure_and_incomplete_audit() -> dict:
    """Pillar 380: Cryptographic Key Rotation Failures & Incomplete Re-Encryption Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, kind, status, scanned, reencrypted, failed, finished FROM crypto_rotations ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"crypto_rotation:{r['id']}:{r['kind'] or 'key'}"
        st = (r["status"] or "").lower()
        if st in ("failed", "error", "aborted"):
            findings.append({"code": "CRYPTO_ROTATION_FAILED", "severity": "high", "resource": res, "detail": f"Crypto rotation {r['id']} ({r['kind']}) ended with status={st}."})
        if int(r["failed"] or 0) > 0:
            findings.append({"code": "CRYPTO_ROTATION_PARTIAL_FAILURES", "severity": "high", "resource": res, "detail": f"Crypto rotation {r['id']} failed to re-encrypt {r['failed']} records."})
        if not (r["finished"] or "").strip():
            findings.append({"code": "CRYPTO_ROTATION_UNFINISHED", "severity": "medium", "resource": res, "detail": f"Crypto rotation {r['id']} has no finished timestamp."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_crypto_rotation_failure_and_incomplete_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"rotations_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SC-12", "NIST SP 800-57", "PCI DSS 3.6"],
    }


@router.get("/api/v1/compliance/server-crypto-rotation-failure-and-incomplete-audit")
async def api_server_crypto_rotation_failure_and_incomplete_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_crypto_rotation_failure_and_incomplete_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Cryptographic Key Rotation Failures & Re-Encryption Audit", data), media_type="text/markdown")
    return data

def audit_server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit() -> dict:
    """Pillar 381: DCIM PDU Polling SNMPv3, TLS Verification & Thermal Alert Audit."""
    from ..db import q as _q
    rows = _q("SELECT pdu_id, ip, vendor, enabled, error, protocol, tls_verify, alert_level, thermal_alert_level, snmp_needs_v3, snmp_had_v2c FROM dcim_pdu_poll ORDER BY pdu_id ASC LIMIT 500")
    findings = []
    for r in rows:
        if not r["enabled"]:
            continue
        res = f"dcim_pdu_poll:{r['pdu_id']}:{r['ip'] or 'pdu'}"
        proto = (r["protocol"] or "").lower()
        if proto in ("snmpv1", "snmpv2", "snmpv2c") or r["snmp_needs_v3"] or r["snmp_had_v2c"]:
            findings.append({"code": "DCIM_PDU_LEGACY_SNMP", "severity": "high", "resource": res, "detail": f"Enabled PDU {res} uses or requires migration from legacy SNMP ({proto})."})
        if not r["tls_verify"]:
            findings.append({"code": "DCIM_PDU_TLS_VERIFY_DISABLED", "severity": "high", "resource": res, "detail": f"Enabled PDU {res} disables tls_verify."})
        if (r["error"] or "").strip():
            findings.append({"code": "DCIM_PDU_POLL_ERROR", "severity": "medium", "resource": res, "detail": f"PDU {res} reported poll error: {(r['error'] or '')[:100]}."})
        if int(r["thermal_alert_level"] or 0) > 0 or int(r["alert_level"] or 0) > 0:
            findings.append({"code": "DCIM_PDU_ACTIVE_ALERT", "severity": "medium", "resource": res, "detail": f"PDU {res} has active power/thermal alert (power={r['alert_level']}, thermal={r['thermal_alert_level']})."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"pdus_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 PE-11", "NIST SP 800-53 SC-8", "CIS v8 12.6"],
    }


@router.get("/api/v1/compliance/server-dcim-pdu-poll-snmpv3-tls-and-thermal-audit")
async def api_server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_dcim_pdu_poll_snmpv3_tls_and_thermal_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DCIM PDU SNMPv3, TLS & Thermal Alert Audit", data), media_type="text/markdown")
    return data


def audit_server_dcim_pdu_feed_and_circuit_binding_audit() -> dict:
    """Pillar 382: DCIM PDU Power-Feed Redundancy & Circuit Binding Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, rack_id, circuit_id, name, feed, asset_id FROM dcim_pdus ORDER BY id ASC LIMIT 500")
    findings = []
    for r in rows:
        res = f"dcim_pdu:{r['id']}:{r['name'] or 'pdu'}"
        if not r["circuit_id"]:
            findings.append({"code": "DCIM_PDU_UNBOUND_CIRCUIT", "severity": "medium", "resource": res, "detail": f"PDU {res} is not bound to an upstream electrical circuit_id."})
        if (r["feed"] or "").upper() not in ("A", "B"):
            findings.append({"code": "DCIM_PDU_INVALID_FEED", "severity": "low", "resource": res, "detail": f"PDU {res} has non-standard feed={r['feed']!r} (expected A or B)."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_dcim_pdu_feed_and_circuit_binding_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"pdus_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 PE-11", "Uptime Tier III", "ISO 27001 A.7.11"],
    }


@router.get("/api/v1/compliance/server-dcim-pdu-feed-and-circuit-binding-audit")
async def api_server_dcim_pdu_feed_and_circuit_binding_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_dcim_pdu_feed_and_circuit_binding_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DCIM PDU Feed & Circuit Binding Audit", data), media_type="text/markdown")
    return data


def audit_server_dcim_rack_power_budget_and_height_audit() -> dict:
    """Pillar 383: DCIM Rack Power Budget & U-Height Governance Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, row_id, name, u_height, power_kw FROM dcim_racks ORDER BY id ASC LIMIT 500")
    findings = []
    for r in rows:
        res = f"dcim_rack:{r['id']}:{r['name'] or 'rack'}"
        if float(r["power_kw"] or 0) <= 0:
            findings.append({"code": "DCIM_RACK_MISSING_POWER_BUDGET", "severity": "medium", "resource": res, "detail": f"Rack {res} has power_kw={r['power_kw']} (no power budget set)."})
        if int(r["u_height"] or 0) <= 0 or int(r["u_height"] or 0) > 60:
            findings.append({"code": "DCIM_RACK_INVALID_U_HEIGHT", "severity": "low", "resource": res, "detail": f"Rack {res} has out-of-range u_height={r['u_height']}."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_dcim_rack_power_budget_and_height_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"racks_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 PE-11", "NIST SP 800-53 PE-14", "TIA-942"],
    }


@router.get("/api/v1/compliance/server-dcim-rack-power-budget-and-height-audit")
async def api_server_dcim_rack_power_budget_and_height_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_dcim_rack_power_budget_and_height_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DCIM Rack Power Budget & U-Height Audit", data), media_type="text/markdown")
    return data


def audit_server_dfars_incident_72h_dibnet_and_image_audit() -> dict:
    """Pillar 384: DFARS 252.204-7012 72-Hour DIBNet Reporting & 90-Day Image Preservation Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, title, report_due_ts, dibnet_report_no, reported_ts, image_preserved_until, cui_involved, status FROM dfars_incidents ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"dfars_incident:{r['id']}:{r['title'] or 'inc'}"
        due = (r["report_due_ts"] or "").strip()
        rep = (r["reported_ts"] or "").strip()
        if not rep and due and due[:10] < now_iso:
            findings.append({"code": "DFARS_72H_REPORT_OVERDUE", "severity": "high", "resource": res, "detail": f"DFARS incident {r['id']} missed 72-hour DIBNet report_due_ts ({due})."})
        if r["cui_involved"] and not (r["dibnet_report_no"] or "").strip():
            findings.append({"code": "DFARS_MISSING_DIBNET_REPORT_NO", "severity": "high", "resource": res, "detail": f"CUI DFARS incident {r['id']} has no DIBNet report number."})
        if not (r["image_preserved_until"] or "").strip():
            findings.append({"code": "DFARS_MISSING_90D_IMAGE_PRESERVATION", "severity": "medium", "resource": res, "detail": f"DFARS incident {r['id']} lacks 90-day forensic image_preserved_until date."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_dfars_incident_72h_dibnet_and_image_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"incidents_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["DFARS 252.204-7012", "NIST SP 800-171 3.6.1", "32 CFR Part 170"],
    }


@router.get("/api/v1/compliance/server-dfars-incident-72h-dibnet-and-image-audit")
async def api_server_dfars_incident_72h_dibnet_and_image_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_dfars_incident_72h_dibnet_and_image_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DFARS 72-Hour DIBNet & Image Preservation Audit", data), media_type="text/markdown")
    return data


def audit_server_dr_service_target_site_owner_and_cadence_audit() -> dict:
    """Pillar 385: DR Service Target Recovery-Site, Owner & Test-Cadence Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, service_name, tier, target_rto_minutes, target_rpo_minutes, test_cadence_days, recovery_site, owner_name, status FROM dr_service_targets ORDER BY id ASC LIMIT 500")
    findings = []
    for r in rows:
        if (r["status"] or "").lower() != "active":
            continue
        res = f"dr_service_target:{r['id']}:{r['service_name']}"
        if not (r["recovery_site"] or "").strip():
            findings.append({"code": "DR_TARGET_MISSING_RECOVERY_SITE", "severity": "high", "resource": res, "detail": f"Active DR service target {r['service_name']} has no recovery_site defined."})
        if not (r["owner_name"] or "").strip():
            findings.append({"code": "DR_TARGET_MISSING_OWNER", "severity": "medium", "resource": res, "detail": f"Active DR service target {r['service_name']} has no owner_name."})
        if int(r["test_cadence_days"] or 0) > 365:
            findings.append({"code": "DR_TARGET_CADENCE_EXCEEDS_ANNUAL", "severity": "medium", "resource": res, "detail": f"DR service target {r['service_name']} test_cadence_days={r['test_cadence_days']} exceeds 365 days."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_dr_service_target_site_owner_and_cadence_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"targets_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CP-4", "ISO 22301 Clause 8.5", "FFIEC BCP"],
    }


@router.get("/api/v1/compliance/server-dr-service-target-site-owner-and-cadence-audit")
async def api_server_dr_service_target_site_owner_and_cadence_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_dr_service_target_site_owner_and_cadence_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("DR Service Target Recovery-Site & Cadence Audit", data), media_type="text/markdown")
    return data


def audit_server_export_control_item_regime_and_review_audit() -> dict:
    """Pillar 386: Export Control (ITAR/EAR) Item Classification & TCP/Review Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, ref_label, regime, license_ref, tcp_ref, reviewed_ts FROM ec_items ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"ec_item:{r['id']}:{r['ref_label'] or 'item'}"
        reg = (r["regime"] or "").lower()
        if reg in ("", "unknown", "unclassified"):
            findings.append({"code": "EC_ITEM_UNKNOWN_REGIME", "severity": "high", "resource": res, "detail": f"Export-control item {res} has unclassified regime={r['regime']!r}."})
        if reg in ("itar", "ear") and not (r["tcp_ref"] or "").strip():
            findings.append({"code": "EC_ITEM_MISSING_TCP_REF", "severity": "medium", "resource": res, "detail": f"{reg.upper()} item {res} lacks a Technology Control Plan (tcp_ref)."})
        if not (r["reviewed_ts"] or "").strip():
            findings.append({"code": "EC_ITEM_UNREVIEWED", "severity": "low", "resource": res, "detail": f"Export-control item {res} has never been reviewed."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_export_control_item_regime_and_review_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"items_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["ITAR 22 CFR 120-130", "EAR 15 CFR 730-774", "NIST SP 800-171"],
    }


@router.get("/api/v1/compliance/server-export-control-item-regime-and-review-audit")
async def api_server_export_control_item_regime_and_review_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_export_control_item_regime_and_review_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Export Control (ITAR/EAR) Item Classification Audit", data), media_type="text/markdown")
    return data


def audit_server_export_control_review_open_and_resolution_audit() -> dict:
    """Pillar 387: Export Control Access Review Open Queue & Resolution Attribution Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, item_id, username, status, resolved_by, resolution FROM ec_reviews ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"ec_review:{r['id']}:{r['username'] or 'user'}"
        st = (r["status"] or "").lower()
        if st == "open":
            findings.append({"code": "EC_REVIEW_STILL_OPEN", "severity": "high", "resource": res, "detail": f"Export-control review {r['id']} for {r['username']} remains open."})
        if st in ("closed", "resolved", "approved") and not (r["resolved_by"] or "").strip():
            findings.append({"code": "EC_REVIEW_MISSING_RESOLVER", "severity": "medium", "resource": res, "detail": f"Resolved export-control review {r['id']} lacks resolved_by attribution."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_export_control_review_open_and_resolution_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"reviews_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["ITAR 22 CFR 120.50", "EAR 15 CFR 734.13", "NIST SP 800-53 AC-2"],
    }


@router.get("/api/v1/compliance/server-export-control-review-open-and-resolution-audit")
async def api_server_export_control_review_open_and_resolution_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_export_control_review_open_and_resolution_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Export Control Review Open Queue & Resolution Audit", data), media_type="text/markdown")
    return data


def audit_server_eol_catalog_expired_cycle_coverage_audit() -> dict:
    """Pillar 388: EOL Software Catalog Expired-Cycle & Missing-Date Hygiene Audit."""
    from ..db import q as _q
    rows = _q("SELECT product, cycle, eol_date, support_date, latest_version FROM eol_catalog_entries ORDER BY product, cycle LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"eol_catalog:{r['product']}:{r['cycle']}"
        eol = (r["eol_date"] or "").strip()
        if not eol:
            findings.append({"code": "EOL_CATALOG_MISSING_EOL_DATE", "severity": "low", "resource": res, "detail": f"EOL catalog entry {res} lacks an eol_date."})
        elif len(eol) >= 10 and eol[:10] < now_iso and not (r["latest_version"] or "").strip():
            findings.append({"code": "EOL_CATALOG_EXPIRED_NO_LATEST", "severity": "medium", "resource": res, "detail": f"Expired EOL cycle {res} (eol={eol}) lacks latest_version guidance."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_eol_catalog_expired_cycle_coverage_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"entries_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SA-22", "CIS v8 2.2", "PCI DSS 6.3.3"],
    }


@router.get("/api/v1/compliance/server-eol-catalog-expired-cycle-coverage-audit")
async def api_server_eol_catalog_expired_cycle_coverage_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_eol_catalog_expired_cycle_coverage_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("EOL Software Catalog Hygiene Audit", data), media_type="text/markdown")
    return data


def audit_server_eol_feed_config_https_and_products_audit() -> dict:
    """Pillar 389: EOL Feed Configuration HTTPS Transport & Product-List Audit."""
    from ..db import q as _q
    rows = _q("SELECT org_id, live_feed_enabled, products_csv, feed_base_url FROM eol_feed_config ORDER BY org_id ASC LIMIT 500")
    findings = []
    for r in rows:
        res = f"eol_feed_config:org:{r['org_id']}"
        url = (r["feed_base_url"] or "").strip().lower()
        if url and not url.startswith("https://"):
            findings.append({"code": "EOL_FEED_NON_HTTPS_URL", "severity": "high", "resource": res, "detail": f"Org {r['org_id']} EOL feed_base_url uses non-HTTPS transport ({url})."})
        if r["live_feed_enabled"] and not (r["products_csv"] or "").strip():
            findings.append({"code": "EOL_FEED_EMPTY_PRODUCTS", "severity": "medium", "resource": res, "detail": f"Org {r['org_id']} enabled live EOL feed with empty products_csv."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_eol_feed_config_https_and_products_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"configs_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SC-8", "NIST SP 800-53 SA-22", "CIS v8 2.2"],
    }


@router.get("/api/v1/compliance/server-eol-feed-config-https-and-products-audit")
async def api_server_eol_feed_config_https_and_products_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_eol_feed_config_https_and_products_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("EOL Feed HTTPS Transport & Product-List Audit", data), media_type="text/markdown")
    return data


def audit_server_escalation_policy_steps_and_group_audit() -> dict:
    """Pillar 390: Incident Escalation Policy Steps & On-Call Group Coverage Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, name, group_name, steps, repeat FROM esc_policies ORDER BY id ASC LIMIT 500")
    findings = []
    for r in rows:
        res = f"esc_policy:{r['id']}:{r['name'] or 'policy'}"
        steps = (r["steps"] or "").strip()
        if not steps or steps in ("[]", "{}"):
            findings.append({"code": "ESC_POLICY_EMPTY_STEPS", "severity": "high", "resource": res, "detail": f"Escalation policy {res} has no escalation steps configured."})
        if not (r["group_name"] or "").strip():
            findings.append({"code": "ESC_POLICY_MISSING_GROUP", "severity": "medium", "resource": res, "detail": f"Escalation policy {res} has no target on-call group_name."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_escalation_policy_steps_and_group_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"policies_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 IR-6", "ISO 27001 A.5.24", "SOC 2 CC7.4"],
    }


@router.get("/api/v1/compliance/server-escalation-policy-steps-and-group-audit")
async def api_server_escalation_policy_steps_and_group_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_escalation_policy_steps_and_group_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Incident Escalation Policy & On-Call Coverage Audit", data), media_type="text/markdown")
    return data

def audit_server_esign_chain_hash_and_signature_integrity_audit() -> dict:
    """Pillar 391: Electronic Signature Chain-Hash, Algorithm & Non-Repudiation Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, signer, kind, ref, obj_hash, hash, sig, alg FROM esign ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"esign:{r['id']}:{r['kind'] or 'sig'}:{r['ref'] or ''}"
        if not (r["hash"] or "").strip() or not (r["obj_hash"] or "").strip():
            findings.append({"code": "ESIGN_MISSING_HASH_CHAIN", "severity": "high", "resource": res, "detail": f"E-signature {r['id']} lacks obj_hash or chain hash."})
        if not (r["sig"] or "").strip():
            findings.append({"code": "ESIGN_MISSING_CRYPTO_SIG", "severity": "high", "resource": res, "detail": f"E-signature {r['id']} lacks cryptographic signature."})
        if (r["alg"] or "").lower() in ("md5", "sha1", "none", ""):
            findings.append({"code": "ESIGN_WEAK_OR_MISSING_ALG", "severity": "medium", "resource": res, "detail": f"E-signature {r['id']} uses weak or missing algorithm ({r['alg']!r})."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_esign_chain_hash_and_signature_integrity_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"esigns_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["21 CFR Part 11", "NIST SP 800-53 AU-10", "FIPS 186-5"],
    }


@router.get("/api/v1/compliance/server-esign-chain-hash-and-signature-integrity-audit")
async def api_server_esign_chain_hash_and_signature_integrity_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_esign_chain_hash_and_signature_integrity_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("E-Signature Chain-Hash & Non-Repudiation Audit", data), media_type="text/markdown")
    return data


def audit_server_evidence_package_sha256_and_manifest_audit() -> dict:
    """Pillar 392: Audit Evidence Package SHA-256 & Manifest Integrity Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, org_id, fname, sha256, manifest_sha256, files FROM evidence_packages ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"evidence_pkg:{r['id']}:{r['fname'] or 'pkg'}"
        if not (r["sha256"] or "").strip() or not (r["manifest_sha256"] or "").strip():
            findings.append({"code": "EVIDENCE_PKG_MISSING_HASH", "severity": "high", "resource": res, "detail": f"Evidence package {r['id']} lacks archive sha256 or manifest_sha256."})
        if int(r["files"] or 0) <= 0:
            findings.append({"code": "EVIDENCE_PKG_EMPTY", "severity": "medium", "resource": res, "detail": f"Evidence package {r['id']} contains 0 files."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_evidence_package_sha256_and_manifest_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"packages_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 AU-9", "SOC 2 CC2.1", "ISO 27001 Clause 7.5"],
    }


@router.get("/api/v1/compliance/server-evidence-package-sha256-and-manifest-audit")
async def api_server_evidence_package_sha256_and_manifest_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_evidence_package_sha256_and_manifest_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Audit Evidence Package SHA-256 & Manifest Audit", data), media_type="text/markdown")
    return data


def audit_server_exec_board_pack_sha256_and_payload_audit() -> dict:
    """Pillar 393: Executive Board Pack Integrity Hash & Payload Completeness Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, quarter, title, payload_json, sha256 FROM exec_board_packs ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"exec_board_pack:{r['id']}:{r['quarter']}"
        if not (r["sha256"] or "").strip():
            findings.append({"code": "EXEC_BOARD_PACK_MISSING_SHA", "severity": "high", "resource": res, "detail": f"Board pack {r['id']} ({r['quarter']}) lacks integrity sha256."})
        if not (r["payload_json"] or "").strip() or (r["payload_json"] or "").strip() in ("{}", "[]"):
            findings.append({"code": "EXEC_BOARD_PACK_EMPTY_PAYLOAD", "severity": "medium", "resource": res, "detail": f"Board pack {r['id']} ({r['quarter']}) has empty payload_json."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_exec_board_pack_sha256_and_payload_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"board_packs_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["SEC Cyber Rule S-K 106", "NIST CSF 2.0 GV.OV", "ISO 27001 Clause 9.3"],
    }


@router.get("/api/v1/compliance/server-exec-board-pack-sha256-and-payload-audit")
async def api_server_exec_board_pack_sha256_and_payload_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_exec_board_pack_sha256_and_payload_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Executive Board Pack Integrity & Payload Audit", data), media_type="text/markdown")
    return data


def audit_server_falcon_connector_https_secret_and_sync_audit() -> dict:
    """Pillar 394: CrowdStrike Falcon EDR Connector HTTPS, Secret & Sync Health Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, org_id, enabled, base_url, client_id, secret_enc, last_status FROM falcon_connectors ORDER BY id ASC LIMIT 500")
    findings = []
    for r in rows:
        if not r["enabled"]:
            continue
        res = f"falcon_connector:{r['id']}:org:{r['org_id']}"
        url = (r["base_url"] or "").strip().lower()
        if not url.startswith("https://"):
            findings.append({"code": "FALCON_CONN_NON_HTTPS", "severity": "high", "resource": res, "detail": f"Enabled Falcon connector {res} uses non-HTTPS base_url ({url})."})
        if not (r["client_id"] or "").strip() or not (r["secret_enc"] or "").strip():
            findings.append({"code": "FALCON_CONN_MISSING_CREDS", "severity": "high", "resource": res, "detail": f"Enabled Falcon connector {res} is missing client_id or secret_enc."})
        if (r["last_status"] or "").lower() in ("error", "failed", "unhealthy"):
            findings.append({"code": "FALCON_CONN_SYNC_ERROR", "severity": "medium", "resource": res, "detail": f"Enabled Falcon connector {res} last_status={r['last_status']}."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_falcon_connector_https_secret_and_sync_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"connectors_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SI-3", "NIST SP 800-53 SC-8", "CIS v8 10.1"],
    }


@router.get("/api/v1/compliance/server-falcon-connector-https-secret-and-sync-audit")
async def api_server_falcon_connector_https_secret_and_sync_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_falcon_connector_https_secret_and_sync_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("CrowdStrike Falcon Connector HTTPS & Sync Audit", data), media_type="text/markdown")
    return data


def audit_server_fim_baseline_sha256_and_ownership_audit() -> dict:
    """Pillar 395: File Integrity Monitoring (FIM) Baseline SHA-256 & World-Writable Mode Audit."""
    from ..db import q as _q
    rows = _q("SELECT host_id, path, sha256, mode, owner FROM fim_baseline ORDER BY host_id, path LIMIT 500")
    findings = []
    for r in rows:
        res = f"fim:{r['host_id']}:{r['path']}"
        if not (r["sha256"] or "").strip():
            findings.append({"code": "FIM_BASELINE_MISSING_SHA256", "severity": "high", "resource": res, "detail": f"FIM baseline entry {res} lacks sha256 digest."})
        mode = (r["mode"] or "").strip()
        if mode.endswith(("7", "6", "3", "2")) and len(mode) >= 3:
            findings.append({"code": "FIM_BASELINE_WORLD_WRITABLE", "severity": "high", "resource": res, "detail": f"FIM baseline entry {res} records world-writable mode {mode}."})
        if not (r["owner"] or "").strip():
            findings.append({"code": "FIM_BASELINE_MISSING_OWNER", "severity": "low", "resource": res, "detail": f"FIM baseline entry {res} lacks owner metadata."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fim_baseline_sha256_and_ownership_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"baselines_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["PCI DSS 11.5", "NIST SP 800-53 SI-7", "CIS v8 3.14"],
    }


@router.get("/api/v1/compliance/server-fim-baseline-sha256-and-ownership-audit")
async def api_server_fim_baseline_sha256_and_ownership_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fim_baseline_sha256_and_ownership_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("FIM Baseline SHA-256 & Mode Audit", data), media_type="text/markdown")
    return data


def audit_server_fin_approval_pending_and_esign_audit() -> dict:
    """Pillar 396: Procurement & Finance Approval E-Sign & Approver Attribution Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, subject_kind, subject_id, decision, approver, esign_id FROM fin_approvals ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"fin_approval:{r['id']}:{r['subject_kind']}:{r['subject_id']}"
        dec = (r["decision"] or "").lower()
        if dec == "approved" and not r["esign_id"]:
            findings.append({"code": "FIN_APPROVAL_MISSING_ESIGN", "severity": "high", "resource": res, "detail": f"Approved finance step {res} lacks esign_id."})
        if dec in ("approved", "rejected") and not (r["approver"] or "").strip():
            findings.append({"code": "FIN_APPROVAL_MISSING_APPROVER", "severity": "high", "resource": res, "detail": f"Decided finance step {res} lacks approver attribution."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fin_approval_pending_and_esign_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"approvals_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["SOX 404 ICFR", "COSO Control Activities", "ISO 9001"],
    }


@router.get("/api/v1/compliance/server-fin-approval-pending-and-esign-audit")
async def api_server_fin_approval_pending_and_esign_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fin_approval_pending_and_esign_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Finance Approval E-Sign & Attribution Audit", data), media_type="text/markdown")
    return data


def audit_server_fin_customer_contract_pop_and_cui_owner_audit() -> dict:
    """Pillar 397: Customer Contract Period-of-Performance Expiry & CUI/PM Ownership Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, name, contract_no, status, pop_end, cui_flag, pm_owner FROM fin_customer_contracts ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        if (r["status"] or "").lower() not in ("active", "open"):
            continue
        res = f"fin_contract:{r['id']}:{r['contract_no'] or r['name']}"
        pop = (r["pop_end"] or "").strip()
        if pop and pop[:10] < now_iso:
            findings.append({"code": "FIN_CONTRACT_POP_EXPIRED", "severity": "high", "resource": res, "detail": f"Active customer contract {res} is past pop_end ({pop})."})
        if r["cui_flag"] and not (r["pm_owner"] or "").strip():
            findings.append({"code": "FIN_CONTRACT_CUI_MISSING_PM", "severity": "high", "resource": res, "detail": f"Active CUI contract {res} lacks a designated pm_owner."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fin_customer_contract_pop_and_cui_owner_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"contracts_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["FAR 42.302", "DFARS 252.204-7012", "SOX 404"],
    }


@router.get("/api/v1/compliance/server-fin-customer-contract-pop-and-cui-owner-audit")
async def api_server_fin_customer_contract_pop_and_cui_owner_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fin_customer_contract_pop_and_cui_owner_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Customer Contract PoP & CUI Ownership Audit", data), media_type="text/markdown")
    return data


def audit_server_fin_delegation_self_and_ceiling_audit() -> dict:
    """Pillar 398: Financial Approval Delegation Self-Delegation & Spending-Ceiling Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, from_user, to_user, end, max_amount, revoked_ts FROM fin_delegations ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        if (r["revoked_ts"] or "").strip():
            continue
        res = f"fin_delegation:{r['id']}:{r['from_user']}->{r['to_user']}"
        if (r["from_user"] or "").lower() == (r["to_user"] or "").lower():
            findings.append({"code": "FIN_DELEGATION_SELF_ASSIGNED", "severity": "high", "resource": res, "detail": f"Financial delegation {r['id']} delegates authority from {r['from_user']} to self."})
        if r["max_amount"] is None or float(r["max_amount"] or 0) <= 0:
            findings.append({"code": "FIN_DELEGATION_UNBOUNDED_AMOUNT", "severity": "medium", "resource": res, "detail": f"Active financial delegation {r['id']} has no max_amount ceiling."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fin_delegation_self_and_ceiling_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"delegations_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["SOX 404 SoD", "NIST SP 800-53 AC-5", "COSO"],
    }


@router.get("/api/v1/compliance/server-fin-delegation-self-and-ceiling-audit")
async def api_server_fin_delegation_self_and_ceiling_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fin_delegation_self_and_ceiling_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Financial Delegation SoD & Ceiling Audit", data), media_type="text/markdown")
    return data


def audit_server_fin_invoice_match_flags_and_payment_audit() -> dict:
    """Pillar 399: Three-Way Match Invoice Exception & Unmatched-Payment Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, order_id, invoice_no, amount, status, match_flags, paid_date FROM fin_invoices ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"fin_invoice:{r['id']}:{r['invoice_no'] or 'inv'}"
        flags = (r["match_flags"] or "").strip()
        if flags and flags not in ("[]", "{}"):
            findings.append({"code": "FIN_INVOICE_THREE_WAY_MATCH_EXCEPTION", "severity": "high", "resource": res, "detail": f"Invoice {res} has unresolved match_flags ({flags[:80]})."})
        if (r["paid_date"] or "").strip() and not r["order_id"]:
            findings.append({"code": "FIN_INVOICE_PAID_WITHOUT_PO", "severity": "high", "resource": res, "detail": f"Paid invoice {res} has no linked purchase order_id."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fin_invoice_match_flags_and_payment_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"invoices_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["SOX 404 P2P", "FAR 32.9", "COSO Control Activities"],
    }


@router.get("/api/v1/compliance/server-fin-invoice-match-flags-and-payment-audit")
async def api_server_fin_invoice_match_flags_and_payment_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fin_invoice_match_flags_and_payment_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Invoice Three-Way Match & PO Linkage Audit", data), media_type="text/markdown")
    return data


def audit_server_fin_request_supply_chain_and_justification_audit() -> dict:
    """Pillar 400: Procurement Request Supply-Chain Screening & Business-Justification Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, number, title, justification, status, supply_chain_status FROM fin_requests ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"fin_request:{r['id']}:{r['number'] or r['title']}"
        st = (r["status"] or "").lower()
        sc = (r["supply_chain_status"] or "").lower()
        if st in ("approved", "ordered", "closed") and sc in ("", "not checked", "blocked", "failed", "flagged"):
            findings.append({"code": "FIN_REQUEST_UNVETTED_SUPPLY_CHAIN", "severity": "high", "resource": res, "detail": f"Approved/ordered procurement request {res} has supply_chain_status={r['supply_chain_status']!r}."})
        if st in ("submitted", "approved", "ordered") and not (r["justification"] or "").strip():
            findings.append({"code": "FIN_REQUEST_MISSING_JUSTIFICATION", "severity": "medium", "resource": res, "detail": f"Procurement request {res} lacks documented business justification."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fin_request_supply_chain_and_justification_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"requests_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NDAA Sec 889", "NIST SP 800-161 SCRM", "SOX 404 P2P"],
    }


@router.get("/api/v1/compliance/server-fin-request-supply-chain-and-justification-audit")
async def api_server_fin_request_supply_chain_and_justification_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fin_request_supply_chain_and_justification_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Procurement Supply-Chain Screening & Justification Audit", data), media_type="text/markdown")
    return data

def audit_server_fin_order_vendor_and_charge_code_audit() -> dict:
    """Pillar 401: Purchase Order Vendor, Charge-Code & Issuer Attribution Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, po_number, vendor_id, status, issued_by, charge_code_id, total FROM fin_orders ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"fin_order:{r['id']}:{r['po_number'] or 'po'}"
        if not r["vendor_id"]:
            findings.append({"code": "FIN_ORDER_MISSING_VENDOR", "severity": "high", "resource": res, "detail": f"Purchase order {res} has no linked vendor_id."})
        if not r["charge_code_id"] and float(r["total"] or 0) > 0:
            findings.append({"code": "FIN_ORDER_MISSING_CHARGE_CODE", "severity": "medium", "resource": res, "detail": f"Purchase order {res} (${r['total']}) lacks charge_code_id."})
        if not (r["issued_by"] or "").strip():
            findings.append({"code": "FIN_ORDER_MISSING_ISSUER", "severity": "medium", "resource": res, "detail": f"Purchase order {res} lacks issued_by attribution."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fin_order_vendor_and_charge_code_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"orders_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["SOX 404 P2P", "FAR 13.302", "COSO Control Activities"],
    }


@router.get("/api/v1/compliance/server-fin-order-vendor-and-charge-code-audit")
async def api_server_fin_order_vendor_and_charge_code_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fin_order_vendor_and_charge_code_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Purchase Order Vendor & Charge-Code Audit", data), media_type="text/markdown")
    return data


def audit_server_fin_quote_expiry_and_selection_audit() -> dict:
    """Pillar 402: Vendor Quote Validity Expiry & Selection Attribution Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, quote_no, vendor_name, valid_until, status, selected_by FROM fin_quotes ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"fin_quote:{r['id']}:{r['quote_no'] or r['vendor_name'] or 'quote'}"
        st = (r["status"] or "").lower()
        vu = (r["valid_until"] or "").strip()
        if st == "selected" and not (r["selected_by"] or "").strip():
            findings.append({"code": "FIN_QUOTE_SELECTED_WITHOUT_ACTOR", "severity": "high", "resource": res, "detail": f"Selected quote {res} lacks selected_by attribution."})
        if st in ("received", "selected", "open") and vu and vu[:10] < now_iso:
            findings.append({"code": "FIN_QUOTE_EXPIRED", "severity": "medium", "resource": res, "detail": f"Active quote {res} expired on {vu}."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fin_quote_expiry_and_selection_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"quotes_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["FAR Part 15", "SOX 404 Procurement", "ISO 9001"],
    }


@router.get("/api/v1/compliance/server-fin-quote-expiry-and-selection-audit")
async def api_server_fin_quote_expiry_and_selection_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fin_quote_expiry_and_selection_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Vendor Quote Validity & Selection Audit", data), media_type="text/markdown")
    return data


def audit_server_fin_request_line_coo_and_support_end_audit() -> dict:
    """Pillar 403: Procurement Line Country-of-Origin (TAA/BAA) & Support-End Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, request_id, description, country_of_origin, support_end, networked FROM fin_request_lines ORDER BY id DESC LIMIT 500")
    findings = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        res = f"fin_req_line:{r['id']}:req:{r['request_id']}"
        if r["networked"] and not (r["country_of_origin"] or "").strip():
            findings.append({"code": "FIN_LINE_NETWORKED_MISSING_COO", "severity": "high", "resource": res, "detail": f"Networked procurement line {res} lacks country_of_origin (TAA/NDAA 889)."})
        se = (r["support_end"] or "").strip()
        if se and se[:10] < now_iso:
            findings.append({"code": "FIN_LINE_SUPPORT_ALREADY_ENDED", "severity": "medium", "resource": res, "detail": f"Procurement line {res} has support_end={se} in the past."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fin_request_line_coo_and_support_end_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"lines_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["FAR 52.225-5 TAA", "NDAA Sec 889", "NIST SP 800-161"],
    }


@router.get("/api/v1/compliance/server-fin-request-line-coo-and-support-end-audit")
async def api_server_fin_request_line_coo_and_support_end_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fin_request_line_coo_and_support_end_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Procurement Line TAA/COO & Support-End Audit", data), media_type="text/markdown")
    return data


def audit_server_flow_exporter_asset_binding_and_activity_audit() -> dict:
    """Pillar 404: NetFlow/IPFIX Exporter CMDB Asset Binding & Telemetry Activity Audit."""
    from ..db import q as _q
    rows = _q("SELECT ip, kind, last_seen, packets, asset_id FROM flow_exporters ORDER BY ip ASC LIMIT 500")
    findings = []
    for r in rows:
        res = f"flow_exporter:{r['ip']}"
        if not r["asset_id"]:
            findings.append({"code": "FLOW_EXPORTER_UNBOUND_ASSET", "severity": "medium", "resource": res, "detail": f"Flow exporter {r['ip']} ({r['kind']}) is not linked to a CMDB asset_id."})
        if int(r["packets"] or 0) <= 0:
            findings.append({"code": "FLOW_EXPORTER_ZERO_PACKETS", "severity": "low", "resource": res, "detail": f"Flow exporter {r['ip']} has recorded 0 telemetry packets."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_flow_exporter_asset_binding_and_activity_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"exporters_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 AU-12", "NIST SP 800-53 SI-4", "CIS v8 13.6"],
    }


@router.get("/api/v1/compliance/server-flow-exporter-asset-binding-and-activity-audit")
async def api_server_flow_exporter_asset_binding_and_activity_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_flow_exporter_asset_binding_and_activity_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("NetFlow/IPFIX Exporter Binding & Activity Audit", data), media_type="text/markdown")
    return data


def audit_server_fortigate_patch_exec_tls_and_error_audit() -> dict:
    """Pillar 405: FortiGate Patch Execution TLS Verification & Failure Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, plan_id, target_version, status, tls_verify, error FROM fortigate_patch_exec ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"fg_patch_exec:{r['id']}:plan:{r['plan_id']}"
        if not r["tls_verify"]:
            findings.append({"code": "FG_PATCH_TLS_VERIFY_DISABLED", "severity": "high", "resource": res, "detail": f"FortiGate patch execution {res} disables tls_verify."})
        st = (r["status"] or "").lower()
        if st in ("failed", "error", "aborted") or (r["error"] or "").strip():
            findings.append({"code": "FG_PATCH_EXEC_ERROR", "severity": "high", "resource": res, "detail": f"FortiGate patch execution {res} failed (status={st})."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fortigate_patch_exec_tls_and_error_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"executions_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 SI-2", "NIST SP 800-53 SC-8", "CIS v8 7.4"],
    }


@router.get("/api/v1/compliance/server-fortigate-patch-exec-tls-and-error-audit")
async def api_server_fortigate_patch_exec_tls_and_error_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fortigate_patch_exec_tls_and_error_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("FortiGate Patch Execution TLS & Error Audit", data), media_type="text/markdown")
    return data


def audit_server_framework_catalog_sha256_and_source_audit() -> dict:
    """Pillar 406: Compliance Framework Catalog SHA-256 & Source-Provenance Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, key, name, version, source_url, content_sha256, n FROM frameworks ORDER BY id ASC LIMIT 500")
    findings = []
    for r in rows:
        res = f"framework:{r['key']}"
        if not (r["content_sha256"] or "").strip():
            findings.append({"code": "FRAMEWORK_MISSING_CONTENT_SHA256", "severity": "medium", "resource": res, "detail": f"Framework {r['key']} ({r['version']}) lacks content_sha256 integrity hash."})
        if int(r["n"] or 0) <= 0:
            findings.append({"code": "FRAMEWORK_EMPTY_CONTROLS", "severity": "medium", "resource": res, "detail": f"Framework {r['key']} has 0 imported controls."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_framework_catalog_sha256_and_source_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"frameworks_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-3", "NIST SP 800-53 SI-7", "ISO 27001 Clause 7.5"],
    }


@router.get("/api/v1/compliance/server-framework-catalog-sha256-and-source-audit")
async def api_server_framework_catalog_sha256_and_source_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_framework_catalog_sha256_and_source_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Compliance Framework Catalog Integrity Audit", data), media_type="text/markdown")
    return data


def audit_server_fw_analysis_change_ticket_and_findings_audit() -> dict:
    """Pillar 407: Firewall Rule Analysis Change-Ticket & Rule-Count Hygiene Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, asset_id, fmt, nrules, who, change_id FROM fw_analyses ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"fw_analysis:{r['id']}:asset:{r['asset_id']}"
        if int(r["nrules"] or 0) <= 0:
            findings.append({"code": "FW_ANALYSIS_ZERO_RULES", "severity": "medium", "resource": res, "detail": f"Firewall analysis {r['id']} parsed 0 rules."})
        if not (r["who"] or "").strip():
            findings.append({"code": "FW_ANALYSIS_MISSING_ACTOR", "severity": "low", "resource": res, "detail": f"Firewall analysis {r['id']} lacks actor attribution."})
    score = max(0, 100 - len(findings) * 5)
    return {
        "pillar": "server_fw_analysis_change_ticket_and_findings_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"analyses_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["PCI DSS 1.2.7", "NIST SP 800-53 SC-7", "CIS v8 4.4"],
    }


@router.get("/api/v1/compliance/server-fw-analysis-change-ticket-and-findings-audit")
async def api_server_fw_analysis_change_ticket_and_findings_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fw_analysis_change_ticket_and_findings_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Firewall Rule Analysis Hygiene Audit", data), media_type="text/markdown")
    return data


def audit_server_fw_control_nist_mapping_and_digest_audit() -> dict:
    """Pillar 408: Benchmark Control NIST-Mapping & Check-Digest Integrity Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, framework_id, ctrl_id, severity, nist, check_digest FROM fw_controls ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"fw_ctrl:{r['framework_id']}:{r['ctrl_id']}"
        if not (r["nist"] or "").strip():
            findings.append({"code": "FW_CONTROL_UNMAPPED_NIST", "severity": "low", "resource": res, "detail": f"Control {res} lacks NIST SP 800-53 mapping."})
        if not (r["check_digest"] or "").strip():
            findings.append({"code": "FW_CONTROL_MISSING_DIGEST", "severity": "low", "resource": res, "detail": f"Control {res} lacks check_digest integrity fingerprint."})
    score = max(0, 100 - len(findings) * 4)
    return {
        "pillar": "server_fw_control_nist_mapping_and_digest_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"controls_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-6", "CIS Benchmarks", "DISA STIG"],
    }


@router.get("/api/v1/compliance/server-fw-control-nist-mapping-and-digest-audit")
async def api_server_fw_control_nist_mapping_and_digest_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fw_control_nist_mapping_and_digest_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Benchmark Control NIST Mapping & Digest Audit", data), media_type="text/markdown")
    return data


def audit_server_fw_retrieval_failure_and_sha_audit() -> dict:
    """Pillar 409: Firewall Config Retrieval Failures & Integrity SHA Audit."""
    from ..db import q as _q
    rows = _q("SELECT id, asset_id, vendor, status, error, sha FROM fw_retrievals ORDER BY id DESC LIMIT 500")
    findings = []
    for r in rows:
        res = f"fw_retrieval:{r['id']}:{r['vendor'] or 'fw'}:asset:{r['asset_id']}"
        st = (r["status"] or "").lower()
        if st in ("failed", "error", "timeout") or (r["error"] or "").strip():
            findings.append({"code": "FW_RETRIEVAL_FAILED", "severity": "high", "resource": res, "detail": f"Firewall config retrieval {r['id']} failed (status={st})."})
        if st in ("ok", "done", "completed", "success") and not (r["sha"] or "").strip():
            findings.append({"code": "FW_RETRIEVAL_MISSING_SHA", "severity": "medium", "resource": res, "detail": f"Completed firewall retrieval {r['id']} lacks config integrity sha."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_fw_retrieval_failure_and_sha_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"retrievals_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 CM-2", "PCI DSS 1.2", "CIS v8 4.1"],
    }


@router.get("/api/v1/compliance/server-fw-retrieval-failure-and-sha-audit")
async def api_server_fw_retrieval_failure_and_sha_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_fw_retrieval_failure_and_sha_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("Firewall Config Retrieval Failures & SHA Audit", data), media_type="text/markdown")
    return data


def audit_server_grc_impl_narrative_and_na_justification_audit() -> dict:
    """Pillar 410: SSP Control Implementation Narrative & N/A Justification Audit."""
    from ..db import q as _q
    rows = _q("SELECT system_id, control_id, status, narrative, responsible, na_just FROM grc_impl ORDER BY system_id, control_id LIMIT 500")
    findings = []
    for r in rows:
        res = f"grc_impl:{r['system_id']}:{r['control_id']}"
        st = (r["status"] or "").lower()
        if st in ("implemented", "partial") and not (r["narrative"] or "").strip():
            findings.append({"code": "GRC_IMPL_MISSING_NARRATIVE", "severity": "high", "resource": res, "detail": f"Control {res} ({st}) lacks SSP implementation narrative."})
        if st in ("na", "n/a", "not applicable") and not (r["na_just"] or "").strip():
            findings.append({"code": "GRC_IMPL_NA_MISSING_JUSTIFICATION", "severity": "high", "resource": res, "detail": f"Not-Applicable control {res} lacks na_just justification."})
        if not (r["responsible"] or "").strip():
            findings.append({"code": "GRC_IMPL_MISSING_RESPONSIBLE", "severity": "low", "resource": res, "detail": f"Control {res} lacks a responsible role/owner."})
    score = max(0, 100 - len(findings) * 6)
    return {
        "pillar": "server_grc_impl_narrative_and_na_justification_audit",
        "score": score,
        "status": "pass" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "fail",
        "summary": {"implementations_checked": len(rows), "findings_count": len(findings)},
        "findings": findings[:200],
        "standards": ["NIST SP 800-53 PL-2", "FedRAMP SSP", "32 CFR Part 170"],
    }


@router.get("/api/v1/compliance/server-grc-impl-narrative-and-na-justification-audit")
async def api_server_grc_impl_narrative_and_na_justification_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_grc_impl_narrative_and_na_justification_audit()
    if (format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_render_core_ops_md("SSP Control Implementation Narrative & N/A Audit", data), media_type="text/markdown")
    return data
