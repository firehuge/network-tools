"""Phase 3 routes: Scan Center, Findings, Credential Vault, control libraries & checklists, SNMP library, ticket/change links, form builder."""
import os, io, csv, json, re, datetime as dt
from fastapi import APIRouter, Request, Form, UploadFile, File, HTTPException, Depends, Query
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse, PlainTextResponse, JSONResponse, FileResponse
from .db import q, ex, now, GROUPS, DATA_DIR
from . import scanner, content, runner, alerts, remed
from .compliance import linux_scans
from .compliance import cstatus as _cst
from .main import user, require, render, audit, _add_approvals
from .main_p2 import go, svg_lines
from . import security as sec
from . import nav as _nav

router = APIRouter()
SCAN_ROLES = ("ISSO", "Server", "Network")
SEV_COLOR = {"Critical": "red", "CAT I": "red", "High": "red", "Medium": "yellow", "CAT II": "yellow", "Low": "grey", "CAT III": "grey", "Info": "grey", "Unknown": "yellow"}
SEV_SQL = "CASE f.severity WHEN 'Critical' THEN 0 WHEN 'CAT I' THEN 0 WHEN 'High' THEN 1 WHEN 'CAT II' THEN 2 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 WHEN 'CAT III' THEN 3 ELSE 4 END"
F_STATUSES = ["Open", "Pending Verification", "Fixed", "Accepted Risk", "False Positive"]
F_DONE = ("Fixed", "Accepted Risk", "False Positive")
KINDS = {"cve": "🐞 CVE", "compliance": "✅ Compliance", "cert": "🔐 Certificate", "port": "🚪 Risky port", "vuln": "⚠️ Vulnerability", "config": "⚙️ Config"}

def _targets_from_form(f):
    return {"subnets": f.getlist("subnets"), "assets": f.getlist("assets"), "groups": f.getlist("groups"), "tags": [t.strip() for t in (f.get("tags") or "").split(",") if t.strip()],
            "ranges": (f.get("ranges") or "").strip()}
def _target_label(t):
    if isinstance(t, str):   # jobs created outside the form (compliance imports) may store '' or a plain label
        try: t = json.loads(t) if t.strip() else {}
        except ValueError: return t[:80] or "—"
    t = t if isinstance(t, dict) else {}; parts = []
    for k in ("subnets", "assets", "groups", "tags"):
        v = t.get(k) or []
        if v: parts.append(f"{k}: {'all' if 'all' in v else len(v)}" if k in ("subnets", "assets") else f"{k}: {', '.join(v)}")
    if t.get("ranges"): parts.append(t["ranges"])
    return "; ".join(parts) or "—"

def _form_ctx():
    return dict(types=scanner.TYPES, subnets=q("SELECT id, cidr, COALESCE(vlan_name, description, site) name FROM subnets ORDER BY cidr"), assets=q("SELECT id, name, ip, type FROM assets WHERE ip IS NOT NULL AND ip!='' ORDER BY name"),
                creds=q("SELECT id, name, kind, username FROM vault_creds ORDER BY name"), tags=sorted({t.strip() for r in q("SELECT tags FROM assets WHERE tags IS NOT NULL") for t in r["tags"].split(",") if t.strip()}))

# ---------------- Scan Center ----------------
@router.get("/scans", response_class=HTMLResponse)
def scan_center(request: Request, msg: str = "", u=Depends(user)):
    jobs = q("SELECT * FROM scan_jobs ORDER BY id DESC LIMIT 50")
    pols = q("SELECT * FROM scan_policies ORDER BY builtin DESC, id")
    for p in pols: p["tlabel"] = _target_label(p["targets"])
    for j in jobs: j["tlabel"] = _target_label(j["targets"])
    nb = scanner.nmap_bin(); tools = {"nmap": nb and (nb + (" (raw-socket SYN scans)" if scanner.nmap_privileged(nb) else " (TCP connect -sT)")), "oscap": shutil_which("oscap"),
            "ansible-playbook": shutil_which("ansible-playbook"), "sshpass": shutil_which("sshpass"),
            "SSG content": next((d for d in scanner.SSG_DIRS if os.path.isdir(d) and any(f.endswith("-ds.xml") for _, _, fs in os.walk(d) for f in fs)), None)}
    try: import winrm; tools["pywinrm"] = "installed"
    except Exception: tools["pywinrm"] = None
    return render(request, "scan_center.html", u, jobs=jobs, pols=pols, tools=tools, msg=msg, nvd_key=bool(alerts.get_settings().get("nvd_api_key")), **_form_ctx())

def shutil_which(x):
    import shutil; return shutil.which(x)

@router.post("/scans/run")
async def scan_run(request: Request, u=Depends(user)):
    require(u, *SCAN_ROLES); f = await request.form()
    types = f.getlist("types") or ["discovery"]; tg = _targets_from_form(f)
    from .p4 import tenancy as _ten
    tg = _ten.filter_job_targets(u, tg)
    if not any(v for v in tg.values() if v): return go("/scans", "Pick at least one in-scope target (asset ids for tenants; subnets/tags are platform-admin only for now).")
    opts = {k: f.get(k) for k in ("ports", "profile", "profiles") if f.get(k)}
    if f.get("include_demo"): opts["include_demo"] = True
    oid = None
    if not u.get("is_platform_admin"):
        oid_in = f.get("org_id")
        if not oid_in:  # "Scan this asset" / picked devices: the customer is the devices' own customer (must be exactly one)
            aids = [int(x) for x in (tg.get("assets") or []) if str(x).isdigit()]
            orgs = {r["org_id"] for aid in aids for r in q("SELECT org_id FROM assets WHERE id=?", (aid,))} if aids else set()
            if len(orgs) > 1: return go("/scans", "These devices belong to different customers. Scan one customer at a time.")
            if len(orgs) == 1 and None not in orgs: oid_in = str(next(iter(orgs)))
        oid = _ten.require_create_org(u, oid_in)  # explicit or derived from the devices — no membership fallback
        opts["org_id"] = oid
    elif f.get("org_id"):
        oid = int(f.get("org_id")); opts["org_id"] = oid
    name = f.get("name") or f"Ad-hoc {'+'.join(types)} by {u['username']}"
    jid = scanner.queue(name, ",".join(types), tg, ",".join(f.getlist("creds")), opts, u["username"], org_id=oid)
    audit(u, f"queued scan job #{jid} {types} {_target_label(tg)}"); return RedirectResponse(f"/scans/jobs/{jid}", 303)

@router.post("/scans/policies")
async def policy_save(request: Request, u=Depends(user)):
    require(u, *SCAN_ROLES); f = await request.form(); tg = _targets_from_form(f)
    from .p4 import tenancy as _ten
    tg = _ten.filter_job_targets(u, tg)
    vals = (f.get("name") or "Scan policy", ",".join(f.getlist("types") or ["discovery"]), json.dumps(tg), ",".join(f.getlist("creds")), f.get("schedule") or "manual",
            f.get("at_time") or "02:00", int(f.get("dow") or 6), f.get("cron") or None, 1 if f.get("enabled", "1") else 0, json.dumps({k: f.get(k) for k in ("ports", "profile", "profiles") if f.get(k)}))
    if f.get("cron") and f.get("schedule") == "cron":
        try: scanner.next_run({"schedule": "cron", "cron": f.get("cron"), "at_time": "00:00", "dow": 0})
        except Exception as e: return go("/scans", f"Bad cron expression: {e}")
    oid = None
    if not u.get("is_platform_admin"):
        oid = _ten.require_create_org(u, f.get("org_id"))
    elif f.get("org_id"):
        oid = int(f.get("org_id"))
    pid = int(f.get("id") or 0)
    if pid:
        if not q("SELECT id FROM scan_policies WHERE id=?", (pid,), one=True): raise HTTPException(404)
        ex("UPDATE scan_policies SET name=?,types=?,targets=?,cred_ids=?,schedule=?,at_time=?,dow=?,cron=?,enabled=?,options=? WHERE id=?", vals + (pid,))
    else:
        pid = ex("INSERT INTO scan_policies(name,types,targets,cred_ids,schedule,at_time,dow,cron,enabled,options,who,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", vals + (u["username"], oid))
    p = q("SELECT * FROM scan_policies WHERE id=?", (pid,), one=True); ex("UPDATE scan_policies SET next_run=? WHERE id=?", (scanner.next_run(p) if p["schedule"] != "manual" else None, pid))
    audit(u, f"saved scan policy #{pid} {vals[0]} org={oid}"); return go("/scans", f"Policy '{vals[0]}' saved")

@router.get("/scans/policies/{pid}", response_class=HTMLResponse)
def policy_edit(pid: int, request: Request, u=Depends(user)):
    p = q("SELECT * FROM scan_policies WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404)
    p["t"] = json.loads(p["targets"] or "{}"); p["o"] = json.loads(p["options"] or "{}")
    return render(request, "scan_policy.html", u, p=p, **_form_ctx())

@router.post("/scans/policies/{pid}/run")
def policy_run(pid: int, u=Depends(user)):
    require(u, *SCAN_ROLES); jid = scanner.queue_policy(pid, u["username"]); audit(u, f"ran scan policy #{pid} → job #{jid}"); return RedirectResponse(f"/scans/jobs/{jid}", 303)
@router.post("/scans/policies/{pid}/toggle")
def policy_toggle(pid: int, u=Depends(user)):
    require(u, *SCAN_ROLES)
    ex("UPDATE scan_policies SET enabled=1-enabled WHERE id=?", (pid,))
    p = q("SELECT * FROM scan_policies WHERE id=?", (pid,), one=True)
    if p:
        ex("UPDATE scan_policies SET next_run=? WHERE id=?", (scanner.next_run(p) if p["schedule"] != "manual" else None, pid))
    return go("/scans", "Policy updated")
@router.post("/scans/policies/{pid}/delete")
def policy_delete(pid: int, u=Depends(user)):
    require(u, *SCAN_ROLES); ex("DELETE FROM scan_policies WHERE id=?", (pid,)); audit(u, f"deleted scan policy #{pid}"); return go("/scans", "Policy deleted")

@router.get("/scans/jobs/{jid}", response_class=HTMLResponse)
def job_page(jid: int, request: Request, u=Depends(user)):
    j = q("SELECT * FROM scan_jobs WHERE id=?", (jid,), one=True)
    if not j: raise HTTPException(404)
    j["tlabel"] = _target_label(j["targets"])
    fs = q("SELECT f.*, a.name aname FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.last_job=? ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'CAT I' THEN 0 WHEN 'High' THEN 1 WHEN 'CAT II' THEN 2 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 WHEN 'CAT III' THEN 3 ELSE 4 END LIMIT 300", (jid,))
    rep = [r for r in q("SELECT s.*, a.name FROM asset_scan s JOIN assets a ON a.id=s.asset_id WHERE s.last_job=?", (jid,))]
    return render(request, "scan_job.html", u, j=j, fs=fs, rep=rep, sevc=SEV_COLOR)

@router.get("/scans/jobs/{jid}/status")
def job_status(jid: int, u=Depends(user)):
    j = q("SELECT id,status,progress,total,step,log,summary,finished FROM scan_jobs WHERE id=?", (jid,), one=True)
    if not j: raise HTTPException(404)
    return JSONResponse(j)

@router.post("/scans/jobs/{jid}/cancel")
def job_cancel(jid: int, u=Depends(user)):
    require(u, *SCAN_ROLES)
    ex("UPDATE scan_jobs SET cancel=1 WHERE id=?", (jid,)); ex("UPDATE scan_jobs SET status='Cancelled', finished=? WHERE id=? AND status='Queued'", (now(), jid))
    audit(u, f"cancelled scan job #{jid}"); return RedirectResponse(f"/scans/jobs/{jid}", 303)

@router.get("/scans/report/{aid}")
def scan_report(aid: int, u=Depends(user)):
    r = q("SELECT report FROM asset_scan WHERE asset_id=?", (aid,), one=True)
    if not r or not r["report"] or not os.path.realpath(r["report"]).startswith(os.path.realpath(scanner.SCAN_DIR)) or not os.path.exists(r["report"]): raise HTTPException(404, "No OpenSCAP report")
    return FileResponse(r["report"], media_type="text/html")

@router.post("/scans/settings")
def scan_settings(u=Depends(user), nvd_api_key: str = Form(""), nmap_path: str = Form("")):
    require(u, "Admin")
    from .main_p2 import setset
    if nvd_api_key: setset("nvd_api_key", nvd_api_key)
    setset("nmap_path", nmap_path.strip()); audit(u, "updated scanner settings"); return go("/scans", "Scanner settings saved")

# ---------------- Credential Vault ----------------
@router.get("/vault", response_class=HTMLResponse)
def vault(request: Request, msg: str = "", u=Depends(user)):
    require(u, *SCAN_ROLES)
    return render(request, "vault.html", u, creds=q("SELECT id,name,kind,username,port,sudo,note,created,who,last_used FROM vault_creds ORDER BY name"), kinds=scanner.CRED_KINDS, msg=msg)

@router.post("/vault")
def vault_save(u=Depends(user), name: str = Form(...), kind: str = Form(...), username: str = Form(""), secret: str = Form(""), port: str = Form(""), sudo: str = Form(""),
               note: str = Form(""), id: str = Form(""), org_id: str = Form(""),
               snmp_sec_level: str = Form("authPriv"), snmp_auth_proto: str = Form("SHA256"),
               snmp_priv_proto: str = Form("AES"), snmp_auth_pass: str = Form(""),
               snmp_priv_pass: str = Form(""), snmp_authnopriv_ack: str = Form("")):
    require(u, *SCAN_ROLES)
    if kind not in scanner.CRED_KINDS: raise HTTPException(400, "bad kind")
    secret_obj = None
    if kind == "snmp":
        from . import snmpv3
        existing = None
        if id:
            row = q("SELECT secret_enc FROM vault_creds WHERE id=?", (int(id),), one=True)
            if row and row.get("secret_enc"):
                try: existing = scanner._dec(row["secret_enc"])
                except Exception: existing = None
        try:
            secret_obj = snmpv3.vault_secret_payload({
                "username": username, "snmp_sec_level": snmp_sec_level,
                "snmp_auth_proto": snmp_auth_proto, "snmp_priv_proto": snmp_priv_proto,
                "snmp_auth_pass": snmp_auth_pass, "snmp_priv_pass": snmp_priv_pass,
                "snmp_authnopriv_ack": snmp_authnopriv_ack, "secret": secret,
            }, existing)
        except ValueError as e:
            return go("/vault", str(e))
    elif not id and not secret:
        return go("/vault", "A password, key or token is required")
    from .p4 import tenancy as _ten
    oid = None
    if id:
        if not q("SELECT id FROM vault_creds WHERE id=?", (int(id),), one=True): raise HTTPException(404, "Credential not found")
    else:
        oid = _ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else (int(org_id) if org_id else None)
        if not u.get("is_platform_admin") and oid is None: raise HTTPException(400, "org_id is required")
    cid = scanner.cred_save(name.strip(), kind, username.strip(), secret, int(port) if port.strip().isdigit() else None, 1 if sudo else 0, note, u["username"], int(id) if id else None, org_id=oid, secret_obj=secret_obj)
    audit(u, f"saved vault credential #{cid} '{name}' ({kind}) — secret not logged"); return go("/vault", f"Credential '{name}' saved (encrypted)")

@router.post("/vault/{cid}/delete")
def vault_delete(cid: int, u=Depends(user)):
    require(u, "Admin", "ISSO"); c = q("SELECT name FROM vault_creds WHERE id=?", (cid,), one=True)
    if not c: raise HTTPException(404, "Credential not found")
    ex("DELETE FROM vault_creds WHERE id=?", (cid,)); audit(u, f"deleted vault credential #{cid} {c and c['name']}"); return go("/vault", "Credential deleted")

# ---------------- Findings ----------------
def _find_sql(fl):
    sql, args = " FROM findings f JOIN assets a ON a.id=f.asset_id WHERE 1=1", []
    if fl.get("status"): sql += " AND f.status=?"; args.append(fl["status"])
    if fl.get("kind"): sql += " AND COALESCE(f.kind,'vuln')=?"; args.append(fl["kind"])
    if fl.get("sev"): sql += " AND f.severity IN (" + ",".join("?" * len(fl["sev"].split(","))) + ")"; args += fl["sev"].split(",")
    if fl.get("asset"): sql += " AND f.asset_id=?"; args.append(int(fl["asset"]))
    if fl.get("source"): sql += " AND f.source=?"; args.append(fl["source"])
    if fl.get("kev"): sql += " AND f.title LIKE '🔥 KEV%'"
    if fl.get("q"): sql += " AND (f.title LIKE ? OR f.ref LIKE ? OR f.cve LIKE ? OR a.name LIKE ? OR a.ip LIKE ?)"; args += [f"%{fl['q']}%"] * 5
    ow = (fl.get("owner") or "").strip()   # B-74: the finding's owner, else its device's owner team
    if ow == "none": sql += " AND COALESCE(NULLIF(f.owner,''), CASE WHEN COALESCE(a.owner_group,'')!='' THEN 'group:' || a.owner_group END) IS NULL"
    elif ow: sql += " AND COALESCE(NULLIF(f.owner,''), CASE WHEN COALESCE(a.owner_group,'')!='' THEN 'group:' || a.owner_group END)=?"; args.append(ow)
    return sql, args

@router.get("/findings", response_class=HTMLResponse)
def findings(request: Request, status: str = "Open", kind: str = "", sev: str = "", asset: str = "", source: str = "", kev: str = "", q_: str = "", owner: str = "", group: str = "", msg: str = "", u=Depends(user)):
    qq = request.query_params.get("q", ""); fl = dict(status=status, kind=kind, sev=sev, asset=asset, source=source, kev=kev, q=qq, owner=owner, group=group)
    sql, args = _find_sql(fl)
    rows = q(f"SELECT f.*, a.name aname, a.ip aip, a.owner_group {sql} ORDER BY {SEV_SQL}, f.last_seen DESC LIMIT 1000", args)
    for r_ in rows: r_["owner_eff"] = _cst.owner_of(r_); r_["owner_label"] = _cst.owner_label(r_["owner_eff"])
    groups = _cst.grouped(rows) if group == "1" else None
    total = q(f"SELECT COUNT(*) n {sql}", args, one=True)["n"]
    by = {r["severity"]: r["n"] for r in q("SELECT severity, COUNT(*) n FROM findings WHERE status='Open' GROUP BY severity")}
    bk = {r["k"]: r["n"] for r in q("SELECT COALESCE(kind,'vuln') k, COUNT(*) n FROM findings WHERE status='Open' GROUP BY k")}
    days = [(dt.date.today() - dt.timedelta(days=i)).isoformat() for i in range(29, -1, -1)]
    daily = {}
    for r in q("SELECT day, severity, SUM(n) n FROM findings_daily WHERE day>=? GROUP BY day, severity", (days[0],)): daily.setdefault(r["day"], {})[r["severity"]] = r["n"]
    grp = lambda d, ss: sum(daily.get(d, {}).get(s, 0) for s in ss) if d in daily else None
    chart = svg_lines([d[5:] for d in days], [("Critical/High/CAT I", "#dc2626", [grp(d, ["Critical", "High", "CAT I"]) for d in days]),
                                             ("Medium/CAT II", "#d97706", [grp(d, ["Medium", "CAT II", "Unknown"]) for d in days]), ("Low/CAT III", "#64748b", [grp(d, ["Low", "CAT III", "Info"]) for d in days])], h=120, ylab="open findings per day")
    fixed30 = q("SELECT COUNT(*) n FROM findings WHERE status='Fixed' AND fixed_ts>=?", (days[0],), one=True)["n"]
    return render(request, "findings.html", u, rows=rows, total=total, by=by, bk=bk, fl=fl, chart=chart, fixed30=fixed30, kinds=KINDS, statuses=F_STATUSES, sevc=SEV_COLOR,
                  sources=[r["source"] for r in q("SELECT DISTINCT source FROM findings ORDER BY 1")], assets=q("SELECT DISTINCT a.id, a.name FROM findings f JOIN assets a ON a.id=f.asset_id ORDER BY a.name"),
                  creds=q("SELECT id,name,kind FROM vault_creds ORDER BY name"), vendors=q("SELECT id,name FROM vendors ORDER BY name"), msg=msg, qs=str(request.query_params),
                  pgroups=groups, owner_teams=_cst.OWNER_TEAMS, can_assign=_can_assign(u))

@router.get("/findings/export")
def findings_export(request: Request, fmt: str = "xlsx", u=Depends(user)):
    from . import exports
    p = request.query_params; fl = {k: p.get(k, "") for k in ("status", "kind", "sev", "asset", "source", "kev", "q", "owner")}
    st, kd, ast, src = fl.get("status") or "", fl.get("kind") or "", int(fl["asset"]) if (fl.get("asset") or "").isdigit() else 0, fl.get("source") or ""
    raw_rows = q(
        "SELECT f.id, a.name asset, a.ip, COALESCE(f.kind,'vuln') kind, f.source, f.ref, f.cve, f.port, f.title, f.severity, f.status, "
        "COALESCE(CASE WHEN f.owner LIKE 'group:%' THEN substr(f.owner,7) || ' team' ELSE NULLIF(f.owner,'') END, CASE WHEN COALESCE(a.owner_group,'')!='' THEN a.owner_group || ' team' END, 'Nobody yet') owner, "
        "f.owner _raw_owner, a.owner_group _owner_group, f.first_seen, f.last_seen, f.fixed_ts, "
        "(SELECT group_concat(ticket_id) FROM ticket_findings WHERE finding_id=f.id) tickets, "
        "(SELECT group_concat(change_id) FROM change_findings WHERE finding_id=f.id) changes, f.case_id, f.evidence, f.solution "
        "FROM findings f JOIN assets a ON a.id=f.asset_id "
        "WHERE (?='' OR f.status=?) AND (?='' OR COALESCE(f.kind,'vuln')=?) AND (?=0 OR f.asset_id=?) AND (?='' OR f.source=?) "
        "ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'CAT I' THEN 0 WHEN 'High' THEN 1 WHEN 'CAT II' THEN 2 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 WHEN 'CAT III' THEN 3 ELSE 4 END",
        (st, st, kd, kd, ast, ast, src, src),
    )
    sevs = {x for x in (fl.get("sev") or "").split(",") if x}
    ql = (fl.get("q") or "").lower()
    ow = (fl.get("owner") or "").strip()
    rows = []
    for r in raw_rows:
        if sevs and r.get("severity") not in sevs: continue
        if fl.get("kev") and not (r.get("title") or "").startswith("🔥 KEV"): continue
        if ql and not any(ql in (str(r.get(k) or "")).lower() for k in ("title", "ref", "cve", "asset", "ip")): continue
        eff_ow = (r.get("_raw_owner") or "") or (f"group:{r['_owner_group']}" if (r.get("_owner_group") or "") else "")
        if ow == "none" and eff_ow: continue
        if ow and ow != "none" and eff_ow != ow: continue
        r.pop("_raw_owner", None); r.pop("_owner_group", None)
        rows.append(r)
    cols = list(rows[0].keys()) if rows else ["id"]
    return exports.export("findings", fmt, data=(cols, [[r[c] for c in cols] for r in rows]))

@router.get("/findings/{fid}", response_class=HTMLResponse)
def finding_page(fid: int, request: Request, msg: str = "", u=Depends(user)):
    f = _fget(fid, u, write=False)
    # Enrich fields used by template that _fget already provides (aname/aip/atype/os_version)
    jobs = q("SELECT * FROM ansible_jobs WHERE change_id=? ORDER BY id", (f["change_id"],)) if f.get("change_id") else []
    ltk = q("SELECT t.id, t.title, t.status, x.who, x.ts FROM ticket_findings x JOIN tickets t ON t.id=x.ticket_id WHERE x.finding_id=? ORDER BY t.id", (fid,))
    lch = q("SELECT c.id, c.title, c.status, x.who, x.ts FROM change_findings x JOIN changes c ON c.id=x.change_id WHERE x.finding_id=? ORDER BY c.id", (fid,))
    plans = q("SELECT id, system_name FROM poam_plans WHERE org_id=? ORDER BY id DESC LIMIT 30", (f.get("aorg"),)) if f.get("aorg") is not None else []
    linked_poam = q("SELECT id, item_key, plan_id FROM poam_items WHERE finding_id=? ORDER BY id DESC LIMIT 5", (fid,))
    return render(request, "finding.html", u, life=remed.lifecycle(f), events=q("SELECT * FROM finding_events WHERE finding_id=? ORDER BY id", (fid,)),
                  evid=q("SELECT * FROM finding_evidence WHERE finding_id=? ORDER BY id", (fid,)), dispositions=remed.DISPOSITIONS, can_verify=remed.can_verify(f), ltk=ltk, lch=lch, open_tickets=q("SELECT id, title FROM tickets WHERE status NOT IN ('Resolved','Closed') ORDER BY id DESC LIMIT 200"), f=f, jobs=jobs, sevc=SEV_COLOR, statuses=F_STATUSES, creds=q("SELECT id,name,kind FROM vault_creds ORDER BY name"),
                  vendors=q("SELECT id,name FROM vendors ORDER BY name"), poam_plans=plans, linked_poam=linked_poam, msg=msg, default_expiry=_cst.default_expiry(),
                  scan_art=(linux_scans.finding_artifacts(f["asset_id"]) if f["source"] == "oscap" else []))

def _set_fstatus(fid, status, note, u):
    if status not in F_STATUSES: raise HTTPException(400, "bad status")
    if status in ("Accepted Risk", "False Positive") and not note.strip(): raise HTTPException(400, "A justification note is required for Accepted Risk / False Positive")
    ex("UPDATE findings SET status=?, status_note=?, fixed_ts=CASE WHEN ?='Fixed' THEN ? ELSE NULL END WHERE id=?", (status, (note.strip() + f" — {u['username']} {now()}") if note.strip() else None, status, now(), fid))

@router.post("/findings/{fid}/status")
def finding_status(fid: int, request: Request, u=Depends(user), status: str = Form(...), note: str = Form(""), back: str = Form("")):
    _set_fstatus(fid, status, note, u); audit(u, f"finding #{fid} → {status}: {note[:100]}")
    return go(back if back.startswith("/") else f"/findings/{fid}", f"Finding #{fid} marked {status}")

@router.post("/findings/bulk")
async def finding_bulk(request: Request, u=Depends(user)):
    f = await request.form(); ids = [int(i) for i in f.getlist("ids")]; st = f.get("status"); note = f.get("note") or ""
    for g in f.getlist("gids"): ids += [int(i) for i in str(g).split(",") if i.strip().isdigit()]   # B-74 one-row-per-problem view
    ids = list(dict.fromkeys(ids))
    if not ids: return go("/findings", "Select findings first")
    if f.get("action") == "assign": return findings_assign(ids, f.get("owner") or "", u, back="/compliance/findings" if f.get("back") == "/compliance/findings" else "/findings")
    if f.get("action") == "ticket": return findings_to_ticket(ids, u)
    if f.get("action") == "change": require(u, *SCAN_ROLES); return findings_to_change(ids, u)
    for i in ids: _fget(i, u, write=True)   # tenancy: every selected finding must be writable before any change
    for i in ids: _set_fstatus(i, st, note, u)
    audit(u, f"bulk {len(ids)} findings → {st}"); return go("/findings", f"{len(ids)} findings marked {st}")

def _can_assign(u): return bool(u.get("is_admin") or u.get("is_platform_admin") or any(g in u["group_list"] for g in SCAN_ROLES))

def findings_assign(ids, owner, u, back="/findings"):
    """B-74: bulk owner assignment. Same roles as other finding changes; every finding is tenancy-checked for write before anything changes."""
    if not _can_assign(u): raise HTTPException(403, "Only ISSO, Server or Network can assign findings")
    if owner == "me": owner = u["username"]
    try: owner = _cst.valid_owner(owner)
    except ValueError as e: return go("/findings", f"Not assigned: {e}")
    fs = [_fget(i, u, write=True) for i in ids]
    for fr in fs:
        _cst.set_owner(fr["id"], owner, u["username"]); remed.event(fr["id"], u["username"], "Assigned", f"owner set to {_cst.owner_label(owner)}")
    audit(u, f"bulk {len(fs)} findings owner -> {_cst.owner_label(owner)}")
    return go(back, f"{len(fs)} findings assigned to {_cst.owner_label(owner)}" if owner else f"Owner cleared on {len(fs)} findings")

# ---- tickets/changes <-> findings (many-to-many) ----
def link_findings(kind, oid, fids, u):
    is_t = kind == "ticket"
    n = 0
    for fid in fids:
        if not q("SELECT 1 FROM findings WHERE id=?", (fid,), one=True): continue
        if is_t:
            if q("SELECT 1 FROM ticket_findings WHERE ticket_id=? AND finding_id=?", (oid, fid), one=True): continue
            ex("INSERT INTO ticket_findings(ticket_id, finding_id, who, ts) VALUES(?,?,?,?)", (oid, fid, u["username"], now())); n += 1
        else:
            if q("SELECT 1 FROM change_findings WHERE change_id=? AND finding_id=?", (oid, fid), one=True): continue
            ex("INSERT INTO change_findings(change_id, finding_id, who, ts) VALUES(?,?,?,?)", (oid, fid, u["username"], now())); n += 1
        ex("UPDATE findings SET before_evidence=COALESCE(before_evidence, evidence, title) WHERE id=?", (fid,))
        remed.event(fid, u["username"], "Assigned" if is_t else "Change", f"linked to {kind} #{oid}")
        if is_t: ex("UPDATE findings SET ticket_id=COALESCE(ticket_id, ?) WHERE id=?", (oid, fid))
        else: ex("UPDATE findings SET change_id=COALESCE(change_id, ?) WHERE id=?", (oid, fid))
    if not is_t and fids:   # affected assets follow the findings
        seen = set()
        for fid in fids:
            for r in q("SELECT DISTINCT a.id, a.name FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?", (fid,)):
                if r["id"] not in seen:
                    seen.add(r["id"])
                    ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (oid, "asset", r["id"], r["name"]))
    return n

def unlink_finding(kind, oid, fid):
    if kind == "ticket":
        ex("DELETE FROM ticket_findings WHERE ticket_id=? AND finding_id=?", (oid, fid))
        nxt = q("SELECT ticket_id x FROM ticket_findings WHERE finding_id=? ORDER BY ts LIMIT 1", (fid,), one=True)
        ex("UPDATE findings SET ticket_id=? WHERE id=? AND ticket_id=?", (nxt["x"] if nxt else None, fid, oid))
    else:
        ex("DELETE FROM change_findings WHERE change_id=? AND finding_id=?", (oid, fid))
        nxt = q("SELECT change_id x FROM change_findings WHERE finding_id=? ORDER BY ts LIMIT 1", (fid,), one=True)
        ex("UPDATE findings SET change_id=? WHERE id=? AND change_id=?", (nxt["x"] if nxt else None, fid, oid))

def linked_findings(kind, oid):
    if kind == "ticket":
        rows = q("SELECT f.*, a.name aname, a.ip aip, x.who lwho, x.ts lts FROM ticket_findings x JOIN findings f ON f.id=x.finding_id JOIN assets a ON a.id=f.asset_id WHERE x.ticket_id=? ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'CAT I' THEN 0 WHEN 'High' THEN 1 WHEN 'CAT II' THEN 2 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 WHEN 'CAT III' THEN 3 ELSE 4 END, f.id", (oid,))
    else:
        rows = q("SELECT f.*, a.name aname, a.ip aip, x.who lwho, x.ts lts FROM change_findings x JOIN findings f ON f.id=x.finding_id JOIN assets a ON a.id=f.asset_id WHERE x.change_id=? ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'CAT I' THEN 0 WHEN 'High' THEN 1 WHEN 'CAT II' THEN 2 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 WHEN 'CAT III' THEN 3 ELSE 4 END, f.id", (oid,))
    done = bool(rows) and all(r["status"] in F_DONE for r in rows)
    return rows, done

def finding_candidates(qs, exclude):
    if not qs: return []
    like = f"%{qs}%"; rows = q("SELECT f.id, f.title, f.severity, f.status, f.ref, a.name aname FROM findings f JOIN assets a ON a.id=f.asset_id WHERE (f.title LIKE ? OR f.ref LIKE ? OR f.cve LIKE ? OR a.name LIKE ? OR a.ip LIKE ? OR CAST(f.id AS TEXT)=?) ORDER BY f.status!='Open', CASE f.severity WHEN 'Critical' THEN 0 WHEN 'CAT I' THEN 0 WHEN 'High' THEN 1 WHEN 'CAT II' THEN 2 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 WHEN 'CAT III' THEN 3 ELSE 4 END LIMIT 100", [like] * 5 + [qs.lstrip('#')])
    return [r for r in rows if r["id"] not in exclude]

def findings_to_ticket(ids, u):
    """Open a ticket for the device engineer (asset owner_group). Tenant-isolated; no email."""
    from .main import SLA_HOURS
    fs = [_fget(i, u, write=True) for i in ids]; worst = min(fs, key=lambda f: SEV_ORDER_P.get(f["severity"], 9))
    pr = PRI.get(worst["severity"], "P4"); c = dt.datetime.now().replace(microsecond=0)
    assets = sorted({f["aname"] for f in fs})
    title = f"[{worst['severity']}] {fs[0]['aname']}: {fs[0]['title'][:120]}" if len(fs) == 1 else f"[{worst['severity']}] {len(fs)} findings on {', '.join(assets[:3])}{'…' if len(assets) > 3 else ''}"
    desc = "\n\n-----\n\n".join(_fdesc(f) for f in fs[:50])
    oid = worst.get("aorg"); aid = worst.get("asset_id")
    tid = ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,due,org_id,asset_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (title, desc, u["username"], worst["owner_group"] or "Server", pr, "New", str(c), str(c + dt.timedelta(hours=SLA_HOURS[pr])), oid, aid))
    link_findings("ticket", tid, ids, u); audit(u, f"ticket #{tid} from {len(ids)} findings → {worst['owner_group'] or 'Server'}")
    return go(f"/tickets/{tid}", f"Ticket #{tid} created for {worst['owner_group'] or 'Server'} and linked to {len(ids)} finding(s)")

def findings_to_change(ids, u):
    """Linked change for the engineer — never auto-pushes device changes. Tenant-isolated."""
    fs = [_fget(i, u, write=True) for i in ids]; st = (dt.datetime.now() + dt.timedelta(days=2)).replace(hour=22, minute=0, second=0, microsecond=0)
    oid = fs[0].get("aorg")
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (f"Remediate {len(fs)} finding(s) on {', '.join(sorted({f['aname'] for f in fs})[:3])}", "\n\n-----\n\n".join(_fdesc(f) for f in fs[:50]), "Normal", "Medium", u["username"],
              str(st)[:16], str(st + dt.timedelta(hours=2))[:16], "Draft", "Restore from pre-change backup/snapshot.", oid))
    _add_approvals(cid, fs[0]["owner_group"] or "Server"); link_findings("change", cid, ids, u); audit(u, f"change #{cid} from {len(ids)} findings")
    return go(f"/changes/{cid}", f"Draft change #{cid} created with {len(ids)} linked finding(s) and their assets as affected items")

SEV_ORDER_P = {"Critical": 0, "CAT I": 0, "High": 1, "Medium": 2, "CAT II": 2, "Unknown": 2, "Low": 3, "CAT III": 3, "Info": 4}

@router.post("/{kind}/{oid}/findings/link")
async def findings_link(kind: str, oid: int, request: Request, u=Depends(user)):
    if kind not in ("tickets", "changes"): raise HTTPException(404)
    if _is_customer(u): raise HTTPException(403)
    f = await request.form(); ids = [int(x) for x in f.getlist("fids") if str(x).isdigit()]
    ids += [int(x) for x in re.findall(r"\d+", f.get("fid_list") or "")]
    if not ids: return go(f"/{kind}/{oid}", "Pick at least one finding")
    n = link_findings(kind[:-1], oid, ids, u); audit(u, f"{kind[:-1]} #{oid}: linked findings {ids}")
    if kind == "tickets": _sysnote(oid, u["username"], f"linked finding(s) {', '.join('#' + str(i) for i in ids)}")
    return go(f"/{kind}/{oid}", f"Linked {n} finding(s)")

@router.post("/{kind}/{oid}/findings/{fid}/unlink")
def findings_unlink(kind: str, oid: int, fid: int, u=Depends(user)):
    if kind not in ("tickets", "changes"): raise HTTPException(404)
    if _is_customer(u): raise HTTPException(403)
    unlink_finding(kind[:-1], oid, fid); audit(u, f"{kind[:-1]} #{oid}: unlinked finding #{fid}")
    return go(f"/{kind}/{oid}", f"Unlinked finding #{fid}")

@router.post("/tickets/{tid}/findings/verify")
def ticket_findings_pending(tid: int, u=Depends(user), resolve: str = Form("")):
    """Resolve path: open linked findings become 'Pending Verification' until a re-scan confirms (auto → Fixed) or re-opens them."""
    if _is_customer(u): raise HTTPException(403)
    rows, _ = linked_findings("ticket", tid); n = 0
    for r in rows:
        if r["status"] == "Open":
            ex("UPDATE findings SET status='Pending Verification', status_note=? WHERE id=?", (f"fix claimed on ticket #{tid} by {u['username']} {now()} — confirm with a re-scan", r["id"])); n += 1
    if resolve:
        ex("UPDATE tickets SET status='Resolved', closed=? WHERE id=?", (now(), tid))
    _sysnote(tid, u["username"], f"{n} linked finding(s) set to Pending Verification" + ("; ticket resolved" if resolve else ""))
    audit(u, f"ticket #{tid}: {n} findings pending verification"); return go(f"/tickets/{tid}", f"{n} finding(s) now Pending Verification — the next scan of those assets confirms or re-opens them")

def _fget(fid, u=None, write=False):
    f = q("SELECT f.*, a.name aname, a.ip aip, a.owner_group, a.os_version, a.type atype, a.vendor avendor, a.org_id aorg FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?", (fid,), one=True)
    if not f: raise HTTPException(404)
    if u is not None and not u.get("is_platform_admin"):
        from .p4 import tenancy as ten
        if write: ten.owned_write(u, f.get("aorg"))
        else: ten.require_org_access(u, f.get("aorg"), write=False)
    return f
def _fdesc(f):
    return (f"Finding #{f['id']} on {f['aname']} ({f['aip']})\nSeverity: {f['severity']}  Kind: {f['kind']}  Source: {f['source']}  Ref: {f['ref']}\n{f['title']}\n\n"
            f"Evidence: {f['evidence'] or '-'}\nFirst seen: {f['first_seen']}  Last seen: {f['last_seen']}\n\nRecommended fix:\n{f['solution'] or '-'}")
PRI = {"Critical": "P1", "CAT I": "P1", "High": "P2", "Medium": "P3", "CAT II": "P3"}

@router.post("/findings/{fid}/link-ticket")
def finding_link_ticket(fid: int, u=Depends(user), ticket_id: int = Form(...)):
    if _is_customer(u): raise HTTPException(403)
    _fget(fid); link_findings("ticket", ticket_id, [fid], u); _sysnote(ticket_id, u["username"], f"linked finding #{fid}")
    audit(u, f"finding #{fid} linked to ticket #{ticket_id}"); return go(f"/findings/{fid}", f"Linked to ticket #{ticket_id}")

@router.post("/findings/{fid}/ticket")
def finding_ticket(fid: int, u=Depends(user), new: str = Form("")):
    f = _fget(fid, u, write=True)
    if f["ticket_id"] and not new: return RedirectResponse(f"/tickets/{f['ticket_id']}", 303)
    from .main import SLA_HOURS
    pr = PRI.get(f["severity"], "P4"); c = dt.datetime.now().replace(microsecond=0)
    tid = ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,due,org_id,asset_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (f"[{f['severity']}] {f['aname']}: {f['title'][:120]}", _fdesc(f), u["username"], f["owner_group"] or "Server", pr, "New", str(c), str(c + dt.timedelta(hours=SLA_HOURS[pr])), f.get("aorg"), f.get("asset_id")))
    link_findings("ticket", tid, [fid], u); audit(u, f"ticket #{tid} from finding #{fid} → {f['owner_group'] or 'Server'}")
    return go(f"/tickets/{tid}", f"Ticket #{tid} created for {f['owner_group'] or 'Server'} and linked to finding #{fid}")

def _new_change(f, title, desc, u, start=None, backout=""):
    st = start or (dt.datetime.now() + dt.timedelta(days=2)).replace(hour=22, minute=0, second=0, microsecond=0)
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,ticket_id,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
             (title, desc, "Normal", "Medium", u["username"], str(st)[:16], str(st + dt.timedelta(hours=2))[:16], "Pending Approval", backout, f["ticket_id"], f.get("aorg")))
    _add_approvals(cid, f["owner_group"] or "Server")
    ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", f["asset_id"], f["aname"]))
    if f["ticket_id"]: ex("INSERT OR IGNORE INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (f["ticket_id"], cid))
    link_findings("change", cid, [f["id"]], u); return cid

@router.post("/findings/{fid}/patch")
def finding_patch(fid: int, u=Depends(user), cred_id: str = Form(""), start: str = Form(""), reboot: str = Form("")):
    require(u, *SCAN_ROLES); f = _fget(fid)
    win = "windows" in (f["os_version"] or "").lower()
    pkgs = [] if win else [p["name"] for p in q("SELECT name FROM asset_packages WHERE asset_id=? AND kind='pkg'", (f["asset_id"],)) if p["name"] and p["name"] in (f["title"] or "")][:20]
    pb = "patch_windows" if win else "patch_linux"
    st = dt.datetime.fromisoformat(start.replace("T", " ")) if start else None
    cid = _new_change(f, f"Patch {f['aname']}: {f['ref']}", _fdesc(f) + f"\n\nPlaybook: {pb}.yml (packages: {', '.join(pkgs) or 'all security updates'}; reboot={'yes' if reboot else 'no'})", u, st,
                      backout="Restore from pre-change snapshot/backup; apt/dnf history undo.")
    job = {"ip": f["aip"], "host": f["aip"], "packages": pkgs, "reboot": bool(reboot), "cred_id": cred_id or None, "finding_id": fid}
    pj = runner.queue_preview(cid, pb, job); rj = runner.queue_job(cid, pb, job)
    audit(u, f"patch change #{cid} for finding #{fid} (preview job #{pj}, run job #{rj} after approval)")
    return go(f"/findings/{fid}", f"Change #{cid} created with {pb}.yml — dry-run preview job #{pj} queued now; job #{rj} runs after approval")

def _linux_fix_gate(f, u, confirm):
    """Per-rule Linux fixes (LS-03): (fix row or None, problem text). Admin + the rule's explicit confirmations are required; findings from older scans (whole-scan playbook) are refused."""
    from .compliance import linux_remediation as lr
    if f["source"] not in ("oscap", "linux-evidence"): return None, ""
    fx = lr.fix_for_finding(f)
    if not fx: return None, "this finding has no per-rule fix stored - re-run the Linux compliance scan (MMIT no longer runs the whole-scan playbook for one finding)"
    if not (u.get("is_platform_admin") or u.get("is_admin")): return fx, "Linux fixes are queued by an administrator only (use Export on the fix page to take the fix elsewhere)"
    ok, why = lr.check_gate(fx, True, set(confirm)); return fx, ("" if ok else why)

@router.post("/findings/{fid}/remediate")
def finding_remediate(fid: int, u=Depends(user), cred_id: str = Form(""), confirm: list[str] = Form([]), confirm_apply: str = Form("")):
    require(u, *SCAN_ROLES); f = _fget(fid)
    if not f["remed"] or f["remed"] == "patch": return go(f"/findings/{fid}", "No auto-remediation playbook for this finding — use Schedule patch")
    fx, why = _linux_fix_gate(f, u, confirm)
    if f["source"] in ("oscap", "linux-evidence"):
        if why: return go(f"/findings/{fid}", "Not queued: " + why)
        if not confirm_apply: return go(f"/findings/{fid}", "Not queued: tick 'I understand this queues a change that can modify the host'")
        audit(u, f"linux per-rule remediation requested for finding #{fid} rule {f['ref']} (confirm: {','.join(sorted(confirm)) or 'none'})")
    pb = f["remed"]
    cid = _new_change(f, f"Auto-remediate {f['aname']}: {f['ref']}", _fdesc(f) + f"\n\nOpenSCAP-generated Ansible remediation: {os.path.basename(pb)} (failed rules from scan job #{f['last_job']}).", u,
                      backout="Revert with the pre-change backup; the playbook is idempotent and re-running a compliance scan verifies the result.")
    job = {"ip": f["aip"], "host": f["aip"], "cred_id": cred_id or None, "finding_id": fid}
    pj = runner.queue_preview(cid, pb, job); rj = runner.queue_job(cid, pb, job)
    audit(u, f"remediation change #{cid} for finding #{fid}")
    return go(f"/findings/{fid}", f"Change #{cid}: --check preview job #{pj} queued; real run job #{rj} only after the change is approved (and Settings → Ansible live is on)")

@router.post("/findings/{fid}/case")
def finding_case(fid: int, u=Depends(user), vendor_id: str = Form("")):
    f = _fget(fid)
    if f["case_id"]: return RedirectResponse(f"/cases/{f['case_id']}", 303)
    vid = int(vendor_id) if vendor_id else ((q("SELECT id FROM vendors WHERE name LIKE ?", (f"%{(f['avendor'] or '?').split()[0]}%",), one=True) or {}).get("id"))
    csid = ex("INSERT INTO vendor_cases(vendor_id,ticket_id,asset_id,severity,status,summary,created,updated) VALUES(?,?,?,?,?,?,?,?)",
              (vid, f["ticket_id"], f["asset_id"], {"Critical": "S1", "High": "S2"}.get(f["severity"], "S3"), "Draft", _fdesc(f), now(), now()))
    ex("UPDATE findings SET case_id=? WHERE id=?", (csid, fid)); audit(u, f"draft vendor case #{csid} from finding #{fid} (not submitted)")
    return go(f"/findings/{fid}", f"Draft vendor case #{csid} created — review and submit it yourself from the vendor portal (MMIT never auto-submits)")

# ---------------- Control libraries (STIG / NIST / CCI / 800-171 / FIPS / CIS / SSG) ----------------
import threading
TASKS = {}   # in-memory background content tasks: id -> {name, status, log, started}
def _bg(name, fn, who):
    tid = len(TASKS) + 1; t = TASKS[tid] = dict(id=tid, name=name, status="Running", log=[], started=now(), who=who)
    def prog(m): t["log"].append(f"{dt.datetime.now():%H:%M:%S} {m}")
    def run():
        try: res = fn(prog); t["log"].append(f"✔ {res}"); t["status"] = "Done"; content.auto_assign()
        except Exception as e: t["log"].append(f"❌ {type(e).__name__}: {str(e)[:400]}"); t["status"] = "Failed"
        ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who, f"content task '{name}': {t['status']} {t['log'][-1][:200]}"))
    threading.Thread(target=run, daemon=True).start(); return tid

LIB_ROLES = ("ISSO", "Admin")
@router.get("/library", response_class=HTMLResponse)
def library(request: Request, msg: str = "", kind: str = "", qs: str = "", u=Depends(user)):
    sql = "SELECT f.*, (SELECT COUNT(*) FROM asset_frameworks x WHERE x.framework_id=f.id) nassets FROM frameworks f WHERE 1=1"; args = []
    if kind: sql += " AND f.kind=?"; args.append(kind)
    if qs: sql += " AND (f.name LIKE ? OR f.device_type LIKE ?)"; args += [f"%{qs}%"] * 2
    fws = q(sql + " ORDER BY CASE f.kind WHEN 'nist' THEN 0 WHEN 'fips' THEN 1 WHEN 'stig' THEN 2 WHEN 'ssg' THEN 3 WHEN 'cis' THEN 4 ELSE 5 END, f.name", args)
    counts = {r["kind"]: (r["n"], r["c"]) for r in q("SELECT kind, COUNT(*) n, SUM(n) c FROM frameworks GROUP BY kind")}
    from .p4 import grc as _grc
    rel = _grc.catalog_release()
    return render(request, "library.html", u, nist_rel=rel, nist_old=bool(rel) and tuple(int(x) for x in re.findall(r"\d+", rel)[:3]) < (5, 2, 0), fws=fws, counts=counts, cci=q("SELECT COUNT(*) n FROM cci_map", one=True)["n"], tasks=sorted(TASKS.values(), key=lambda t: -t["id"])[:8],
                  ssg=content.ssg_inventory(), kind=kind, qs=qs, msg=msg, stig_page=content.STIG_LIBRARY_PAGE)

@router.get("/library/tasks")
def library_tasks(u=Depends(user)): return JSONResponse(sorted(TASKS.values(), key=lambda t: -t["id"])[:8])

@router.post("/library/fetch")
def library_fetch(u=Depends(user), what: str = Form(...), only: str = Form("")):
    require(u, *LIB_ROLES)
    if what == "stig":
        def f(p):
            path, meta = content.download_stig_library(progress=p); p(f"importing {os.path.basename(path)} ({meta.get('release_label')})")
            out, errs = content.import_stig_zip(
                open(path, "rb").read(), os.path.basename(path), only or None, p,
                source_url=meta.get("url"), content_sha256=meta.get("sha256"), release_label=meta.get("release_label"))
            return f"{len(out)} STIG benchmarks, {sum(n for _, n in out)} rules, {len(errs)} errors; provenance sha256={meta.get('sha256','')[:12]}…"
    elif what == "nist":
        def f(p):
            r = content.import_nist(p); n = content.import_cci(); return f"{r}; CCI→800-53 mappings: {n}"
    elif what == "ssg": f = lambda p: content.update_ssg(progress=p)
    else: raise HTTPException(400)
    tid = _bg({"stig": "DISA STIG library download + import", "nist": "NIST 800-53 Rev 5 (Release 5.2.0 or later)/baselines/800-171r3 + CCI", "ssg": "SCAP Security Guide update"}[what], f, u["username"])
    return go("/library", f"Background task #{tid} started — progress below")

@router.post("/library/upload")
async def library_upload(u=Depends(user), what: str = Form(...), file: UploadFile = File(...), only: str = Form("")):
    require(u, *LIB_ROLES); data = await sec.read_upload_limited(file); fn = os.path.basename(file.filename or "upload")
    if what == "stig":
        def f(p):
            out, errs = content.import_stig_zip(data, fn, only or None, p); return f"{len(out)} STIG benchmarks, {sum(n for _, n in out)} rules from {fn}; {len(errs)} errors {errs[:3]}"
    elif what == "cis":
        f = lambda p: f"CIS import: {[(t, n) for _, n, t in content.import_cis_upload(data, fn)]}"
    elif what == "csf":   # B-22: NIST CSF 2.0 informative references, previewed before anything is stored
        from .p4 import csf as _csf
        return RedirectResponse("/compliance/csf/import?tok=" + _csf.stage(u, data, fn), 303)
    elif what == "cci": f = lambda p: f"CCI mappings: {content.import_cci(data)}"
    elif what == "ssg": f = lambda p: content.update_ssg(data, p)
    elif what in ("800-53", "LOW", "MODERATE", "HIGH", "800-171r3"):
        os.makedirs(content.CONTENT_DIR, exist_ok=True); open(os.path.join(content.CONTENT_DIR, os.path.basename(content.URLS[what])), "wb").write(data)
        audit(u, f"uploaded OSCAL {what}"); return go("/library", f"Saved {fn} as the offline {what} file — click 'Fetch NIST' to (re)import; it uses local files first")
    else: raise HTTPException(400)
    tid = _bg(f"Upload import ({what}): {fn}", f, u["username"]); return go("/library", f"Importing {fn} in background (task #{tid})")

@router.get("/library/{fid:int}", response_class=HTMLResponse)
def framework_page(fid: int, request: Request, qs: str = "", sev: str = "", msg: str = "", cls: str = "", state: str = "", u=Depends(user)):
    f = q("SELECT * FROM frameworks WHERE id=?", (fid,), one=True)
    if not f: raise HTTPException(404)
    sql, args = "SELECT * FROM fw_controls WHERE framework_id=?", [fid]
    if qs: sql += " AND (ctrl_id LIKE ? OR title LIKE ? OR ccis LIKE ? OR nist LIKE ? OR vuln_id LIKE ? OR rule_id LIKE ?)"; args += [f"%{qs}%"] * 6
    if sev: sql += " AND (severity=? OR baselines LIKE ?)"; args += [sev, f"%{sev}%"]
    if cls in ("A", "B", "C"): sql += " AND ctrl_id IN (SELECT ctrl_id FROM control_class WHERE framework_key=? AND class=?)"; args += [f["key"], cls]
    if state in ("decides", "partial", "none"): sql += " AND ctrl_id IN (SELECT ctrl_id FROM control_class WHERE framework_key=? AND state=?)"; args += [f["key"], state]
    from .p4 import ctrlclass
    ctr = q(sql + " ORDER BY id LIMIT 1500", args)
    assigned = q("SELECT a.id, a.name, a.type, a.ip FROM asset_frameworks x JOIN assets a ON a.id=x.asset_id WHERE x.framework_id=? ORDER BY a.name", (fid,))
    return render(request, "framework.html", u, f=f, ctr=ctr, assigned=[dict(a, sc=content.score(a["id"], fid)) for a in assigned], qs=qs, sev=sev, msg=msg, cc=ctrlclass.class_map(fid), cls=cls, state=state, plat=bool(u.get("is_platform_admin")), class_labels=ctrlclass.LABEL, bases=ctrlclass.BASES,
                  assets=q("SELECT id,name,type,ip FROM assets ORDER BY name"), sites=[r["site"] for r in q("SELECT DISTINCT site FROM assets WHERE site IS NOT NULL AND site!=''")],
                  atypes=[r["type"] for r in q("SELECT DISTINCT type FROM assets WHERE type IS NOT NULL")])

@router.post("/library/{fid}/assign")
async def framework_assign(fid: int, request: Request, u=Depends(user)):
    require(u, *LIB_ROLES, "Server", "Network"); f = await request.form(); ids = set(f.getlist("assets"))
    for k, sql_a in (("type", "SELECT id FROM assets WHERE type=?"), ("site", "SELECT id FROM assets WHERE site=?"), ("group", "SELECT id FROM assets WHERE owner_group=?")):
        if f.get(k): ids |= {str(r["id"]) for r in q(sql_a, (f.get(k),))}
    if f.get("auto"):
        fw = q("SELECT device_type FROM frameworks WHERE id=?", (fid,), one=True)
        ids |= {str(a["id"]) for a in q("SELECT * FROM assets") if fw["device_type"] and content.asset_matches(a, fw["device_type"])}
    content.assign(fid, ids); audit(u, f"assigned framework #{fid} to {len(ids)} assets"); return go(f"/library/{fid}", f"Assigned to {len(ids)} assets")

@router.post("/library/{fid}/unassign/{aid}")
def framework_unassign(fid: int, aid: int, u=Depends(user)):
    require(u, *LIB_ROLES, "Server", "Network"); content.unassign(fid, aid); audit(u, f"unassigned framework #{fid} from asset #{aid}"); return go(f"/library/{fid}", "Removed")

@router.get("/checklist/{aid}/{fid}", response_class=HTMLResponse)
def checklist(aid: int, fid: int, request: Request, st: str = "", sev: str = "", qs: str = "", msg: str = "", u=Depends(user)):
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True); f = q("SELECT * FROM frameworks WHERE id=?", (fid,), one=True)
    if not a or not f: raise HTTPException(404)
    rows = content._rows_for(aid, fid)
    if st: rows = [r for r in rows if r["status"] == st]
    if sev: rows = [r for r in rows if r["severity"] == sev]
    if qs: rows = [r for r in rows if qs.lower() in " ".join(str(r[k] or "") for k in ("ctrl_id", "vuln_id", "title", "ccis", "nist")).lower()]
    meta = {r["control_pk"]: r for r in q("SELECT control_pk, source, evidence, who, ts FROM checklist WHERE asset_id=?", (aid,))}
    return render(request, "checklist.html", u, a=a, f=f, rows=rows[:800], nrows=len(rows), meta=meta, sc=content.score(aid, fid), labels=content.LABEL, statuses=content.STATUSES,
                  st=st, sev=sev, qs=qs, msg=msg, hist=q("SELECT h.*, c.ctrl_id FROM checklist_history h JOIN fw_controls c ON c.id=h.control_pk WHERE h.asset_id=? AND c.framework_id=? ORDER BY h.id DESC LIMIT 30", (aid, fid)))

@router.post("/checklist/{aid}/{fid}")
async def checklist_save(aid: int, fid: int, request: Request, u=Depends(user)):
    require(u, "ISSO", "Server", "Network", "Admin"); f = await request.form(); n = 0
    bulk = f.get("bulk_status"); sel = set(f.getlist("sel"))
    for k in f.keys():
        if not k.startswith("st_"): continue
        pk = int(k[3:]); new = bulk if (bulk and str(pk) in sel) else f.get(k)
        com, evd = f.get(f"c_{pk}") or None, f.get(f"e_{pk}") or None
        old = q("SELECT status, comments, evidence FROM checklist WHERE asset_id=? AND control_pk=?", (aid, pk), one=True) or {"status": "Not_Reviewed", "comments": None, "evidence": None}
        if new != old["status"] or (com or None) != old["comments"] or (evd or None) != old["evidence"]:
            content.set_status(aid, pk, new, u["username"], "manual-override", comments=com, evidence=evd); n += 1
    audit(u, f"checklist asset #{aid} framework #{fid}: {n} rows updated")
    return go(f"/checklist/{aid}/{fid}?{request.url.query}", f"{n} rows saved")

@router.get("/checklist/{aid}/{fid}/export")
def checklist_export(aid: int, fid: int, fmt: str = "ckl", u=Depends(user)):
    a = q("SELECT name FROM assets WHERE id=?", (aid,), one=True); f = q("SELECT key FROM frameworks WHERE id=?", (fid,), one=True)
    base = re.sub(r"\W+", "_", f"{a['name']}_{f['key']}")[:90]
    if fmt == "ckl": data, mime = content.export_ckl(aid, fid), "application/xml"
    elif fmt == "cklb": data, mime = content.export_cklb(aid, fid), "application/json"
    elif fmt == "xlsx": data, mime = content.export_xlsx(aid, fid), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else: raise HTTPException(400)
    audit(u, f"exported checklist {base}.{fmt}")
    return StreamingResponse(iter([data]), media_type=mime, headers={"Content-Disposition": f"attachment; filename={base}.{fmt}"})

@router.get("/frameworks", response_class=HTMLResponse)
def rollups(request: Request, baseline: str = "MODERATE", asset: str = "", u=Depends(user)):
    fws = q("SELECT f.id, f.name, f.kind, f.n FROM frameworks f WHERE EXISTS(SELECT 1 FROM asset_frameworks x WHERE x.framework_id=f.id) ORDER BY f.kind, f.name")
    rows = []
    for f in fws:
        d = {r["st"]: r["n"] for r in q("""SELECT COALESCE(k.status,'Not_Reviewed') st, COUNT(*) n FROM asset_frameworks af JOIN fw_controls c ON c.framework_id=af.framework_id
                                          LEFT JOIN checklist k ON k.asset_id=af.asset_id AND k.control_pk=c.id WHERE af.framework_id=? GROUP BY st""", (f["id"],))}
        done = d.get("NotAFinding", 0) + d.get("Open", 0)
        rows.append(dict(f, assets=q("SELECT COUNT(*) n FROM asset_frameworks WHERE framework_id=?", (f["id"],), one=True)["n"], open=d.get("Open", 0), naf=d.get("NotAFinding", 0),
                         na=d.get("Not_Applicable", 0), nr=d.get("Not_Reviewed", 0), pct=round(100 * d.get("NotAFinding", 0) / done) if done else None))
    cat1 = q("""SELECT a.id aid, a.name, c.ctrl_id, c.title, f.id fid, f.name fname FROM checklist k JOIN fw_controls c ON c.id=k.control_pk JOIN frameworks f ON f.id=c.framework_id JOIN assets a ON a.id=k.asset_id
                WHERE k.status='Open' AND c.severity='CAT I' ORDER BY a.name LIMIT 100""")
    nist = content.nist_rollup(int(asset) if asset else None, baseline or None)
    fams = {}
    for r in nist: fm = fams.setdefault(r["ctl"].split("-")[0], {"Open": 0, "Satisfied": 0, "Not Reviewed": 0}); fm[r["st"]] += 1
    in171 = q("SELECT COUNT(*) n FROM fw_controls c JOIN frameworks f ON f.id=c.framework_id WHERE f.key='nist:800-171r3'", one=True)["n"]
    return render(request, "rollups.html", u, rows=rows, cat1=cat1, nist=nist, fams=fams, baseline=baseline, asset=asset, in171=in171,
                  assets=q("SELECT DISTINCT a.id, a.name FROM asset_frameworks x JOIN assets a ON a.id=x.asset_id ORDER BY a.name"),
                  per_asset=[dict(a, sc=content.score(a["id"])) for a in q("SELECT DISTINCT a.id, a.name, a.type FROM asset_frameworks x JOIN assets a ON a.id=x.asset_id ORDER BY a.name LIMIT 300")])

# ---------------- SNMP vendor library ----------------
from . import snmplib
def _srv_ip(request, server=""):
    from .main_p2 import base_url
    from .db import q as _q
    s = server or (_q("SELECT v FROM settings WHERE k='mmit_server_ip'", one=True) or {}).get("v")
    return s or base_url(request).split("//")[-1].split(":")[0].split("/")[0]

@router.get("/monitoring/library", response_class=HTMLResponse)
def snmp_library(request: Request, vendor: str = "", cat: str = "", server: str = "", ver: str = "3", user_: str = Query("mmit", alias="user"), u=Depends(user)):
    srv = _srv_ip(request, server); vs = [v for v in snmplib.V.values() if not cat or v["cat"] == cat]
    sel = snmplib.V.get(vendor)
    ver = "3"  # SNMPv3 only
    return render(request, "snmp_library.html", u, vs=vs, cats=snmplib.CATS, cat=cat, sel=sel, srv=srv, ver=ver, v3user=user_, results=None, msg="",
                  cfg=snmplib.render_cfg(vendor, srv, user_, version="3") if sel else "", assets=q("SELECT id,name,ip FROM assets WHERE ip IS NOT NULL AND ip!='' ORDER BY name"))

@router.post("/monitoring/library/server")
def snmp_library_server(u=Depends(user), server: str = Form(...)):
    require(u, "Admin", "Network"); import ipaddress; ipaddress.ip_address(server.strip())
    from .main_p2 import setset
    setset("mmit_server_ip", server.strip()); audit(u, f"MMIT server IP for device configs = {server}"); return go("/monitoring/library", f"Configs now restrict SNMP to {server}")

@router.post("/monitoring/library/test", response_class=HTMLResponse)
async def snmp_library_test(request: Request, u=Depends(user)):
    require(u, "Network", "Server", "Admin"); f = dict(await request.form()); key = f.get("vendor")
    if key not in snmplib.V: raise HTTPException(400)
    from .main_p2 import _snmp_cfg
    import ipaddress
    tg = f.get("target", "").strip(); port = 161
    if tg.count(":") == 1: tg, port = tg.split(":"); port = int(port) if port.isdigit() and 0 < int(port) < 65536 else 161
    try: ip = str(ipaddress.ip_address(tg))
    except ValueError: return go(f"/monitoring/library?vendor={key}", "Enter a single device IP (optionally ip:port) to test")
    try:
        cfg = _snmp_cfg(f)
    except ValueError as e:
        return go(f"/monitoring/library?vendor={key}", str(e))
    sel = snmplib.V[key]
    try: res = await snmplib.probe(ip, cfg, sel["oids"], port=port)
    except Exception as e: res = [("error", "", f"— {type(e).__name__}: {str(e)[:150]}")]
    good = sum(1 for r in res if not r[2].startswith("—"))
    msg = f"✅ {ip} answered {good}/{len(res)} OIDs" if good else f"❌ No SNMP answer from {ip} — check UDP/161 ACLs allow this server, v3 user/passphrases and the config below."
    audit(u, f"SNMP library test {key} {ip} v{cfg['version']}: {good}/{len(res)} OIDs (secrets not logged)")
    srv = _srv_ip(request)
    return render(request, "snmp_library.html", u, vs=list(snmplib.V.values()), cats=snmplib.CATS, cat="", sel=sel, srv=srv, ver=cfg["version"], v3user=cfg.get("user") or "mmit",
                  results=res, msg=msg, cfg=snmplib.render_cfg(key, srv, cfg.get("user") or "mmit", version=cfg["version"]), assets=q("SELECT id,name,ip FROM assets WHERE ip IS NOT NULL AND ip!='' ORDER BY name"), target=ip)

# ---------------- Tickets: notes (internal / customer-visible), attachments, edit history, timeline, change links ----------------
ATT_DIR = os.path.join(DATA_DIR, "attachments"); MAX_ATT = 25 * 1024 * 1024
def _is_customer(u): return _nav.is_customer_only(u)
def _ticket_or_404(tid, u):
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not t or (_is_customer(u) and t["requester"] != u["username"]): raise HTTPException(404)
    return t
def _sysnote(tid, who, text): ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), who, text, "system", "internal"))

@router.get("/tickets/{tid}", response_class=HTMLResponse)
def ticket_page(request: Request, tid: int, u=Depends(user)):
    t = _ticket_or_404(tid, u); cust = _is_customer(u)
    notes = q("SELECT * FROM ticket_notes WHERE ticket_id=? AND visibility='customer' ORDER BY ts, id", (tid,)) if cust else q("SELECT * FROM ticket_notes WHERE ticket_id=? ORDER BY ts, id", (tid,))
    atts = q("SELECT * FROM ticket_attachments WHERE ticket_id=? ORDER BY id", (tid,))
    if cust: vis = {n["id"] for n in notes}; atts = [a for a in atts if a["note_id"] in vis]
    byn = {}
    for a in atts: byn.setdefault(a["note_id"], []).append(a)
    hist = {}
    for h in q("SELECT h.* FROM note_history h JOIN ticket_notes n ON n.id=h.note_id WHERE n.ticket_id=? ORDER BY h.id", (tid,)): hist.setdefault(h["note_id"], []).append(h)
    links = q("SELECT c.* FROM ticket_changes x JOIN changes c ON c.id=x.change_id WHERE x.ticket_id=? ORDER BY c.id", (tid,))
    lf, lf_done = linked_findings("ticket", tid) if not cust else ([], False); fq = request.query_params.get("fq", "")
    from .p4.custdir import charge_codes_for
    charge_codes = charge_codes_for(t.get("org_id"), active_only=True) if t.get("org_id") else []
    from .p4 import catfulfill as _cf; return render(request, "ticket.html", u, fulfillment=_cf.fulfillment_for_ticket(tid), life=remed.agg_lifecycle(lf) if lf else None, creds=q("SELECT id,name,kind FROM vault_creds ORDER BY name") if not cust else [], lf=lf, lf_done=lf_done, fq=fq, fcand=finding_candidates(fq, {r["id"] for r in lf}) if not cust else [], sevc=SEV_COLOR, t=t, charge_codes=charge_codes, notes=notes, atts=byn, hist=hist, links=links, cust=cust, users=q("SELECT username,name FROM users"), new=request.query_params.get("new"),
                  msg=request.query_params.get("msg", ""), open_changes=q("SELECT id,title,status FROM changes WHERE status NOT IN ('Completed','Cancelled','Rejected') ORDER BY id DESC LIMIT 200"))

@router.post("/tickets/{tid}/notes")
async def ticket_note_add(tid: int, request: Request, u=Depends(user)):
    t = _ticket_or_404(tid, u); f = await request.form(); text = (f.get("note") or "").strip()
    vis = "customer" if _is_customer(u) or f.get("visibility") == "customer" else "internal"
    files = [x for x in f.getlist("files") if getattr(x, "filename", "")]
    if not text and not files: return go(f"/tickets/{tid}", "Write a note or attach a file")
    nid = ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], text or "(attachment)", "note", vis))
    os.makedirs(os.path.join(ATT_DIR, str(tid)), exist_ok=True)
    for up in files:
        data = await sec.read_upload_limited(up)
        if len(data) > MAX_ATT: return go(f"/tickets/{tid}", f"{up.filename} is over 25 MB — not attached")
        fn = re.sub(r"[^\w.\- ]", "_", os.path.basename(up.filename))[:120]; path = os.path.join(ATT_DIR, str(tid), f"{nid}_{fn}")
        open(path, "wb").write(data)
        ex("INSERT INTO ticket_attachments(ticket_id,note_id,fname,path,size,mime,who,ts) VALUES(?,?,?,?,?,?,?,?)", (tid, nid, fn, path, len(data), up.content_type or "application/octet-stream", u["username"], now()))
    audit(u, f"ticket {tid} note #{nid} ({vis}, {len(files)} attachments)")
    return go(f"/tickets/{tid}", f"{'Customer-visible' if vis == 'customer' else 'Internal'} note added" + (f" with {len(files)} attachment(s)" if files else ""))

@router.post("/tickets/{tid}/notes/{nid}/edit")
def ticket_note_edit(tid: int, nid: int, u=Depends(user), note: str = Form(...), visibility: str = Form("")):
    _ticket_or_404(tid, u); n = q("SELECT * FROM ticket_notes WHERE id=? AND ticket_id=?", (nid, tid), one=True)
    if not n or n["kind"] == "system": raise HTTPException(404)
    if n["author"] != u["username"] and not u.get("is_admin"): raise HTTPException(403, "Only the author or an Admin can edit a note")
    vis = n["visibility"] if _is_customer(u) or visibility not in ("internal", "customer") else visibility
    ex("INSERT INTO note_history(note_id,old,who,ts) VALUES(?,?,?,?)", (nid, f"[{n['visibility']}] {n['note']}", u["username"], now()))
    ex("UPDATE ticket_notes SET note=?, visibility=?, edited=? WHERE id=?", (note.strip(), vis, now(), nid)); audit(u, f"ticket {tid} note #{nid} edited")
    return go(f"/tickets/{tid}", "Note updated (previous version kept in edit history)")

@router.get("/tickets/{tid}/attachments/{att}")
def ticket_attachment(tid: int, att: int, u=Depends(user)):
    _ticket_or_404(tid, u); a = q("SELECT a.*, n.visibility FROM ticket_attachments a LEFT JOIN ticket_notes n ON n.id=a.note_id WHERE a.id=? AND a.ticket_id=?", (att, tid), one=True)
    if not a or (_is_customer(u) and a["visibility"] != "customer"): raise HTTPException(404)
    if not os.path.realpath(a["path"]).startswith(os.path.realpath(ATT_DIR)) or not os.path.exists(a["path"]): raise HTTPException(404)
    return FileResponse(a["path"], filename=a["fname"], media_type=a["mime"] or "application/octet-stream")

@router.post("/tickets/{tid}/link")
def ticket_link(tid: int, u=Depends(user), change_id: int = Form(...)):
    if _is_customer(u): raise HTTPException(403)
    _ticket_or_404(tid, u)
    if not q("SELECT 1 FROM changes WHERE id=?", (change_id,), one=True): return go(f"/tickets/{tid}", f"Change #{change_id} not found")
    ex("INSERT OR IGNORE INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (tid, change_id)); _sysnote(tid, u["username"], f"linked to change #{change_id}")
    audit(u, f"ticket {tid} linked change {change_id}"); return go(f"/tickets/{tid}", f"Linked change #{change_id}")

@router.post("/tickets/{tid}/unlink/{cid}")
def ticket_unlink(tid: int, cid: int, u=Depends(user), back: str = Form("")):
    if _is_customer(u): raise HTTPException(403)
    ex("DELETE FROM ticket_changes WHERE ticket_id=? AND change_id=?", (tid, cid)); ex("UPDATE tickets SET change_id=NULL WHERE id=? AND change_id=?", (tid, cid)); ex("UPDATE changes SET ticket_id=NULL WHERE id=? AND ticket_id=?", (cid, tid))
    _sysnote(tid, u["username"], f"unlinked change #{cid}"); audit(u, f"ticket {tid} unlinked change {cid}")
    return go(back if back.startswith("/changes/") else f"/tickets/{tid}", f"Unlinked ticket #{tid} ↔ change #{cid}")

@router.post("/tickets/{tid}/new-change")
def ticket_new_change(tid: int, u=Depends(user), change_type: str = Form("Normal"), owner_group: str = Form("")):
    if _is_customer(u): raise HTTPException(403)
    t = _ticket_or_404(tid, u)
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,ticket_id,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (t["title"], f"From ticket #{tid}:\n{t['description'] or ''}", change_type, "Medium", u["username"], "Draft", tid, t.get("org_id")))  # same customer as the ticket
    _add_approvals(cid, owner_group or t["group_name"] or "Network"); ex("INSERT OR IGNORE INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (tid, cid))
    _sysnote(tid, u["username"], f"created change #{cid}"); audit(u, f"change {cid} created from ticket {tid}"); return go(f"/changes/{cid}", f"Change #{cid} created from ticket #{tid} — add affected assets and a window")

# ---------------- Changes: affected items (assets / circuits / services), impact, conflicts, ticket links ----------------
import ipaddress
KIND_TABLE = {"asset": ("assets", "name"), "circuit": ("circuits", "carrier || ' ' || circuit_id"), "service": ("applications", "name")}
def _crit(a):
    if a.get("criticality"): return a["criticality"]
    t = (a.get("type") or "").lower()
    return "High" if any(k in t for k in ("firewall", "router", "switch", "hypervisor", "storage", "load", "fabric", "core")) else "Medium" if "server" in t else "Low"

def change_items(cid):
    out = {"asset": [], "circuit": [], "service": []}
    for x in q("SELECT * FROM change_items WHERE change_id=? ORDER BY kind, ref_id", (cid,)):
        if x["kind"] == "asset":
            a = q("SELECT id,name,type,ip,site,owner_group,criticality FROM assets WHERE id=?", (x["ref_id"],), one=True)
            if a: out["asset"].append(dict(a, crit=_crit(a)))
        elif x["kind"] == "circuit":
            c = q("SELECT id, carrier, circuit_id, ctype, a_site, z_site, asset_id, support_phone FROM circuits WHERE id=?", (x["ref_id"],), one=True)
            if c: out["circuit"].append(c)
        elif x["kind"] == "service":
            s = q("SELECT id, name, owner_group FROM applications WHERE id=?", (x["ref_id"],), one=True)
            if s: out["service"].append(s)
    return out

def impact(cid, items=None):
    it = items or change_items(cid); A = it["asset"]
    by = lambda k: sorted({(a.get(k) or "—") for a in A})
    count = lambda k: {v: sum(1 for a in A if (a.get(k) or "—") == v) for v in by(k)}
    owners = sorted({a["owner_group"] for a in A if a.get("owner_group")} | {s["owner_group"] for s in it["service"] if s.get("owner_group")})
    emails = sorted({r["email"] for r in q("SELECT DISTINCT email, groups FROM users WHERE email IS NOT NULL AND email!=''") if any(g in (r.get("groups") or "") for g in owners)}) if owners else []
    return dict(n_assets=len(A), n_circuits=len(it["circuit"]), n_services=len(it["service"]), by_type=count("type"), by_crit=count("crit"), by_site=count("site"), owners=owners, emails=emails,
                high=sum(1 for a in A if a["crit"] == "High"))

def conflicts(cid):
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    if not c or not c["start"] or not c["end"]: return [], []
    others = q("""SELECT * FROM changes WHERE id!=? AND start IS NOT NULL AND end IS NOT NULL AND start < ? AND end > ? AND status NOT IN ('Cancelled','Rejected','Completed','Failed - Backed Out')""", (cid, c["end"], c["start"]))
    mine = {(x["kind"], x["ref_id"]) for x in q("SELECT kind, ref_id FROM change_items WHERE change_id=?", (cid,))}
    hard, soft = [], []
    for o in others:
        shared = mine & {(x["kind"], x["ref_id"]) for x in q("SELECT kind, ref_id FROM change_items WHERE change_id=?", (o["id"],))}
        (hard if shared else soft).append(dict(o, shared=len(shared)))
    return hard, soft

@router.get("/changes/{cid}", response_class=HTMLResponse)
def change_page(request: Request, cid: int, qs: str = "", u=Depends(user)):
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    if not c: raise HTTPException(404)
    it = change_items(cid); hard, soft = conflicts(cid)
    cand = []
    if qs:
        like = f"%{qs}%"
        cand = q("SELECT id,name,type,ip,site,owner_group FROM assets WHERE name LIKE ? OR ip LIKE ? OR type LIKE ? OR vendor LIKE ? OR model LIKE ? OR tags LIKE ? ORDER BY name LIMIT 200", [like] * 6)
    lf, lf_done = linked_findings("change", cid); fq = request.query_params.get("fq", "")
    from .p4 import catfulfill as _cf, servicedep as _sd; return render(request, "change.html", u, fulfillment=_cf.fulfillment_for_change(cid), blast=_sd.change_blast_radius(cid, org_id=c.get("org_id")), life=remed.agg_lifecycle(lf) if lf else None, lf=lf, lf_done=lf_done, fq=fq, fcand=finding_candidates(fq, {r["id"] for r in lf}), sevc=SEV_COLOR, c=c, steps=q("SELECT * FROM change_approvals WHERE change_id=? ORDER BY step", (cid,)), it=it, imp=impact(cid, it), hard=hard, soft=soft, qs=qs, cand=cand,
                  tickets=q("SELECT t.* FROM ticket_changes x JOIN tickets t ON t.id=x.ticket_id WHERE x.change_id=? ORDER BY t.id", (cid,)), msg=request.query_params.get("msg", ""),
                  sites=[r["site"] for r in q("SELECT DISTINCT site FROM assets WHERE site IS NOT NULL AND site!='' ORDER BY site")],
                  types=[r["type"] for r in q("SELECT DISTINCT type FROM assets WHERE type IS NOT NULL ORDER BY type")],
                  tags=sorted({t.strip() for r in q("SELECT tags FROM assets WHERE tags IS NOT NULL AND tags!=''") for t in r["tags"].split(",") if t.strip()}),
                  subnets=q("SELECT cidr, COALESCE(vlan_name, description, site) label FROM subnets ORDER BY cidr"),
                  circuits=q("SELECT id, carrier, circuit_id, a_site, z_site FROM circuits ORDER BY carrier"), apps=q("SELECT id, name FROM applications ORDER BY name"))

def _can_edit_change(u): return not _is_customer(u)
@router.post("/changes/{cid}/items")
async def change_items_add(cid: int, request: Request, u=Depends(user)):
    if not _can_edit_change(u): raise HTTPException(403)
    f = await request.form(); ids = {int(x) for x in f.getlist("assets") if str(x).isdigit()}; how = []
    for k, sql_a in (("group", "SELECT id FROM assets WHERE owner_group=?"), ("site", "SELECT id FROM assets WHERE site=?"), ("type", "SELECT id FROM assets WHERE type=?")):
        if f.get(k):
            got = {r["id"] for r in q(sql_a, (f.get(k),))}; ids |= got; how.append(f"{k}={f.get(k)} ({len(got)})")
    if f.get("tag"):
        got = {r["id"] for r in q("SELECT id, tags FROM assets WHERE tags LIKE ?", (f"%{f.get('tag')}%",)) if f.get("tag") in [t.strip() for t in (r["tags"] or "").split(",")]}; ids |= got; how.append(f"tag={f.get('tag')} ({len(got)})")
    if f.get("subnet"):
        try: net = ipaddress.ip_network(f.get("subnet").strip(), strict=False)
        except ValueError: return go(f"/changes/{cid}", "Subnet must be a CIDR like 10.10.0.0/24")
        got = set()
        for r in q("SELECT id, ip FROM assets WHERE ip IS NOT NULL AND ip!=''"):
            try:
                if ipaddress.ip_address(r["ip"]) in net: got.add(r["id"])
            except ValueError: pass
        ids |= got; how.append(f"subnet={net} ({len(got)})")
    n = 0
    for a in ids: n += 1 if ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (cid, "asset", a)) else 0
    for k, field in (("circuit", "circuits"), ("service", "services")):
        for x in f.getlist(field):
            if str(x).isdigit(): ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (cid, k, int(x)))
    if f.get("with_circuits"):   # pull in circuits terminating on selected assets
        for r in (q("SELECT id, asset_id FROM circuits") if ids else []): 
            if r.get("asset_id") in ids: ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (cid, "circuit", r["id"]))
    total = q("SELECT COUNT(*) n FROM change_items WHERE change_id=?", (cid,), one=True)["n"]
    audit(u, f"change {cid}: affected items added ({len(ids)} assets {'; '.join(how)})"); return go(f"/changes/{cid}", f"Added {len(ids)} assets{' via ' + '; '.join(how) if how else ''} — {total} affected items total")

@router.post("/changes/{cid}/items/remove")
def change_items_remove(cid: int, u=Depends(user), kind: str = Form(...), ref_id: int = Form(...)):
    if not _can_edit_change(u): raise HTTPException(403)
    ex("DELETE FROM change_items WHERE change_id=? AND kind=? AND ref_id=?", (cid, kind, ref_id)); audit(u, f"change {cid}: removed {kind} #{ref_id}"); return go(f"/changes/{cid}", "Removed")

@router.post("/changes/{cid}/link")
def change_link(cid: int, u=Depends(user), ticket_id: int = Form(...)):
    if not _can_edit_change(u): raise HTTPException(403)
    if not q("SELECT 1 FROM tickets WHERE id=?", (ticket_id,), one=True): return go(f"/changes/{cid}", f"Ticket #{ticket_id} not found")
    ex("INSERT OR IGNORE INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (ticket_id, cid)); _sysnote(ticket_id, u["username"], f"linked to change #{cid}")
    audit(u, f"change {cid} linked ticket {ticket_id}"); return go(f"/changes/{cid}", f"Linked ticket #{ticket_id}")

@router.post("/changes/{cid}/notify")
def change_notify(cid: int, u=Depends(user)):
    if not _can_edit_change(u): raise HTTPException(403)
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True); imp = impact(cid)
    if not imp["owners"]: return go(f"/changes/{cid}", "No asset/service owners to notify — add affected items first")
    alerts.fire("CHANGE_NOTICE", "info", f"Change #{cid} '{c['title']}' {c['start'] or 'unscheduled'}→{c['end'] or ''} affects {imp['n_assets']} assets ({imp['high']} high-criticality), {imp['n_circuits']} circuits, {imp['n_services']} services. Owners: {', '.join(imp['owners'])}")
    for t in q("SELECT ticket_id FROM ticket_changes WHERE change_id=?", (cid,)): _sysnote(t["ticket_id"], u["username"], f"change #{cid}: owners notified ({', '.join(imp['owners'])})")
    audit(u, f"change {cid}: owner notice to {', '.join(imp['owners'])} ({len(imp['emails'])} users)"); return go(f"/changes/{cid}", f"Notice raised to {', '.join(imp['owners'])} via in-app alerts / your alert rules ({len(imp['emails'])} users)")

@router.post("/assets/{aid}/criticality")
def asset_criticality(aid: int, u=Depends(user), criticality: str = Form(...)):
    require(u, "Server", "Network", "ISSO", "Admin")
    if criticality not in ("High", "Medium", "Low", ""): raise HTTPException(400)
    ex("UPDATE assets SET criticality=? WHERE id=?", (criticality or None, aid)); audit(u, f"asset {aid} criticality={criticality}"); return go(f"/assets/{aid}", "Criticality saved")

# ---------------- Service Store with typed forms + form builder ----------------
from . import forms as fm
from .main import SLA_HOURS
def _store_ctx(items):
    srcs = {}
    for it in items:
        for f in it["form"] + [s for f in it["form"] if f["type"] == "rows" for s in f.get("fields", [])]:
            key = f.get("source") or {"asset": "assets", "user": "users", "group": "groups"}.get(f["type"])
            if f.get("options"): f["_opts"] = [(o, o) for o in f["options"]]
            elif key == "app_roles": f["_opts"] = []
            elif key:
                ck = (key, tuple(f.get("asset_types") or ()))
                if ck not in srcs: srcs[ck] = fm.source_options(key, f.get("asset_types"))
                f["_opts"] = srcs[ck]
    return items

@router.get("/catalog", response_class=HTMLResponse)
def store(request: Request, open_: int = Query(0, alias="open"), u=Depends(user)):
    from .p4 import catfulfill as _cf
    if open_:   # older links such as /catalog?open=3 go to the dedicated request page
        return RedirectResponse(f"/catalog/{int(open_)}", 303)
    items = _cf.list_catalog_items(_cf.user_active_org(u), include_disabled=False)
    for i in items: i["form"] = fm.load(i)
    return render(request, "catalog.html", u, items=_store_ctx(items), open_id=0, errors={}, vals={}, roles=fm.app_roles(), can_admin=u["is_admin"])

def _request_item(cid, u):
    from .p4 import catfulfill as _cf
    item = q("SELECT * FROM catalog WHERE id=?", (cid,), one=True)
    if not item: raise HTTPException(404)
    if not _cf.is_item_enabled(item, _cf.user_active_org(u)):
        raise HTTPException(403, "This catalog item is currently hidden for your organization")
    item["form"] = fm.load(item)
    return item

def _order_org(u, asset_ids, org_id=None):
    """Owner org for a catalog order (ticket + change). Every referenced asset must be visible to the
    requester (else 404, no existence leak) and all must belong to one org. Tenant with no asset refs:
    explicit writable org_id, or their single assigned org. Global admin: asset org, else optional org_id."""
    from .p4 import tenancy as ten
    plat = u.get("is_platform_admin"); sc = None if plat else ten.scope_for_user(u["username"])
    allowed = None if plat else set((sc or {}).get("allowed") or ())
    orgs = set()
    for a in asset_ids or []:
        try: r = ten.q_raw("SELECT org_id FROM assets WHERE id=?", (int(a),))
        except (TypeError, ValueError): raise HTTPException(404, "Asset not found")
        if not r or (allowed is not None and r[0]["org_id"] not in allowed):   # same answer either way: no cross-tenant existence leak
            raise HTTPException(404, "We couldn't find that asset in your organizations. If it should be there, ask an admin to check "
                                     "your organization membership (Admin → Organizations).")
        orgs.add(r[0]["org_id"])
    if len(orgs) > 1: raise HTTPException(400, "Order references assets from more than one organization")
    if orgs:
        oid = orgs.pop()
        if not plat: ten.require_org_access(u, oid, write=True)
        return oid
    if plat: return int(org_id) if str(org_id or "").isdigit() else None
    if org_id not in (None, ""): return ten.require_create_org(u, org_id)
    roles = (sc or {}).get("roles") or {}
    if len(roles) == 1:
        oid = next(iter(roles)); ten.require_org_access(u, oid, write=True); return oid
    raise HTTPException(400, "org_id is required")

@router.post("/catalog/{cid}/order", response_class=HTMLResponse)
async def store_order(request: Request, cid: int, u=Depends(user)):
    from .p4 import catfulfill as _cf, chgctl as _chgctl
    item = q("SELECT * FROM catalog WHERE id=?", (cid,), one=True)
    if not item: raise HTTPException(404)
    active_org = _cf.user_active_org(u)
    if not _cf.is_item_enabled(item, active_org):
        raise HTTPException(403, "This catalog item is currently hidden for your organization")
    form = await request.form(); fields = fm.load(item); data, errors = fm.parse(fields, form); title = (form.get("title") or "").strip()
    if not title: errors["title"] = "Short title is required"
    if not errors:
        from .p4 import hostfw as _hfw
        _herr = _hfw.validate_submission(item, data)
        if _herr: errors["hostfw"] = _herr
    if errors:
        items = _cf.list_catalog_items(active_org, include_disabled=False)
        for i in items: i["form"] = fm.load(i)
        it = dict(item); it["form"] = fields
        r = render(request, "catalog_item.html", u, item=_store_ctx([it])[0], errors=errors, vals=dict(data, title=title), roles=fm.app_roles(), can_admin=u["is_admin"])
        r.status_code = 422; return r
    aids = sorted(fm.asset_ids(fields, data))
    details = fm.to_text(fields, data)
    oid = _order_org(u, aids, form.get("org_id"))
    if not _cf.is_item_enabled(item, oid):
        raise HTTPException(403, "This catalog item is currently hidden for this organization")
    created = dt.datetime.now().replace(microsecond=0); due = created + dt.timedelta(hours=SLA_HOURS[item["priority"]])
    tid = ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,due,catalog_id,form_data,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
             (f"{item['name']}: {title}", details, u["username"], item["group_name"], item["priority"], "New", str(created), str(due), cid, json.dumps(data), oid))
    chg = None
    if item["needs_change"]:
        chg = ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,ticket_id,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                 (f"{item['name']}: {title}", details, "Normal", "Medium", u["username"], None, None, "Draft", "", tid, oid))
        ex("UPDATE tickets SET change_id=? WHERE id=?", (chg, tid))
        ex("INSERT OR IGNORE INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (tid, chg))
        for a in aids: ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (chg, "asset", a))
        sysv = data.get("system", "")
        if isinstance(sysv, str) and sysv.startswith("app:"):
            ap = q("SELECT id FROM applications WHERE name=?", (sysv[4:],), one=True)
            if ap: ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (chg, "service", ap["id"]))
        _chgctl.set_steps(chg, item["group_name"], security_sensitive=_cf._security_sensitive_for(item, data), asset_ids=aids)
    _cf.create_fulfillment_record(
        item, data, org_id=oid, ticket_id=tid, change_id=chg,
        asset_id=aids[0] if aids else None, vendor_inputs=_cf._extract_vendor_inputs(form), actor=u["username"],
    )
    alerts.fire("NEW_TICKET", "info", f"Ticket #{tid} routed to {item['group_name']}: {item['name']}", org_id=oid)
    audit(u, f"ordered {item['name']} -> ticket {tid}"); return RedirectResponse(f"/tickets/{tid}?new=1", 303)

@router.get("/catalog/admin", response_class=HTMLResponse)
def store_admin(request: Request, u=Depends(user)):
    from .p4 import catfulfill as _cf
    require(u, "Admin"); items = q("SELECT c.*, (SELECT COUNT(*) FROM form_versions v WHERE v.catalog_id=c.id) nver FROM catalog c ORDER BY id")
    active_org = _cf.user_active_org(u)
    for i in items:
        i["form"] = fm.load(i)
        i["effective_enabled"] = _cf.is_item_enabled(i, active_org)
        i["fulfillment_mode"] = i.get("fulfillment_mode") or "manual"
    return render(request, "catalog_admin.html", u, items=items, it=None, active_org=active_org, msg=request.query_params.get("msg", ""), types=fm.TYPES, sources=fm.SOURCES, apps=q("SELECT * FROM applications ORDER BY name"))

@router.get("/catalog/{cid}", response_class=HTMLResponse)
def store_item(request: Request, cid: int, u=Depends(user)):
    """Dedicated single-item request page (the tiles on /catalog link here)."""
    item = _request_item(cid, u)
    return render(request, "catalog_item.html", u, item=_store_ctx([item])[0], errors={}, vals={}, roles=fm.app_roles(), can_admin=u["is_admin"])

@router.get("/catalog/admin/{cid}", response_class=HTMLResponse)
def store_admin_item(cid: int, request: Request, u=Depends(user)):
    require(u, "Admin"); it = q("SELECT * FROM catalog WHERE id=?", (cid,), one=True)
    if not it: raise HTTPException(404)
    it["form"] = fm.load(it); prev = dict(it, form=[dict(f) for f in it["form"]]); _store_ctx([prev])
    return render(request, "catalog_admin.html", u, items=None, it=it, prev=prev, roles=fm.app_roles(), msg=request.query_params.get("msg", ""), types=fm.TYPES, sources=fm.SOURCES,
                  fjson=json.dumps(it["form"], indent=1, ensure_ascii=False), versions=q("SELECT id, who, ts, length(fields) n FROM form_versions WHERE catalog_id=? ORDER BY id DESC LIMIT 20", (cid,)))

def _save_form(cid, fields, u, meta=None, extra=None):
    errs = fm.validate_definition(fields)
    if errs: return errs
    ex("UPDATE catalog SET fields=? WHERE id=?", (json.dumps(fields), cid))
    if meta: ex("UPDATE catalog SET name=?, icon=?, description=?, group_name=?, priority=?, needs_change=? WHERE id=?", (*meta, cid))
    if extra: ex("UPDATE catalog SET fulfillment_mode=?, handler_key=?, security_sensitive=?, enabled=? WHERE id=?", (*extra, cid))
    ex("INSERT INTO form_versions(catalog_id,fields,who,ts) VALUES(?,?,?,?)", (cid, json.dumps(fields), u["username"], now())); audit(u, f"store form #{cid} saved ({len(fields)} fields)")
    return []

@router.post("/catalog/admin/{cid}")
async def store_admin_save(cid: int, request: Request, u=Depends(user)):
    require(u, "Admin"); f = await request.form()
    meta = (f.get("name"), f.get("icon") or "📄", f.get("description") or "", f.get("group_name"), f.get("priority") or "P3", 1 if f.get("needs_change") else 0)
    if f.get("mode") == "json":
        try: fields = json.loads(f.get("fields_json") or "[]"); assert isinstance(fields, list)
        except (ValueError, AssertionError): return go(f"/catalog/admin/{cid}", "Invalid JSON — not saved")
    else:
        fields = []; old = {x["name"]: x for x in fm.load(q("SELECT * FROM catalog WHERE id=?", (cid,), one=True))}
        idx = sorted({int(k.split("__")[1]) for k in f.keys() if k.startswith("f__")})
        for i in idx:
            g = lambda k: (f.get(f"f__{i}__{k}") or "").strip()
            if g("delete") or not g("name"): continue
            fd = dict(old.get(g("orig")) or {}); fd.update(name=g("name"), label=g("label") or g("name"), type=g("type") or "text", required=bool(g("required")))
            for k in ("options", "source", "help", "placeholder", "show_if", "multiple", "asset_types"): fd.pop(k, None)
            if g("options"): fd["options"] = [x.strip() for x in g("options").split("|") if x.strip()]
            if g("source"): fd["source"] = g("source")
            if g("asset_types"): fd["asset_types"] = [x.strip() for x in g("asset_types").split(",") if x.strip()]
            if g("help"): fd["help"] = g("help")
            if g("placeholder"): fd["placeholder"] = g("placeholder")
            if g("multiple"): fd["multiple"] = True
            if g("show_field"): fd["show_if"] = {"field": g("show_field"), "in": [x.strip() for x in g("show_in").split("|") if x.strip()]}
            if fd["type"] == "rows":
                try: fd["fields"] = json.loads(g("subfields") or "[]")
                except ValueError: return go(f"/catalog/admin/{cid}", f"Row group '{fd['name']}': sub-fields JSON invalid")
            fd["_order"] = float(g("order") or i); fields.append(fd)
        fields.sort(key=lambda x: x.pop("_order"))
    fmode = f.get("fulfillment_mode") if f.get("fulfillment_mode") in ("manual", "auto_after_approval") else None
    extra = (fmode, (f.get("handler_key") or "").strip() or None, 1 if f.get("security_sensitive") else 0, 1 if f.get("enabled", "1") else 0) if fmode else None
    errs = _save_form(cid, fields, u, meta, extra)
    return go(f"/catalog/admin/{cid}", ("Not saved: " + "; ".join(errs[:5])) if errs else f"Saved form ({len(fields)} fields) — new version recorded")

@router.post("/catalog/admin/{cid}/restore/{vid}")
def store_admin_restore(cid: int, vid: int, u=Depends(user)):
    require(u, "Admin"); v = q("SELECT * FROM form_versions WHERE id=? AND catalog_id=?", (vid, cid), one=True)
    if not v: raise HTTPException(404)
    _save_form(cid, json.loads(v["fields"]), u); return go(f"/catalog/admin/{cid}", f"Restored version #{vid}")

@router.post("/catalog/admin/{cid}/reset")
def store_admin_reset(cid: int, u=Depends(user)):
    require(u, "Admin"); it = q("SELECT name FROM catalog WHERE id=?", (cid,), one=True)
    if it["name"] not in fm.DEFAULTS: return go(f"/catalog/admin/{cid}", "No built-in default for this item")
    _save_form(cid, fm.DEFAULTS[it["name"]], u); return go(f"/catalog/admin/{cid}", "Reset to the built-in default form")

@router.post("/catalog/admin-new")
def store_admin_new(u=Depends(user), name: str = Form(...), group_name: str = Form("Server")):
    require(u, "Admin"); cid = ex("INSERT INTO catalog(name,icon,description,group_name,priority,fields,needs_change) VALUES(?,?,?,?,?,?,?)", (name, "📄", "", group_name, "P3", "[]", 0))
    audit(u, f"store item #{cid} created"); return go(f"/catalog/admin/{cid}", "Item created — add fields")

@router.post("/catalog/admin/{cid}/delete")
def store_admin_delete(cid: int, u=Depends(user)):
    require(u, "Admin"); ex("DELETE FROM catalog WHERE id=?", (cid,)); audit(u, f"store item #{cid} deleted"); return go("/catalog/admin", "Item deleted (existing tickets keep their data)")

@router.post("/applications")
def app_save(u=Depends(user), name: str = Form(...), owner_group: str = Form(""), roles: str = Form(""), app_id: str = Form(""), delete: str = Form("")):
    require(u, "Admin", "ISSO")
    if delete and app_id: ex("DELETE FROM applications WHERE id=?", (int(app_id),))
    elif app_id: ex("UPDATE applications SET name=?, owner_group=?, roles=? WHERE id=?", (name.strip(), owner_group, roles, int(app_id)))
    else: ex("INSERT OR IGNORE INTO applications(name, owner_group, roles) VALUES(?,?,?)", (name.strip(), owner_group, roles))
    audit(u, f"application '{name}' {'deleted' if delete else 'saved'}"); return go("/catalog/admin", f"Application '{name}' {'deleted' if delete else 'saved'}")

# ---------------- ISSO closed-loop remediation ----------------
def _queue_fix(cid, f, cred_id, u):
    """Fix job for one finding: OpenSCAP-generated playbook or patch playbook; --check preview now, real run after approval."""
    if not f["remed"]: return None
    if f["source"] in ("oscap", "linux-evidence"):   # bulk path carries no confirmations: only low-risk per-rule fixes, queued by an administrator
        fx, why = _linux_fix_gate(f, u, [])
        if why or fx["gate"] != "ok":
            remed.event(f["id"], u["username"], "Change", "fix not queued from the ticket: " + (why or "needs the explicit confirmation on the finding's fix page")); return None
    win = "windows" in (f["os_version"] or "").lower()
    pb = (("patch_windows" if win else "patch_linux") if f["remed"] == "patch" else f["remed"])
    job = {"ip": f["aip"], "host": f["aip"], "cred_id": cred_id or None, "finding_id": f["id"], "packages": [], "reboot": False}
    pj = runner.queue_preview(cid, pb, job); rj = runner.queue_job(cid, pb, job)
    remed.event(f["id"], u["username"], "Change", f"change #{cid}: {os.path.basename(pb)} preview job #{pj}, run job #{rj} after approval")
    return pb

@router.post("/tickets/{tid}/remediation-change")
def ticket_remediation_change(tid: int, u=Depends(user), cred_id: str = Form(""), start: str = Form("")):
    require(u, *SCAN_ROLES); t = _ticket_or_404(tid, u)
    fs = [_fget(r["id"], u, write=True) for r in linked_findings("ticket", tid)[0] if r["status"] in ("Open", "Pending Verification") and r["isso_status"] not in ("Verified", "POA&M Approved", "Risk Accepted")]
    if not fs: return go(f"/tickets/{tid}", "No open linked findings to remediate")
    st = dt.datetime.fromisoformat(start.replace("T", " ")) if start else (dt.datetime.now() + dt.timedelta(days=2)).replace(hour=22, minute=0, second=0, microsecond=0)
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,ticket_id,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
             (f"Remediate ticket #{tid}: {t['title'][:90]}", "\n\n-----\n\n".join(_fdesc(f) for f in fs[:50]), "Normal", "Medium", u["username"], str(st)[:16], str(st + dt.timedelta(hours=2))[:16],
              "Pending Approval", "Restore from pre-change backup/snapshot; re-run the verification scan.", tid, t.get("org_id") or fs[0].get("aorg")))
    _add_approvals(cid, t["group_name"] or "Server"); ex("INSERT OR IGNORE INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (tid, cid))
    link_findings("change", cid, [f["id"] for f in fs], u)
    pbs = [p for p in (_queue_fix(cid, f, cred_id, u) for f in fs) if p]
    _sysnote(tid, u["username"], f"Remediation change #{cid} opened with {len(fs)} finding(s); {len(pbs)} automated fix job(s) queued (check-mode preview now, real run after approval)")
    audit(u, f"remediation change #{cid} from ticket #{tid}")
    return go(f"/changes/{cid}", f"Change #{cid} created from ticket #{tid}: {len(fs)} findings, affected assets added, {len(pbs)} fix job(s) queued" + ("" if pbs else " — no automated fix: use Manual Fix / Risk Acceptance on each finding"))

@router.post("/changes/{cid}/verify-scan")
def change_verify_scan(cid: int, u=Depends(user)):
    require(u, *SCAN_ROLES); jid, manual = remed.verification_scan(cid, u["username"]); audit(u, f"verification scan for change #{cid}: job {jid}")
    return go(f"/changes/{cid}", (f"Verification scan #{jid} queued" if jid else "Nothing re-scannable") + (f"; {len(manual)} finding(s) need uploaded evidence" if manual else ""))

@router.post("/findings/{fid}/disposition")
def finding_disposition(fid: int, u=Depends(user), kind: str = Form(...), justification: str = Form(""), milestone: str = Form("")):
    require(u, *SCAN_ROLES)
    try: remed.set_disposition(fid, kind, justification, milestone, u["username"])
    except ValueError as e: return go(f"/findings/{fid}", f"Not saved: {e}")
    audit(u, f"finding #{fid} disposition {kind}"); return go(f"/findings/{fid}", f"{kind} recorded" + (" — run a verification scan or upload evidence for ISSO" if kind == "Manual Fix" else " — sent to the ISSO queue"))

@router.post("/findings/{fid}/evidence")
async def finding_evidence(fid: int, request: Request, u=Depends(user)):
    require(u, *SCAN_ROLES); _fget(fid); f = await request.form(); n = 0
    for up in [x for x in f.getlist("files") if getattr(x, "filename", "")]:
        data = await sec.read_upload_limited(up)
        if len(data) > MAX_ATT: return go(f"/findings/{fid}", f"{up.filename} is over 25 MB")
        remed.add_evidence(fid, up.filename, data, f.get("note") or "", u["username"]); n += 1
    audit(u, f"finding #{fid}: {n} evidence file(s)"); return go(f"/findings/{fid}", f"{n} evidence file(s) attached" if n else "Choose a file")

@router.get("/findings/{fid}/evidence/{eid}")
def finding_evidence_get(fid: int, eid: int, u=Depends(user)):
    _fget(fid)  # enforces asset/org scope via SQL rewrite + 404
    e = q("SELECT * FROM finding_evidence WHERE id=? AND finding_id=?", (eid, fid), one=True)
    if not e or not os.path.realpath(e["path"]).startswith(os.path.realpath(remed.EVID_DIR) + os.sep): raise HTTPException(404)
    return FileResponse(e["path"], filename=e["fname"])

@router.get("/isso", response_class=HTMLResponse)
def isso_dash(request: Request, u=Depends(user)):
    require(u, "ISSO", *SCAN_ROLES); order, stats, buckets = remed.dashboard()
    return render(request, "isso.html", u, order=order, stats=stats, buckets=buckets, rows=remed.queue(), sevc=SEV_COLOR, msg=request.query_params.get("msg", ""),
                  poam=len(remed.poam_rows()), is_isso=u["is_admin"] or "ISSO" in u["group_list"])

@router.post("/isso/decide/{fid}")
def isso_decide(fid: int, u=Depends(user), decision: str = Form(...), comment: str = Form(""), password: str = Form("")):
    require(u, "ISSO")
    if decision not in ("Verified", "Rejected"): raise HTTPException(400)
    try: from .p4 import approvals as _ap
    except ImportError: _ap = None
    if _ap:
        _f = q("SELECT disposition, isso_status FROM findings WHERE id=?", (fid,), one=True)
        if not _f: raise HTTPException(404)
        if _f["isso_status"] == "Pending":
            _k = {"Risk Acceptance": "risk", "POA&M": "poam"}.get(_f["disposition"], "isso")
            if not (decision == "Verified" and not remed.can_verify(q("SELECT * FROM findings WHERE id=?", (fid,), one=True))[0]) and not (decision == "Rejected" and not comment.strip()):
                _sig, _err = _ap.sign(u, password, _k, fid, decision, comment)
                if _err: return go("/isso", f"Finding #{fid}: {_err}")
    try: closed = remed.isso_decide(fid, decision, comment, u["username"])
    except ValueError as e: return go("/isso", f"Finding #{fid}: {e}")
    audit(u, f"ISSO {decision} finding #{fid}: {comment[:120]}")
    return go("/isso", f"Finding #{fid} {decision}" + (f"; ticket(s) {', '.join('#' + str(t) for t in closed)} closed" if closed else ""))

@router.get("/isso/poam.xlsx")
def isso_poam(u=Depends(user)):
    require(u, "ISSO", *SCAN_ROLES); audit(u, "POA&M export")
    return StreamingResponse(iter([remed.poam_xlsx()]), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": "attachment; filename=mmit_poam.xlsx"})

def _package_guard(kind, oid, u):
    """Tenant-isolate evidence packages via the finding's asset org (or ticket org)."""
    from .p4 import tenancy as ten
    if kind == "finding":
        f = _fget(oid, u, write=False); return f
    t = q("SELECT * FROM tickets WHERE id=?", (oid,), one=True)
    if not t: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, t.get("org_id"), write=False)
    return t

@router.get("/remediation/package/{kind}/{oid}.{ext}")
def remediation_package(kind: str, oid: int, ext: str, u=Depends(user)):
    require(u, "ISSO", *SCAN_ROLES)
    if kind not in ("finding", "ticket") or ext not in ("zip", "pdf"): raise HTTPException(404)
    _package_guard(kind, oid, u)
    zb, pdf = remed.package(kind, oid); audit(u, f"evidence package {kind} #{oid} ({ext})")
    data, mime = (zb, "application/zip") if ext == "zip" else (pdf, "application/pdf")
    return StreamingResponse(iter([data]), media_type=mime, headers={"Content-Disposition": f"attachment; filename=mmit_evidence_{kind}_{oid}.{ext}"})

@router.post("/findings/{fid}/poam-item")
def finding_to_poam_item(fid: int, u=Depends(user), plan_id: str = Form(""), milestone: str = Form(""),
                         justification: str = Form(""), create_plan: str = Form("")):
    """If a fix can't be applied: generate/link evidence and create a formal POA&M item (tenant-isolated). No email."""
    require(u, "ISSO", "Admin", "Network", "Server")
    f = _fget(fid, u, write=True)
    from .p4 import poam as P
    oid = f.get("aorg")
    if oid is None and not u.get("is_platform_admin"):
        raise HTTPException(400, "Finding asset has no organization — assign the asset to a tenant first")
    # Ensure disposition POA&M is recorded (justification required)
    just = (justification or f.get("disp_just") or "").strip() or f"Cannot remediate finding #{fid} on {f['aname']}; evidence package attached."
    ms = (milestone or f.get("milestone") or "").strip()
    if not ms:
        return go(f"/findings/{fid}", "Scheduled completion / milestone date is required to create a POA&M item")
    if f.get("disposition") != "POA&M":
        try: remed.set_disposition(fid, "POA&M", just, ms, u["username"])
        except ValueError as e: return go(f"/findings/{fid}", str(e))
    # Pick or create a plan in the same org
    pid = int(plan_id) if str(plan_id).isdigit() else None
    if not pid and create_plan:
        # Create a lightweight plan for this asset's org
        pid = ex("INSERT INTO poam_plans(org_id,system_name,org_display,date_this,date_last_update,date_original,"
                 "tech_resource,created,updated,created_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (oid, f"{f['aname']} POA&M", "", now()[:10], now()[:10], now()[:10],
                  f["owner_group"] or "", now(), now(), u["username"]))
        audit(u, f"poam plan #{pid} auto-created from finding #{fid}")
    if not pid:
        # Prefer existing plan for org
        plans = q("SELECT id, system_name FROM poam_plans WHERE org_id=? ORDER BY id DESC LIMIT 20", (oid,))
        if len(plans) == 1:
            pid = plans[0]["id"]
        elif not plans:
            return go(f"/findings/{fid}", "No POA&M plan in this org — check 'Create plan' or open /poam first")
        else:
            return go(f"/findings/{fid}", "Select a POA&M plan (multiple exist for this org)")
    plan = P._plan_guard(u, pid, write=True)
    if plan["org_id"] != oid and not u.get("is_platform_admin"):
        raise HTTPException(400, "POA&M plan must be in the same organization as the finding's asset")
    # Avoid duplicate items for same finding
    existing = q("SELECT id, item_key FROM poam_items WHERE finding_id=? AND plan_id=?", (fid, pid), one=True)
    if existing:
        return go(f"/poam/{pid}", f"POA&M item {existing['item_key']} already linked to finding #{fid}")
    rl = {"Critical": "High", "High": "High", "Medium": "Med", "Moderate": "Med", "Low": "Low"}.get(f["severity"], "Med")
    key = P._next_item_key(pid)
    comments = f"Evidence package: /remediation/package/finding/{fid}.zip\n{just}"
    iid = ex("INSERT INTO poam_items(plan_id,org_id,item_key,weakness,security_control,poc,resources,scheduled_completion,"
             "milestones,milestone_changes,identified_by,risk_level,est_cost,status,comments,asset_id,finding_id,created,updated,created_by) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (pid, plan["org_id"], key, f["title"][:2000], f.get("ref") or "", f["owner_group"] or "",
              "Staff time", ms, f"Opened from finding #{fid} evidence package {now()[:10]}", "",
              f"{f.get('source') or 'finding'} #{fid}", rl, None, "Ongoing", comments, f["asset_id"], fid,
              now(), now(), u["username"]))
    P._hist(iid, plan["org_id"], u["username"], "milestone", f"Opened from finding #{fid} evidence package")
    P._touch_plan(pid)
    remed.event(fid, u["username"], "Fixed", f"POA&M item {key} created on plan #{pid} from evidence package")
    audit(u, f"poam item {iid} ({key}) from finding #{fid} plan={pid}")
    return go(f"/poam/{pid}", f"POA&M item {key} created from finding #{fid} (evidence package linked in comments)")

# ---------------- CIS Benchmark upload (PDF / CSV / XLSX / ZIP) ----------------
from . import cisimport

@router.post("/cis/upload")
async def cis_upload(u=Depends(user), file: UploadFile = File(...)):
    require(u, *LIB_ROLES); data = await sec.read_upload_limited(file); fn = os.path.basename(file.filename or "upload")
    if not data: return go("/library", "Empty file")
    try: tok = cisimport.stage(data, fn)
    except Exception as e: return go("/library", f"Could not read {fn}: {e}")
    audit(u, f"staged CIS benchmark upload {fn}"); return RedirectResponse(f"/cis/stage/{tok}", 303)

@router.get("/cis/stage/{tok}", response_class=HTMLResponse)
def cis_stage(request: Request, tok: str, u=Depends(user)):
    require(u, *LIB_ROLES)
    try: st = cisimport.load(tok)
    except Exception: raise HTTPException(404)
    prior = {}
    for p in st["parts"]:
        if p["kind"] in ("pdf", "bench"):
            prior[p["fname"]] = q("SELECT id, key, name, version, n, imported FROM frameworks WHERE kind='cis' AND (key LIKE ? OR name=?) ORDER BY imported DESC", (f"cis:{cisimport.slug(p.get('product'))}:%", p.get('name')))
    return render(request, "cis_stage.html", u, tok=tok, st=st, prior=prior, dtypes=cisimport.DEVICE_TYPES, fields=["number", "title", "profile", "assessment", "description",
                  "rationale", "impact", "audit", "remediation", "default", "cis_controls", "references", "mitre", "nist"])

@router.post("/cis/stage/{tok}")
async def cis_commit(request: Request, tok: str, u=Depends(user)):
    require(u, *LIB_ROLES); form = await request.form()
    try: st = cisimport.load(tok)
    except Exception: raise HTTPException(404)
    if form.get("discard"): cisimport.discard(tok); return go("/library", "Upload discarded")
    ch = {}
    for i, p in enumerate(st["parts"]):
        c = {k: (form.get(f"{k}_{i}") or "").strip() for k in ("product", "version", "device_type", "name")}
        c["skip"] = bool(form.get(f"skip_{i}"))
        if p["kind"] == "table" and not c["skip"]:
            c["mapping"] = {f: int(form.get(f"map_{i}_{f}")) for f in cisimport.CSV_GUESS if (form.get(f"map_{i}_{f}") or "").strip().lstrip("-").isdigit() and int(form.get(f"map_{i}_{f}")) >= 0}
            if "number" not in c["mapping"] and "title" not in c["mapping"]: return go(f"/cis/stage/{tok}", f"{p['fname']}: map at least the Number or Title column")
        ch[i] = c
    res = cisimport.commit(tok, ch)
    audit(u, f"imported CIS benchmark(s) {[(k, n) for _, k, n, _, _ in res]}")
    msg = "; ".join(f"{k}: {n} new, {c} updated, {s} unchanged" for _, k, n, c, s in res) or "nothing imported"
    return go(f"/library/{res[0][0]}" if len(res) == 1 else "/library?kind=cis", "CIS import — " + msg)
