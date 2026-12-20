import io, csv, datetime as dt
from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from .db import q
from . import csvsafe
csvsafe.install(); csvsafe.install_xlsx()   # formula guard for every CSV writer and every openpyxl sheet.append

def _t(sql, args=()):
    rows = q(sql, args)
    cols = list(rows[0].keys()) if rows else []
    return cols, [[r[c] for c in cols] for r in rows]

def _licenses_report():
    from .p4 import tenancy as _ten
    cols = ["id", "product", "publisher", "metric", "entitled", "prohibited", "notes"]
    sc = _ten.current()
    try:
        prods = q("SELECT id, name, COALESCE(publisher,'') publisher, COALESCE(metric,'device') metric, COALESCE(prohibited,0) prohibited, COALESCE(notes,'') notes, org_id FROM sam_products ORDER BY lower(name), id")
        ents = q("SELECT product_id, COALESCE(qty,0) qty, org_id FROM sam_entitlements")
        allowed = None
        if isinstance(sc, dict):
            allowed = {int(x) for x in (sc.get("allowed") or set())}
            if not allowed:
                return cols, []
            prods = [p for p in prods if p.get("org_id") is None or p.get("org_id") in allowed]
            ents = [e for e in ents if e.get("org_id") in allowed]
        qty_by = {}
        for e in ents:
            qty_by[e["product_id"]] = qty_by.get(e["product_id"], 0) + int(e.get("qty") or 0)
        rows = [[p["id"], p["name"], p["publisher"], p["metric"], qty_by.get(p["id"], 0), p["prohibited"], p["notes"]] for p in prods]
        return cols, rows
    except Exception:
        return cols, []

REPORTS = {
    "assets": lambda: _t("SELECT a.id,a.name,a.type,a.vendor,a.model,a.os_version,a.serial,a.ip,a.site,a.owner_group,a.eol_date,a.cost,a.status,a.last_seen,a.cpu,a.mem,a.disk, "
                         "(SELECT COUNT(*) FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id WHERE ac.asset_id=a.id AND ac.status='Open') vulns, "
                         "(SELECT COUNT(*) FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id WHERE ac.asset_id=a.id AND c.kev=1 AND ac.status='Open') kev FROM assets a ORDER BY LOWER(a.name), a.id"),
    "eol_budget": lambda: _t("SELECT name,vendor,model,serial,site,owner_group,eol_date,cost, CAST(julianday(eol_date)-julianday('now') AS INT) days_left FROM assets WHERE eol_date IS NOT NULL ORDER BY eol_date"),
    "vulnerabilities": lambda: _t("SELECT a.name asset,c.cve_id,c.cvss,c.severity,c.kev,c.kev_due,a.public_exposed,c.automatable,c.tech_impact,ac.first_seen,ac.bod_due,ac.bod_rule,ac.status,ac.patch_date,c.summary FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id JOIN assets a ON a.id=ac.asset_id ORDER BY ac.bod_due IS NULL, ac.bod_due, c.kev DESC,c.cvss DESC"),
    "tickets": lambda: _t("SELECT t.id,t.title,t.priority,t.status,t.group_name,t.assignee,t.requester,t.created,t.due,t.closed,t.description,cc.code charge_code, COALESCE(t.ticket_key, printf('TKT%07d', t.id)) number, t.ticket_type, COALESCE((SELECT MAX(ts) FROM ticket_notes n WHERE n.ticket_id=t.id), t.created) updated FROM tickets t LEFT JOIN charge_codes cc ON cc.id=t.charge_code_id ORDER BY t.id"),
    "changes": lambda: _t("SELECT c.id,c.title,c.change_type,c.risk,c.status,c.requester,c.start,c.end,c.backout, COALESCE(c.change_key, printf('CHG%07d', c.id)) number, (SELECT group_name FROM change_approvals WHERE change_id=c.id ORDER BY step LIMIT 1) group_name, CASE WHEN c.status='Rejected' THEN 'Rejected' WHEN EXISTS(SELECT 1 FROM change_approvals WHERE change_id=c.id AND decision='Rejected') THEN 'Rejected' WHEN EXISTS(SELECT 1 FROM change_approvals WHERE change_id=c.id AND decision='Pending') THEN 'Requested: ' || (SELECT group_name FROM change_approvals WHERE change_id=c.id AND decision='Pending' ORDER BY step LIMIT 1) WHEN EXISTS(SELECT 1 FROM change_approvals WHERE change_id=c.id) THEN 'Approved' ELSE 'Not yet requested' END approval FROM changes c ORDER BY c.start"),
    "compliance": lambda: _t("SELECT a.name asset,a.type,c.framework,c.control_id,c.title,c.severity,r.status,r.who,r.ts FROM compliance r JOIN assets a ON a.id=r.asset_id JOIN controls c ON c.id=r.control_pk ORDER BY a.name,c.framework"),
    "findings": lambda: _t("SELECT f.id,a.name asset,a.ip,COALESCE(f.kind,'vuln') kind,f.source,f.ref,f.cve,f.port,f.title,f.severity,f.status,f.first_seen,f.last_seen,f.fixed_ts,f.ticket_id,f.change_id,f.case_id,f.evidence,f.solution,f.status_note FROM findings f JOIN assets a ON a.id=f.asset_id ORDER BY f.status!='Open', f.severity, a.name"),
    "scan_jobs": lambda: _t("SELECT id,name,types,status,progress,total,created,started,finished,who,summary FROM scan_jobs ORDER BY id DESC"),
    "ticket_notes": lambda: _t("SELECT n.ticket_id,t.title,n.ts,n.author,COALESCE(n.visibility,'internal') visibility,COALESCE(n.kind,'note') kind,n.note,n.edited,(SELECT COUNT(*) FROM ticket_attachments a WHERE a.note_id=n.id) attachments FROM ticket_notes n JOIN tickets t ON t.id=n.ticket_id ORDER BY n.ticket_id,n.id"),
    "change_assets": lambda: _t("SELECT c.id change_id,c.title,c.start,c.end,c.status,x.kind,x.ref_id,COALESCE(a.name,ci.carrier||' '||ci.circuit_id,ap.name,x.label) item,a.type,COALESCE(a.owner_group,ap.owner_group) owner_group,a.site,a.criticality FROM change_items x JOIN changes c ON c.id=x.change_id LEFT JOIN assets a ON x.kind='asset' AND a.id=x.ref_id LEFT JOIN circuits ci ON x.kind='circuit' AND ci.id=x.ref_id LEFT JOIN applications ap ON x.kind='service' AND ap.id=x.ref_id ORDER BY c.id"),
    "ticket_changes": lambda: _t("SELECT x.ticket_id,t.title ticket,t.status ticket_status,x.change_id,c.title change,c.status change_status,c.start,c.end FROM ticket_changes x JOIN tickets t ON t.id=x.ticket_id JOIN changes c ON c.id=x.change_id ORDER BY x.ticket_id"),
    "finding_links": lambda: _t("SELECT 'ticket' link_type,x.ticket_id link_id,t.title link_title,t.status link_status,f.id finding_id,a.name asset,a.ip,f.severity,f.kind,f.source,f.ref,f.cve,f.title finding,f.status finding_status,f.last_seen,x.who linked_by,x.ts linked_at FROM ticket_findings x JOIN tickets t ON t.id=x.ticket_id JOIN findings f ON f.id=x.finding_id JOIN assets a ON a.id=f.asset_id UNION ALL SELECT 'change',x.change_id,c.title,c.status,f.id,a.name,a.ip,f.severity,f.kind,f.source,f.ref,f.cve,f.title,f.status,f.last_seen,x.who,x.ts FROM change_findings x JOIN changes c ON c.id=x.change_id JOIN findings f ON f.id=x.finding_id JOIN assets a ON a.id=f.asset_id ORDER BY 1,2"),
    "alerts": lambda: _t("SELECT id,ts,kind,severity,message,delivered FROM alerts ORDER BY id DESC"),
    "audit": lambda: _t("SELECT id,ts,who,action,event_type,outcome,src_ip,target FROM audit ORDER BY id DESC"),
    "licenses": _licenses_report,
    "people": lambda: _t("SELECT id, full_name, COALESCE(title,'') title, COALESCE(department,'') department, COALESCE(location,'') location, COALESCE(work_email,'') email, COALESCE(work_phone,'') phone, COALESCE(status,'Active') status, COALESCE(person_type,'Employee') type, COALESCE(start_date,'') start_date FROM people ORDER BY lower(full_name), id"),
}
REPORT_INFO = [("assets", "CMDB / asset inventory", "Everyone"), ("eol_budget", "End-of-life & replacement budget", "Finance, Engineers"),
               ("vulnerabilities", "CVE / KEV exposure by asset", "ISSO, Sysadmins"), ("tickets", "Tickets & SLA", "Managers, PM"),
               ("changes", "Change schedule", "CAB, PM"), ("compliance", "CIS / STIG / FIPS / NIST checklist results", "ISSO, Auditors"),
               ("findings", "Scan findings (CVE, compliance, certs, ports)", "ISSO, Sysadmins"), ("scan_jobs", "Scan job history", "ISSO"),
               ("ticket_notes", "Ticket work notes", "Managers"), ("change_assets", "Changes × affected assets/circuits/services", "CAB"), ("ticket_changes", "Tickets ↔ changes links", "CAB, Managers"), ("finding_links", "Tickets / changes ↔ findings links", "ISSO, CAB"), ("alerts", "Alert history", "Ops"), ("audit", "Audit log (who did what)", "ISSO"), ("licenses", "Software licenses & entitlements", "Finance, Server, ISSO, Auditor"), ("people", "People directory", "HR, Admin, PM, Managers")]


_FILTER_SKIP = ("fmt", "page", "per", "view", "size", "print", "csrf_token")
FORMATS = ("csv", "xlsx", "pdf", "json")

def _deny(u, name, why):
    from .db import ex, now
    try: ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), (u or {}).get("username") or "unknown", f"report: denied key={name} user={(u or {}).get('username') or 'unknown'}"))
    except Exception: pass
    raise HTTPException(403, why)

def authorize(name, u=None):
    """One authorization rule for every way to read a report (/export/<name>, /api/<name>, the viewer, scheduled mail, the catalogue).
    The audit log (and any platform-scope report) is platform-wide: global admin only, tenant users never read it. Portal (customer-only) accounts
    have no report access. A report's groups, when set, limit it to those groups. Other reports are org-scoped through db.SCOPE_HOOK, which
    rewrites the report's SELECT for the signed-in tenant."""
    if u is not None:
        from . import nav as _nav
        if _nav.is_customer_only(u): _deny(u, name, "Reports are for staff accounts")
    from . import reportreg
    reportreg.sync_legacy()
    d = reportreg.REGISTRY.get(name)
    if name == "audit" or (d is not None and d.scope == "platform"):
        from .p4 import tenancy as _ten
        if isinstance(_ten.current(), dict): _deny(u, name, "Audit log export is global-admin only" if name == "audit" else "This report is global-admin only")
    if d is not None and d.groups and u is not None and not u.get("is_platform_admin") and not (set(d.groups) & set(u.get("group_list") or [])): _deny(u, name, "This report is limited to " + ", ".join(d.groups))

def has_query(params):
    return any(k in ("q", "sort", "cols") or k.startswith("f_") for k in (params or {}))

def apply_query(cols, rows, params):
    """Apply the shared query grammar (listquery) to (cols, rows) so an export holds exactly what the filtered list shows. A filter on a column the
    report lacks is a 400, never a silent unfiltered export."""
    from . import reportreg
    params = {k: v for k, v in (params or {}).items() if k not in _FILTER_SKIP}
    if not has_query(params): return cols, rows
    d = reportreg.ReportDef(key="adhoc", title="adhoc", fn=lambda c: [])
    res = reportreg.run(d, params, data=(cols, rows), limit=10 ** 9)
    names = [c.label for c in res.cols]
    return names, [[r.get(c.key) for c in res.cols] for r in res.rows]

def _keep_ids(rows, report, params):
    """Jira / MS Project exports read the base table; keep only the rows whose id survives the active list filters (and the tenant scope)."""
    if not has_query(params): return rows
    cols, frows = apply_query(*REPORTS[report](), {k: v for k, v in params.items() if k not in ("cols", "sort", "dir")})
    ids = {r[cols.index("id")] for r in frows}
    return [r for r in rows if r["id"] in ids]

def _resp(data, mime, fname, rows=None, truncated=False):
    import hashlib
    h = {"Content-Disposition": f"attachment; filename={fname}", "X-Export-SHA256": hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()}
    if rows is not None: h["X-Export-Rows"] = str(rows)
    if truncated: h["X-Export-Truncated"] = "1"
    return StreamingResponse(iter([data]), media_type=mime, headers=h)

def _setting(k, d=""):
    r = q("SELECT v FROM settings WHERE k=?", (k,), one=True); return (r or {}).get("v") or d

def _csv_text(headers, rows):
    b = io.StringIO(); w = csv.writer(b); w.writerow(headers)
    for r in rows: w.writerow(["true" if v is True else "false" if v is False else v for v in r])
    return b.getvalue()

def _now_local():
    from zoneinfo import ZoneInfo
    from . import tzlocal
    z = tzlocal.current(); n = dt.datetime.now(dt.timezone.utc).astimezone(ZoneInfo(z)); return n, n.tzname() or z

def _tenant_logo_path():
    import os
    try:
        from .p4 import tenancy as _ten
        sc = _ten.current()
        if not isinstance(sc, dict) or not sc.get("org_id"): return ""
        r = q("SELECT logo FROM orgs WHERE id=?", (int(sc["org_id"]),), one=True)
        lg = (r or {}).get("logo") or ""
        if not lg or "://" in lg or ".." in lg: return ""
        base = os.path.realpath(os.environ.get("DATA_DIR", "."))
        cand = os.path.realpath(lg if os.path.isabs(lg) else os.path.join(base, lg))
        if cand.startswith(base + os.sep) and os.path.isfile(cand) and os.path.splitext(cand)[1].lower() in (".png", ".jpg", ".jpeg"):
            return cand
    except Exception:
        return ""
    return ""

def _meta(d, res, who, title):
    from . import meta as _m
    n, tz = _now_local(); bi = _m.build_info()
    logo_path = _tenant_logo_path()
    return {"title": title or d.title, "key": d.key, "version": _m.APP_VERSION, "build": bi.get("build_date", ""), "filters": [c["label"] for c in __import__("app.listquery", fromlist=["x"]).crumbs(res.qy, res.allcols, "")],
            "user": who, "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "generated_local": n.strftime("%Y-%m-%d %H:%M ") + tz, "count": len(res.rows),
            "truncated": res.truncated, "marking": _setting("report_marking"), "tz": tz, "stamp": n.strftime("%Y%m%d_%H%M") + "_" + tz, "logo_path": logo_path}

def export(name, fmt, data=None, title=None, raw=False, params=None, who="system"):
    authorize(name)
    from . import reportreg, listquery as lq
    _r = (lambda d, m, f, **k: (d if isinstance(d, bytes) else d.encode(), m, f)) if raw else _resp
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M")
    if fmt == "jira":
        if name != "tickets": raise HTTPException(400, "Jira export is for tickets")
        rows = _keep_ids(q("SELECT * FROM tickets ORDER BY id"), "tickets", params)
        pmap = {"P1": "Highest", "P2": "High", "P3": "Medium", "P4": "Low"}
        smap = {"New": "To Do", "In Progress": "In Progress", "Waiting": "In Progress", "Resolved": "Done", "Closed": "Done"}
        b = io.StringIO(); w = csv.writer(b)
        w.writerow(["Summary", "Description", "Issue Type", "Priority", "Status", "Assignee", "Reporter", "Labels", "Due Date", "Created"])
        for t in rows:
            w.writerow([t["title"], t["description"], "Task", pmap.get(t["priority"], "Medium"), smap.get(t["status"], "To Do"), t["assignee"] or "",
                        t["requester"], "itops-" + (t["group_name"] or "").lower(), (t["due"] or "")[:10], t["created"]])
        return _r(b.getvalue(), "text/csv", f"jira_import_{stamp}.csv")
    if fmt == "msproject":
        src = q("SELECT id, title name, start, end finish, requester res FROM changes WHERE start IS NOT NULL ORDER BY start") if name == "changes" else \
              q("SELECT id, title name, created start, due finish, COALESCE(assignee,group_name) res FROM tickets ORDER BY created")
        src = _keep_ids(src, "changes" if name == "changes" else "tickets", params)
        b = io.StringIO(); w = csv.writer(b); w.writerow(["ID", "Name", "Start", "Finish", "Resource Names", "Outline Level"])
        for i, r in enumerate(src, 1): w.writerow([i, r["name"], r["start"], r["finish"], r["res"], 1])
        return _r(b.getvalue(), "text/csv", f"msproject_{name}_{stamp}.csv")
    if fmt not in FORMATS: raise HTTPException(400, "fmt must be csv, xlsx, pdf, json, jira, msproject")
    reportreg.sync_legacy()
    if data is None and name not in reportreg.REGISTRY: raise HTTPException(404, "unknown report")
    d = reportreg.REGISTRY.get(name) or reportreg.ReportDef(key=name, title=title or name, fn=lambda c: [])
    res = reportreg.run(d, {k: v for k, v in (params or {}).items() if k not in _FILTER_SKIP} if data is None else {}, me=who, data=data)
    m = _meta(d, res, who, title); heads = [c.label for c in res.cols]; vals = [[r.get(c.key) for c in res.cols] for r in res.rows]; base = f"{name}_{m['stamp']}"
    csv_text = _csv_text(heads, vals); m["digest"] = hashlib_sha(csv_text)[:16]
    if fmt == "csv":
        body = ("\ufeff" if _setting("export_csv_bom", "1") != "0" else "") + csv_text
        return _r(body.encode("utf-8"), "text/csv; charset=utf-8", base + ".csv", rows=len(vals), truncated=res.truncated)
    if fmt == "json":
        import json
        doc = {"report": name, "title": m["title"], "generated_utc": m["generated_utc"], "mmit_version": m["version"], "filters": res.qy.raw, "columns": [{"key": c.key, "label": c.label, "type": c.type} for c in res.cols],
               "rows": [{c.key: r.get(c.key) for c in res.cols} for r in res.rows], "count": len(vals), "truncated": res.truncated}
        return _r(json.dumps(doc, default=str, ensure_ascii=False, indent=1).encode(), "application/json", base + ".json", rows=len(vals), truncated=res.truncated)
    if fmt == "xlsx":
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
        wb = Workbook(); ws = wb.active; ws.title = name[:30]; ws.append(heads)
        for c in ws[1]: c.font = Font(bold=True, color="FFFFFF"); c.fill = PatternFill("solid", fgColor="1F3A5F")
        for r in res.rows:
            row = []
            for c in res.cols:
                v = r.get(c.key)
                if c.type == "date" and isinstance(v, str) and len(v) >= 10:
                    try: v = dt.date.fromisoformat(v[:10])
                    except ValueError: pass
                elif c.type in ("money", "num") and isinstance(v, str) and v.strip():
                    try: v = float(v.replace(",", ""))
                    except ValueError: pass
                elif c.type == "int" and isinstance(v, str) and v.strip():
                    try: v = int(v)
                    except ValueError: pass
                elif isinstance(v, str) and len(v) > 32000: v = v[:32000] + " ... (cut at the Excel cell limit)"
                row.append(v)
            ws.append(row)
        for row_cells in ws.iter_rows(min_row=2):
            for cell in row_cells:
                if isinstance(cell.value, str):
                    cell.value = csvsafe.safe_cell(cell.value)
                    cell.data_type = "s"
        for idx, c in enumerate(res.cols, 1):
            if c.type == "date":
                for cell in ws.iter_cols(min_col=idx, max_col=idx, min_row=2):
                    for x in cell: x.number_format = "yyyy-mm-dd"
            elif c.type == "money":
                for cell in ws.iter_cols(min_col=idx, max_col=idx, min_row=2):
                    for x in cell: x.number_format = "#,##0.00"
        ws.auto_filter.ref = ws.dimensions; ws.freeze_panes = "A2"
        for col in ws.columns: ws.column_dimensions[col[0].column_letter].width = min(60, max(10, max(len(str(c.value or "")) for c in col[:200]) + 2))
        ab = wb.create_sheet("About")
        for k, v in (("Report", m["title"]), ("Key", name), ("Filters", "; ".join(m["filters"]) or "none"), ("Generated by", who), ("Generated (UTC)", m["generated_utc"]), ("Generated (local)", m["generated_local"]),
                     ("MMIT version", m["version"]), ("Rows", len(vals)), ("Truncated", "yes: narrow your filters" if res.truncated else "no")): ab.append([k, v])
        ab.column_dimensions["A"].width = 18; ab.column_dimensions["B"].width = 70
        b = io.BytesIO(); wb.save(b)
        return _r(b.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", base + ".xlsx", rows=len(vals), truncated=res.truncated)
    from . import exports_pdf
    return _r(exports_pdf.build(res.cols, res.rows, m), "application/pdf", base + ".pdf", rows=len(vals), truncated=res.truncated)

def hashlib_sha(s):
    import hashlib; return hashlib.sha256(s.encode()).hexdigest()
