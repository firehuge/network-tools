import io, csv, datetime as dt
from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from .db import q

def _t(sql, args=()):
    rows = q(sql, args)
    cols = list(rows[0].keys()) if rows else []
    return cols, [[r[c] for c in cols] for r in rows]

REPORTS = {
    "assets": lambda: _t("SELECT id,name,type,vendor,model,os_version,serial,ip,site,owner_group,eol_date,cost,status,last_seen,cpu,mem,disk FROM assets ORDER BY name"),
    "eol_budget": lambda: _t("SELECT name,vendor,model,serial,site,owner_group,eol_date,cost, CAST(julianday(eol_date)-julianday('now') AS INT) days_left FROM assets WHERE eol_date IS NOT NULL ORDER BY eol_date"),
    "vulnerabilities": lambda: _t("SELECT a.name asset,c.cve_id,c.cvss,c.severity,c.kev,c.kev_due,a.public_exposed,c.automatable,c.tech_impact,ac.first_seen,ac.bod_due,ac.bod_rule,ac.status,ac.patch_date,c.summary FROM asset_cves ac JOIN cves c ON c.cve_id=ac.cve_id JOIN assets a ON a.id=ac.asset_id ORDER BY ac.bod_due IS NULL, ac.bod_due, c.kev DESC,c.cvss DESC"),
    "tickets": lambda: _t("SELECT t.id,t.title,t.priority,t.status,t.group_name,t.assignee,t.requester,t.created,t.due,t.closed,t.description,cc.code charge_code FROM tickets t LEFT JOIN charge_codes cc ON cc.id=t.charge_code_id ORDER BY t.id"),
    "changes": lambda: _t("SELECT id,title,change_type,risk,status,requester,start,end,backout FROM changes ORDER BY start"),
    "compliance": lambda: _t("SELECT a.name asset,a.type,c.framework,c.control_id,c.title,c.severity,r.status,r.who,r.ts FROM compliance r JOIN assets a ON a.id=r.asset_id JOIN controls c ON c.id=r.control_pk ORDER BY a.name,c.framework"),
    "findings": lambda: _t("SELECT f.id,a.name asset,a.ip,COALESCE(f.kind,'vuln') kind,f.source,f.ref,f.cve,f.port,f.title,f.severity,f.status,f.first_seen,f.last_seen,f.fixed_ts,f.ticket_id,f.change_id,f.case_id,f.evidence,f.solution,f.status_note FROM findings f JOIN assets a ON a.id=f.asset_id ORDER BY f.status!='Open', f.severity, a.name"),
    "scan_jobs": lambda: _t("SELECT id,name,types,status,progress,total,created,started,finished,who,summary FROM scan_jobs ORDER BY id DESC"),
    "ticket_notes": lambda: _t("SELECT n.ticket_id,t.title,n.ts,n.author,COALESCE(n.visibility,'internal') visibility,COALESCE(n.kind,'note') kind,n.note,n.edited,(SELECT COUNT(*) FROM ticket_attachments a WHERE a.note_id=n.id) attachments FROM ticket_notes n JOIN tickets t ON t.id=n.ticket_id ORDER BY n.ticket_id,n.id"),
    "change_assets": lambda: _t("SELECT c.id change_id,c.title,c.start,c.end,c.status,x.kind,x.ref_id,COALESCE(a.name,ci.carrier||' '||ci.circuit_id,ap.name,x.label) item,a.type,COALESCE(a.owner_group,ap.owner_group) owner_group,a.site,a.criticality FROM change_items x JOIN changes c ON c.id=x.change_id LEFT JOIN assets a ON x.kind='asset' AND a.id=x.ref_id LEFT JOIN circuits ci ON x.kind='circuit' AND ci.id=x.ref_id LEFT JOIN applications ap ON x.kind='service' AND ap.id=x.ref_id ORDER BY c.id"),
    "ticket_changes": lambda: _t("SELECT x.ticket_id,t.title ticket,t.status ticket_status,x.change_id,c.title change,c.status change_status,c.start,c.end FROM ticket_changes x JOIN tickets t ON t.id=x.ticket_id JOIN changes c ON c.id=x.change_id ORDER BY x.ticket_id"),
    "finding_links": lambda: _t("SELECT 'ticket' link_type,x.ticket_id link_id,t.title link_title,t.status link_status,f.id finding_id,a.name asset,a.ip,f.severity,f.kind,f.source,f.ref,f.cve,f.title finding,f.status finding_status,f.last_seen,x.who linked_by,x.ts linked_at FROM ticket_findings x JOIN tickets t ON t.id=x.ticket_id JOIN findings f ON f.id=x.finding_id JOIN assets a ON a.id=f.asset_id UNION ALL SELECT 'change',x.change_id,c.title,c.status,f.id,a.name,a.ip,f.severity,f.kind,f.source,f.ref,f.cve,f.title,f.status,f.last_seen,x.who,x.ts FROM change_findings x JOIN changes c ON c.id=x.change_id JOIN findings f ON f.id=x.finding_id JOIN assets a ON a.id=f.asset_id ORDER BY 1,2"),
    "alerts": lambda: _t("SELECT id,ts,kind,severity,message,delivered FROM alerts ORDER BY id DESC"),
    "audit": lambda: _t("SELECT id,ts,who,action FROM audit ORDER BY id DESC"),
}
REPORT_INFO = [("assets", "CMDB / asset inventory", "Everyone"), ("eol_budget", "End-of-life & replacement budget", "Finance, Engineers"),
               ("vulnerabilities", "CVE / KEV exposure by asset", "ISSO, Sysadmins"), ("tickets", "Tickets & SLA", "Managers, PM"),
               ("changes", "Change schedule", "CAB, PM"), ("compliance", "CIS / STIG / FIPS / NIST checklist results", "ISSO, Auditors"),
               ("findings", "Scan findings (CVE, compliance, certs, ports)", "ISSO, Sysadmins"), ("scan_jobs", "Scan job history", "ISSO"),
               ("ticket_notes", "Ticket work notes", "Managers"), ("change_assets", "Changes × affected assets/circuits/services", "CAB"), ("ticket_changes", "Tickets ↔ changes links", "CAB, Managers"), ("finding_links", "Tickets / changes ↔ findings links", "ISSO, CAB"), ("alerts", "Alert history", "Ops"), ("audit", "Audit log (who did what)", "ISSO")]

def _resp(data, mime, fname):
    return StreamingResponse(iter([data]), media_type=mime, headers={"Content-Disposition": f"attachment; filename={fname}"})

def export(name, fmt, data=None, title=None, raw=False):
    # Audit log is platform-wide (no org ownership): global admin only. Alerts are org-scoped via SCOPE_HOOK.
    if name == "audit":
        from .p4 import tenancy as _ten
        if isinstance(_ten.current(), dict): raise HTTPException(403, "Audit log export is global-admin only")
    _r = (lambda d, m, f: (d if isinstance(d, bytes) else d.encode(), m, f)) if raw else _resp
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M")
    if fmt == "jira":
        if name != "tickets": raise HTTPException(400, "Jira export is for tickets")
        rows = q("SELECT * FROM tickets ORDER BY id")
        pmap = {"P1": "Highest", "P2": "High", "P3": "Medium", "P4": "Low"}
        smap = {"New": "To Do", "In Progress": "In Progress", "Waiting": "In Progress", "Resolved": "Done", "Closed": "Done"}
        b = io.StringIO(); w = csv.writer(b)
        w.writerow(["Summary", "Description", "Issue Type", "Priority", "Status", "Assignee", "Reporter", "Labels", "Due Date", "Created"])
        for t in rows:
            w.writerow([t["title"], t["description"], "Task", pmap.get(t["priority"], "Medium"), smap.get(t["status"], "To Do"), t["assignee"] or "",
                        t["requester"], "itops-" + (t["group_name"] or "").lower(), (t["due"] or "")[:10], t["created"]])
        return _r(b.getvalue(), "text/csv", f"jira_import_{stamp}.csv")
    if fmt == "msproject":
        src = q("SELECT title name, start, end finish, requester res FROM changes WHERE start IS NOT NULL ORDER BY start") if name == "changes" else \
              q("SELECT title name, created start, due finish, COALESCE(assignee,group_name) res FROM tickets ORDER BY created")
        b = io.StringIO(); w = csv.writer(b); w.writerow(["ID", "Name", "Start", "Finish", "Resource Names", "Outline Level"])
        for i, r in enumerate(src, 1): w.writerow([i, r["name"], r["start"], r["finish"], r["res"], 1])
        return _r(b.getvalue(), "text/csv", f"msproject_{name}_{stamp}.csv")
    if data is None and name not in REPORTS: raise HTTPException(404, "unknown report")
    cols, rows = data if data is not None else REPORTS[name]()
    if fmt == "csv":
        b = io.StringIO(); w = csv.writer(b); w.writerow(cols); w.writerows(rows)
        return _r(b.getvalue(), "text/csv", f"{name}_{stamp}.csv")
    if fmt == "xlsx":
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
        wb = Workbook(); ws = wb.active; ws.title = name[:30]; ws.append(cols)
        for c in ws[1]: c.font = Font(bold=True, color="FFFFFF"); c.fill = PatternFill("solid", fgColor="1F3A5F")
        for r in rows: ws.append(r)
        ws.auto_filter.ref = ws.dimensions; ws.freeze_panes = "A2"
        for col in ws.columns: ws.column_dimensions[col[0].column_letter].width = min(60, max(10, max(len(str(c.value or "")) for c in col) + 2))
        b = io.BytesIO(); wb.save(b)
        return _r(b.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", f"{name}_{stamp}.xlsx")
    if fmt == "pdf":
        from reportlab.lib.pagesizes import landscape, letter
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib import colors
        st = getSampleStyleSheet(); small = st["BodyText"].clone("s", fontSize=7, leading=8)
        b = io.BytesIO(); doc = SimpleDocTemplate(b, pagesize=landscape(letter), leftMargin=20, rightMargin=20, topMargin=24, bottomMargin=24)
        data = [[Paragraph(f"<b>{c}</b>", small) for c in cols]] + [[Paragraph(str(v if v is not None else "")[:200].replace("&", "&amp;").replace("<", "&lt;"), small) for v in r] for r in rows]
        tbl = Table(data if len(data) > 1 else [["No data"]], repeatRows=1 if len(data) > 1 else 0)
        tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe4f0")), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                                 ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f7fa")]), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        doc.build([Paragraph(f"Matt's Master IT Tool report: {title or name}", st["Title"]), Paragraph(f"Generated {dt.datetime.now():%Y-%m-%d %H:%M}", st["Normal"]), Spacer(1, 8), tbl])
        return _r(b.getvalue(), "application/pdf", f"{name}_{stamp}.pdf")
    raise HTTPException(400, "fmt must be csv, xlsx, pdf, jira, msproject")
