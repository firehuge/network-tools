from fastapi import Request
"""ServiceNow-style record forms: Save / Update for ticket + change field grids, change work notes, record history for the History tab."""
from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse
from ..db import q, ex, now
from ..main import user, audit
from .. import nav as _nav
router = APIRouter()
SCHEMA = "CREATE TABLE IF NOT EXISTS change_notes(id INTEGER PRIMARY KEY, change_id INTEGER, ts TEXT, author TEXT, note TEXT, kind TEXT DEFAULT 'work');"
PRIOS = ["P1", "P2", "P3", "P4"]
def migrate(): pass
def tick(): pass
def start(): pass
def _staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")

@router.post("/tickets/{tid}/save")
def ticket_save(tid: int, u=Depends(user), title: str = Form(...), description: str = Form(""), priority: str = Form("P3"), status: str = Form(...),
                group_name: str = Form(...), assignee: str = Form(""), note: str = Form(""), go: str = Form(""),
                charge_code_id: str = Form("")):
    _staff(u); t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not t: raise HTTPException(404)
    ch = [f"{lbl} changed" for k, lbl, v in (("title", "short description", title), ("description", "description", description)) if (t[k] or "") != v]
    if priority in PRIOS and priority != t["priority"]: ch.append(f"priority {t['priority']}→{priority}")
    from .custdir import resolve_charge_code
    cc = resolve_charge_code(t.get("org_id"), charge_code_id)
    ex("UPDATE tickets SET title=?, description=?, priority=?, charge_code_id=? WHERE id=?",
       (title.strip() or t["title"], description, priority if priority in PRIOS else t["priority"], cc, tid))
    if ch: ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], "; ".join(ch), "system", "internal"))
    from ..main import ticket_update
    r = ticket_update(tid, u, status, assignee, group_name, note, "")
    audit(u, f"ticket {tid} saved")
    return RedirectResponse("/tickets?msg=" + f"TKT{tid:07d}+updated", 303) if go == "list" else RedirectResponse(f"/tickets/{tid}?msg=Saved", 303)

@router.post("/changes/{cid}/save")
def change_save(cid: int, u=Depends(user), title: str = Form(""), description: str = Form(""), change_type: str = Form("Normal"), risk: str = Form("Medium"),
                start: str = Form(""), end: str = Form(""), status: str = Form(""), backout: str = Form(""), note: str = Form(""), go: str = Form(""),
                impl_plan: str = Form(None), test_plan: str = Form(None)):
    _staff(u)
    from ..main import _change_for_write
    from . import chgctl
    _change_for_write(u, cid); c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    if not c: raise HTTPException(404)
    change_type = change_type if change_type in ("Normal", "Standard", "Emergency") else c["change_type"]; risk = risk if risk in ("Low", "Medium", "High") else c["risk"]
    status = status or c["status"]
    if c["status"] in chgctl.CLOSED:   # closed records keep what was authorized and done; only work notes are added
        if note.strip(): ex("INSERT INTO change_notes(change_id,ts,author,note,kind) VALUES(?,?,?,?,?)", (cid, now(), u["username"], note.strip(), "work"))
        return RedirectResponse(f"/changes/{cid}?msg=" + ("Work+note+added" if note.strip() else f"{c['status'].replace(' ', '+')}+changes+are+read-only"), 303)
    if change_type == "Standard" and c["change_type"] != "Standard" and not c.get("model_id"):
        change_type = c["change_type"]; note = (note + "\n" if note.strip() else "") + "(Standard needs a model from the standard change catalog; type kept)"
    ex("UPDATE changes SET title=?, description=?, change_type=?, risk=?, start=?, end=?, backout=?, impl_plan=COALESCE(?, impl_plan), test_plan=COALESCE(?, test_plan) WHERE id=?",
       (title.strip() or c["title"], description, change_type, risk, start.replace("T", " ") or None, end.replace("T", " ") or None, backout, impl_plan, test_plan, cid))
    diff = [f"{k} {c[k] or '—'}→{v}" for k, v in (("change_type", change_type), ("risk", risk), ("status", status)) if (c[k] or "") != v]
    if diff: ex("INSERT INTO change_notes(change_id,ts,author,note,kind) VALUES(?,?,?,?,?)", (cid, now(), u["username"], "; ".join(diff), "system"))
    if note.strip(): ex("INSERT INTO change_notes(change_id,ts,author,note,kind) VALUES(?,?,?,?,?)", (cid, now(), u["username"], note.strip(), "work"))
    msg = "Saved"
    rr = chgctl.on_edit(c, change_type, risk, u["username"])
    if c["status"] == "Draft" and (c["change_type"], c["risk"]) != (change_type, risk): chgctl.set_steps(cid, chgctl.owner_of(cid))
    if rr == "reset": msg = "Saved; type or risk changed, so approvals were reset and re-routed"; status = "Pending Approval"
    elif status != c["status"]:
        from ..main import change_status
        r = change_status(cid, u, status); loc = r.headers.get("location", "")
        if "msg=" in loc: msg = loc.split("msg=", 1)[1]
    audit(u, f"change {cid} saved")
    return RedirectResponse(f"/changes?msg=CHG{cid:07d}+updated", 303) if go == "list" else RedirectResponse(f"/changes/{cid}?msg={msg}", 303)

@router.post("/changes/{cid}/notes")
def change_note(cid: int, u=Depends(user), note: str = Form(...), visibility: str = Form("internal")):
    # Work notes are internal (staff only); customer comments are visible to the requester / customer.
    c = q("SELECT id FROM changes WHERE id=?", (cid,), one=True)   # tenant-scoped: another customer's change is 404
    if not c: raise HTTPException(404, "Not found")
    staff = not _nav.is_customer_only(u)
    if staff:
        from ..main import _change_for_write
        _change_for_write(u, cid)
    vis = "customer" if (not staff or visibility == "customer") else "internal"
    if not note.strip(): return RedirectResponse(f"/changes/{cid}?msg=Write+something+first#tab-notes", 303)
    ex("INSERT INTO change_notes(change_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (cid, now(), u["username"], note.strip()[:10000], "work", vis))
    audit(u, f"change {cid} {'customer comment' if vis == 'customer' else 'work note'} added")
    return RedirectResponse(f"/changes/{cid}?msg=" + ("Customer+comment+added" if vis == "customer" else "Work+note+added") + "#tab-notes", 303)

def change_notes(cid): return q("SELECT * FROM change_notes WHERE change_id=? ORDER BY id DESC", (cid,))
def rec_history(kind, oid):
    pat = [f"{kind} {oid} %", f"{kind} #{oid} %", f"{kind} {oid}"] + ([f"page #%"] if False else [])
    return q("SELECT * FROM audit WHERE " + " OR ".join(["action LIKE ?"] * len(pat)) + " ORDER BY id DESC LIMIT 200", pat)
def change_steps(cid): return q("SELECT * FROM change_approvals WHERE change_id=? ORDER BY step", (cid,))
JINJA = {"change_notes": change_notes, "rec_history": rec_history, "change_steps": change_steps}


# ── Pillar 176: Change Record Journal, Backout & Approval Attribution ────────
def audit_change_record_journal() -> dict:
    from ..db import q as _q

    findings = []
    try:
        changes = _q("SELECT id, title, risk, status, backout FROM changes")
    except Exception:
        changes = []
    try:
        notes = _q("SELECT id, change_id, author FROM change_notes")
    except Exception:
        notes = []
    try:
        approvals = _q("SELECT id, change_id, decision, approver FROM change_approvals")
    except Exception:
        approvals = []

    no_backout = [
        c for c in changes
        if str(c.get("risk") or "").strip().lower() in ("high", "critical")
        and not str(c.get("backout") or "").strip()
    ]
    approved_ids = {
        a.get("change_id") for a in approvals
        if str(a.get("decision") or "").strip().lower() in ("approved", "approve")
    }
    closed_unapproved = [
        c for c in changes
        if str(c.get("status") or "").strip().lower() in ("closed", "completed", "implemented")
        and c.get("id") not in approved_ids
    ]
    unattributed_notes = [n for n in notes if not str(n.get("author") or "").strip()]

    if no_backout:
        findings.append({
            "id": "REC-001", "severity": "critical",
            "title": f"{len(no_backout)} High/Critical ITIL changes lack a documented backout plan",
            "detail": f"Change IDs: {', '.join(str(c.get('id')) for c in no_backout[:5])}",
            "recommendation": "Require a tested rollback/backout procedure on every High/Critical change.",
        })
    if closed_unapproved:
        findings.append({
            "id": "REC-002", "severity": "high",
            "title": f"{len(closed_unapproved)} completed changes have no recorded CAB approval",
            "detail": f"Change IDs: {', '.join(str(c.get('id')) for c in closed_unapproved[:5])}",
            "recommendation": "Enforce CAB approval workflow prior to change implementation (SOX ITGC / ITIL).",
        })
    if unattributed_notes:
        findings.append({
            "id": "REC-003", "severity": "medium",
            "title": f"{len(unattributed_notes)} change work notes lack author attribution",
            "detail": f"Note IDs: {', '.join(str(n.get('id')) for n in unattributed_notes[:5])}",
            "recommendation": "Record authenticated user identity on every change journal entry.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "change_record_journal",
        "title": "Change Record Journal, Backout & Approval Attribution",
        "framework": "ITIL v4 Change Enablement / SOX ITGC / NIST CM-3",
        "score": score, "grade": grade,
        "summary": {
            "changes_total": len(changes),
            "high_risk_no_backout": len(no_backout),
            "closed_without_approval": len(closed_unapproved),
            "unattributed_notes": len(unattributed_notes),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_change_record_journal_md(res: dict) -> str:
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
        lines.append("- None. Change backout plans, CAB approvals, and journal attribution are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/change-record-journal-audit")
def api_change_record_journal_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_change_record_journal()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_change_record_journal_md(res), media_type="text/markdown")
    return JSONResponse(res)
