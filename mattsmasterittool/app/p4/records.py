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
