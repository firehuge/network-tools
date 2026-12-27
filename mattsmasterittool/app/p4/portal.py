"""Self-Service Portal (/portal, ISO/IEC 20000-1:2018 clause 8.6.2, ITIL Version 5 digital experience).

One uncluttered front door for employees and customer requesters: search Self-Service KB articles (Internal runbooks are never
shown), raise an Issue (INC) or a Service Request (REQ) in plain English, follow your own tickets (customer-visible updates only,
never internal work notes) and pending approvals, and see active status-page outages. Renders without the staff navigation."""
import json
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from ..db import q, ex, now
from ..main import user, render, audit
from ..main_p2 import go
from . import kb as _kb

router = APIRouter()
URGENCY = {"It is stopping my work": ("High", "High"), "It is slowing me down": ("Medium", "Medium"), "It can wait": ("Low", "Low")}

def _mine(u):
    return q("SELECT id, ticket_key, ticket_type, title, status, priority, created, updated_by FROM tickets WHERE requester=? ORDER BY CASE WHEN status IN ('Resolved','Closed') THEN 1 ELSE 0 END, id DESC LIMIT 100", (u["username"],))

def _outages():
    try:
        return q("SELECT id, title, impact, status, start FROM sp_incidents WHERE status<>'Resolved' ORDER BY id DESC LIMIT 10")
    except Exception: return []

def _approvals(u, tids):
    if not tids: return []
    ph = ",".join("?" * len(tids))
    try:
        return q("SELECT c.id, c.change_key, c.title, c.status, x.ticket_id FROM ticket_changes x JOIN changes c ON c.id=x.change_id WHERE x.ticket_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) AND c.status='Pending Approval' ORDER BY c.id", (json.dumps([int(t) for t in tids]),))
    except Exception: return []

@router.get("/portal", response_class=HTMLResponse)
def portal_home(request: Request, s: str = "", msg: str = "", u=Depends(user)):
    _kb._migrate_cols()
    arts = []
    if s.strip():
        ws = _kb.words(s) or {s.lower()}
        rows = q("SELECT id, title, tags, body FROM kb_articles WHERE status='Published' AND audience='Self-Service'")
        sc = [(sum(3 * (w in (r["title"] or "").lower()) + 2 * (w in (r["tags"] or "").lower()) + (w in (r["body"] or "").lower()) for w in ws), r) for r in rows]
        arts = [dict(id=r["id"], title=r["title"]) for n, r in sorted(sc, key=lambda x: -x[0]) if n][:20]
    else:
        arts = q("SELECT id, title FROM kb_articles WHERE status='Published' AND audience='Self-Service' ORDER BY views DESC, lower(title) LIMIT 8")
    mine = _mine(u)
    return render(request, "portal.html", u, s=s, arts=arts, mine=mine, outages=_outages(), approvals=_approvals(u, [t["id"] for t in mine]), msg=msg, urgency=list(URGENCY), portal_layout=True)

@router.get("/portal/kb/{aid}", response_class=HTMLResponse)
def portal_article(request: Request, aid: int, u=Depends(user)):
    _kb._migrate_cols()
    a = q("SELECT * FROM kb_articles WHERE id=? AND status='Published' AND audience='Self-Service'", (aid,), one=True)
    if not a: raise HTTPException(404)
    ex("UPDATE kb_articles SET views=views+1 WHERE id=?", (aid,))
    return render(request, "portal_article.html", u, a=a, html=_kb.md(a["body"]), portal_layout=True)

@router.post("/portal/submit")
def portal_submit(u=Depends(user), kind: str = Form("Issue"), title: str = Form(...), description: str = Form(""), urgency: str = Form("It is slowing me down")):
    title = title.strip()[:150]
    if not title: return go("/portal", "Tell us briefly what you need")
    from ..main_p2 import _new_ticket
    from . import itsm, tenancy as ten
    oid = None
    if not u.get("is_platform_admin"):
        sc = ten.scope_for_user(u["username"]) or {}
        roles = sc.get("roles") or {}
        if not roles: raise HTTPException(403, "Your account is not assigned to a customer yet — ask an administrator")
        oid = min(roles)   # a requester raises tickets in their own (lowest assigned) organization; read-only members may still ask for help
    impact, urg = URGENCY.get(urgency, ("Medium", "Medium"))
    ttype = "Service Request" if kind == "Request" else "Incident"
    tid = _new_ticket(title, description.strip()[:20000], itsm.priority_for(impact, urg) or "P3", "Help Desk", u["username"], None, None, org_id=oid)
    itsm.after_create(tid, ticket_type=ttype, impact=impact, urgency=urg, source="portal", who=u["username"])
    k = itsm.key(q("SELECT id, ticket_key FROM tickets WHERE id=?", (tid,), one=True))
    audit(u, f"portal {ttype.lower()} {tid} {k}")
    return go(f"/portal/t/{tid}", f"Thanks — {k} was submitted. We'll update you here.")

def _own(u, tid):
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not t or t["requester"] != u["username"]: raise HTTPException(404)
    return t

@router.get("/portal/t/{tid}", response_class=HTMLResponse)
def portal_ticket(request: Request, tid: int, msg: str = "", u=Depends(user)):
    t = _own(u, tid)
    notes = q("SELECT ts, author, note FROM ticket_notes WHERE ticket_id=? AND visibility='customer' AND COALESCE(kind,'')<>'system' ORDER BY ts, id", (tid,))
    return render(request, "portal_ticket.html", u, t=t, notes=notes, msg=msg, approvals=_approvals(u, [tid]),
                  sugg=_kb.suggest(t["title"] + " " + (t.get("description") or ""), cust=True, n=3), portal_layout=True)

@router.post("/portal/t/{tid}/reply")
def portal_reply(tid: int, u=Depends(user), note: str = Form("")):
    t = _own(u, tid)
    if not note.strip(): return go(f"/portal/t/{tid}", "Write a message first")
    ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], note.strip()[:10000], "note", "customer"))
    if t["status"] == "Waiting": ex("UPDATE tickets SET status='In Progress', updated_by=? WHERE id=?", (u["username"], tid))
    audit(u, f"portal reply on ticket {tid}"); return go(f"/portal/t/{tid}", "Message sent")
