"""Read API scopes for auditors' tools: changes, tickets, finance, software, audit, vulnerability due dates, EOS edge devices.
Same OAuth2 client-credentials tokens as /api/v1/assets; every query is limited to the client's customer subtree.
Paging: ?limit= (max 5000) and ?after_id= (ids greater than this). Each call is written to the audit log as the API client."""
from __future__ import annotations
from fastapi import APIRouter, Request, HTTPException
from ..db import q, now
from . import tenancy as ten

router = APIRouter()
NEW = {"changes:read": "Change records and approvals", "tickets:read": "Tickets (no notes or attachments)",
       "finance:read": "Contracts and budgets", "software:read": "Software inventory per device", "licenses:read": "License use per product for this customer",
       "audit:read": "Audit log entries by this customer's people (with hash chain fields)",
       "vulns:read": "Open CVEs with BOD 26-04 due dates", "edge:read": "BOD 26-02 end-of-support edge devices"}
ten.SCOPES.update(NEW)

def migrate(): pass
def tick(): pass

def _page(limit, after_id):
    try: lim = max(1, min(int(limit or 1000), 5000))
    except ValueError: raise HTTPException(400, "limit must be a number")
    try: aid = int(after_id or 0)
    except ValueError: raise HTTPException(400, "after_id must be a number")
    return lim, aid

def _log(tok, what, n):
    from ..db import ex
    try: ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), f"api:{tok['client_id']}", f"API read {what} ({n} items)"))
    except Exception: pass

def _out(tok, what, rows, lim):
    _log(tok, what, len(rows))
    return {"items": rows, "count": len(rows), "next_after_id": rows[-1]["id"] if len(rows) == lim else None}

@router.get("/api/v1/changes")
def changes(request: Request, limit: str = "1000", after_id: str = "0", since: str = ""):
    tok = ten.api_auth(request, "changes:read"); lim, aid = _page(limit, after_id)
    rows = q("SELECT id, title, change_type, risk, requester, start, end, status, ticket_id, org_id FROM changes WHERE id>? AND COALESCE(demo,0)=0"
             + (" AND start>=?" if since else "") + " ORDER BY id LIMIT ?", (aid, *([since] if since else []), lim))
    ids = [r["id"] for r in rows]
    if ids:
        ap = q(f"SELECT change_id, step, group_name, decision, approver, ts FROM change_approvals WHERE change_id IN ({','.join('?' * len(ids))}) ORDER BY change_id, step", tuple(ids))
        by = {}
        for a in ap: by.setdefault(a["change_id"], []).append({k: a[k] for k in ("step", "group_name", "decision", "approver", "ts")})
        for r in rows: r["approvals"] = by.get(r["id"], [])
    return _out(tok, "changes", rows, lim)

@router.get("/api/v1/tickets")
def tickets(request: Request, limit: str = "1000", after_id: str = "0", status: str = ""):
    tok = ten.api_auth(request, "tickets:read"); lim, aid = _page(limit, after_id)
    rows = q("SELECT id, title, requester, group_name, assignee, priority, status, created, due, closed, change_id, asset_id, org_id FROM tickets WHERE id>? AND COALESCE(demo,0)=0"
             + (" AND status=?" if status else "") + " ORDER BY id LIMIT ?", (aid, *([status] if status else []), lim))
    return _out(tok, "tickets", rows, lim)

@router.get("/api/v1/finance")
def finance(request: Request):
    tok = ten.api_auth(request, "finance:read")
    con = q("SELECT id, name, vendor, kind, category, cost, start, renewal_date, owner, asset_id, org_id, tbm_pool, tbm_tower, tbm_solution FROM contracts WHERE COALESCE(demo,0)=0 ORDER BY id")
    bud = q("SELECT fy, category, amount, org_id FROM budgets ORDER BY fy, category")
    _log(tok, "finance", len(con) + len(bud))
    return {"contracts": con, "budgets": bud}

@router.get("/api/v1/software")
def software(request: Request, limit: str = "1000", after_id: str = "0"):
    tok = ten.api_auth(request, "software:read"); lim, aid = _page(limit, after_id)
    rows = q("""SELECT s.id, s.asset_id, a.name asset, s.software, s.version, s.source, s.seen FROM sam_inventory s JOIN assets a ON a.id=s.asset_id
                WHERE s.id>? AND s.asset_id IS NOT NULL ORDER BY s.id LIMIT ?""", (aid, lim))
    return _out(tok, "software", rows, lim)

@router.get("/api/v1/licenses")
def licenses(request: Request):
    """Per product: installs and named users in this customer. Shared entitlement pools are not shown (they span customers)."""
    import re as _re
    tok = ten.api_auth(request, "licenses:read")
    inv = q("SELECT s.asset_id, s.software, s.version FROM sam_inventory s JOIN assets a ON a.id=s.asset_id WHERE s.asset_id IS NOT NULL")
    out = []
    for p in ten.q_raw("SELECT id, name, publisher, metric, match_re, version_re, prohibited FROM sam_products ORDER BY name"):
        try: rx = _re.compile(p["match_re"] or _re.escape(p["name"]), _re.I); vx = _re.compile(p["version_re"]) if p["version_re"] else None
        except _re.error: continue
        hit = [i for i in inv if rx.search(i["software"] or "") and (not vx or vx.search(i["version"] or ""))]
        users = q("SELECT COUNT(*) n FROM sam_assign WHERE product_id=?", (p["id"],), one=True)["n"]
        if hit or users:
            out.append({"product": p["name"], "publisher": p["publisher"], "metric": p["metric"], "prohibited": bool(p["prohibited"]),
                        "installs": len(hit), "devices": len({i["asset_id"] for i in hit}), "named_users": users})
    _log(tok, "licenses", len(out))
    return {"items": out, "count": len(out)}

@router.get("/api/v1/audit")
def audit_api(request: Request, limit: str = "1000", after_id: str = "0", since: str = "", until: str = ""):
    tok = ten.api_auth(request, "audit:read"); lim, aid = _page(limit, after_id)
    allowed = ten.subtree([tok["org_id"]])
    names = sorted({r["username"] for r in ten.q_raw(f"SELECT DISTINCT username FROM org_members WHERE org_id IN ({','.join('?' * len(allowed))})", tuple(allowed))})
    names.append(f"api:{tok['client_id']}")
    sql = f"SELECT id, ts, who, action, prev_hash, hash FROM audit WHERE id>? AND who IN ({','.join('?' * len(names))})"
    args = [aid, *names]
    if since: sql += " AND ts>=?"; args.append(since)
    if until: sql += " AND ts<=?"; args.append(until + " 23:59:59")
    rows = ten.q_raw(sql + " ORDER BY id LIMIT ?", tuple(args) + (lim,))
    return _out(tok, "audit", [dict(r) for r in rows], lim)

@router.get("/api/v1/vulns")
def vulns(request: Request):
    tok = ten.api_auth(request, "vulns:read")
    from . import bod2604
    rows = bod2604.rows_for({"username": f"api:{tok['client_id']}", "group_list": []})
    keep = ("asset_id", "aname", "org_id", "cve_id", "status", "public_exposed", "kev", "kev_added", "automatable", "tech_impact", "first_seen", "bod_due", "bod_rule", "overdue")
    _log(tok, "vulns", len(rows))
    return {"items": [{k: r.get(k) for k in keep} for r in rows], "count": len(rows)}

@router.get("/api/v1/edge-eos")
def edge(request: Request):
    tok = ten.api_auth(request, "edge:read")
    from . import bod2602
    rows = bod2602.rows()
    keep = ("id", "name", "type", "vendor", "model", "os_version", "org_id", "edge_why", "on_list", "eos", "state", "deadline", "rule", "done")
    _log(tok, "edge-eos", len(rows))
    return {"items": [{k: r.get(k) for k in keep} for r in rows], "count": len(rows)}

def _op(summary, scope, params=()):
    return {"get": {"summary": summary, "security": [{"oauth2": [scope]}], "parameters": [{"name": p, "in": "query", "schema": {"type": "string"}} for p in params],
                    "responses": {"200": {"description": "OK"}, "401": {"description": "Missing/invalid token"}, "403": {"description": "Insufficient scope"}}}}
ten.EXTRA_PATHS.update({
    "/api/v1/changes": _op("Change records with approvals", "changes:read", ("limit", "after_id", "since")),
    "/api/v1/tickets": _op("Tickets", "tickets:read", ("limit", "after_id", "status")),
    "/api/v1/finance": _op("Contracts and budgets", "finance:read"),
    "/api/v1/software": _op("Software inventory", "software:read", ("limit", "after_id")),
    "/api/v1/licenses": _op("License use per product", "licenses:read"),
    "/api/v1/audit": _op("Audit log (customer's people)", "audit:read", ("limit", "after_id", "since", "until")),
    "/api/v1/vulns": _op("Open CVEs with BOD 26-04 due dates", "vulns:read"),
    "/api/v1/edge-eos": _op("BOD 26-02 edge devices", "edge:read"),
})
