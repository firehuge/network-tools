"""Privileged access (PAM) on top of the existing encrypted Credential Vault: check-out / check-in with exclusive lock, reason + ticket,
timed expiry, audited one-time reveal (SSH private keys: Admin only), rotation policy + reminders, generated rotations, secret history."""
import secrets, string, datetime as dt
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, PlainTextResponse
from ..db import q, ex, now
from .. import alerts, scanner
from ..main import user, require, render, audit
from ..main_p2 import go

SCHEMA = """
CREATE TABLE IF NOT EXISTS pam_checkouts(id INTEGER PRIMARY KEY, cred_id INTEGER, who TEXT, reason TEXT, ticket_id INTEGER, out_ts TEXT, due_ts TEXT, in_ts TEXT,
  status TEXT DEFAULT 'Active', reveals INTEGER DEFAULT 0, closed_by TEXT);
CREATE TABLE IF NOT EXISTS pam_history(id INTEGER PRIMARY KEY, cred_id INTEGER, ts TEXT, who TEXT, secret_enc TEXT, reason TEXT);
"""
COLS = {"rotate_days": "INTEGER DEFAULT 90", "last_rotated": "TEXT", "checkout_required": "INTEGER DEFAULT 0", "max_checkout_min": "INTEGER DEFAULT 60",
        "rotate_on_checkin": "INTEGER DEFAULT 0", "owner_group": "TEXT", "rotation_due": "TEXT", "last_reminded": "TEXT"}
router = APIRouter()
PAM_ROLES = ("Network", "Server", "ISSO")

def migrate():
    have = {r["name"] for r in q("PRAGMA table_info(vault_creds)")}
    for c, t in COLS.items():
        if c not in have: ex(f"ALTER TABLE vault_creds ADD COLUMN {c} {t}")

def _may_use(u, c):
    if u["is_admin"] or "ISSO" in u["group_list"]: return True
    if c.get("owner_group"): return c["owner_group"] in u["group_list"]
    return bool(set(PAM_ROLES) & set(u["group_list"]))

def due_date(c):
    base = c.get("last_rotated") or c.get("created")
    if not c.get("rotate_days") or not base: return None
    return (dt.datetime.fromisoformat(base) + dt.timedelta(days=int(c["rotate_days"]))).replace(microsecond=0).isoformat(sep=" ")

def active(cid): return q("SELECT * FROM pam_checkouts WHERE cred_id=? AND status='Active' ORDER BY id DESC LIMIT 1", (cid,), one=True)

def gen_password(n=24):
    al = string.ascii_letters + string.digits + "!#%+-=_@^"
    while True:
        p = "".join(secrets.choice(al) for _ in range(n))
        if any(x.islower() for x in p) and any(x.isupper() for x in p) and any(x.isdigit() for x in p) and any(x in "!#%+-=_@^" for x in p): return p

def tick():
    for co in q("SELECT p.*, c.name FROM pam_checkouts p JOIN vault_creds c ON c.id=p.cred_id WHERE p.status='Active' AND p.due_ts<=?", (now(),)):
        ex("UPDATE pam_checkouts SET status='Expired', in_ts=?, closed_by='system (expired)' WHERE id=?", (now(), co["id"]))
        c = q("SELECT rotate_on_checkin FROM vault_creds WHERE id=?", (co["cred_id"],), one=True)
        if c and c["rotate_on_checkin"] and co["reveals"]: ex("UPDATE vault_creds SET rotation_due=? WHERE id=?", (now(), co["cred_id"]))
        ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"PAM: checkout #{co['id']} of '{co['name']}' by {co['who']} expired (auto check-in)"))
        alerts.fire("pam-checkout-expired", "Medium", f"Privileged credential '{co['name']}' checkout by {co['who']} expired without check-in — auto checked in")
    today = dt.date.today().isoformat()
    for c in q("SELECT * FROM vault_creds"):
        d = due_date(c); overdue = (d and d <= now()) or c.get("rotation_due")
        soon = d and d <= (dt.datetime.now() + dt.timedelta(days=7)).isoformat(sep=" ")
        if (overdue or soon) and (c.get("last_reminded") or "") < today:
            ex("UPDATE vault_creds SET last_reminded=? WHERE id=?", (today, c["id"]))
            alerts.fire("pam-rotation", "High" if overdue else "Low", f"Credential '{c['name']}' {'is overdue for rotation' if overdue else 'is due for rotation'}" +
                        (f" (due {d})" if d else " (rotate after privileged use)"))

@router.get("/pam", response_class=HTMLResponse)
def pam_home(request: Request, msg: str = "", u=Depends(user)):
    require(u, *PAM_ROLES)
    creds = q("SELECT id,name,kind,username,note,created,last_used,rotate_days,last_rotated,checkout_required,max_checkout_min,rotate_on_checkin,owner_group,rotation_due FROM vault_creds ORDER BY name")
    for c in creds:
        c["due"] = due_date(c); c["overdue"] = bool((c["due"] and c["due"] <= now()) or c["rotation_due"]); c["co"] = active(c["id"]); c["may"] = _may_use(u, c)
    mine = q("SELECT p.*, c.name FROM pam_checkouts p JOIN vault_creds c ON c.id=p.cred_id WHERE p.status='Active' AND p.who=? ORDER BY p.id DESC", (u["username"],))
    recent = q("SELECT p.*, c.name FROM pam_checkouts p JOIN vault_creds c ON c.id=p.cred_id ORDER BY p.id DESC LIMIT 30")
    return render(request, "pam.html", u, creds=creds, mine=mine, recent=recent, kinds=scanner.CRED_KINDS, msg=msg)

@router.post("/pam/{cid}/policy")
def pam_policy(cid: int, u=Depends(user), rotate_days: int = Form(90), checkout_required: str = Form(""), max_checkout_min: int = Form(60), rotate_on_checkin: str = Form(""), owner_group: str = Form("")):
    require(u, "ISSO")
    ex("UPDATE vault_creds SET rotate_days=?, checkout_required=?, max_checkout_min=?, rotate_on_checkin=?, owner_group=? WHERE id=?",
       (max(0, rotate_days), 1 if checkout_required else 0, max(5, min(1440, max_checkout_min)), 1 if rotate_on_checkin else 0, owner_group.strip() or None, cid))
    audit(u, f"PAM: policy for credential #{cid} set (rotate {rotate_days} d, checkout {'required' if checkout_required else 'optional'}, max {max_checkout_min} min)"); return go("/pam", "Policy saved")

@router.post("/pam/{cid}/checkout")
def pam_checkout(cid: int, u=Depends(user), reason: str = Form(""), ticket_id: str = Form(""), minutes: int = Form(60)):
    c = q("SELECT * FROM vault_creds WHERE id=?", (cid,), one=True)
    if not c: raise HTTPException(404)
    from . import tenancy as _ten
    if not u.get("is_platform_admin") and c.get("org_id") is not None and not _ten.can_write_tenant(u, c["org_id"]):
        raise HTTPException(403, "Read-only tenant role")
    if not _may_use(u, c): raise HTTPException(403, "Not in the owning group for this credential")
    if len(reason.strip()) < 5: return go("/pam", "A reason is required to check out a privileged credential")
    tid = int(ticket_id) if ticket_id.strip().isdigit() else None
    if c["checkout_required"] and not (tid and q("SELECT 1 FROM tickets WHERE id=?", (tid,))): return go("/pam", "This credential requires a valid ticket or change ticket number")
    a = active(cid)
    if a: return go("/pam", f"Already checked out by {a['who']} until {a['due_ts']} (exclusive)")
    mins = max(5, min(int(c["max_checkout_min"] or 60), int(minutes or 60)))
    coid = ex("INSERT INTO pam_checkouts(cred_id,who,reason,ticket_id,out_ts,due_ts) VALUES(?,?,?,?,?,?)",
              (cid, u["username"], reason.strip(), tid, now(), (dt.datetime.now() + dt.timedelta(minutes=mins)).replace(microsecond=0).isoformat(sep=" ")))
    audit(u, f"PAM: checked out '{c['name']}' (#{cid}) for {mins} min — reason: {reason.strip()[:120]}" + (f" ticket #{tid}" if tid else ""))
    if tid:
        from ..main_p3 import _sysnote; _sysnote(tid, u["username"], f"Privileged credential '{c['name']}' checked out for {mins} min ({reason.strip()[:120]})")
    return go(f"/pam/checkout/{coid}", f"Checked out for {mins} minutes")

@router.get("/pam/checkout/{coid}", response_class=HTMLResponse)
def pam_co_view(request: Request, coid: int, msg: str = "", u=Depends(user)):
    co = q("SELECT p.*, c.name, c.kind, c.username FROM pam_checkouts p JOIN vault_creds c ON c.id=p.cred_id WHERE p.id=?", (coid,), one=True)
    if not co: raise HTTPException(404)
    if co["who"] != u["username"] and not (u["is_admin"] or "ISSO" in u["group_list"]): raise HTTPException(403)
    return render(request, "pam_checkout.html", u, co=co, secret=None, msg=msg)

@router.post("/pam/checkout/{coid}/reveal", response_class=HTMLResponse)
def pam_reveal(request: Request, coid: int, u=Depends(user)):
    co = q("SELECT p.*, c.name, c.kind, c.username FROM pam_checkouts p JOIN vault_creds c ON c.id=p.cred_id WHERE p.id=?", (coid,), one=True)
    if not co or co["who"] != u["username"] or co["status"] != "Active": raise HTTPException(403, "Only the holder of an active checkout can reveal")
    if co["kind"] == "ssh_key" and not u["is_admin"]: raise HTTPException(403, "SSH private keys can only be revealed by an Admin")
    sec = scanner._dec(q("SELECT secret_enc FROM vault_creds WHERE id=?", (co["cred_id"],), one=True)["secret_enc"]).get("secret", "")
    ex("UPDATE pam_checkouts SET reveals=reveals+1 WHERE id=?", (coid,)); ex("UPDATE vault_creds SET last_used=? WHERE id=?", (now(), co["cred_id"]))
    audit(u, f"PAM: REVEALED secret of '{co['name']}' (#{co['cred_id']}) under checkout #{coid}")
    r = render(request, "pam_checkout.html", u, co=co, secret=sec, msg="Secret shown once — it is not stored in your browser history")
    r.headers["Cache-Control"] = "no-store"; return r

@router.post("/pam/checkout/{coid}/checkin")
def pam_checkin(coid: int, u=Depends(user)):
    co = q("SELECT p.*, c.name, c.rotate_on_checkin FROM pam_checkouts p JOIN vault_creds c ON c.id=p.cred_id WHERE p.id=?", (coid,), one=True)
    if not co or co["status"] != "Active": return go("/pam", "Not an active checkout")
    forced = co["who"] != u["username"]
    if forced: require(u, "ISSO")
    ex("UPDATE pam_checkouts SET status=?, in_ts=?, closed_by=? WHERE id=?", ("Forced" if forced else "Returned", now(), u["username"], coid))
    if co["rotate_on_checkin"] and co["reveals"]: ex("UPDATE vault_creds SET rotation_due=? WHERE id=?", (now(), co["cred_id"]))
    audit(u, f"PAM: {'force ' if forced else ''}checked in '{co['name']}' (checkout #{coid}, {co['reveals']} reveals)")
    return go("/pam", "Checked in" + (" — rotation now due (secret was revealed)" if co["rotate_on_checkin"] and co["reveals"] else ""))

@router.post("/pam/{cid}/rotate", response_class=HTMLResponse)
def pam_rotate(request: Request, cid: int, u=Depends(user), new_secret: str = Form(""), generate: str = Form(""), length: int = Form(24)):
    c = q("SELECT * FROM vault_creds WHERE id=?", (cid,), one=True)
    if not c: raise HTTPException(404)
    if not _may_use(u, c): raise HTTPException(403)
    a = active(cid)
    if a and a["who"] != u["username"]: return go("/pam", f"Checked out by {a['who']} — wait for check-in")
    if c["kind"] == "ssh_key" and not u["is_admin"]: raise HTTPException(403, "Rotating an SSH private key is Admin-only")
    sec = gen_password(max(16, min(64, length))) if generate else new_secret
    if not sec: return go("/pam", "Enter the new secret or choose Generate")
    ex("INSERT INTO pam_history(cred_id,ts,who,secret_enc,reason) VALUES(?,?,?,?,?)", (cid, now(), u["username"], c["secret_enc"], "rotated"))
    ex("UPDATE vault_creds SET secret_enc=?, last_rotated=?, rotation_due=NULL, last_reminded=NULL WHERE id=?", (scanner._enc({"secret": sec}), now(), cid))
    audit(u, f"PAM: rotated '{c['name']}' (#{cid}) — {'generated' if generate else 'entered'} secret, previous kept encrypted in history")
    if generate:
        r = render(request, "pam_checkout.html", u, co={"id": 0, "name": c["name"], "kind": c["kind"], "username": c["username"], "status": "Rotated", "cred_id": cid}, secret=sec,
                   msg="New password generated and stored. Set it on the device/account now — it is shown only once.")
        r.headers["Cache-Control"] = "no-store"; return r
    return go("/pam", f"'{c['name']}' rotated")

@router.get("/pam/{cid}/key", response_class=PlainTextResponse)
def pam_key_download(cid: int, u=Depends(user)):
    from . import tenancy as _ten
    _ten.require_platform(u)
    c = q("SELECT * FROM vault_creds WHERE id=?", (cid,), one=True)
    if not c or c["kind"] != "ssh_key": raise HTTPException(404)
    audit(u, f"PAM: DOWNLOADED private key '{c['name']}' (#{cid})")
    return PlainTextResponse(scanner._dec(c["secret_enc"]).get("secret", ""), headers={"Content-Disposition": f'attachment; filename="{c["name"]}.key"', "Cache-Control": "no-store"})

@router.get("/pam/audit", response_class=HTMLResponse)
def pam_audit(request: Request, u=Depends(user)):
    require(u, "ISSO")
    return render(request, "pam_audit.html", u, rows=q("SELECT * FROM audit WHERE action LIKE 'PAM:%' OR action LIKE '%vault credential%' ORDER BY id DESC LIMIT 500"),
                  hist=q("SELECT h.id, h.cred_id, h.ts, h.who, h.reason, c.name FROM pam_history h LEFT JOIN vault_creds c ON c.id=h.cred_id ORDER BY h.id DESC LIMIT 200"))


# ── Pillar 143: Privileged Access (PAM) Checkout Expiry & Session Hygiene ─────

def audit_pam_checkout_hygiene(*, top_n: int = 25) -> dict:
    """Audit pam_checkouts for overdue active privileged checkouts and active checkouts missing ticket_id or justification reason."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT id, cred_id, who, reason, ticket_id, out_ts, due_ts, status, reveals FROM pam_checkouts LIMIT 500")]
    except Exception:
        rows = []
    active = [r for r in rows if (r.get("status") or "").lower() == "active"]
    overdue = [r for r in active if (r.get("due_ts") or "") and (r.get("due_ts") or "") < now_iso]
    no_ticket = [r for r in active if r.get("ticket_id") is None]
    no_reason = [r for r in active if not (r.get("reason") or "").strip()]
    findings = []
    for r in overdue[:top_n]:
        findings.append({
            "severity": "high",
            "category": "pam_checkout_overdue",
            "checkout_id": r.get("id"),
            "detail": f"Active PAM checkout #{r.get('id')} (cred #{r.get('cred_id')} by '{r.get('who')}') is overdue since {r.get('due_ts')}.",
        })
    for r in no_ticket[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "pam_checkout_missing_ticket",
            "checkout_id": r.get("id"),
            "detail": f"Active PAM checkout #{r.get('id')} by '{r.get('who')}' has no linked ticket_id.",
        })
    for r in no_reason[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "pam_checkout_missing_reason",
            "checkout_id": r.get("id"),
            "detail": f"Active PAM checkout #{r.get('id')} by '{r.get('who')}' has no justification reason.",
        })
    score = 100
    score -= min(45, len(overdue) * 20)
    score -= min(30, len(no_ticket) * 15)
    score -= min(25, len(no_reason) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.pam_checkout_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_checkouts": len(rows),
            "active_checkouts": len(active),
            "overdue_checkouts": len(overdue),
            "missing_ticket_checkouts": len(no_ticket),
            "missing_reason_checkouts": len(no_reason),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/pam-checkout-hygiene-audit")
def api_pam_checkout_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_pam_checkout_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Privileged Access (PAM) Checkout Expiry & Session Hygiene ({data['grade']} / {data['score']})",
            f"- Active Checkouts: {sm['active_checkouts']} | Overdue: {sm['overdue_checkouts']} | Missing Ticket: {sm['missing_ticket_checkouts']} | Missing Reason: {sm['missing_reason_checkouts']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
