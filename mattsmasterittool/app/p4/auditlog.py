"""Tamper-evident audit log and time-boxed Auditor accounts.

Audit log: every row in `audit` is sealed into a SHA-256 hash chain (hash = sha256(prev_hash|id|ts|who|action)) within seconds of
being written, and the chain head is signed with the server's Ed25519 key (the e-sign key, public key at /approvals/pubkey.pem)
every hour. Database triggers make the table append-only (no UPDATE of content, no DELETE, no re-sealing). /audit/verify recomputes
the whole chain and checks every signed head, so an edit, deletion or re-ordering shows the first broken row.

Auditor accounts: read-only (every non-GET request is refused), limited to the customers they are given, and they stop working
on their expiry date (deactivated automatically; max 180 days, extendable). Created by a global administrator or a customer's
tenant admin for that customer."""
from __future__ import annotations
import csv, io, re, json, hashlib, threading, time, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from ..db import q, ex, now, conn, hashpw
from ..main import user, require, render, audit
from ..main_p2 import go, setting
from . import tenancy as ten

router = APIRouter()
GENESIS = "0" * 64
VIEW = ("ISSO", "Auditor")
MAX_DAYS = 180
SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_anchors(id INTEGER PRIMARY KEY, ts TEXT, last_id INTEGER, head_hash TEXT, sig TEXT);
"""
_lock = threading.Lock()

def migrate():
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(audit)")}
        for k in ("prev_hash", "hash"):
            if k not in have: c.execute(f"ALTER TABLE audit ADD COLUMN {k} TEXT")
        uh = {r[1] for r in c.execute("PRAGMA table_info(users)")}
        for k, t in (("expires_at", "TEXT"), ("auditor", "INTEGER DEFAULT 0"), ("created_by", "TEXT")):
            if k not in uh: c.execute(f"ALTER TABLE users ADD COLUMN {k} {t}")
        if "active" not in uh: c.execute("ALTER TABLE users ADD COLUMN active INTEGER DEFAULT 1")
        c.executescript("""
CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_audit_no_edit BEFORE UPDATE OF id, ts, who, action ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_audit_seal_once BEFORE UPDATE OF prev_hash, hash ON audit WHEN OLD.hash IS NOT NULL BEGIN SELECT RAISE(ABORT, 'audit entries are sealed'); END;
CREATE TRIGGER IF NOT EXISTS trg_anchor_no_change BEFORE UPDATE ON audit_anchors BEGIN SELECT RAISE(ABORT, 'audit anchors are append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_anchor_no_delete BEFORE DELETE ON audit_anchors BEGIN SELECT RAISE(ABORT, 'audit anchors are append-only'); END;
""")

def row_hash(prev, r):
    return hashlib.sha256(f"{prev}|{r['id']}|{r['ts']}|{r['who']}|{r['action']}".encode("utf-8")).hexdigest()

def seal():
    """Seal unsealed rows in id order. Returns number sealed."""
    with _lock, conn() as c:
        last = c.execute("SELECT hash FROM audit WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
        prev = last[0] if last else GENESIS
        top = c.execute("SELECT MAX(id) FROM audit WHERE hash IS NOT NULL").fetchone()[0] or 0
        rows = c.execute("SELECT id, ts, who, action FROM audit WHERE hash IS NULL AND id > ? ORDER BY id", (top,)).fetchall()
        for r in rows:
            h = row_hash(prev, dict(r)); c.execute("UPDATE audit SET prev_hash=?, hash=? WHERE id=?", (prev, h, r[0])); prev = h
        return len(rows)

def _sigmsg(last_id, head, ts): return f"MMIT-AUDIT-HEAD|{last_id}|{head}|{ts}".encode()

def anchor(force=False):
    """Sign the chain head (hourly, or when forced). Returns the anchor row or None."""
    from . import approvals
    seal()
    h = ten.q_raw("SELECT id, hash FROM audit WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1")
    if not h: return None
    last = ten.q_raw("SELECT * FROM audit_anchors ORDER BY id DESC LIMIT 1")
    if last and last[0]["last_id"] == h[0]["id"]: return last[0]
    if last and not force and (dt.datetime.now() - dt.datetime.fromisoformat(last[0]["ts"])).total_seconds() < 3600: return None
    ts = now(); import base64
    sig = base64.b64encode(approvals._key().sign(_sigmsg(h[0]["id"], h[0]["hash"], ts))).decode()
    with conn() as c: c.execute("INSERT INTO audit_anchors(ts,last_id,head_hash,sig) VALUES(?,?,?,?)", (ts, h[0]["id"], h[0]["hash"], sig))
    return {"ts": ts, "last_id": h[0]["id"], "head_hash": h[0]["hash"], "sig": sig}

def verify():
    """Recompute the chain and check every signed head."""
    import base64
    from . import approvals
    seal()
    prev, n, bad, hashes = GENESIS, 0, None, {}
    with conn() as c:
        for r in c.execute("SELECT id, ts, who, action, prev_hash, hash FROM audit WHERE hash IS NOT NULL ORDER BY id"):
            n += 1
            if bad is None and (r["prev_hash"] != prev or row_hash(prev, dict(r)) != r["hash"]): bad = r["id"]
            prev = r["hash"]; hashes[r["id"]] = r["hash"]
        pending = c.execute("SELECT COUNT(*) FROM audit WHERE hash IS NULL").fetchone()[0]
        anchors = [dict(a) for a in c.execute("SELECT * FROM audit_anchors ORDER BY id")]
    pub = approvals._key().public_key(); a_ok = a_bad = 0; a_first_bad = None
    for a in anchors:
        good = hashes.get(a["last_id"]) == a["head_hash"]
        try: pub.verify(base64.b64decode(a["sig"]), _sigmsg(a["last_id"], a["head_hash"], a["ts"]))
        except Exception: good = False
        if good: a_ok += 1
        else:
            a_bad += 1; a_first_bad = a_first_bad or a["id"]
    gap = None
    if hashes:
        ids = sorted(hashes)
        # a deleted row inside the chain leaves an id gap AND breaks prev_hash; report the gap too
        for x, y in zip(ids, ids[1:]):
            if y != x + 1: gap = x + 1; break
    return {"ok": bad is None and a_bad == 0, "rows_checked": n, "pending": pending, "first_bad_row": bad, "missing_id": gap,
            "anchors_ok": a_ok, "anchors_bad": a_bad, "first_bad_anchor": a_first_bad, "head": {"id": max(hashes) if hashes else None, "hash": prev},
            "last_anchor": anchors[-1] if anchors else None, "checked_at": now()}

_last = {"anchor": 0.0}
def tick():
    seal()
    expire_accounts()
    if time.time() - _last["anchor"] > 600:
        _last["anchor"] = time.time()
        try: anchor()
        except Exception: pass

# ---------------- Auditor accounts ----------------
def is_auditor_only(u):
    return bool(u) and not u.get("is_platform_admin") and (u.get("auditor") or (u.get("group_list") or []) == ["Auditor"])

READONLY_POST_OK = ("/logout", "/theme", "/settings/mfa", "/login", "/me/timezone", "/evidence-package/build", "/evidence-package/verify")
def enforce_readonly(request, u):
    if not is_auditor_only(u) or request.method in ("GET", "HEAD", "OPTIONS"): return
    p = request.url.path or "/"
    if any(p == x or p.startswith(x) for x in READONLY_POST_OK): return
    raise HTTPException(403, "Auditor accounts are read-only.")

def expired(u):
    return bool(u.get("expires_at")) and u["expires_at"][:19] < now()

def expire_accounts():
    for r in ten.q_raw("SELECT id, username, expires_at FROM users WHERE expires_at IS NOT NULL AND COALESCE(active,1)=1 AND expires_at < ?", (now(),)):
        ex("UPDATE users SET active=0 WHERE id=?", (r["id"],))
        audit(None, f"Auditor account {r['username']} expired on {r['expires_at'][:10]} and was deactivated")

def _orgs_admin(u):
    if u.get("is_platform_admin"): return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"]) or {}
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in (sc.get("admin_orgs") or set())]

def _can_manage(u):
    return bool(u.get("is_platform_admin") or _orgs_admin(u))

def _auditor_rows(u):
    rows = ten.q_raw("SELECT id, username, name, email, expires_at, COALESCE(active,1) active, created_by FROM users WHERE auditor=1 ORDER BY username")
    mine = {o["id"] for o in _orgs_admin(u)}
    out = []
    for r in rows:
        orgs = ten.q_raw("SELECT m.org_id, o.name FROM org_members m JOIN orgs o ON o.id=m.org_id WHERE m.username=?", (r["username"],))
        if not u.get("is_platform_admin") and not ({o["org_id"] for o in orgs} & mine): continue
        r["orgs"] = orgs; r["expired"] = bool(r["expires_at"]) and r["expires_at"][:19] < now(); out.append(r)
    return out

@router.get("/auditors", response_class=HTMLResponse)
def auditors_page(request: Request, msg: str = "", u=Depends(user)):
    if not _can_manage(u): raise HTTPException(403, "Global administrator or customer admin only")
    return render(request, "auditors.html", u, rows=_auditor_rows(u), orgs=_orgs_admin(u), msg=msg, max_days=MAX_DAYS,
                  default_exp=(dt.date.today() + dt.timedelta(days=30)).isoformat(), max_exp=(dt.date.today() + dt.timedelta(days=MAX_DAYS)).isoformat())

def _exp(d):
    try: e = dt.date.fromisoformat(d)
    except Exception: raise HTTPException(400, "Expiry date is required (YYYY-MM-DD)")
    if e <= dt.date.today() or e > dt.date.today() + dt.timedelta(days=MAX_DAYS): raise HTTPException(400, f"Expiry must be after today and within {MAX_DAYS} days")
    return f"{e.isoformat()} 23:59:59"

@router.post("/auditors/new")
async def auditors_new(request: Request, u=Depends(user)):
    if not _can_manage(u): raise HTTPException(403)
    f = await request.form()
    un = (f.get("username") or "").strip().lower(); pw = f.get("password") or ""
    if not re.fullmatch(r"[a-z0-9._-]{3,40}", un): raise HTTPException(400, "Username: 3-40 letters, numbers, dot, dash or underscore")
    if len(pw) < 12: raise HTTPException(400, "Password must be at least 12 characters")
    if ten.q_raw("SELECT 1 FROM users WHERE username=?", (un,)): raise HTTPException(400, "That username is taken")
    exp = _exp(f.get("expires") or "")
    allowed = {o["id"] for o in _orgs_admin(u)}
    oids = [int(x) for x in f.getlist("org_ids") if str(x).isdigit()]
    if not oids: raise HTTPException(400, "Pick at least one customer")
    if not set(oids) <= allowed: raise HTTPException(403, "You can only give access to your own customers")
    ex("INSERT INTO users(username,pw_hash,name,email,groups,source,expires_at,auditor,created_by,active) VALUES(?,?,?,?,?,?,?,?,?,1)",
       (un, hashpw(pw), (f.get("name") or un)[:120], (f.get("email") or "")[:200], "Auditor", "local", exp, 1, u["username"]))
    for oid in oids: ex("INSERT OR REPLACE INTO org_members(username,org_id,role) VALUES(?,?,'readonly')", (un, oid))
    names = ", ".join(o["name"] for o in _orgs_admin(u) if o["id"] in oids)
    audit(u, f"Auditor account {un} created (read-only, customers: {names}, expires {exp[:10]})")
    return go("/auditors", f"Auditor {un} created. Read-only, expires {exp[:10]}.")

def _target(u, username):
    r = [x for x in _auditor_rows(u) if x["username"] == username]
    if not r: raise HTTPException(404, "Auditor not found")
    return r[0]

@router.post("/auditors/{username}/extend")
def auditors_extend(username: str, expires: str = Form(...), u=Depends(user)):
    if not _can_manage(u): raise HTTPException(403)
    _target(u, username); exp = _exp(expires)
    ex("UPDATE users SET expires_at=?, active=1 WHERE username=? AND auditor=1", (exp, username))
    audit(u, f"Auditor account {username} extended to {exp[:10]}"); return go("/auditors", f"{username} now expires {exp[:10]}")

@router.post("/auditors/{username}/revoke")
def auditors_revoke(username: str, u=Depends(user)):
    if not _can_manage(u): raise HTTPException(403)
    _target(u, username)
    ex("UPDATE users SET active=0, expires_at=? WHERE username=? AND auditor=1", (now(), username))
    audit(u, f"Auditor account {username} revoked"); return go("/auditors", f"{username} revoked")

# ---------------- audit log pages ----------------
def _visible_who(u):
    """None = all rows (global admin). Else usernames that share a customer with this user (plus the user)."""
    if u.get("is_platform_admin"): return None
    allowed = (ten.scope_for_user(u["username"]) or {}).get("allowed") or set()
    if not allowed: return {u["username"]}
    names = {r["username"] for r in ten.q_raw(f"SELECT DISTINCT username FROM org_members WHERE org_id IN ({','.join('?' * len(allowed))})", tuple(allowed))}
    return names | {u["username"]}

def _rows(u, who="", text="", since="", until="", limit=1000):
    sql, args = "SELECT id, ts, who, action, prev_hash, hash FROM audit WHERE 1=1", []
    if who: sql += " AND who=?"; args.append(who)
    if text: sql += " AND action LIKE ?"; args.append(f"%{text}%")
    if since: sql += " AND ts >= ?"; args.append(since)
    if until: sql += " AND ts <= ?"; args.append(until + " 23:59:59")
    vis = _visible_who(u)
    if vis is not None:
        sql += f" AND who IN ({','.join('?' * len(vis))})"; args += sorted(vis)
    return ten.q_raw(sql + " ORDER BY id DESC LIMIT ?", tuple(args) + (limit,))

@router.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, who: str = "", text: str = "", since: str = "", until: str = "", u=Depends(user)):
    require(u, *VIEW)
    seal()
    return render(request, "audit_log.html", u, rows=_rows(u, who, text, since, until, 500), who=who, text=text, since=since, until=until,
                  v=verify() if u.get("is_platform_admin") or "ISSO" in (u.get("group_list") or []) or "Auditor" in (u.get("group_list") or []) else None,
                  scoped=not u.get("is_platform_admin"))

@router.get("/audit/verify")
def audit_verify(request: Request, fmt: str = "html", u=Depends(user)):
    require(u, *VIEW)
    v = verify(); audit(u, f"Audit log verified: {'intact' if v['ok'] else 'BROKEN at row ' + str(v['first_bad_row'] or v['first_bad_anchor'])} ({v['rows_checked']} rows)")
    if fmt == "json": return JSONResponse(v)
    return render(request, "audit_verify.html", u, v=v)

@router.get("/audit/head")
def audit_head(u=Depends(user)):
    """Signed chain head to keep outside MMIT: later verification proves nothing before it changed."""
    require(u, *VIEW)
    a = anchor(force=True) or {}
    from . import approvals
    return JSONResponse({**a, "public_key_pem": approvals.pubkey_pem().decode(), "message_format": "MMIT-AUDIT-HEAD|<last_id>|<head_hash>|<ts>", "algorithm": "Ed25519"})

@router.get("/audit.csv")
def audit_csv(who: str = "", text: str = "", since: str = "", until: str = "", u=Depends(user)):
    require(u, *VIEW)
    b = io.StringIO(); w = csv.writer(b); w.writerow(["id", "ts", "who", "action", "prev_hash", "hash"])
    rows = _rows(u, who, text, since, until, 200000)
    for r in reversed(rows): w.writerow([r["id"], r["ts"], r["who"], r["action"], r["prev_hash"] or "", r["hash"] or ""])
    audit(u, f"Audit log exported ({len(rows)} rows)")
    return StreamingResponse(iter([b.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=mmit-audit-log.csv"})
