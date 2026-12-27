"""On-call: rotation schedules + overrides, escalation policies, pages (triggered -> acknowledged -> resolved) with timed escalation,
notifications by email / webhook / generic SMS HTTP hook, token ack links, inbound trigger API, P1 tickets page the owning group."""
import json, secrets, smtplib, threading, logging, datetime as dt, httpx
from email.message import EmailMessage
from fastapi import APIRouter, Request, Form, HTTPException, Depends, Header
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import q, ex, now
from .. import scanner
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset

log = logging.getLogger("mmit.oncall")
SCHEMA = """
CREATE TABLE IF NOT EXISTS oncall_contacts(username TEXT PRIMARY KEY, email TEXT, phone TEXT, webhook TEXT, channels TEXT DEFAULT 'email,sms');
CREATE TABLE IF NOT EXISTS oncall_schedules(id INTEGER PRIMARY KEY, name TEXT, group_name TEXT, rotation TEXT DEFAULT 'weekly', handoff TEXT DEFAULT '09:00', start_date TEXT, members TEXT, who TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS oncall_overrides(id INTEGER PRIMARY KEY, schedule_id INTEGER, username TEXT, start TEXT, end TEXT, who TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS esc_policies(id INTEGER PRIMARY KEY, name TEXT, group_name TEXT, steps TEXT, repeat INTEGER DEFAULT 1, who TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS pages(id INTEGER PRIMARY KEY, ts TEXT, title TEXT, detail TEXT, severity TEXT, source TEXT, ticket_id INTEGER, policy_id INTEGER, status TEXT DEFAULT 'Triggered',
  step INTEGER DEFAULT 0, loops INTEGER DEFAULT 0, next_esc TEXT, acked_by TEXT, acked_ts TEXT, resolved_by TEXT, resolved_ts TEXT, token TEXT, dedup TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS page_log(id INTEGER PRIMARY KEY, page_id INTEGER, ts TEXT, step INTEGER, target TEXT, channel TEXT, result TEXT);
"""
router = APIRouter()
ROLES = ("Network", "Server", "ISSO", "Help Desk")
def _ts(d): return d.replace(microsecond=0).isoformat(sep=" ")
def _dt(s): return dt.datetime.fromisoformat(s)

# ---------- tenancy ----------
# schedules / policies / pages carry nullable org_id (ORG_TABLES). NULL = unowned legacy/MSP roster: global admin only, and
# only unowned triggers (shared API token, unowned tickets) may select it. An owned trigger only selects its org's policy.
def _ten():
    from . import tenancy; return tenancy
def _org_members(oid):
    """Usernames assigned to org oid (explicit memberships only). None = unowned roster: no restriction."""
    if oid is None: return None
    return {r["username"] for r in _ten().q_raw("SELECT username FROM org_members WHERE org_id=?", (oid,))}
def _check_members(oid, names):
    mem = _org_members(oid)
    if mem is None: return
    bad = [n for n in names if n not in mem]
    if bad: raise HTTPException(400, "Not a member of this org: " + ", ".join(bad[:5]))
def _check_targets(oid, steps):
    """Escalation targets must stay inside the policy's org: same-org schedules, org members, groups (resolved to org members)."""
    for st in steps:
        for tg in st["targets"]:
            kind, _, v = tg.partition(":")
            if kind == "schedule":
                r = _ten().q_raw("SELECT org_id FROM oncall_schedules WHERE id=?", (int(v) if v.isdigit() else -1,))
                if not r or r[0]["org_id"] != oid: raise HTTPException(404, "Schedule not found")
            elif kind == "user": _check_members(oid, [v])
            elif kind != "group": raise HTTPException(400, "Bad target")
_ROW_SQL = {
    "oncall_schedules": "SELECT * FROM oncall_schedules WHERE id=?",
    "oncall_overrides": "SELECT * FROM oncall_overrides WHERE id=?",
    "esc_policies": "SELECT * FROM esc_policies WHERE id=?",
    "pages": "SELECT * FROM pages WHERE id=?",
}
def _row(table, rid):
    sql = _ROW_SQL.get(table)
    if not sql: raise HTTPException(404, "Not found")
    r = q(sql, (rid,), one=True)  # SCOPE_HOOK: tenant sees own-org rows only
    if not r: raise HTTPException(404, "Not found")
    return r

# ---------- who is on call ----------
def _who_at(s, overrides, at):
    """Pure-Python schedule + override resolution at timestamp `at` (overrides ordered by id DESC)."""
    if not s: return None
    ts = _ts(at)
    for ov in overrides:
        if ov["start"] <= ts < ov["end"]:
            return ov["username"]
    mem = [m.strip() for m in (s["members"] or "").split(",") if m.strip()]
    if not mem: return None
    hh, mm = (s["handoff"] or "09:00").split(":"); anchor = _dt(f"{s['start_date'] or '2026-01-05'} {int(hh):02d}:{int(mm):02d}:00")
    period = dt.timedelta(days=1 if s["rotation"] == "daily" else 7)
    return mem[int((at - anchor) // period) % len(mem)]

def on_call(sid, at=None):
    s = q("SELECT * FROM oncall_schedules WHERE id=?", (sid,), one=True); at = at or dt.datetime.now()
    if not s: return None
    o = q("SELECT username FROM oncall_overrides WHERE schedule_id=? AND start<=? AND end>? ORDER BY id DESC LIMIT 1", (sid, _ts(at), _ts(at)), one=True)
    if o: return o["username"]
    return _who_at(s, (), at)

def timeline(sid, days=14, _sched=None, _overrides=None):
    s = _sched if _sched is not None else q("SELECT * FROM oncall_schedules WHERE id=?", (sid,), one=True)
    out, t0 = [], dt.datetime.now().replace(minute=0, second=0, microsecond=0); prev = None
    if not s:
        return [{"from": _ts(t0), "who": None}] if days > 0 else []
    t_end = t0 + dt.timedelta(hours=days * 24)
    if _overrides is None:
        ovrs = q("SELECT id, username, start, end FROM oncall_overrides WHERE schedule_id=? AND start<=? AND end>? ORDER BY id DESC", (sid, _ts(t_end), _ts(t0)))
    else:
        ovrs = sorted(_overrides, key=lambda r: r.get("id", 0), reverse=True)
    for h in range(0, days * 24):
        t = t0 + dt.timedelta(hours=h); w = _who_at(s, ovrs, t)
        if w != prev: out.append({"from": _ts(t), "who": w}); prev = w
    return out

def resolve_target(tg, at=None, org_id=None):
    """Targets of an owned policy resolve only to members of that org (defence in depth over save-time checks)."""
    kind, _, v = (tg or "").partition(":")
    mem = _org_members(org_id); keep = (lambda xs: xs) if mem is None else (lambda xs: [x for x in xs if x in mem])
    if kind == "schedule":
        s = q("SELECT org_id FROM oncall_schedules WHERE id=?", (int(v) if v.isdigit() else -1,), one=True)
        if not s or s["org_id"] != org_id: return []
        w = on_call(int(v), at); return keep([w] if w else [])
    if kind == "user": return keep([v])
    if kind == "group": return keep([u["username"] for u in q("SELECT username, groups FROM users") if v in [g.strip() for g in (u["groups"] or "").split(",")]])
    return []

# ---------- notification channels ----------
def _contact(un):
    c = q("SELECT * FROM oncall_contacts WHERE username=?", (un,), one=True) or {}
    u = q("SELECT email, name FROM users WHERE username=?", (un,), one=True) or {}
    return {"email": c.get("email") or u.get("email"), "phone": c.get("phone"), "webhook": c.get("webhook"), "channels": (c.get("channels") or "email,sms").split(","), "name": u.get("name") or un}

def _email(to, subject, body):
    h = setting("smtp_host")
    if not h: return "no SMTP configured"
    m = EmailMessage(); m["Subject"] = subject; m["From"] = setting("smtp_from") or "mmit@localhost"; m["To"] = to; m.set_content(body)
    with smtplib.SMTP(h, int(setting("smtp_port") or 25), timeout=10) as sm:
        if setting("smtp_tls") == "on": sm.starttls()
        if setting("smtp_user"): sm.login(setting("smtp_user"), setting("smtp_pass"))
        sm.send_message(m)
    return "sent"

def _sms(phone, text):
    url = setting("sms_hook_url")
    if not url: return "no SMS hook configured"
    auth = scanner._dec(setting("sms_hook_auth_enc")).get("secret", "") if setting("sms_hook_auth_enc") else ""
    hdr = {"Authorization": auth} if auth else {}
    if setting("sms_hook_format", "json") == "form":  # e.g. Twilio: To/From/Body form post, Authorization: Basic ...
        r = httpx.post(url, data={"To": phone, "From": setting("sms_hook_from"), "Body": text[:600]}, headers=hdr, timeout=10)
    else: r = httpx.post(url, json={"to": phone, "from": setting("sms_hook_from"), "message": text[:600]}, headers=hdr, timeout=10)
    r.raise_for_status(); return f"HTTP {r.status_code}"

def _webhook(url, payload):
    r = httpx.post(url, json=payload, timeout=10); r.raise_for_status(); return f"HTTP {r.status_code}"

def notify_step(p, step):
    base = (setting("base_url") or "http://localhost:8080").rstrip("/"); ack = f"{base}/page/{p['token']}"
    text = f"[MMIT {p['severity']}] {p['title']}" + (f" (ticket #{p['ticket_id']})" if p["ticket_id"] else "")
    body = f"{text}\n\n{p['detail'] or ''}\n\nAcknowledge / resolve: {ack}\nPage #{p['id']}, escalation step {p['step'] + 1}"
    payload = {"source": "mmit", "type": "page", "page_id": p["id"], "status": p["status"], "severity": p["severity"], "title": p["title"], "detail": p["detail"],
               "ticket_id": p["ticket_id"], "step": p["step"] + 1, "ack_url": ack}
    chans = step.get("channels") or ["email", "sms", "webhook"]; who = []
    for tg in step.get("targets") or [step.get("target")]:
        for un in resolve_target(tg, org_id=p.get("org_id")):
            c = _contact(un); who.append(un)
            for ch in chans:
                if ch not in c["channels"] and ch != "webhook": continue
                try:
                    if ch == "email" and c["email"]: res = _email(c["email"], text, body)
                    elif ch == "sms" and c["phone"]: res = _sms(c["phone"], f"{text} ack: {ack}")
                    elif ch == "webhook" and c["webhook"]: res = _webhook(c["webhook"], dict(payload, to=un))
                    else: continue
                except Exception as e: res = f"FAILED {type(e).__name__}: {str(e)[:120]}"
                ex("INSERT INTO page_log(page_id,ts,step,target,channel,result) VALUES(?,?,?,?,?,?)", (p["id"], now(), p["step"] + 1, un, ch, res))
    if setting("oncall_webhook_url"):
        try: res = _webhook(setting("oncall_webhook_url"), dict(payload, to=who))
        except Exception as e: res = f"FAILED {type(e).__name__}"
        ex("INSERT INTO page_log(page_id,ts,step,target,channel,result) VALUES(?,?,?,?,?,?)", (p["id"], now(), p["step"] + 1, "global", "webhook", res))
    if not who: ex("INSERT INTO page_log(page_id,ts,step,target,channel,result) VALUES(?,?,?,?,?,?)", (p["id"], now(), p["step"] + 1, "-", "-", "nobody resolved for this step"))

def _steps(pid): pol = q("SELECT * FROM esc_policies WHERE id=?", (pid,), one=True); return (json.loads(pol["steps"] or "[]"), pol["repeat"] or 0) if pol else ([], 0)

def _run_step(page_id):
    p = q("SELECT * FROM pages WHERE id=?", (page_id,), one=True); st, _ = _steps(p["policy_id"])
    if not st: return
    s = st[p["step"]]; notify_step(p, s)
    ex("UPDATE pages SET next_esc=? WHERE id=?", (_ts(dt.datetime.now() + dt.timedelta(minutes=float(s.get("delay_min", 15)))), page_id))

def trigger(title, detail="", severity="High", source="manual", ticket_id=None, policy_id=None, group=None, dedup=None, org_id=None):
    """org_id None = unowned trigger: may only use unowned policies. Owned trigger: only that org's policies."""
    if policy_id and not q("SELECT 1 FROM esc_policies WHERE id=? AND org_id IS ?", (policy_id, org_id), one=True): policy_id = None
    if dedup:
        d = q("SELECT id FROM pages WHERE dedup=? AND status!='Resolved' AND org_id IS ?", (dedup, org_id), one=True)
        if d: ex("INSERT INTO page_log(page_id,ts,step,target,channel,result) VALUES(?,?,?,?,?,?)", (d["id"], now(), 0, source, "dedup", "duplicate trigger suppressed")); return d["id"]
    if not policy_id and group: policy_id = (q("SELECT id FROM esc_policies WHERE group_name=? AND org_id IS ? ORDER BY id LIMIT 1", (group, org_id), one=True) or {}).get("id")
    if not policy_id: policy_id = (q("SELECT id FROM esc_policies WHERE (group_name='*' OR group_name='') AND org_id IS ? ORDER BY id LIMIT 1", (org_id,), one=True) or {}).get("id")
    pid = ex("INSERT INTO pages(ts,title,detail,severity,source,ticket_id,policy_id,token,dedup,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (now(), title[:200], detail, severity, source, ticket_id, policy_id, secrets.token_urlsafe(18), dedup, org_id))
    if not policy_id: ex("INSERT INTO page_log(page_id,ts,step,target,channel,result) VALUES(?,?,?,?,?,?)", (pid, now(), 0, "-", "-", "no escalation policy matches")); return pid
    threading.Thread(target=_safe_run, args=(pid,), daemon=True).start(); return pid

def _safe_run(pid):
    try: _run_step(pid)
    except Exception: log.exception("page %s", pid)

def ack(pid, who, via="web"):
    p = q("SELECT * FROM pages WHERE id=?", (pid,), one=True)
    if not p or p["status"] != "Triggered": return False
    ex("UPDATE pages SET status='Acknowledged', acked_by=?, acked_ts=?, next_esc=NULL WHERE id=?", (who, now(), pid))
    ex("INSERT INTO page_log(page_id,ts,step,target,channel,result) VALUES(?,?,?,?,?,?)", (pid, now(), p["step"] + 1, who, via, "acknowledged"))
    if p["ticket_id"]:
        from ..main_p3 import _sysnote; _sysnote(p["ticket_id"], who, f"Page #{pid} acknowledged by {who} ({via})")
    return True

def resolve(pid, who, via="web"):
    p = q("SELECT * FROM pages WHERE id=?", (pid,), one=True)
    if not p or p["status"] == "Resolved": return False
    ex("UPDATE pages SET status='Resolved', resolved_by=?, resolved_ts=?, next_esc=NULL WHERE id=?", (who, now(), pid))
    ex("INSERT INTO page_log(page_id,ts,step,target,channel,result) VALUES(?,?,?,?,?,?)", (pid, now(), p["step"] + 1, who, via, "resolved"))
    return True

def tick():
    for p in q("SELECT * FROM pages WHERE status='Triggered' AND next_esc IS NOT NULL AND next_esc<=?", (now(),)):
        st, rep = _steps(p["policy_id"]); nxt, loops = p["step"] + 1, p["loops"]
        if nxt >= len(st):
            if loops + 1 >= max(1, rep): ex("UPDATE pages SET next_esc=NULL WHERE id=?", (p["id"],)); ex("INSERT INTO page_log(page_id,ts,step,target,channel,result) VALUES(?,?,?,?,?,?)", (p["id"], now(), nxt, "-", "-", "escalation exhausted — still unacknowledged")); continue
            nxt, loops = 0, loops + 1
        ex("UPDATE pages SET step=?, loops=? WHERE id=?", (nxt, loops, p["id"])); _run_step(p["id"])
    # P1 tickets page their group; resolving the ticket resolves the page
    for t in q("""SELECT id, title, group_name, description, org_id FROM tickets WHERE priority='P1' AND status NOT IN ('Resolved','Closed') AND created>=datetime('now','localtime','-1 day')
                  AND id NOT IN (SELECT ticket_id FROM pages WHERE ticket_id IS NOT NULL)"""):
        if setting("oncall_page_p1", "1") == "1": trigger(f"P1 ticket #{t['id']}: {t['title']}", (t["description"] or "")[:500], "Critical", "ticket", t["id"], group=t["group_name"], org_id=t["org_id"])
    for p in q("SELECT p.id FROM pages p JOIN tickets t ON t.id=p.ticket_id WHERE p.status!='Resolved' AND t.status IN ('Resolved','Closed')"): resolve(p["id"], "system", "ticket resolved")

# ---------- routes ----------
def _view(u, org=0):
    """(where-sql, args) for the admin's tenant filter; tenants are already scoped by SCOPE_HOOK (view_orgs raises 403 out of scope)."""
    v = _ten().view_orgs(u, org)
    if v is None or not u.get("is_platform_admin"): return "", ()
    return f" WHERE org_id IN ({','.join('?' * len(v)) or 'NULL'})", tuple(v)
def _visible_users(u):
    """Users a viewer may see as roster/contacts: global admin all; tenant = members of its own orgs."""
    if u.get("is_platform_admin"): return None
    al = set(_ten().view_orgs(u))
    if not al: return set()
    return {r["username"] for r in _ten().q_raw("SELECT DISTINCT org_id, username FROM org_members") if r.get("org_id") in al}

@router.get("/oncall", response_class=HTMLResponse)
def oncall_home(request: Request, msg: str = "", org: int = 0, u=Depends(user)):
    v_orgs = _ten().view_orgs(u, org)
    filt = set(v_orgs) if (v_orgs is not None and u.get("is_platform_admin")) else None
    vis = _visible_users(u)
    scheds = q("SELECT * FROM oncall_schedules ORDER BY name")
    if filt is not None: scheds = [s for s in scheds if s.get("org_id") in filt]
    now_ts = now(); now_dt = dt.datetime.now()
    ovr_by_sched = {}
    if scheds:
        sid_set = {s["id"] for s in scheds}
        for ov in q("SELECT * FROM oncall_overrides WHERE end>? ORDER BY start", (now_ts,)):
            if ov.get("schedule_id") in sid_set:
                ovr_by_sched.setdefault(ov["schedule_id"], []).append(ov)
    for s in scheds:
        ovrs = ovr_by_sched.get(s["id"], [])
        ovrs_desc = sorted(ovrs, key=lambda r: r.get("id", 0), reverse=True)
        s["now"] = _who_at(s, ovrs_desc, now_dt)
        s["tl"] = timeline(s["id"], 14, _sched=s, _overrides=ovrs_desc)
        s["ovr"] = ovrs
    pols = q("SELECT * FROM esc_policies ORDER BY name")
    if filt is not None: pols = [p for p in pols if p.get("org_id") in filt]
    for p in pols: p["st"] = json.loads(p["steps"] or "[]")
    pages = q("SELECT * FROM pages ORDER BY id DESC LIMIT 200")
    if filt is not None: pages = [pg for pg in pages if pg.get("org_id") in filt]
    pages = pages[:50]
    users = [x for x in q("SELECT username, name, email, groups FROM users ORDER BY username") if vis is None or x["username"] in vis]
    contacts = {c["username"]: c for c in q("SELECT * FROM oncall_contacts") if vis is None or c["username"] in vis}
    adm = u.get("is_platform_admin")
    cfg = {k: setting(k) for k in ("sms_hook_url", "sms_hook_format", "sms_hook_from", "oncall_webhook_url", "oncall_page_p1")} if adm else {}
    if adm: cfg["sms_auth_set"] = bool(setting("sms_hook_auth_enc"))
    return render(request, "oncall.html", u, scheds=scheds, pols=pols, pages=pages, users=users, contacts=contacts, me=_contact(u["username"]), cfg=cfg, msg=msg,
                  org=org, orgs=_ten().writable_orgs(u), api_token=setting("oncall_api_token") if adm else "",
                  grps=sorted({g.strip() for x in users for g in (x["groups"] or "").split(",") if g.strip()}))

@router.post("/oncall/schedules")
def sched_add(u=Depends(user), name: str = Form(...), group_name: str = Form(""), rotation: str = Form("weekly"), handoff: str = Form("09:00"), start_date: str = Form(""), members: str = Form(...), org_id: str = Form("")):
    require(u, *ROLES); oid = _ten().target_org(u, org_id); mem = [m.strip() for m in members.replace("\n", ",").split(",") if m.strip()]
    _check_members(oid, mem)
    sid = ex("INSERT INTO oncall_schedules(name,group_name,rotation,handoff,start_date,members,who,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (name, group_name, rotation if rotation in ("daily", "weekly") else "weekly", handoff or "09:00", start_date or dt.date.today().isoformat(), ",".join(mem), u["username"], oid))
    audit(u, f"on-call schedule #{sid} '{name}' created org={oid}"); return go("/oncall", f"Schedule '{name}' created")

@router.post("/oncall/schedules/{sid}/override")
def sched_override(sid: int, u=Depends(user), username: str = Form(...), start: str = Form(...), end: str = Form(...), note: str = Form("")):
    require(u, *ROLES); sc = _row("oncall_schedules", sid); _ten().owned_write(u, sc["org_id"]); _check_members(sc["org_id"], [username])
    s, e = start.replace("T", " ")[:16] + ":00", end.replace("T", " ")[:16] + ":00"
    if e <= s: return go("/oncall", "Override end must be after start")
    ex("INSERT INTO oncall_overrides(schedule_id,username,start,end,who,note) VALUES(?,?,?,?,?,?)", (sid, username, s, e, u["username"], note))
    audit(u, f"on-call override {username} {s}..{e} on schedule #{sid}"); return go("/oncall", "Override added")

@router.post("/oncall/schedules/{sid}/delete")
def sched_del(sid: int, u=Depends(user)):
    require(u, *ROLES); sc = _row("oncall_schedules", sid); _ten().owned_write(u, sc["org_id"])
    ex("DELETE FROM oncall_schedules WHERE id=?", (sid,)); ex("DELETE FROM oncall_overrides WHERE schedule_id=?", (sid,)); audit(u, f"schedule #{sid} deleted"); return go("/oncall", "Deleted")

@router.post("/oncall/policies")
async def pol_add(request: Request, u=Depends(user)):
    require(u, *ROLES); f = await request.form(); st = []; oid = _ten().target_org(u, f.get("org_id") or "")
    for i in range(1, 6):
        tg = [t for t in f.getlist(f"t{i}") if t]
        if tg: st.append({"targets": tg, "delay_min": float(f.get(f"d{i}") or 15), "channels": f.getlist(f"c{i}") or ["email", "sms", "webhook"]})
    if not st: return go("/oncall", "Add at least one escalation step")
    _check_targets(oid, st)
    pid = ex("INSERT INTO esc_policies(name,group_name,steps,repeat,who,org_id) VALUES(?,?,?,?,?,?)", (f.get("name"), f.get("group_name") or "", json.dumps(st), int(f.get("repeat") or 1), u["username"], oid))
    audit(u, f"escalation policy #{pid} created org={oid}"); return go("/oncall", "Escalation policy created")

@router.post("/oncall/policies/{pid}/delete")
def pol_del(pid: int, u=Depends(user)):
    require(u, *ROLES); po = _row("esc_policies", pid); _ten().owned_write(u, po["org_id"])
    ex("DELETE FROM esc_policies WHERE id=?", (pid,)); audit(u, f"policy #{pid} deleted"); return go("/oncall", "Deleted")

@router.post("/oncall/contact")
def contact_save(u=Depends(user), username: str = Form(""), email: str = Form(""), phone: str = Form(""), webhook: str = Form(""), ch_email: str = Form(""), ch_sms: str = Form("")):
    un = username or u["username"]
    if un != u["username"]: _ten().require_platform(u)  # only global admins edit other people's contacts
    # personal webhook = outbound destination: global admin only; tenants keep whatever was set.
    if webhook.strip() and not u.get("is_platform_admin"): raise HTTPException(403, "Personal webhooks are a global-administrator setting")
    if not u.get("is_platform_admin"): webhook = (q("SELECT webhook FROM oncall_contacts WHERE username=?", (un,), one=True) or {}).get("webhook") or ""
    ch = ",".join(x for x, on in (("email", ch_email), ("sms", ch_sms)) if on)
    ex("INSERT OR REPLACE INTO oncall_contacts(username,email,phone,webhook,channels) VALUES(?,?,?,?,?)", (un, email.strip(), phone.strip(), webhook.strip(), ch))
    audit(u, f"on-call contact for {un} updated"); return go("/oncall", "Contact saved")

@router.post("/oncall/settings")
def oncall_settings(u=Depends(user), sms_hook_url: str = Form(""), sms_hook_format: str = Form("json"), sms_hook_from: str = Form(""), sms_hook_auth: str = Form(""),
                    oncall_webhook_url: str = Form(""), oncall_page_p1: str = Form(""), new_token: str = Form("")):
    require(u); _ten().require_platform(u)  # MSP-wide transports + shared API token
    for k, v in (("sms_hook_url", sms_hook_url.strip()), ("sms_hook_format", sms_hook_format), ("sms_hook_from", sms_hook_from.strip()), ("oncall_webhook_url", oncall_webhook_url.strip()),
                 ("oncall_page_p1", "1" if oncall_page_p1 else "0")): setset(k, v)
    if sms_hook_auth.strip(): setset("sms_hook_auth_enc", scanner._enc({"secret": sms_hook_auth.strip()}))
    if new_token or not setting("oncall_api_token"): setset("oncall_api_token", secrets.token_urlsafe(24))
    audit(u, "on-call notification settings changed" + (" (API token rotated)" if new_token else "")); return go("/oncall", "Saved")

@router.post("/oncall/page")
def page_manual(u=Depends(user), title: str = Form(...), detail: str = Form(""), severity: str = Form("High"), policy_id: int = Form(0), ticket_id: str = Form(""), org_id: str = Form("")):
    require(u, *ROLES); oid = _ten().target_org(u, org_id)
    if policy_id:
        po = _row("esc_policies", policy_id)
        if po["org_id"] != oid: raise HTTPException(404, "Policy not found for this org")
    tid = int(ticket_id) if ticket_id.isdigit() else None
    if tid is not None:
        t = q("SELECT org_id FROM tickets WHERE id=?", (tid,), one=True)
        if not t or (not u.get("is_platform_admin") and t["org_id"] != oid): raise HTTPException(404, "Ticket not found")
    pid = trigger(title, detail, severity, f"manual:{u['username']}", tid, policy_id or None, org_id=oid)
    audit(u, f"manual page #{pid} org={oid}"); return go(f"/oncall/pages/{pid}", f"Page #{pid} triggered")

@router.get("/oncall/pages/{pid}", response_class=HTMLResponse)
def page_view(request: Request, pid: int, msg: str = "", u=Depends(user)):
    p = _row("pages", pid)
    return render(request, "oncall_page.html", u, p=p, log=q("SELECT * FROM page_log WHERE page_id=? ORDER BY id", (pid,)), pol=q("SELECT * FROM esc_policies WHERE id=?", (p["policy_id"],), one=True), msg=msg)

def _page_write(u, pid):
    p = _row("pages", pid); _ten().owned_write(u, p["org_id"]); return p

@router.post("/oncall/pages/{pid}/{act}")
def page_act(pid: int, act: str, u=Depends(user)):
    if act not in ("ack", "resolve"): raise HTTPException(404)
    _page_write(u, pid)
    okk = ack(pid, u["username"]) if act == "ack" else resolve(pid, u["username"])
    audit(u, f"page #{pid} {act}"); return go(f"/oncall/pages/{pid}", f"Page {act}" if okk else "Nothing to do")

# token links from email/SMS (no login: the unguessable token is the credential, scoped to this one page)
@router.get("/page/{token}", response_class=HTMLResponse)
def page_token(request: Request, token: str):
    p = q("SELECT id, title, severity, status, ts FROM pages WHERE token=?", (token,), one=True)
    if not p: raise HTTPException(404)
    from .. import security as _sec
    b = "" if p["status"] == "Resolved" else '<form method="post"><button name="a" value="ack">✔ Acknowledge</button> <button name="a" value="resolve">Resolve</button></form>'
    return HTMLResponse(f"<!doctype html><meta name=viewport content='width=device-width'><title>Page #{p['id']}</title><style nonce='{_sec.csp_nonce()}'>button{{font-size:20px}}</style><h2>[{p['severity']}] {__import__('html').escape(p['title'])}</h2><p>Status: <b>{p['status']}</b> · {p['ts']}</p>{b}")

@router.post("/page/{token}")
def page_token_act(token: str, a: str = Form("ack")):
    p = q("SELECT id FROM pages WHERE token=?", (token,), one=True)
    if not p: raise HTTPException(404)
    (ack if a == "ack" else resolve)(p["id"], "link", "ack link"); ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "ack-link", f"page #{p['id']} {a} via token link"))
    from fastapi.responses import RedirectResponse
    return RedirectResponse(f"/page/{token}", 303)

@router.post("/api/oncall/trigger")
async def api_trigger(request: Request, x_page_token: str = Header("")):
    tok = setting("oncall_api_token")
    if not tok or not secrets.compare_digest(x_page_token, tok): raise HTTPException(401, "bad X-Page-Token")
    d = await request.json()
    if d.get("action") in ("ack", "resolve") and d.get("dedup"):
        p = q("SELECT id FROM pages WHERE dedup=? AND status!='Resolved' AND org_id IS NULL", (d["dedup"],), one=True)
        if p: (ack if d["action"] == "ack" else resolve)(p["id"], "api", "api")
        return JSONResponse({"ok": bool(p), "page_id": p and p["id"]})
    # Shared MSP token: triggers are unowned -> only unowned (global-admin) policies/pages; a tenant policy_id is ignored.
    pid = trigger(str(d.get("title") or "external alert"), str(d.get("detail") or ""), str(d.get("severity") or "High"), "api:" + str(d.get("source") or "external"),
                  None, d.get("policy_id"), d.get("group"), d.get("dedup"), org_id=None)
    return JSONResponse({"ok": True, "page_id": pid})

def oncall_now(group):
    # Template helper: q() is SCOPE_HOOK-scoped in a request, so tenants only ever see their own schedules here.
    s = q("SELECT id FROM oncall_schedules WHERE group_name=? ORDER BY id LIMIT 1", (group,), one=True); return on_call(s["id"]) if s else None
JINJA = {"oncall_now": oncall_now}

# ---------- mobile view ----------
@router.get("/m/oncall", response_class=HTMLResponse)
def mobile(request: Request, msg: str = "", u=Depends(user)):
    me = u["username"]; scheds = q("SELECT * FROM oncall_schedules ORDER BY name"); mine = []; vis = _visible_users(u)
    for s in scheds:
        s["now"] = on_call(s["id"]); c = _contact(s["now"]) if s["now"] and (vis is None or s["now"] in vis) else None; s["phone"] = (c or {}).get("phone") if c else ""
        tl = timeline(s["id"], 14)
        for i, t in enumerate(tl):
            if t["who"] == me: mine.append({"sched": s["name"], "from": t["from"], "to": tl[i + 1]["from"] if i + 1 < len(tl) else "+14d"})
    pages = q("SELECT * FROM pages WHERE status!='Resolved' ORDER BY CASE status WHEN 'Triggered' THEN 0 ELSE 1 END, id DESC LIMIT 30")
    return render(request, "oncall_mobile.html", u, scheds=scheds, mine=mine, pages=pages, oncall_now=[s["name"] for s in scheds if s["now"] == me], msg=msg)

@router.post("/m/oncall/pages/{pid}/{act}")
def mobile_act(pid: int, act: str, u=Depends(user)):
    if act not in ("ack", "resolve"): raise HTTPException(404)
    _page_write(u, pid)
    okk = (ack if act == "ack" else resolve)(pid, u["username"], via="mobile"); audit(u, f"page #{pid} {act} (mobile)")
    return go("/m/oncall", f"Page #{pid} {'acknowledged' if act == 'ack' else 'resolved'}" if okk else "Nothing to do")


# ── Pillar 103: On-Call Escalation & Incident Coverage Readiness Auditor ──────

def audit_oncall_escalation_readiness(*, top_n: int = 25) -> dict:
    """Audit oncall_schedules, esc_policies, and pages for single-member schedules, empty escalation policies, and unacknowledged pages."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        scheds = [dict(r) for r in q("SELECT id, name, members FROM oncall_schedules ORDER BY id DESC LIMIT 500")]
    except Exception:
        scheds = []
    try:
        pols = [dict(r) for r in q("SELECT id, name, steps FROM esc_policies ORDER BY id DESC LIMIT 500")]
    except Exception:
        pols = []
    try:
        unacked = [dict(r) for r in q("SELECT id, title, severity, status, ts FROM pages WHERE lower(COALESCE(status,''))='triggered' ORDER BY id DESC LIMIT 500")]
    except Exception:
        unacked = []
    thin_scheds = []
    for sc in scheds:
        m = [x.strip() for x in (sc.get("members") or "").replace("[", "").replace("]", "").replace('"', "").split(",") if x.strip()]
        if len(m) < 2:
            thin_scheds.append(sc)
    empty_pols = [p_row for p_row in pols if not (p_row.get("steps") or "").strip() or (p_row.get("steps") or "").strip() in ("[]", "{}")]
    findings = []
    for pg in unacked[:top_n]:
        findings.append({
            "severity": "high",
            "category": "unacknowledged_oncall_page",
            "page_id": pg.get("id"),
            "detail": f"Triggered on-call page #{pg.get('id')} ({pg.get('severity')}) '{pg.get('title')}' is still unacknowledged.",
        })
    for sc in thin_scheds[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "single_point_oncall_schedule",
            "schedule_id": sc.get("id"),
            "detail": f"On-call schedule '{sc.get('name') or sc.get('id')}' has fewer than 2 rotation members (no backup).",
        })
    for ep in empty_pols[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "empty_escalation_policy",
            "policy_id": ep.get("id"),
            "detail": f"Escalation policy '{ep.get('name') or ep.get('id')}' has no configured escalation steps.",
        })
    score = 100
    score -= min(40, len(unacked) * 20)
    score -= min(30, len(thin_scheds) * 15)
    score -= min(30, len(empty_pols) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.oncall_escalation_readiness.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_schedules": len(scheds),
            "thin_schedules": len(thin_scheds),
            "empty_escalation_policies": len(empty_pols),
            "unacknowledged_pages": len(unacked),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/oncall-escalation-readiness-audit")
def api_oncall_escalation_readiness_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_oncall_escalation_readiness(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# On-Call Escalation & Incident Coverage Readiness ({data['grade']} / {data['score']})",
            f"- Schedules: {sm['total_schedules']} (thin <2 members: {sm['thin_schedules']}) | Empty Escalation Policies: {sm['empty_escalation_policies']} | Unacked Pages: {sm['unacknowledged_pages']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
