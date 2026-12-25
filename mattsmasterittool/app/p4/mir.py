"""NOC/SOC Major Incident Report (MIR): command-center contact blocks per NOC/SOC (Settings), MIR records created from scratch or a ticket,
versions Initial / Interim N / Final stored immutably as issued HTML, distribution lists per account + source, SMTP send with
.eml/.html download fallback, ServiceNow-style list."""
import json, re, smtplib, datetime as dt
from email.message import EmailMessage
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import Response
from ..db import q, ex, now
from ..main import user, require, render, audit, T
from ..main_p2 import go, setting, setset
from .. import listview

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS mirs(id INTEGER PRIMARY KEY, source TEXT, account TEXT, short TEXT, title TEXT, status TEXT DEFAULT 'Open', data TEXT, ticket_id INTEGER,
  interim_n INTEGER DEFAULT 0, last_version TEXT, created TEXT, updated TEXT, who TEXT, tenant_id INTEGER);
CREATE TABLE IF NOT EXISTS mir_versions(id INTEGER PRIMARY KEY, mir_id INTEGER, label TEXT, subject TEXT, html TEXT, who TEXT, ts TEXT, sent_to TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS mir_dls(id INTEGER PRIMARY KEY, account TEXT, source TEXT, name TEXT, emails TEXT, tenant_id INTEGER);
"""
ROLES = ("Admin", "ISSO", "Server", "Network", "Help Desk")
SOURCES = ("NOC", "SOC")
CC = ("name", "phone", "email", "dl", "address")
YN = ("No", "Yes")
FIELDS = ["account", "short", "title", "impact_loc", "site_code", "program", "business_impact", "priority", "sla_impact", "impacted_items", "exec_summary",
          "cause", "related_change", "assignment_group", "initial_contact", "bridge_opened", "prb", "prb_owner", "poc_primary", "poc_secondary",
          "att_internal", "att_other", "bridge_number", "passcode", "join_link", "in_progress", "outage_start", "outage_end", "bridge_start", "bridge_end",
          "lead", "scribe", "inc_category", "cisa_reported", "cisa_time"]
def migrate(): pass
def tick(): pass
def start(): pass

def cc(src): return {k: setting(f"mir_{src.lower()}_{k}", "") for k in CC}
def dur(a, b):
    try: s = int((dt.datetime.fromisoformat(b) - dt.datetime.fromisoformat(a)).total_seconds()) // 60
    except Exception: return ""
    return f"{s // 1440:02d}:{s % 1440 // 60:02d}:{s % 60:02d}" if s >= 0 else ""
def load(mid):
    m = q("SELECT * FROM mirs WHERE id=?", (mid,), one=True)
    if not m: raise HTTPException(404)
    m = dict(m); m["d"] = json.loads(m["data"] or "{}"); m["d"].setdefault("timeline", []); m["d"].setdefault("tickets", []); return m
def next_label(m, kind):
    return "Initial" if kind == "Initial" else "Final" if kind == "Final" else f"Interim {m['interim_n'] + 1}"
def subject(m, label): return f"MIR - {m['d'].get('account_short') or m['account'] or ''} - {m['short'] or ''} - {label}"
def email_html(m, label):
    d = m["d"]; return T.env.get_template("mir_email.html").render(m=m, d=d, cc=cc(m["source"]), label=label, subject=subject(m, label),
        od=dur(d.get("outage_start"), d.get("outage_end")), bd=dur(d.get("bridge_start"), d.get("bridge_end")))
def eml(subj, html, to, frm):
    e = EmailMessage(); e["Subject"] = subj; e["From"] = frm or "mmit@localhost"; e["To"] = to or "undisclosed-recipients:;"
    e.set_content("This Major Incident Report is HTML; open it in an HTML-capable mail client."); e.add_alternative(html, subtype="html"); return e

@router.get("/mir")
def mir_list(request: Request, u=Depends(user)):
    require(u, *ROLES)
    from . import tenancy as ten
    orgs = q("SELECT id, name FROM orgs ORDER BY name") if u.get("is_platform_admin") else (
        [{"id": i, "name": (ten.q_raw("SELECT name FROM orgs WHERE id=?", (i,)) or [{"name": str(i)}])[0]["name"]} for i in (u.get("tenant_orgs") or [])]
    )
    L = listview.build(request, "SELECT id, printf('MIR%06d', id) number, source, account, short, status, last_version, updated, org_id FROM mirs", [],
                       [("number", "Number"), ("source", "Source"), ("account", "Account"), ("short", "Short description"), ("status", "State"), ("last_version", "Last issued"), ("updated", "Updated")], "updated")
    return render(request, "mir_list.html", u, L=L, tickets=q("SELECT id, title, org_id FROM tickets WHERE status NOT IN ('Resolved','Closed') ORDER BY id DESC LIMIT 200"), orgs=orgs)

@router.post("/mir/new")
async def mir_new(request: Request, u=Depends(user)):
    require(u, *ROLES); f = await request.form(); src = f.get("source") if f.get("source") in SOURCES else "NOC"; d = {"timeline": [], "tickets": []}
    from . import tenancy as ten
    acct, short, tid = f.get("account") or "", f.get("short") or "", None
    oid = None
    if (f.get("ticket") or "").isdigit():
        t = q("SELECT * FROM tickets WHERE id=?", (int(f["ticket"]),), one=True)
        if t:
            tid = t["id"]; t = dict(t); short = short or t.get("title") or ""; o = q("SELECT name FROM orgs WHERE id=?", (t.get("org_id"),), one=True) if t.get("org_id") else None; acct = acct or (o["name"] if o else "")
            oid = t.get("org_id")
            a = q("SELECT name FROM assets WHERE id=?", (t.get("asset_id"),), one=True) if t.get("asset_id") else None
            d.update(priority=t.get("priority") or "", assignment_group=t.get("group_name") or "", impacted_items=a["name"] if a else "",
                     initial_contact=(t.get("created") or "").replace(" ", "T")[:16], exec_summary=t.get("description") or "")
            d["tickets"].append({"org": acct, "incident": f"TKT{t['id']:07d}", "problem": "", "change": str(t.get("change_id") or "")})
            ch = q("SELECT id, title FROM changes WHERE id=?", (t.get("change_id"),), one=True) if t.get("change_id") else None
            if ch: d["related_change"] = f"/changes/{ch['id']}"; d["cause"] = f"Related change #{ch['id']}: {ch['title']}"
    if f.get("org_id"):
        oid = ten.require_org_access(u, f.get("org_id"), write=True)
    elif oid is not None:
        ten.require_org_access(u, oid, write=True)
    elif u.get("is_platform_admin"):
        oid = None
    else:
        raise HTTPException(400, "org_id is required")
    if not u.get("is_platform_admin") and oid is None:
        raise HTTPException(400, "org_id is required")
    mid = ex("INSERT INTO mirs(source,account,short,data,ticket_id,created,updated,who,org_id) VALUES(?,?,?,?,?,?,?,?,?)",
             (src, acct, short, json.dumps(d), tid, now(), now(), u["username"], oid))
    if not isinstance(mid, int): mid = q("SELECT MAX(id) i FROM mirs", one=True)["i"]
    audit(u, f"MIR #{mid} created ({src}) org={oid}"); return go(f"/mir/{mid}", "MIR created")

@router.get("/mir/settings")
def mir_settings(request: Request, msg: str = "", u=Depends(user)):
    require(u, "Admin")
    return render(request, "mir_settings.html", u, cc={s: cc(s) for s in SOURCES}, dls=q("SELECT * FROM mir_dls ORDER BY account, source"), sources=SOURCES, keys=CC, msg=msg)

@router.post("/mir/settings")
async def mir_settings_save(request: Request, u=Depends(user)):
    require(u, "Admin"); f = await request.form()
    if f.get("dl_name"):
        from . import tenancy as ten
        oid = ten.require_create_org(u, f.get("org_id")) if not u.get("is_platform_admin") else (int(f["org_id"]) if f.get("org_id") else None)
        ex("INSERT INTO mir_dls(account,source,name,emails,org_id) VALUES(?,?,?,?,?)", (f.get("dl_account") or "", f.get("dl_source") if f.get("dl_source") in SOURCES else "NOC", f["dl_name"], f.get("dl_emails") or "", oid))
    elif (f.get("dl_delete") or "").isdigit(): ex("DELETE FROM mir_dls WHERE id=?", (int(f["dl_delete"]),))
    else:
        for s in SOURCES:
            for k in CC: setset(f"mir_{s.lower()}_{k}", (f.get(f"{s}_{k}") or "").strip())
    audit(u, "MIR settings updated"); return go("/mir/settings", "Saved")

@router.get("/mir/{mid:int}")
def mir_page(mid: int, request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES); m = load(mid)
    return render(request, "mir.html", u, m=m, d=m["d"], yn=YN, sources=SOURCES, preview=email_html(m, m["last_version"] or "Draft"),
                  versions=q("SELECT id, label, subject, who, ts, sent_to, result FROM mir_versions WHERE mir_id=? ORDER BY id", (mid,)),
                  dls=q("SELECT * FROM mir_dls WHERE (account=? OR account='') AND source=? ORDER BY name", (m["account"], m["source"])),
                  nxt={k: next_label(m, k) for k in ("Initial", "Interim", "Final")}, smtp=bool(setting("smtp_host")), msg=msg)

@router.post("/mir/{mid:int}")
async def mir_save(mid: int, request: Request, u=Depends(user)):
    require(u, *ROLES); m = load(mid); f = await request.form(); d = m["d"]
    for k in FIELDS + ["account_short"]:
        if k in f: d[k] = f.get(k).strip()
    src = f.get("source") if f.get("source") in SOURCES else m["source"]
    tk = [{"org": o, "incident": i, "problem": p, "change": c} for o, i, p, c in zip(f.getlist("t_org"), f.getlist("t_inc"), f.getlist("t_prb"), f.getlist("t_chg")) if any((o, i, p, c))]
    if "t_org" in f: d["tickets"] = tk
    if (f.get("tl_text") or "").strip(): d["timeline"].append({"ts": (f.get("tl_ts") or now()).replace("T", " ")[:16], "text": f["tl_text"].strip(), "who": u["username"]})
    st = f.get("status") if f.get("status") in ("Open", "Closed") else m["status"]
    ex("UPDATE mirs SET source=?, account=?, short=?, status=?, data=?, updated=? WHERE id=?", (src, d.get("account", m["account"]), d.get("short", m["short"]), st, json.dumps(d), now(), mid))
    audit(u, f"MIR #{mid} saved"); return go(f"/mir/{mid}", "Saved")

@router.post("/mir/{mid:int}/issue")
async def mir_issue(mid: int, request: Request, u=Depends(user)):
    require(u, *ROLES); m = load(mid); f = await request.form(); kind = f.get("kind")
    if kind not in ("Initial", "Interim", "Final"): raise HTTPException(400)
    if kind == "Initial" and q("SELECT 1 FROM mir_versions WHERE mir_id=? AND label='Initial'", (mid,), one=True): return go(f"/mir/{mid}", "Initial already issued — issue an Interim")
    label = next_label(m, kind); subj = subject(m, label); html = email_html(m, label)
    to = ""; dl = q("SELECT * FROM mir_dls WHERE id=?", (int(f.get("dl") or 0),), one=True)
    if dl:
        # Block cross-tenant notification leakage via guessed DL ids.
        if m.get("org_id") is not None and dl.get("org_id") is not None and int(dl["org_id"]) != int(m["org_id"]):
            raise HTTPException(403, "Distribution list out of MIR org scope")
        if not u.get("is_platform_admin") and dl.get("org_id") is None and m.get("org_id") is not None:
            pass  # global DL visible via rewrite only if org_id NULL — tenants never see NULL DLs
        to = dl["emails"]
    s = {k: setting(k) for k in ("smtp_host", "smtp_port", "smtp_tls", "smtp_user", "smtp_pass", "smtp_from")}; frm = cc(m["source"])["email"] or s["smtp_from"]
    if not s["smtp_host"]: result = "Not sent: SMTP not configured — download .eml/.html"
    elif not to: result = "Not sent: no distribution list selected — download .eml/.html"
    else:
        try:
            with smtplib.SMTP(s["smtp_host"], int(s["smtp_port"] or 25), timeout=15) as sm:
                if s["smtp_tls"] == "on": sm.starttls()
                if s["smtp_user"]: sm.login(s["smtp_user"], s["smtp_pass"])
                sm.send_message(eml(subj, html, to, frm))
            result = "Sent"
        except Exception as e: result = f"Send failed: {type(e).__name__}: {str(e)[:120]} — download .eml/.html"
    vid = ex("INSERT INTO mir_versions(mir_id,label,subject,html,who,ts,sent_to,result) VALUES(?,?,?,?,?,?,?,?)", (mid, label, subj, html, u["username"], now(), to, result))
    ex("UPDATE mirs SET interim_n=interim_n+?, last_version=?, status=?, updated=? WHERE id=?", (1 if kind == "Interim" else 0, label, "Closed" if kind == "Final" else m["status"], now(), mid))
    audit(u, f"MIR #{mid} issued {label}: {result}"); return go(f"/mir/{mid}", f"{label} issued. {result}")

@router.get("/mir/version/{vid:int}.{ext}")
def mir_version(vid: int, ext: str, u=Depends(user)):
    require(u, *ROLES); v = q("SELECT v.*, m.source FROM mir_versions v JOIN mirs m ON m.id=v.mir_id WHERE v.id=?", (vid,), one=True)
    if not v: raise HTTPException(404)
    fn = re.sub(r"[^\w-]+", "_", v["subject"])[:100]
    if ext == "html": return Response(v["html"], media_type="text/html", headers={"Content-Disposition": f"inline; filename={fn}.html"})
    if ext == "eml": return Response(bytes(eml(v["subject"], v["html"], v["sent_to"], cc(v["source"])["email"] or setting("smtp_from"))), media_type="message/rfc822", headers={"Content-Disposition": f"attachment; filename={fn}.eml"})
    raise HTTPException(404)

JINJA = {}


# ── Pillar 129: Major Incident Report (MIR) Custody & Delivery Hygiene ────────

def audit_mir_version_custody(*, top_n: int = 25) -> dict:
    """Audit mirs and mir_versions for open MIRs missing ticket links, failed MIR dispatch results, and unversioned open MIRs."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        mirs = [dict(r) for r in q("SELECT id, title, status, ticket_id, last_version FROM mirs LIMIT 500")]
    except Exception:
        mirs = []
    try:
        vers = [dict(r) for r in q("SELECT id, mir_id, label, result FROM mir_versions ORDER BY id DESC LIMIT 500")]
    except Exception:
        vers = []
    open_mirs = [m for m in mirs if (m.get("status") or "").lower() not in ("closed", "resolved", "final")]
    no_ticket = [m for m in open_mirs if m.get("ticket_id") is None]
    no_version = [m for m in open_mirs if not (m.get("last_version") or "").strip()]
    failed_send = [v for v in vers if any(w in (v.get("result") or "").lower() for w in ("fail", "error", "bounced"))]
    findings = []
    for m in no_ticket[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "open_mir_missing_ticket",
            "mir_id": m.get("id"),
            "detail": f"Open MIR #{m.get('id')} ('{m.get('title')}') has no linked incident ticket_id.",
        })
    for m in no_version[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "open_mir_unversioned",
            "mir_id": m.get("id"),
            "detail": f"Open MIR #{m.get('id')} ('{m.get('title')}') has no published last_version.",
        })
    for v in failed_send[:top_n]:
        findings.append({
            "severity": "high",
            "category": "mir_dispatch_failed",
            "version_id": v.get("id"),
            "detail": f"MIR #{v.get('mir_id')} version '{v.get('label')}' dispatch failed ({v.get('result')}).",
        })
    score = 100
    score -= min(40, len(failed_send) * 20)
    score -= min(30, len(no_ticket) * 10)
    score -= min(30, len(no_version) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.mir_version_custody.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_mirs": len(mirs),
            "open_mirs": len(open_mirs),
            "missing_ticket": len(no_ticket),
            "unversioned_open_mirs": len(no_version),
            "failed_dispatches": len(failed_send),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/mir-version-custody-audit")
def api_mir_version_custody_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_mir_version_custody(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Major Incident Report (MIR) Custody & Delivery Hygiene ({data['grade']} / {data['score']})",
            f"- Open MIRs: {sm['open_mirs']}/{sm['total_mirs']} | Missing Ticket: {sm['missing_ticket']} | Unversioned: {sm['unversioned_open_mirs']} | Failed Dispatches: {sm['failed_dispatches']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
