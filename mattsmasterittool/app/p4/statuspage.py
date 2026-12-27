"""Customer-facing status page: components, incidents and maintenance with a public update timeline, linked to tickets/changes.

Authenticated staff manage at /statuspage (tenant-scoped; global admin sees all, optional ?org= filter).
Public /status, /status.json, /status/rss show ONLY rows with public=1 (default 0) — no tenant/private
incident or asset names leak without intentional publication. Nothing internal (notes, ticket text) is
published unless typed into an update.
"""
import html, datetime as dt
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, JSONResponse, Response
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
from . import tenancy as ten

SCHEMA = """
CREATE TABLE IF NOT EXISTS sp_components(id INTEGER PRIMARY KEY, name TEXT, grp TEXT, description TEXT, status TEXT DEFAULT 'Operational', position INTEGER DEFAULT 0, org_id INTEGER, public INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sp_incidents(id INTEGER PRIMARY KEY, title TEXT, kind TEXT DEFAULT 'incident', impact TEXT, status TEXT, components TEXT, ticket_id INTEGER, change_id INTEGER,
  start TEXT, end TEXT, created TEXT, resolved TEXT, who TEXT, org_id INTEGER, public INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sp_updates(id INTEGER PRIMARY KEY, incident_id INTEGER, ts TEXT, status TEXT, body TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS sp_upstream_providers(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id INTEGER,
  provider_key TEXT NOT NULL,
  provider_name TEXT NOT NULL,
  indicator TEXT NOT NULL DEFAULT 'unknown',
  description TEXT NOT NULL DEFAULT '',
  active_incidents INTEGER NOT NULL DEFAULT 0,
  status_url TEXT NOT NULL DEFAULT '',
  checked_at TEXT NOT NULL,
  UNIQUE(org_id, provider_key)
);
"""
router = APIRouter()
CSTAT = ["Operational", "Degraded Performance", "Partial Outage", "Major Outage", "Under Maintenance"]
ISTAT = ["Investigating", "Identified", "Monitoring", "Resolved"]
MSTAT = ["Scheduled", "In Progress", "Completed"]
IMPACT = {"Minor": "Degraded Performance", "Major": "Partial Outage", "Critical": "Major Outage", "Maintenance": "Under Maintenance"}
ROLES = ("Help Desk", "Server", "Network", "ISSO")
JINJA = {"SP_CSTAT": CSTAT, "SP_ISTAT": ISTAT, "SP_MSTAT": MSTAT, "SP_IMPACT": list(IMPACT)}

def _migrate_cols():
    for tbl, col, decl in (
        ("sp_components", "org_id", "INTEGER"),
        ("sp_components", "public", "INTEGER DEFAULT 0"),
        ("sp_incidents", "org_id", "INTEGER"),
        ("sp_incidents", "public", "INTEGER DEFAULT 0"),
    ):
        try:
            ten._ensure_col(tbl, col, decl)
        except Exception:
            pass

def _ids(s): return [int(x) for x in (s or "").split(",") if x.strip().isdigit()]

def recompute(released=()):
    """Component status = worst impact of open incidents touching it (same-org, scoped by rewrite)."""
    sev = {s: i for i, s in enumerate(CSTAT)}; sev["Under Maintenance"] = 0.5; want = {}
    for i in q("SELECT * FROM sp_incidents WHERE status NOT IN ('Resolved','Completed','Scheduled')"):
        for c in _ids(i["components"]):
            s = IMPACT.get(i["impact"], "Degraded Performance")
            if sev[s] > sev.get(want.get(c, "Operational"), 0): want[c] = s
    for c, s in want.items(): ex("UPDATE sp_components SET status=? WHERE id=?", (s, c))
    for c in released:
        if c not in want: ex("UPDATE sp_components SET status='Operational' WHERE id=?", (c,))

def add_update(iid, status, body, who):
    ex("INSERT INTO sp_updates(incident_id,ts,status,body,who) VALUES(?,?,?,?,?)", (iid, now(), status, body, who))
    ex("UPDATE sp_incidents SET status=?, resolved=CASE WHEN ? IN ('Resolved','Completed') THEN ? ELSE resolved END WHERE id=?", (status, status, now(), iid))
    i = q("SELECT ticket_id, title, components FROM sp_incidents WHERE id=?", (iid,), one=True)
    if i and i["ticket_id"]:
        from ..main_p3 import _sysnote; _sysnote(i["ticket_id"], who, f"Status page incident #{iid} public update [{status}]: {body[:300]}")
    recompute(_ids(i["components"]) if i and status in ("Resolved", "Completed") else ())

def tick():
    if setting("status_autoresolve") == "0": return
    for i in q("SELECT s.id FROM sp_incidents s JOIN tickets t ON t.id=s.ticket_id WHERE s.kind='incident' AND s.status!='Resolved' AND t.status IN ('Resolved','Closed')"):
        add_update(i["id"], "Resolved", setting("status_resolve_text") or "This incident has been resolved. Thank you for your patience.", "system")
    for m in q("SELECT s.id, s.status, c.status AS cs FROM sp_incidents s JOIN changes c ON c.id=s.change_id WHERE s.kind='maintenance' AND s.status!='Completed'"):
        if m["cs"] == "In Progress" and m["status"] == "Scheduled": add_update(m["id"], "In Progress", "Scheduled maintenance is in progress.", "system")
        elif m["cs"] in ("Completed", "Failed - Backed Out", "Cancelled", "Rejected"): add_update(m["id"], "Completed", "The scheduled maintenance has been completed." if m["cs"] != "Cancelled" and m["cs"] != "Rejected" else "The scheduled maintenance has been cancelled.", "system")

def _public():
    """Unauthenticated surface: ONLY intentionally published (public=1) rows. Uses q_raw (no session)."""
    comps = ten.q_raw("SELECT id,name,grp,description,status FROM sp_components WHERE COALESCE(public,0)=1 ORDER BY grp, position, name")
    cut = (dt.datetime.now() - dt.timedelta(days=int(setting("status_history_days") or 14))).isoformat(sep=" ")
    incs = ten.q_raw(
        "SELECT id,title,kind,impact,status,components,start,end,created,resolved FROM sp_incidents "
        "WHERE COALESCE(public,0)=1 AND (status NOT IN ('Resolved','Completed') OR resolved>=?) ORDER BY created DESC",
        (cut,))
    names = {c["id"]: c["name"] for c in comps}
    for i in incs:
        i["updates"] = ten.q_raw("SELECT ts,status,body FROM sp_updates WHERE incident_id=? ORDER BY id DESC", (i["id"],))
        i["comp_names"] = [names[c] for c in _ids(i["components"]) if c in names]
    worst = max([CSTAT.index(c["status"]) for c in comps if c["status"] in CSTAT] or [0])
    return comps, incs, worst

PILL = {"Operational": "#1a7f37", "Degraded Performance": "#b08800", "Partial Outage": "#d1580b", "Major Outage": "#cf222e", "Under Maintenance": "#0969da"}

@router.get("/status", response_class=HTMLResponse)
def public_status():
    comps, incs, worst = _public(); e = html.escape; title = e(setting("status_title") or "Service status")
    banner = {0: "All systems operational", 1: "Some systems degraded", 2: "Partial outage", 3: "Major outage", 4: "Maintenance in progress"}[worst]
    if not comps and not incs:
        banner = "No public status published"
        worst = 0
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><meta http-equiv='refresh' content='60'><title>{title}</title>",
           __import__("app.security", fromlist=["x"]).style_tag() + "body{font-family:system-ui,sans-serif;max-width:820px;margin:2em auto;padding:0 1em;color:#1f2328}.b{padding:1em;border-radius:8px;color:#fff;font-weight:600}.bg-0{background:#1a7f37}.bg-1{background:#b08800}.bg-2{background:#d1580b}.bg-3{background:#cf222e}.bg-4{background:#0969da}.st-0{color:#1a7f37}.st-1{color:#b08800}.st-2{color:#d1580b}.st-3{color:#cf222e}.st-4{color:#0969da}.st-u{color:#666}.c{display:flex;justify-content:space-between;border-bottom:1px solid #ddd;padding:.6em 0}.i{border:1px solid #ddd;border-radius:8px;padding:1em;margin:1em 0}small{color:#666}</style>",
           f"<link rel='alternate' type='application/rss+xml' href='/status/rss'></head><body><h1>{title}</h1><div class='b bg-{worst}'>{banner}</div>"]
    if not comps and not incs:
        out.append("<p><small>Status components and incidents are private by default. Nothing is shown here until an operator intentionally marks them public.</small></p>")
    for i in [i for i in incs if i["status"] not in ("Resolved", "Completed")]:
        out.append(f"<div class='i'><b>{'🔧' if i['kind']=='maintenance' else '⚠️'} {e(i['title'])}</b> <small>{e(i['status'])} · {e(', '.join(i['comp_names']))}" + (f" · {e(i['start'] or '')}–{e(i['end'] or '')}" if i['kind']=='maintenance' else "") + "</small>")
        out += [f"<p><b>{e(u['status'])}</b> — {e(u['body'])}<br><small>{e(u['ts'])}</small></p>" for u in i["updates"]]; out.append("</div>")
    grp = None
    for c in comps:
        if c["grp"] != grp: grp = c["grp"]; out.append(f"<h3>{e(grp or '')}</h3>")
        st_cls = f"st-{CSTAT.index(c['status'])}" if c['status'] in CSTAT else "st-u"
        out.append(f"<div class='c'><span>{e(c['name'])}</span><span class='{st_cls}'>{e(c['status'])}</span></div>")
    past = [i for i in incs if i["status"] in ("Resolved", "Completed")]
    if past:
        out.append("<h2>Past incidents</h2>")
        for i in past: out.append(f"<div class='i'><b>{e(i['title'])}</b> <small>{e(i['status'])} {e(i['resolved'] or '')}</small>" + "".join(f"<p><b>{e(u['status'])}</b> — {e(u['body'])}<br><small>{e(u['ts'])}</small></p>" for u in i["updates"]) + "</div>")
    out.append(f"<p><small>Times are {e(setting('status_tz') or 'local server time')} · <a href='/status.json'>JSON</a> · <a href='/status/rss'>RSS</a></small></p></body></html>")
    return HTMLResponse("".join(out), headers={"Cache-Control": "public, max-age=30"})

@router.get("/status.json")
def public_json():
    comps, incs, worst = _public()
    return JSONResponse({"status": CSTAT[worst] if comps else "Operational", "components": [{k: c[k] for k in ("name", "grp", "status")} for c in comps],
                         "incidents": [{k: i[k] for k in ("id", "title", "kind", "impact", "status", "start", "end", "created", "resolved", "comp_names", "updates")} for i in incs]})

@router.get("/status/rss")
def public_rss():
    _, incs, _ = _public(); e = html.escape
    items = "".join(f"<item><title>{e(i['title'])} [{e(i['status'])}]</title><guid isPermaLink='false'>sp-{i['id']}-{len(i['updates'])}</guid><description>{e(i['updates'][0]['body'] if i['updates'] else '')}</description><pubDate>{e(i['updates'][0]['ts'] if i['updates'] else i['created'])}</pubDate></item>" for i in incs)
    return Response(f"<?xml version='1.0'?><rss version='2.0'><channel><title>{e(setting('status_title') or 'Service status')}</title><link>/status</link><description>Status updates</description>{items}</channel></rss>", media_type="application/rss+xml")

def _orgs_for(u):
    if u.get("is_platform_admin"):
        return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict):
        return []
    allowed = sc.get("allowed") or set()
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in allowed]

# ---- staff (authenticated, tenant-scoped) ----
@router.get("/statuspage", response_class=HTMLResponse)
def sp_admin(request: Request, msg: str = "", ticket: int = 0, change: int = 0, org: int = 0, u=Depends(user)):
    _migrate_cols()
    require(u, *ROLES)
    incs = q("SELECT * FROM sp_incidents ORDER BY (status IN ('Resolved','Completed')), id DESC LIMIT 100")
    if org and u.get("is_platform_admin"):
        incs = [i for i in incs if i.get("org_id") == org]
    for i in incs: i["updates"] = q("SELECT * FROM sp_updates WHERE incident_id=? ORDER BY id DESC", (i["id"],))
    comps = q("SELECT * FROM sp_components ORDER BY grp, position, name")
    if org and u.get("is_platform_admin"):
        comps = [c for c in comps if c.get("org_id") == org]
    pre = {}
    if ticket:
        t = q("SELECT id,title,org_id FROM tickets WHERE id=?", (ticket,), one=True)
        if not t: raise HTTPException(404, "Ticket not found")
        pre = {"ticket_id": ticket, "title": "", "hint": t and t["title"], "org_id": t.get("org_id")}
    if change:
        c = q("SELECT id,title,start,end,org_id FROM changes WHERE id=?", (change,), one=True)
        if not c: raise HTTPException(404, "Change not found")
        pre = {"change_id": change, "start": c and c["start"], "end": c and c["end"], "hint": c and c["title"], "org_id": c.get("org_id")}
    return render(request, "statuspage.html", u, comps=comps, incs=incs, pre=pre, msg=msg,
                  sp_title=setting("status_title") or "", autores=setting("status_autoresolve") != "0",
                  orgs=_orgs_for(u), filter_org=org or 0)

@router.post("/statuspage/settings")
def sp_settings(u=Depends(user), title: str = Form(""), autoresolve: str = Form("")):
    # Global public page title / autoresolve — platform admin only (affects /status for all)
    ten.require_platform(u)
    setset("status_title", title.strip()); setset("status_autoresolve", "1" if autoresolve else "0"); audit(u, "Status page: settings saved"); return go("/statuspage", "Saved")

@router.post("/statuspage/components")
def sp_comp(u=Depends(user), name: str = Form(...), grp: str = Form(""), description: str = Form(""),
            org_id: str = Form(""), public: str = Form("")):
    require(u, *ROLES)
    oid = ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else (int(org_id) if str(org_id).isdigit() else None)
    if not u.get("is_platform_admin") and oid is None:
        raise HTTPException(400, "org_id is required")
    pub = 1 if public else 0
    ex("INSERT INTO sp_components(name,grp,description,org_id,public) VALUES(?,?,?,?,?)",
       (name.strip(), grp.strip(), description, oid, pub))
    audit(u, f"Status page: component '{name}' added org={oid} public={pub}")
    return go("/statuspage", "Component added")

@router.post("/statuspage/components/{cid}")
def sp_comp_set(cid: int, u=Depends(user), status: str = Form(...), delete: str = Form(""), public: str = Form("")):
    require(u, *ROLES)
    row = ten.object_or_404(q("SELECT * FROM sp_components WHERE id=?", (cid,), one=True))
    if delete:
        if not u.get("is_platform_admin"):
            ten.require_org_access(u, row.get("org_id"), write=True)
        ex("DELETE FROM sp_components WHERE id=?", (cid,)); audit(u, f"Status page: component #{cid} deleted"); return go("/statuspage", "Deleted")
    if status not in CSTAT: raise HTTPException(400)
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, row.get("org_id"), write=True)
    # public checkbox: absent → leave; "1"/"0" when form sends
    if public in ("0", "1"):
        ex("UPDATE sp_components SET status=?, public=? WHERE id=?", (status, int(public), cid))
    else:
        ex("UPDATE sp_components SET status=? WHERE id=?", (status, cid))
    audit(u, f"Status page: component #{cid} set to {status}"); return go("/statuspage", "Component updated")

@router.post("/statuspage/incidents")
def sp_new(u=Depends(user), title: str = Form(...), impact: str = Form("Minor"), body: str = Form(...), components: list[str] = Form([]), ticket_id: str = Form(""),
           change_id: str = Form(""), start: str = Form(""), end: str = Form(""), org_id: str = Form(""), public: str = Form("")):
    require(u, *ROLES)
    maint = impact == "Maintenance"; tid = int(ticket_id) if ticket_id.strip().isdigit() else None; chid = int(change_id) if change_id.strip().isdigit() else None
    oid = None
    if tid:
        t = q("SELECT id, org_id FROM tickets WHERE id=?", (tid,), one=True)
        if not t: return go("/statuspage", f"Ticket #{tid} not found")
        oid = t.get("org_id")
    if chid:
        c = q("SELECT id, org_id FROM changes WHERE id=?", (chid,), one=True)
        if not c: return go("/statuspage", f"Change #{chid} not found")
        if oid is not None and c.get("org_id") is not None and int(c["org_id"]) != int(oid):
            return go("/statuspage", "Ticket and change belong to different orgs")
        oid = oid if oid is not None else c.get("org_id")
    if org_id.strip().isdigit():
        oid = ten.require_org_access(u, int(org_id), write=True) if not u.get("is_platform_admin") else int(org_id)
    elif oid is not None:
        if not u.get("is_platform_admin"):
            ten.require_org_access(u, oid, write=True)
    else:
        oid = ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else None
        if not u.get("is_platform_admin") and oid is None:
            raise HTTPException(400, "org_id is required")
    # Cross-ref: components must exist in-scope and match org
    cids = [c for c in components if c.isdigit()]
    for cid in cids:
        comp = q("SELECT id, org_id FROM sp_components WHERE id=?", (int(cid),), one=True)
        if not comp: return go("/statuspage", f"Component #{cid} not found")
        if oid is not None and comp.get("org_id") is not None and int(comp["org_id"]) != int(oid):
            return go("/statuspage", f"Component #{cid} belongs to another org")
    pub = 1 if public else 0
    st = "Scheduled" if maint and (start or "") > now() else "In Progress" if maint else "Investigating"
    iid = ex("INSERT INTO sp_incidents(title,kind,impact,status,components,ticket_id,change_id,start,end,created,who,org_id,public) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (title.strip(), "maintenance" if maint else "incident", impact, st, ",".join(cids), tid, chid, start.replace("T", " ") or None, end.replace("T", " ") or None, now(), u["username"], oid, pub))
    add_update(iid, st, body.strip(), u["username"]); audit(u, f"Status page: published {'maintenance' if maint else 'incident'} #{iid} '{title}' org={oid} public={pub}" + (f" (ticket #{tid})" if tid else ""))
    return go("/statuspage", f"Published #{iid}" + (" (public)" if pub else " (private — not on /status)"))

@router.post("/statuspage/incidents/{iid}/update")
def sp_upd(iid: int, u=Depends(user), status: str = Form(...), body: str = Form(...), impact: str = Form(""), public: str = Form("")):
    require(u, *ROLES)
    row = ten.object_or_404(q("SELECT * FROM sp_incidents WHERE id=?", (iid,), one=True))
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, row.get("org_id"), write=True)
    if status not in ISTAT + MSTAT: raise HTTPException(400)
    if impact in IMPACT: ex("UPDATE sp_incidents SET impact=? WHERE id=?", (impact, iid))
    if public in ("0", "1"):
        ex("UPDATE sp_incidents SET public=? WHERE id=?", (int(public), iid))
    add_update(iid, status, body.strip(), u["username"]); audit(u, f"Status page: incident #{iid} → {status}"); return go("/statuspage", "Update posted")


# ------------------------------------------------------------------ UptimeRobot v2 external monitor sync

_UR_ALLOWED_HOSTS = frozenset({"api.uptimerobot.com"})
_UR_MAX_BYTES = 2 * 1024 * 1024
_UR_STATUS_MAP = {
    0: "Under Maintenance",
    1: "Operational",
    2: "Operational",
    8: "Degraded Performance",
    9: "Major Outage",
}


def map_uptimerobot_status(code: int) -> str:
    """Map UptimeRobot v2 monitor status code to MMIT Status Page component status."""
    return _UR_STATUS_MAP.get(int(code), "Degraded Performance")


def _uptimerobot_fetch_monitors(api_key: str, *, base_url: str = "https://api.uptimerobot.com/v2", timeout: int = 15) -> dict:
    import json
    import urllib.parse
    import httpx

    base = (base_url or "https://api.uptimerobot.com/v2").rstrip("/")
    url = base + "/getMonitors"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _UR_ALLOWED_HOSTS:
        raise ValueError("UptimeRobot base URL must be https://api.uptimerobot.com")
    if not (api_key or "").strip():
        raise ValueError("UPTIMEROBOT_API_KEY is not configured")

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "POST",
            url,
            data={"api_key": api_key.strip(), "format": "json"},
            headers={"Accept": "application/json", "User-Agent": "MMIT-StatusPage/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _UR_MAX_BYTES:
                    raise ValueError("UptimeRobot response exceeded 2 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def sync_uptimerobot_monitors(
    org_id: int | None,
    *,
    api_key: str | None = None,
    group_name: str = "External Monitors (UptimeRobot)",
    make_public: bool = False,
    fetcher=None,
    audit_user=None,
) -> dict:
    """Sync UptimeRobot v2 monitors into org-scoped sp_components (default private: public=0)."""
    import os
    _migrate_cols()
    key = (api_key if api_key is not None else os.environ.get("UPTIMEROBOT_API_KEY", "")).strip()
    base = os.environ.get("UPTIMEROBOT_API_BASE", "https://api.uptimerobot.com/v2").strip()
    if fetcher is None and not key:
        raise ValueError("Set UPTIMEROBOT_API_KEY in environment before running UptimeRobot sync")

    payload = fetcher(key) if fetcher is not None else _uptimerobot_fetch_monitors(key, base_url=base)
    if not isinstance(payload, dict) or payload.get("stat") != "ok":
        err_msg = ""
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            err_msg = str(payload["error"].get("message") or payload["error"].get("type") or "")
        raise RuntimeError(f"UptimeRobot API returned non-ok status{': ' + err_msg if err_msg else ''}")

    monitors = payload.get("monitors") or []
    grp = (group_name or "External Monitors (UptimeRobot)").strip()[:80]
    pub = 1 if make_public else 0
    created = 0
    updated = 0
    synced = []

    for m in monitors:
        if not isinstance(m, dict):
            continue
        mid = str(m.get("id") or "").strip()
        fname = str(m.get("friendly_name") or m.get("url") or f"monitor-{mid}").strip()[:120]
        murl = str(m.get("url") or "").strip()[:240]
        st_code = int(m.get("status") if m.get("status") is not None else 1)
        comp_status = map_uptimerobot_status(st_code)
        desc = f"UptimeRobot #{mid}" + (f" ({murl})" if murl else "")

        existing_rows = ten.q_raw(
            "SELECT id FROM sp_components WHERE name=? AND grp=? AND COALESCE(org_id, 0)=COALESCE(?, 0) LIMIT 1",
            (fname, grp, org_id),
        )
        existing = existing_rows[0] if existing_rows else None
        if existing:
            ex(
                "UPDATE sp_components SET status=?, description=? WHERE id=?",
                (comp_status, desc[:255], int(existing["id"])),
            )
            updated += 1
        else:
            ex(
                "INSERT INTO sp_components(name, grp, description, status, org_id, public) VALUES(?,?,?,?,?,?)",
                (fname, grp, desc[:255], comp_status, org_id, pub),
            )
            created += 1
        synced.append({"id": mid, "name": fname, "status": comp_status, "code": st_code})

    if audit_user is not None:
        audit(
            audit_user,
            f"Status page: UptimeRobot sync org={org_id} created={created} updated={updated} total={len(synced)}",
        )
    return {
        "provider": "uptimerobot",
        "org_id": org_id,
        "group": grp,
        "created": created,
        "updated": updated,
        "total": len(synced),
        "monitors": synced,
        "synced_at": now(),
    }


@router.post("/statuspage/uptimerobot/sync")
def sp_uptimerobot_sync(
    u=Depends(user),
    org_id: str = Form(""),
    group_name: str = Form("External Monitors (UptimeRobot)"),
):
    require(u, *ROLES)
    oid = (
        (ten.require_org_access(u, int(org_id), write=True) if not u.get("is_platform_admin") else int(org_id))
        if org_id.strip().isdigit()
        else (ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else None)
    )
    if not u.get("is_platform_admin") and oid is None:
        raise HTTPException(400, "org_id is required")
    try:
        res = sync_uptimerobot_monitors(oid, group_name=group_name, audit_user=u)
    except ValueError as exc:
        return go("/statuspage", f"UptimeRobot not configured: {exc}")
    except Exception as exc:
        return go("/statuspage", f"UptimeRobot sync failed: {str(exc)[:140]}")
    return go(
        "/statuspage",
        f"UptimeRobot synced {res['total']} monitor(s) ({res['created']} added, {res['updated']} updated)",
    )


# ------------------------------------------------------------------ Upstream Cloud & SaaS Outage Radar

UPSTREAM_CLOUD_PROVIDERS = {
    "github": {
        "name": "GitHub",
        "kind": "statuspage_v2",
        "url": "https://www.githubstatus.com/api/v2/summary.json",
        "page": "https://www.githubstatus.com/",
    },
    "cloudflare": {
        "name": "Cloudflare",
        "kind": "statuspage_v2",
        "url": "https://www.cloudflarestatus.com/api/v2/summary.json",
        "page": "https://www.cloudflarestatus.com/",
    },
    "gcp": {
        "name": "Google Cloud",
        "kind": "gcp_incidents",
        "url": "https://status.cloud.google.com/incidents.json",
        "page": "https://status.cloud.google.com/",
    },
    "atlassian": {
        "name": "Atlassian",
        "kind": "statuspage_v2",
        "url": "https://status.atlassian.com/api/v2/summary.json",
        "page": "https://status.atlassian.com/",
    },
    "hashicorp": {
        "name": "HashiCorp",
        "kind": "statuspage_v2",
        "url": "https://status.hashicorp.com/api/v2/summary.json",
        "page": "https://status.hashicorp.com/",
    },
    "twilio": {
        "name": "Twilio",
        "kind": "statuspage_v2",
        "url": "https://status.twilio.com/api/v2/summary.json",
        "page": "https://status.twilio.com/",
    },
    "digitalocean": {
        "name": "DigitalOcean",
        "kind": "statuspage_v2",
        "url": "https://status.digitalocean.com/api/v2/summary.json",
        "page": "https://status.digitalocean.com/",
    },
}

_UPSTREAM_ALLOWED_HOSTS = frozenset({
    "www.githubstatus.com",
    "www.cloudflarestatus.com",
    "status.cloud.google.com",
    "status.atlassian.com",
    "status.hashicorp.com",
    "status.twilio.com",
    "status.digitalocean.com",
})
_UPSTREAM_MAX_BYTES = 2 * 1024 * 1024


def _fetch_upstream_json(url: str, *, timeout: int = 12):
    import json
    import urllib.parse
    import httpx

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _UPSTREAM_ALLOWED_HOSTS:
        raise ValueError("Upstream status URL is not on the approved HTTPS allow-list")
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            url,
            headers={"Accept": "application/json", "User-Agent": "MMIT-CloudOutageRadar/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _UPSTREAM_MAX_BYTES:
                    raise ValueError("Upstream status response exceeded 2 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def _parse_upstream_status(kind: str, payload) -> tuple[str, str, int]:
    """Return (indicator, description, active_incident_count)."""
    if kind == "statuspage_v2" and isinstance(payload, dict):
        st = payload.get("status") or {}
        indicator = str(st.get("indicator") or "none").strip().lower()
        desc = str(st.get("description") or "All Systems Operational").strip()[:240]
        incs = payload.get("incidents") or []
        active = sum(
            1 for i in incs
            if isinstance(i, dict) and str(i.get("status") or "").lower() not in ("resolved", "postmortem")
        )
        return indicator, desc, active
    if kind == "gcp_incidents" and isinstance(payload, list):
        active_list = [i for i in payload if isinstance(i, dict) and not i.get("end")]
        if not active_list:
            return "none", "All Google Cloud services operational", 0
        sev = str(active_list[0].get("severity") or "medium").lower()
        indicator = "critical" if sev in ("high", "critical") else "minor"
        desc = str(active_list[0].get("external_desc") or f"{len(active_list)} active incident(s)").strip()[:240]
        return indicator, desc, len(active_list)
    return "unknown", "Unrecognized status payload", 0


def sync_upstream_cloud_status(
    org_id: int | None,
    *,
    providers: list[str] | None = None,
    fetcher=None,
    audit_user=None,
) -> dict:
    """Poll official public Cloud & SaaS status feeds and persist org-scoped outage radar rows."""
    from .. import db as _db
    _migrate_cols()
    with _db.conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS sp_upstream_providers(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              org_id INTEGER,
              provider_key TEXT NOT NULL,
              provider_name TEXT NOT NULL,
              indicator TEXT NOT NULL DEFAULT 'unknown',
              description TEXT NOT NULL DEFAULT '',
              active_incidents INTEGER NOT NULL DEFAULT 0,
              status_url TEXT NOT NULL DEFAULT '',
              checked_at TEXT NOT NULL,
              UNIQUE(org_id, provider_key)
            );
            """
        )
    keys = [k for k in (providers or list(UPSTREAM_CLOUD_PROVIDERS.keys())) if k in UPSTREAM_CLOUD_PROVIDERS]
    fetch_fn = fetcher or _fetch_upstream_json
    ts = now()
    checked = 0
    degraded = 0
    errors = 0
    results = []

    for key in keys:
        meta = UPSTREAM_CLOUD_PROVIDERS[key]
        try:
            payload = fetch_fn(meta["url"])
            indicator, desc, active = _parse_upstream_status(meta["kind"], payload)
            checked += 1
            if indicator not in ("none", "operational") or active > 0:
                degraded += 1
        except Exception as exc:
            indicator, desc, active = "error", f"Fetch error: {str(exc)[:120]}", 0
            errors += 1

        with _db.conn() as c:
            if org_id is None:
                c.execute(
                    "DELETE FROM sp_upstream_providers WHERE org_id IS NULL AND provider_key=?",
                    (key,),
                )
                c.execute(
                    """
                    INSERT INTO sp_upstream_providers
                        (org_id, provider_key, provider_name, indicator, description, active_incidents, status_url, checked_at)
                    VALUES (NULL,?,?,?,?,?,?,?)
                    """,
                    (key, meta["name"], indicator, desc, int(active), meta["page"], ts),
                )
            else:
                c.execute(
                    """
                    INSERT INTO sp_upstream_providers
                        (org_id, provider_key, provider_name, indicator, description, active_incidents, status_url, checked_at)
                    VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(org_id, provider_key) DO UPDATE SET
                        provider_name=excluded.provider_name,
                        indicator=excluded.indicator,
                        description=excluded.description,
                        active_incidents=excluded.active_incidents,
                        status_url=excluded.status_url,
                        checked_at=excluded.checked_at
                    """,
                    (int(org_id), key, meta["name"], indicator, desc, int(active), meta["page"], ts),
                )
        results.append({
            "provider_key": key,
            "provider_name": meta["name"],
            "indicator": indicator,
            "description": desc,
            "active_incidents": active,
            "status_url": meta["page"],
            "checked_at": ts,
        })

    if audit_user is not None:
        audit(
            audit_user,
            f"Upstream cloud outage radar sync: org={org_id} checked={checked} degraded={degraded} errors={errors}",
        )
    return {
        "org_id": org_id,
        "checked": checked,
        "degraded": degraded,
        "errors": errors,
        "providers": results,
        "checked_at": ts,
    }


@router.post("/statuspage/upstream/sync")
def statuspage_upstream_sync(org_id: str = Form(""), u=Depends(user)):
    require(u, *ROLES)
    oid = (
        (ten.require_org_access(u, int(org_id), write=True) if not u.get("is_platform_admin") else int(org_id))
        if org_id.strip().isdigit()
        else (ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else None)
    )
    if not u.get("is_platform_admin") and oid is None:
        raise HTTPException(400, "org_id is required")
    res = sync_upstream_cloud_status(oid, audit_user=u)
    return go(
        "/statuspage",
        f"Cloud Outage Radar synced {res['checked']} provider(s): {res['degraded']} degraded/active incident(s), {res['errors']} error(s)",
    )


@router.get("/api/v1/statuspage/upstream")
def api_statuspage_upstream(request: Request, org: int = 0):
    from app.p4 import apiq
    tok = apiq.authenticate(request, "assets:read")
    allowed = set(int(x) for x in apiq.allowed_orgs(tok))
    try:
        rows = q("SELECT * FROM sp_upstream_providers ORDER BY provider_name")
    except Exception:
        rows = []
    if org:
        rows = [r for r in rows if int(r.get("org_id") or 0) == int(org) and int(org) in allowed]
    else:
        rows = [r for r in rows if int(r.get("org_id") or 0) in allowed]
    cols = ("provider_key", "provider_name", "indicator", "description", "active_incidents", "status_url", "checked_at")
    items = [{k: r.get(k) for k in cols} for r in rows]
    col_specs = [(c, c, "int" if c == "active_incidents" else "text") for c in cols]
    return apiq.listing_py(request, tok, "sp_upstream_providers", items, col_specs, set(cols))


# ---------------------------------------------------------------------------
# Pillar 74: Status Page SLA, Incident Comms & Upstream Transparency Auditor
# ---------------------------------------------------------------------------
def audit_statuspage_sla_comms(org_id=None) -> dict:
    """Audit status page component health, open incident update cadence, and upstream outages."""
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)
    params = (org_id,) if org_id is not None else ()
    where = " WHERE org_id=?" if org_id is not None else ""

    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    if org_id is not None:
        comps = _safe("SELECT id, name, grp, status, public FROM sp_components WHERE org_id=?", (org_id,))
        incs = _safe("SELECT id, title, kind, impact, status, created, resolved FROM sp_incidents WHERE org_id=?", (org_id,))
        upstreams = _safe("SELECT id, provider_key, provider_name, indicator, active_incidents, checked_at FROM sp_upstream_providers WHERE org_id=?", (org_id,))
    else:
        comps = _safe("SELECT id, name, grp, status, public FROM sp_components", ())
        incs = _safe("SELECT id, title, kind, impact, status, created, resolved FROM sp_incidents", ())
        upstreams = _safe("SELECT id, provider_key, provider_name, indicator, active_incidents, checked_at FROM sp_upstream_providers", ())
    upds = _safe("SELECT incident_id, MAX(ts) AS last_ts, COUNT(*) AS cnt FROM sp_updates GROUP BY incident_id", ())

    upd_map = {int(u["incident_id"]): u for u in upds if u.get("incident_id") is not None}
    findings = []
    score = 100

    degraded_comps = 0
    for c in comps:
        st = (c.get("status") or "operational").lower()
        if st not in ("operational", "ok", "healthy", ""):
            degraded_comps += 1
            sev = "critical" if ("major" in st or "outage" in st or "down" in st) else "medium"
            score -= 15 if sev == "critical" else 8
            findings.append({
                "severity": sev,
                "code": "STATUSPAGE_COMPONENT_DEGRADED",
                "component": c.get("name"),
                "detail": f"Status page component '{c.get('name')}' is currently '{c.get('status')}'.",
                "remediation": "Restore degraded service component and publish recovery notice.",
            })

    open_incs = 0
    stale_incs = 0
    for inc in incs:
        st = (inc.get("status") or "").lower()
        if (inc.get("resolved") or "").strip() or st in ("resolved", "completed", "closed"):
            continue
        open_incs += 1
        uinfo = upd_map.get(int(inc["id"]))
        if not uinfo or int(uinfo.get("cnt") or 0) == 0:
            stale_incs += 1
            score -= 12
            findings.append({
                "severity": "high",
                "code": "STATUSPAGE_INCIDENT_NO_UPDATES",
                "incident_id": inc.get("id"),
                "detail": f"Open status incident '{inc.get('title')}' has zero published customer updates.",
                "remediation": "Publish initial incident update per SOC 2 A1.2 / ITIL comms SLA.",
            })
        else:
            ts_raw = (uinfo.get("last_ts") or "").strip()
            try:
                dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                hrs = (now - dt).total_seconds() / 3600.0
                if hrs > 24.0:
                    stale_incs += 1
                    score -= 10
                    findings.append({
                        "severity": "medium",
                        "code": "STATUSPAGE_INCIDENT_STALE_COMMS",
                        "incident_id": inc.get("id"),
                        "detail": f"Open status incident '{inc.get('title')}' has not been updated in {int(hrs)}h (>24h).",
                        "remediation": "Post regular status cadence updates or resolve closed incident.",
                    })
            except Exception:
                pass

    impacted_upstreams = 0
    for up in upstreams:
        ind = (up.get("indicator") or "").lower()
        act = int(up.get("active_incidents") or 0)
        if act > 0 or ind in ("major", "critical"):
            impacted_upstreams += 1
            score -= 10
            findings.append({
                "severity": "high" if ind in ("major", "critical") else "medium",
                "code": "STATUSPAGE_UPSTREAM_DEGRADED",
                "provider": up.get("provider_name"),
                "detail": f"Upstream provider '{up.get('provider_name')}' reports indicator='{up.get('indicator')}' ({act} active incidents).",
                "remediation": "Assess blast radius and communicate upstream dependency impact to stakeholders.",
            })

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["SOC 2 A1.2", "ISO 22301", "ITIL v4 Incident Comms", "NIST SP 800-53 IR-6"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "components": len(comps),
            "degraded_components": degraded_comps,
            "open_incidents": open_incs,
            "stale_incidents": stale_incs,
            "upstream_providers": len(upstreams),
            "impacted_upstreams": impacted_upstreams,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/statuspage-sla-comms-audit")
def api_v1_statuspage_sla_comms_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_statuspage_sla_comms(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# Status Page SLA, Incident Comms & Upstream Transparency Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **Components:** {s['components']} (Degraded: {s['degraded_components']}) | **Open Incidents:** {s['open_incidents']} (Stale/Un-updated: {s['stale_incidents']})",
            f"- **Upstream Providers:** {s['upstream_providers']} (Impacted: {s['impacted_upstreams']})",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)
