"""Windows watched-service monitoring (agent 2.1.0+).

The Windows agent reports the state of watched services on every check-in: sensible defaults when installed on that host
(CertSvc, cloudflared, DNS, NTDS, W3SVC, WinRM) plus names an operator adds on the asset page. MMIT keeps the latest state per
service, fires SERVICE_STOPPED (warning) when a watched service that should run stops, and auto-resolves it with
SERVICE_RECOVERED when the service runs again. Nothing here contacts the host: the agent pushes outbound HTTPS only.
"""
import re
from fastapi import APIRouter, Depends, Form
from ..db import q, ex, now
from .. import alerts
from ..main import user, require, audit
from ..main_p2 import go

router = APIRouter()
DEFAULTS = ("CertSvc", "cloudflared", "DNS", "NTDS", "W3SVC", "WinRM")
SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_services(asset_id INTEGER, name TEXT, display TEXT, status TEXT, start_type TEXT, last_seen TEXT,
  alert_id INTEGER, PRIMARY KEY(asset_id, name));
CREATE TABLE IF NOT EXISTS asset_watch_services(asset_id INTEGER PRIMARY KEY, names TEXT);
"""
NAME_RE = re.compile(r"^[A-Za-z0-9_.$ -]{1,80}$")
GUIDE = {
    "CertSvc": "Certificate Services (CA): certificates cannot be issued or revoked. On the server: Start-Service CertSvc; check Event Viewer > Application (source CertificationAuthority).",
    "cloudflared": "Cloudflare Tunnel: published services are unreachable from outside. On the server: Start-Service cloudflared; check the tunnel in the Cloudflare dashboard.",
    "DNS": "DNS Server: name lookups for this zone fail. On the server: Start-Service DNS; check Event Viewer > DNS Server.",
    "NTDS": "Active Directory Domain Services: logons and directory changes fail on this domain controller. On the server: Start-Service NTDS; run dcdiag.",
    "W3SVC": "IIS web server: websites on this host are down. On the server: Start-Service W3SVC (or iisreset /start); check Event Viewer > System.",
    "WinRM": "Windows Remote Management: remote PowerShell/management tools cannot connect. On the server: Start-Service WinRM; winrm quickconfig.",
}

def watch_extra(aid):
    r = q("SELECT names FROM asset_watch_services WHERE asset_id=?", (aid,), one=True)
    return [n for n in (r["names"] if r else "").split(",") if n]

def watch_list(aid):
    """Names the agent should report: defaults + operator-added, alphabetical (case-insensitive), unique."""
    seen = {}
    for n in list(DEFAULTS) + watch_extra(aid): seen.setdefault(n.lower(), n)
    return sorted(seen.values(), key=str.lower)

def _norm_status(s):
    s = str(s or "").strip().lower()
    return {"4": "running", "1": "stopped"}.get(s, s) or "unknown"

def guide(name):
    return GUIDE.get(name, f"On the server: Start-Service '{name}'; if it stops again, check Event Viewer > System for service errors.")

def record(aid, services, asset_name=""):
    """Store the agent's report and fire/resolve alerts on state changes. Returns the number of services stored."""
    if not isinstance(services, list): return 0
    t = now(); n = 0
    for s in services[:100]:
        if not isinstance(s, dict): continue
        name = str(s.get("name", ""))[:80]
        if not NAME_RE.match(name): continue
        st = _norm_status(s.get("status")); start = str(s.get("start_type", ""))[:20]; disp = str(s.get("display", "") or name)[:120]
        old = q("SELECT status, alert_id FROM asset_services WHERE asset_id=? AND name=?", (aid, name), one=True)
        alert_id = old["alert_id"] if old else None
        should_run = start.lower() not in ("disabled", "manual")
        if st == "stopped" and should_run and not alert_id:
            alerts.fire("SERVICE_STOPPED", "warning", f"{asset_name or 'asset ' + str(aid)}: Windows service {disp} ({name}) is STOPPED. {guide(name)}", asset_id=aid)
            r = q("SELECT id FROM alerts WHERE asset_id=? AND kind='SERVICE_STOPPED' AND message LIKE ? ORDER BY id DESC LIMIT 1", (aid, f"%({name})%"), one=True)
            alert_id = r["id"] if r else -1
        elif st == "running" and alert_id:
            if alert_id > 0: ex("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (t, alert_id))
            alerts.fire("SERVICE_RECOVERED", "info", f"{asset_name or 'asset ' + str(aid)}: Windows service {disp} ({name}) is running again. The STOPPED alert is resolved.", asset_id=aid)
            r = q("SELECT id FROM alerts WHERE asset_id=? AND kind='SERVICE_RECOVERED' ORDER BY id DESC LIMIT 1", (aid,), one=True)
            if r: ex("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (t, r["id"]))
            alert_id = None
        ex("INSERT INTO asset_services(asset_id,name,display,status,start_type,last_seen,alert_id) VALUES(?,?,?,?,?,?,?) "
           "ON CONFLICT(asset_id,name) DO UPDATE SET display=excluded.display, status=excluded.status, start_type=excluded.start_type, "
           "last_seen=excluded.last_seen, alert_id=excluded.alert_id", (aid, name, disp, st, start, t, alert_id))
        n += 1
    return n

BADGE = {"running": ("green", "Running"), "stopped": ("red", "Stopped"), "paused": ("yellow", "Paused"),
         "startpending": ("yellow", "Starting"), "stoppending": ("yellow", "Stopping")}

def rows(aid):
    out = []
    for r in q("SELECT * FROM asset_services WHERE asset_id=?", (aid,)):
        color, label = BADGE.get(r["status"], ("grey", (r["status"] or "Unknown").title()))
        if r["status"] == "stopped" and (r["start_type"] or "").lower() in ("disabled", "manual"): color, label = "grey", "Stopped (not set to start automatically)"
        out.append({**r, "color": color, "label": label, "guide": guide(r["name"]) if color == "red" else ""})
    return sorted(out, key=lambda r: (r["display"] or r["name"]).lower())

JINJA = {"svc_rows": rows, "svc_watch_extra": watch_extra}

@router.post("/assets/{aid}/services")
def save_watch(aid: int, u=Depends(user), names: str = Form("")):
    require(u, "Server", "Network", "ISSO")
    vals = []
    for n in re.split(r"[,\n]", names):
        n = n.strip()
        if n and NAME_RE.match(n) and n.lower() not in [v.lower() for v in vals]: vals.append(n)
    vals = sorted(vals, key=str.lower)[:30]
    ex("INSERT INTO asset_watch_services(asset_id,names) VALUES(?,?) ON CONFLICT(asset_id) DO UPDATE SET names=excluded.names", (aid, ",".join(vals)))
    audit(u, f"asset {aid}: watched Windows services set to {', '.join(vals) or '(defaults only)'}")
    return go(f"/assets/{aid}#services", "Watched services saved; the agent picks them up on its next check-in (about a minute)")
