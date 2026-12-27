"""File integrity monitoring (FIM). Lightweight push agents (bash for Linux, PowerShell for Windows, downloaded from MMIT with a per-host token)
hash the watched paths and POST {path, sha256, size, mode, owner} lists to /api/fim/report. The first report becomes the baseline; later
reports are diffed -> modified / added / deleted events, an alert per report with changes (Critical when a critical path changed), and the
change is also written to the syslog store so log rules / SIEM forwarding see it. Events are reviewed and accepted (re-baselines that file)
or all accepted at once. Hosts that stop reporting raise a 'FIM agent silent' alert."""
import json, secrets, hashlib, datetime as dt, fnmatch
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
from .. import alerts
router = APIRouter()
EDIT = ("ISSO", "Server"); VIEW = EDIT + ("Auditor",)
SCHEMA = """
CREATE TABLE IF NOT EXISTS fim_hosts(id INTEGER PRIMARY KEY, name TEXT UNIQUE, os TEXT DEFAULT 'linux', token_hash TEXT, asset_id INTEGER, created TEXT, last_seen TEXT, files INTEGER DEFAULT 0,
  silent_alerted INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS fim_baseline(host_id INTEGER, path TEXT, sha256 TEXT, size INTEGER, mode TEXT, owner TEXT, PRIMARY KEY(host_id, path));
CREATE TABLE IF NOT EXISTS fim_events(id INTEGER PRIMARY KEY, ts TEXT, host_id INTEGER, path TEXT, change TEXT, old TEXT, new TEXT, critical INTEGER DEFAULT 0, status TEXT DEFAULT 'open',
  who TEXT, reviewed TEXT);
CREATE INDEX IF NOT EXISTS fim_ev_i ON fim_events(status, host_id);
"""
LINUX_PATHS = "/etc/passwd\n/etc/shadow\n/etc/group\n/etc/sudoers\n/etc/sudoers.d/*\n/etc/ssh/sshd_config\n/etc/hosts\n/etc/resolv.conf\n/etc/crontab\n/etc/cron.d/*\n/etc/systemd/system/*.service\n/etc/pam.d/*\n/root/.ssh/authorized_keys\n/usr/bin/sudo\n/usr/sbin/sshd"
WIN_PATHS = "C:\\Windows\\System32\\drivers\\etc\\hosts\nC:\\Windows\\System32\\Tasks\\*\nC:\\Windows\\System32\\GroupPolicy\\Machine\\Registry.pol\nC:\\Windows\\System32\\cmd.exe\nC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\nC:\\Windows\\System32\\lsass.exe"
CRIT_DEFAULT = "/etc/passwd\n/etc/shadow\n/etc/sudoers*\n/etc/ssh/sshd_config\n/root/.ssh/*\n/usr/bin/sudo\n/usr/sbin/sshd\n*\\lsass.exe\n*\\drivers\\etc\\hosts"
def paths(os_): return [p.strip() for p in (setting(f"fim_paths_{os_}", "") or (LINUX_PATHS if os_ == "linux" else WIN_PATHS)).splitlines() if p.strip()]
def critical(path): return any(fnmatch.fnmatch(path, g.strip()) for g in (setting("fim_critical", "") or CRIT_DEFAULT).splitlines() if g.strip())
def _h(t): return hashlib.sha256(t.encode()).hexdigest()
def migrate(): pass
# self-signed lab cert: a compiled certificate policy (a PowerShell scriptblock callback fails with "no Runspace" under remoting/RMM)
WIN_TRUST_ALL = ("Add-Type 'using System.Net; using System.Security.Cryptography.X509Certificates; public class MmitTrustAll : ICertificatePolicy { "
                 "public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }' -ErrorAction SilentlyContinue; "
                 "[System.Net.ServicePointManager]::CertificatePolicy = New-Object MmitTrustAll")

def ingest(host, files):
    """Diff a report against the baseline; returns list of (path, change)."""
    base = {r["path"]: r for r in q("SELECT * FROM fim_baseline WHERE host_id=?", (host["id"],))}; first = not base and not host["last_seen"]
    seen, changes = set(), []
    for f in files:
        p = str(f.get("path", ""))[:1024]
        if not p: continue
        seen.add(p); new = {k: str(f.get(k, "") or "") for k in ("sha256", "size", "mode", "owner")}
        old = base.get(p)
        if first: pass
        elif not old: changes.append((p, "added", None, new))
        elif any(str(old[k] or "") != new[k] for k in ("sha256", "mode", "owner")):
            changes.append((p, "modified", {k: str(old[k] or "") for k in ("sha256", "size", "mode", "owner")}, new))
        if first or not old: ex("INSERT OR REPLACE INTO fim_baseline VALUES(?,?,?,?,?,?)", (host["id"], p, new["sha256"], int(new["size"] or 0) if new["size"].isdigit() else 0, new["mode"], new["owner"]))
    if not first:
        for p, old in base.items():
            if p not in seen: changes.append((p, "deleted", {k: str(old[k] or "") for k in ("sha256", "size", "mode", "owner")}, None))
    out = []
    for p, ch, old, new in changes:
        dup = q("SELECT 1 FROM fim_events WHERE host_id=? AND path=? AND change=? AND status='open' AND COALESCE(new,'')=?", (host["id"], p, ch, json.dumps(new) if new else ""), one=True)
        if dup: continue
        crit = 1 if critical(p) else 0
        ex("INSERT INTO fim_events(ts,host_id,path,change,old,new,critical) VALUES(?,?,?,?,?,?,?)", (now(), host["id"], p, ch, json.dumps(old) if old else "", json.dumps(new) if new else "", crit))
        out.append((p, ch, crit))
    ex("UPDATE fim_hosts SET last_seen=?, files=?, silent_alerted=0 WHERE id=?", (now(), len(seen), host["id"]))
    if out:
        crit = any(c for _, _, c in out)
        alerts.fire("FIM", "Critical" if crit else "High", f"FIM: {len(out)} file change(s) on {host['name']}: " + ", ".join(f"{c} {p}" for p, c, _ in out[:5]))
        try:
            from . import syslogd
            for p, c, cr in out: syslogd._enq(f"<{(13 << 3) | (2 if cr else 4)}>1 {dt.datetime.now().astimezone().isoformat()} {host['name']} mmit-fim - - - FIM {c}: {p}".encode(), "127.0.0.1")
        except Exception: pass
    return out

def accept(eid, who):
    e = q("SELECT * FROM fim_events WHERE id=?", (eid,), one=True)
    if not e or e["status"] != "open": return
    if e["change"] == "deleted": ex("DELETE FROM fim_baseline WHERE host_id=? AND path=?", (e["host_id"], e["path"]))
    else:
        n = json.loads(e["new"]); ex("INSERT OR REPLACE INTO fim_baseline VALUES(?,?,?,?,?,?)", (e["host_id"], e["path"], n["sha256"], int(n["size"]) if str(n["size"]).isdigit() else 0, n["mode"], n["owner"]))
    ex("UPDATE fim_events SET status='accepted', who=?, reviewed=? WHERE id=?", (who, now(), eid))

def tick():
    hrs = int(setting("fim_silent_hours", "26") or 26); cut = (dt.datetime.now() - dt.timedelta(hours=hrs)).replace(microsecond=0).isoformat(sep=" ")
    for h in q("SELECT * FROM fim_hosts WHERE last_seen IS NOT NULL AND last_seen < ? AND silent_alerted=0", (cut,)):
        alerts.fire("FIM", "Medium", f"FIM agent silent: {h['name']} has not reported since {h['last_seen']}"); ex("UPDATE fim_hosts SET silent_alerted=1 WHERE id=?", (h["id"],))

@router.post("/api/fim/report")
async def report(request: Request):
    tok = request.headers.get("x-fim-token", "")
    h = q("SELECT * FROM fim_hosts WHERE token_hash=?", (_h(tok),), one=True) if tok else None
    if not h: raise HTTPException(401, "bad FIM token")
    try: body = await request.json(); files = body.get("files") if isinstance(body, dict) else None; assert isinstance(files, list)
    except Exception: raise HTTPException(400, "expected JSON {files: [...]}")
    out = ingest(h, files[:200000]); return {"ok": True, "files": len(files), "changes": len(out)}

@router.get("/api/fim/agent")
def agent(request: Request, token: str = "", os: str = "linux"):
    h = q("SELECT * FROM fim_hosts WHERE token_hash=?", (_h(token),), one=True) if token else None
    if not h: raise HTTPException(401, "bad FIM token")
    url = str(request.base_url).rstrip("/") + "/api/fim/report"; ins = "-k " if setting("fim_insecure", "1") == "1" else ""
    if os == "windows":
        pl = ",".join("'" + p.replace("'", "''") + "'" for p in paths("windows"))
        return PlainTextResponse(f"""# MMIT FIM agent for {h['name']} - run hourly via Task Scheduler as SYSTEM
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
{WIN_TRUST_ALL if ins else ""}
$files = foreach ($p in @({pl})) {{ Get-ChildItem -Path $p -File -Force -ErrorAction SilentlyContinue | ForEach-Object {{
  $o = try {{ (Get-Acl $_.FullName).Owner }} catch {{ '' }}
  @{{ path = $_.FullName; sha256 = (Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash.ToLower(); size = "$($_.Length)"; mode = "$($_.Attributes)"; owner = $o }} }} }}
Invoke-RestMethod -Uri '{url}' -Method Post -Headers @{{ 'X-FIM-Token' = '{token}' }} -ContentType 'application/json' -Body (@{{ files = @($files) }} | ConvertTo-Json -Depth 4 -Compress)
""")
    pl = " ".join("'" + p.replace("'", "'\\''") + "'" if "*" not in p else p for p in paths("linux"))
    return PlainTextResponse(f"""#!/bin/bash
# MMIT FIM agent for {h['name']} - install: save as /usr/local/sbin/mmit-fim, chmod 700, and add to root's crontab: 17 * * * * /usr/local/sbin/mmit-fim
shopt -s nullglob
{{ echo '{{"files":['; sep=""
for f in {pl}; do [ -f "$f" ] || continue
  s=$(sha256sum "$f" | cut -d' ' -f1); read -r sz md ow < <(stat -c '%s %a %U:%G' "$f")
  printf '%s{{"path":"%s","sha256":"%s","size":"%s","mode":"%s","owner":"%s"}}' "$sep" "$(printf %s "$f" | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g')" "$s" "$sz" "$md" "$ow"; sep=","
done; echo ']}}'; }} | curl -s {ins}-H 'X-FIM-Token: {token}' -H 'Content-Type: application/json' --data-binary @- '{url}'
""")

@router.get("/fim", response_class=HTMLResponse)
def page(request: Request, u=Depends(user), msg: str = "", status: str = "open", newtok: str = "", host_id: int = 0):
    require(u, *VIEW)
    ev = q("SELECT e.*, h.name host FROM fim_events e JOIN fim_hosts h ON h.id=e.host_id WHERE (?='' OR e.status=?) AND (?=0 OR e.host_id=?) ORDER BY e.critical DESC, e.id DESC LIMIT 500",
           (status if status != "all" else "", status, host_id, host_id))
    hosts = q("SELECT h.*, (SELECT COUNT(*) FROM fim_events e WHERE e.host_id=h.id AND e.status='open') open_n FROM fim_hosts h ORDER BY name")
    can = u["is_admin"] or bool(set(EDIT) & set(u["group_list"]))
    return render(request, "fim.html", u, events=ev, hosts=hosts, msg=msg, status=status, newtok=newtok, can_edit=can, host_id=host_id,
                  cfg={"linux": "\n".join(paths("linux")), "windows": "\n".join(paths("windows")), "critical": setting("fim_critical", "") or CRIT_DEFAULT,
                       "silent": setting("fim_silent_hours", "26"), "insecure": setting("fim_insecure", "1")}, base=str(request.base_url).rstrip("/"))

@router.post("/fim/hosts")
def add_host(u=Depends(user), name: str = Form(...), os: str = Form("linux")):
    require(u, *EDIT); name = name.strip()[:120]
    if not name: return go("/fim", "Name required")
    tok = secrets.token_urlsafe(24); a = q("SELECT id FROM assets WHERE name=? OR ip=?", (name, name), one=True)
    # Tenancy: fim_hosts are owned via asset_id (SCOPE_HOOK). Tenants may only enroll a host that matches one of
    # their own CMDB assets; an unlinked (NULL-asset) host would be global-admin-only and invisible to them.
    if not a and not u.get("is_platform_admin"): return go("/fim", "Enroll a host that matches one of your CMDB assets (name or IP)")
    try: ex("INSERT INTO fim_hosts(name,os,token_hash,asset_id,created) VALUES(?,?,?,?,?)", (name, "windows" if os == "windows" else "linux", _h(tok), a["id"] if a else None, now()))
    except Exception:
        # fim_hosts.name is globally unique (agents check in by name+token). Don't reveal whether the clash is another
        # tenant's host: generic message; a global admin resolves genuine cross-tenant name collisions. See TENANCY.md.
        mine = q("SELECT id FROM fim_hosts WHERE name=?", (name,), one=True)
        return go("/fim", "Host already enrolled (use Re-key)" if mine else "That host name is unavailable; ask a global administrator")
    audit(u, f"fim: enrolled {name}"); from urllib.parse import quote
    return go(f"/fim?newtok={quote(tok)}&host_id=0", f"Enrolled {name}. Copy the agent command below now; the token is shown once.")

def _host_or_404(hid):
    """Visible (in-scope) host or 404 — never silently no-op on another tenant's host."""
    if not q("SELECT id FROM fim_hosts WHERE id=?", (hid,), one=True): raise HTTPException(404, "Not found")

@router.post("/fim/hosts/{hid}/rekey")
def rekey(hid: int, u=Depends(user)):
    require(u, *EDIT); _host_or_404(hid); tok = secrets.token_urlsafe(24); ex("UPDATE fim_hosts SET token_hash=? WHERE id=?", (_h(tok), hid)); audit(u, f"fim: re-keyed host {hid}")
    from urllib.parse import quote
    return go(f"/fim?newtok={quote(tok)}", "New token issued; redeploy the agent with the command below.")

@router.post("/fim/hosts/{hid}/delete")
def del_host(hid: int, u=Depends(user)):
    require(u, *EDIT); _host_or_404(hid)
    ex("DELETE FROM fim_baseline WHERE host_id=?", (hid,)); ex("DELETE FROM fim_events WHERE host_id=?", (hid,))
    ex("DELETE FROM fim_hosts WHERE id=?", (hid,)); audit(u, f"fim: removed host {hid}"); return go("/fim", "Host removed")

@router.post("/fim/events/{eid}/accept")
def ev_accept(eid: int, u=Depends(user)):
    require(u, *EDIT); accept(eid, u["username"]); audit(u, f"fim: accepted event {eid}"); return go("/fim", "Change accepted; baseline updated")

@router.post("/fim/events/accept-all")
def ev_accept_all(u=Depends(user), host_id: int = Form(0)):
    require(u, *EDIT); ids = [r["id"] for r in q("SELECT id FROM fim_events WHERE status='open' AND (?=0 OR host_id=?)", (host_id, host_id))]
    for i in ids: accept(i, u["username"])
    audit(u, f"fim: accepted {len(ids)} events"); return go("/fim", f"{len(ids)} changes accepted")

@router.post("/fim/settings")
def save(u=Depends(user), linux: str = Form(""), windows: str = Form(""), critical_: str = Form("", alias="critical"), silent: str = Form("26"), insecure: str = Form("")):
    require(u, *EDIT)
    setset("fim_paths_linux", linux.strip()); setset("fim_paths_windows", windows.strip()); setset("fim_critical", critical_.strip())
    setset("fim_silent_hours", silent if silent.isdigit() else "26"); setset("fim_insecure", "1" if insecure else "0"); audit(u, "fim: settings saved")
    return go("/fim", "Saved. Re-download agents so they pick up path changes.")

@router.get("/api/fim/events")
def api_events(u=Depends(user), status: str = "open"):
    require(u, *VIEW); return JSONResponse([dict(r) for r in q("SELECT e.*, h.name host FROM fim_events e JOIN fim_hosts h ON h.id=e.host_id WHERE e.status=? ORDER BY e.id DESC LIMIT 2000", (status,))])
JINJA = {}


# ── Pillar 141: File Integrity Monitoring (FIM) Baseline & Tamper Drift ───────

def audit_fim_baseline_tamper(*, top_n: int = 25) -> dict:
    """Audit fim_hosts and fim_events for open critical tamper events, silent-alerted hosts, and hosts with zero baselined files."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        hosts = [dict(r) for r in q("SELECT id, name, os, last_seen, files, silent_alerted FROM fim_hosts LIMIT 500")]
    except Exception:
        hosts = []
    try:
        events = [dict(r) for r in q("SELECT id, host_id, path, change, critical, status FROM fim_events WHERE lower(coalesce(status,'open'))='open' LIMIT 500")]
    except Exception:
        events = []
    silent = [h for h in hosts if int(h.get("silent_alerted") or 0) == 1]
    unbaselined = [h for h in hosts if int(h.get("files") or 0) <= 0]
    crit_open = [e for e in events if int(e.get("critical") or 0) == 1]
    findings = []
    for e in crit_open[:top_n]:
        findings.append({
            "severity": "critical",
            "category": "fim_open_critical_tamper_event",
            "event_id": e.get("id"),
            "detail": f"Open critical FIM tamper event #{e.get('id')} on host #{e.get('host_id')}: {e.get('change')} on {e.get('path')}.",
        })
    for h in silent[:top_n]:
        findings.append({
            "severity": "high",
            "category": "fim_host_silent",
            "host_id": h.get("id"),
            "detail": f"FIM host '{h.get('name')}' triggered silent_alerted (last_seen={h.get('last_seen')}).",
        })
    for h in unbaselined[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "fim_host_zero_baseline",
            "host_id": h.get("id"),
            "detail": f"FIM host '{h.get('name')}' has 0 baselined files.",
        })
    score = 100
    score -= min(45, len(crit_open) * 20)
    score -= min(30, len(silent) * 15)
    score -= min(25, len(unbaselined) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.fim_baseline_tamper.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_fim_hosts": len(hosts),
            "silent_hosts": len(silent),
            "unbaselined_hosts": len(unbaselined),
            "open_events": len(events),
            "open_critical_events": len(crit_open),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/fim-baseline-tamper-audit")
def api_fim_baseline_tamper_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_fim_baseline_tamper(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# File Integrity Monitoring (FIM) Baseline & Tamper Drift ({data['grade']} / {data['score']})",
            f"- Hosts: {sm['total_fim_hosts']} (silent {sm['silent_hosts']}, unbaselined {sm['unbaselined_hosts']}) | Open Critical Events: {sm['open_critical_events']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
