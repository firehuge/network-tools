"""Server patching (Windows & Linux) + agent software inventory (0.31.0).

Data comes from the MMIT agent over outbound HTTPS 443 (Linux agent 2.2.0, Windows agent 2.3.0): OS details, installed software,
pending updates (security vs regular) and the reboot-required flag. Installed software lands in asset_packages (the same table the
credentialed scanner fills; agent rows carry source='agent', publisher and arch) so CVE, license and SBOM views keep one inventory.

Patch jobs use a pull model: MMIT queues a job, the agent picks it up on its next check-in (no inbound port on the server) and posts the
result to /api/agent/job-result. Job types: refresh_inventory, patch_dry_run (simulate only) and patch_apply (admin-triggered, or an
opt-in group schedule; the host must also opt in at agent install with MMIT_ENABLE_PATCHING=1). Group schedules are OFF by default and a
missed window is never caught up. Network-device patching lives in netpatch.py (/netpatch)."""
import csv, io, json, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Header, Form
from fastapi.responses import HTMLResponse, Response
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_patch_status(asset_id INTEGER PRIMARY KEY, os_family TEXT, os_name TEXT, os_version TEXT, os_build TEXT, kernel TEXT, arch TEXT,
  sw_count INTEGER DEFAULT 0, pending_total INTEGER DEFAULT 0, pending_security INTEGER DEFAULT 0, pending_json TEXT DEFAULT '[]', pending_error TEXT,
  reboot_required INTEGER DEFAULT 0, patch_apply_enabled INTEGER DEFAULT 0, last_checked TEXT, last_inventory TEXT, last_patched TEXT);
CREATE TABLE IF NOT EXISTS patch_groups(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT NOT NULL, description TEXT, os_scope TEXT DEFAULT 'all',
  maint_day TEXT DEFAULT 'Sunday', maint_time TEXT DEFAULT '02:00', reboot_policy TEXT DEFAULT 'manual', auto_enabled INTEGER DEFAULT 0,
  last_auto_run TEXT, created TEXT, updated TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS patch_group_members(group_id INTEGER, asset_id INTEGER, PRIMARY KEY(group_id, asset_id));
CREATE TABLE IF NOT EXISTS patch_jobs(id INTEGER PRIMARY KEY, asset_id INTEGER, group_id INTEGER, kind TEXT, status TEXT DEFAULT 'Queued', reboot_policy TEXT,
  requested_by TEXT, created TEXT, sent TEXT, finished TEXT, change_id INTEGER, exit_code INTEGER, summary TEXT, output TEXT);
CREATE INDEX IF NOT EXISTS idx_patch_jobs_asset ON patch_jobs(asset_id, status);
"""
JOB_KINDS = {"agent_update": "Agent update (click-only)", "patch_apply": "Patch run (install updates)", "patch_dry_run": "Dry-run / preview", "refresh_inventory": "Refresh inventory"}
PATCH_PAGE_KINDS = ("patch_apply", "patch_dry_run", "refresh_inventory")   # agent_update is queued only from /monitoring/agents (admins)
OS_SCOPES = {"all": "All (Linux + Windows)", "linux": "Linux", "windows": "Windows"}
REBOOT = {"never": "Never reboot", "manual": "Prompt / manual", "reboot_if_required": "Reboot if required"}   # labels alphabetical
DAYS = ("Friday", "Monday", "Saturday", "Sunday", "Thursday", "Tuesday", "Wednesday")                    # alphabetical
WEEKDAY = {"Monday": 0, "Tuesday": 1, "Wednesday": 2, "Thursday": 3, "Friday": 4, "Saturday": 5, "Sunday": 6}


def migrate():
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(asset_packages)")]
        if cols:
            for col in ("publisher", "arch", "source"):
                if col not in cols: c.execute(f"ALTER TABLE asset_packages ADD COLUMN {col} TEXT")


def _s(v, n=200): return str(v if v is not None else "")[:n]


# ---------------------------------------------------------------- agent ingest
def record_inventory(aid, inv, platform=""):
    """Store an agent inventory: software into asset_packages, OS + pending updates into asset_patch_status, OS fields into the CMDB
    asset (only when empty or still the agent's own earlier value; hand-typed values stay)."""
    if not isinstance(inv, dict): return 0
    osd = inv.get("os") if isinstance(inv.get("os"), dict) else {}
    fam = "windows" if (osd.get("family") == "windows" or platform == "windows") else "linux"
    kind = "sw" if fam == "windows" else "pkg"
    pk = [p for p in (inv.get("packages") or []) if isinstance(p, dict) and p.get("name")][:20000]
    t = now()
    if isinstance(inv.get("packages"), list):
        with conn() as c:
            c.execute("DELETE FROM asset_packages WHERE asset_id=? AND kind=?", (aid, kind))
            c.executemany("INSERT OR REPLACE INTO asset_packages(asset_id,name,version,kind,last_seen,publisher,arch,source) VALUES(?,?,?,?,?,?,?,?)",
                          [(aid, _s(p["name"], 200), _s(p.get("version"), 100), kind, t, _s(p.get("publisher"), 120), _s(p.get("arch"), 20), "agent") for p in pk])
    pend = [p for p in (inv.get("pending") or []) if isinstance(p, dict)][:5000]
    pend = [{"name": _s(p.get("name"), 200), "current": _s(p.get("current"), 100), "available": _s(p.get("available"), 120),
             "security": bool(p.get("security")), "kb": _s(p.get("kb"), 60), "source": _s(p.get("source"), 120)} for p in pend]
    sec = sum(1 for p in pend if p["security"])
    row = dict(os_family=fam, os_name=_s(osd.get("name"), 120), os_version=_s(osd.get("version"), 60), os_build=_s(osd.get("build"), 40),
               kernel=_s(osd.get("kernel"), 80), arch=_s(osd.get("arch"), 30), sw_count=len(pk), pending_total=len(pend), pending_security=sec,
               pending_json=json.dumps(pend), pending_error=_s(inv.get("pending_error"), 200), reboot_required=1 if inv.get("reboot_required") else 0,
               patch_apply_enabled=1 if inv.get("patch_apply_enabled") else 0, last_checked=t, last_inventory=t)
    ex(
        "INSERT INTO asset_patch_status(asset_id,os_family,os_name,os_version,os_build,kernel,arch,sw_count,pending_total,pending_security,pending_json,pending_error,reboot_required,patch_apply_enabled,last_checked,last_inventory) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(asset_id) DO UPDATE SET "
        "os_family=excluded.os_family, os_name=excluded.os_name, os_version=excluded.os_version, os_build=excluded.os_build, kernel=excluded.kernel, arch=excluded.arch, "
        "sw_count=excluded.sw_count, pending_total=excluded.pending_total, pending_security=excluded.pending_security, pending_json=excluded.pending_json, pending_error=excluded.pending_error, "
        "reboot_required=excluded.reboot_required, patch_apply_enabled=excluded.patch_apply_enabled, last_checked=excluded.last_checked, last_inventory=excluded.last_inventory",
        (aid, row["os_family"], row["os_name"], row["os_version"], row["os_build"], row["kernel"], row["arch"], row["sw_count"],
         row["pending_total"], row["pending_security"], row["pending_json"], row["pending_error"], row["reboot_required"],
         row["patch_apply_enabled"], row["last_checked"], row["last_inventory"]),
    )
    # CMDB: OS string follows the agent unless an engineer typed something else
    full = row["os_name"] + (f" (build {row['os_build']})" if row["os_build"] else (f" · kernel {row['kernel']}" if row["kernel"] and fam == "linux" else ""))
    a = q("SELECT os_version FROM assets WHERE id=?", (aid,), one=True)
    if a is not None and full.strip():
        cur = a.get("os_version") or ""
        prev = (q("SELECT os FROM agents WHERE asset_id=? AND revoked=0 ORDER BY id DESC LIMIT 1", (aid,), one=True) or {}).get("os") or ""
        from . import cmdbsync
        if not cur or cur == prev or cur.startswith(row["os_name"]) or cur.startswith(prev.split(" · ")[0] if prev else "\x00") or cmdbsync.is_auto(aid, "os_version", cur):
            ex("UPDATE assets SET os_version=? WHERE id=?", (full[:80], aid)); cmdbsync.record_auto(aid, "os_version", full[:80], "agent")
    return len(pk)


def agent_reply(aid):
    """Extra keys for the ingest reply: queued jobs for this asset (marked Sent) and a one-off inventory request."""
    out = {}
    jobs = q("SELECT id, kind, reboot_policy FROM patch_jobs WHERE asset_id=? AND status='Queued' ORDER BY id LIMIT 5", (aid,))
    if jobs:
        ex("UPDATE patch_jobs SET status='Sent', sent=? WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (now(), json.dumps([int(j["id"]) for j in jobs])))
        out["jobs"] = [dict({"id": j["id"], "type": j["kind"], "reboot_policy": j["reboot_policy"] or "manual"}, **(_update_payload(aid) if j["kind"] == "agent_update" else {}))
                       for j in jobs]
    if not q("SELECT last_inventory FROM asset_patch_status WHERE asset_id=? AND last_inventory IS NOT NULL", (aid,), one=True):
        out["send_inventory"] = True
    return out


def _update_payload(aid):
    """agent_update job body: where to fetch the script (agent-key authenticated) plus the version and SHA-256 the agent must verify."""
    from .. import agents
    g = q("SELECT platform FROM agents WHERE asset_id=? AND revoked=0 ORDER BY id DESC LIMIT 1", (aid,), one=True) or {}
    sc = agents.script_for(g.get("platform"))
    if not sc: return {"error": "no MMIT agent script for this platform"}
    _f, data, sha = sc
    plat = "windows" if g.get("platform") == "windows" else "py"
    return {"target_version": agents.script_version(data) or agents.AGENT_VERSION, "sha256": sha, "size": len(data), "path": f"/api/agent/script/{plat}"}


def record_result(aid, body):
    jid = int(body.get("job_id") or 0)
    j = q("SELECT * FROM patch_jobs WHERE id=? AND asset_id=?", (jid, aid), one=True)
    if not j: return False
    st = body.get("status") if body.get("status") in ("Done", "Failed", "Refused", "Running") else "Failed"
    outp = _s(body.get("output"), 400000)
    if isinstance(body.get("inventory"), dict): record_inventory(aid, body["inventory"])
    first = (outp.splitlines() or [""])[0][:300]
    ex("UPDATE patch_jobs SET status=?, finished=?, exit_code=?, summary=?, output=CASE WHEN ? THEN COALESCE(output,'') || char(10) || ? ELSE ? END WHERE id=?",
       (st, None if st == "Running" else now(), body.get("exit_code") if isinstance(body.get("exit_code"), int) else None, first,
        1 if st != "Running" and j["status"] == "Running" else 0, outp, outp, jid))
    if j["kind"] == "patch_apply" and st == "Done":
        ex("UPDATE asset_patch_status SET last_patched=?, reboot_required=? WHERE asset_id=?", (now(), 1 if body.get("reboot_required") else 0, aid))
        queue(aid, "refresh_inventory", "agent", None)
    if j["kind"] == "agent_update" and st in ("Done", "Failed", "Refused"):
        _act = f"agent-upgrade job #{jid} host {aid}: {st} - {first[:200]}"
        ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "agent", _act))
    if j["kind"] == "refresh_inventory" and st == "Done":
        try:
            from . import cmdbsync; cmdbsync.on_agent_refresh(aid, jid)
        except Exception: pass
    return True


@router.post("/api/agent/job-result")
async def job_result(request: Request, x_agent_token: str = Header(...)):
    from .. import agents
    body = await request.json()
    _g, aid = agents.auth(x_agent_token, request.client.host if request.client else None, None)
    if not aid: raise HTTPException(401, "bad or revoked agent key")
    if not isinstance(body, dict) or not record_result(aid, body): raise HTTPException(404, "no such job for this agent")
    return {"ok": True}


# ---------------------------------------------------------------- queries
def compliant(r):
    if not r or not r.get("last_checked"): return None
    return int(r.get("pending_security") or 0) == 0


def servers(group_id=0, os_family=""):
    """Server assets with an agent or inventory, alphabetical, with patch status + groups (tenant-scoped by the DB hook)."""
    rows = q("""SELECT a.id, a.name, a.ip, a.os_version, a.org_id, s.os_family, s.os_name, s.kernel, s.arch, s.sw_count, s.pending_total, s.pending_security,
                s.reboot_required, s.patch_apply_enabled, s.last_checked, s.last_patched, s.pending_error,
                (SELECT version FROM agents g WHERE g.asset_id=a.id AND g.revoked=0 ORDER BY g.id DESC LIMIT 1) agent_version
                FROM assets a LEFT JOIN asset_patch_status s ON s.asset_id=a.id
                WHERE s.asset_id IS NOT NULL OR a.id IN (SELECT asset_id FROM agents WHERE revoked=0) ORDER BY lower(a.name)""")
    gm = {}
    for m in q("SELECT m.asset_id, g.id, g.name FROM patch_group_members m JOIN patch_groups g ON g.id=m.group_id ORDER BY lower(g.name)"):
        gm.setdefault(m["asset_id"], []).append({"id": m["id"], "name": m["name"]})
    out = []
    for r in rows:
        r["groups"] = gm.get(r["id"], [])
        if group_id and not any(g["id"] == group_id for g in r["groups"]): continue
        if not r.get("os_family"): r["os_family"] = "windows" if "windows" in (r.get("os_version") or "").lower() else "linux"
        if os_family and r["os_family"] != os_family: continue
        r["compliant"] = compliant(r); r["pending_regular"] = max(0, int(r.get("pending_total") or 0) - int(r.get("pending_security") or 0))
        out.append(r)
    return out


def group_stats(rows):
    chk = [r for r in rows if r["compliant"] is not None]
    return {"servers": len(rows), "checked": len(chk), "compliant": sum(1 for r in chk if r["compliant"]),
            "pct": round(100 * sum(1 for r in chk if r["compliant"]) / len(chk)) if chk else None,
            "pending_security": sum(int(r.get("pending_security") or 0) for r in rows), "pending_regular": sum(r["pending_regular"] for r in rows),
            "reboot": sum(1 for r in rows if r.get("reboot_required"))}


def asset_card(aid):
    """Asset page: patch status + installed software summary."""
    s = q("SELECT * FROM asset_patch_status WHERE asset_id=?", (aid,), one=True)
    sw = q("SELECT name, version, publisher, arch, kind, source, last_seen FROM asset_packages WHERE asset_id=? AND kind IN ('pkg','sw') ORDER BY lower(name) LIMIT 25", (aid,))
    n = (q("SELECT COUNT(*) n FROM asset_packages WHERE asset_id=? AND kind IN ('pkg','sw')", (aid,), one=True) or {}).get("n", 0)
    if not s and not n: return None
    pend = json.loads(s["pending_json"] or "[]") if s else []
    groups = q("SELECT g.id, g.name FROM patch_group_members m JOIN patch_groups g ON g.id=m.group_id WHERE m.asset_id=? ORDER BY lower(g.name)", (aid,))
    jobs = q("SELECT id, kind, status, created, finished, summary FROM patch_jobs WHERE asset_id=? ORDER BY id DESC LIMIT 5", (aid,))
    return {"s": s, "sw": sw, "n": n, "pending": sorted(pend, key=lambda p: (not p["security"], p["name"].lower()))[:50], "compliant": compliant(s),
            "groups": groups, "jobs": jobs}


JINJA = {"patch_card": asset_card, "patch_job_kinds": JOB_KINDS}


def _sw_filters(p):
    return {k: (p.get(k) or "").strip() for k in ("q", "name", "asset", "group", "os", "publisher", "view")}


def software_rows(f, limit=5000):
    sql = ("SELECT p.asset_id, a.name aname, p.name, p.version, COALESCE(p.publisher,'') publisher, COALESCE(p.arch,'') arch, p.kind, COALESCE(p.source,'scan') source, p.last_seen, "
           "CASE WHEN p.kind='sw' THEN 'windows' ELSE 'linux' END os_family FROM asset_packages p JOIN assets a ON a.id=p.asset_id WHERE p.kind IN ('pkg','sw')")
    args = []
    if f.get("q"): sql += " AND lower(p.name) LIKE ?"; args.append("%" + f["q"].lower() + "%")
    if f.get("name"): sql += " AND p.name=?"; args.append(f["name"])
    if f.get("asset", "").isdigit(): sql += " AND p.asset_id=?"; args.append(int(f["asset"]))
    if f.get("group", "").isdigit(): sql += " AND p.asset_id IN (SELECT asset_id FROM patch_group_members WHERE group_id=?)"; args.append(int(f["group"]))
    if f.get("os") in ("linux", "windows"): sql += " AND p.kind=?"; args.append("sw" if f["os"] == "windows" else "pkg")
    if f.get("publisher"): sql += " AND lower(COALESCE(p.publisher,'')) LIKE ?"; args.append("%" + f["publisher"].lower() + "%")
    return q(sql + f" ORDER BY lower(p.name), p.version, lower(a.name) LIMIT {int(limit)}", tuple(args))


def by_software(rows):
    g = {}
    for r in rows:
        k = (r["name"], r["version"])
        e = g.setdefault(k, {"name": r["name"], "version": r["version"], "publisher": r["publisher"], "os_family": r["os_family"], "servers": set()})
        e["servers"].add(r["aname"])
    out = [dict(e, count=len(e["servers"]), servers=sorted(e["servers"], key=str.lower)) for e in g.values()]
    return sorted(out, key=lambda e: (e["name"].lower(), e["version"]))


def _groups_for_filter(): return q("SELECT id, name FROM patch_groups ORDER BY lower(name)")


def _assets_with_sw(): return q("SELECT DISTINCT a.id, a.name FROM assets a JOIN asset_packages p ON p.asset_id=a.id WHERE p.kind IN ('pkg','sw') ORDER BY lower(a.name)")


@router.get("/software", response_class=HTMLResponse)
def software(request: Request, u=Depends(user)):
    f = _sw_filters(request.query_params); view = f["view"] if f["view"] in ("software", "server") else "software"
    rows = software_rows(f)
    return render(request, "software.html", u, f=f, view=view, rows=rows if view == "server" else [], titles=by_software(rows) if view == "software" else [],
                  total=len(rows), capped=len(rows) >= 5000, pgroups=_groups_for_filter(), assets=_assets_with_sw(),
                  qs=str(request.query_params))


@router.get("/software.csv")
def software_csv(request: Request, u=Depends(user)):
    f = _sw_filters(request.query_params); rows = software_rows(f, limit=200000)
    b = io.StringIO(); w = csv.writer(b)
    if f["view"] == "software":
        w.writerow(["Software", "Version", "Publisher", "OS family", "Install count", "Servers"])
        # nosemgrep  (reviewed: csv.writer is wrapped by the app.csvsafe formula guard; see docs/security/bandit-suppressions.md)
        for e in by_software(rows): w.writerow([e["name"], e["version"], e["publisher"], e["os_family"], e["count"], "; ".join(e["servers"])])
    else:
        w.writerow(["Server", "Software", "Version", "Publisher", "Arch", "OS family", "Source", "Last seen"])
        # nosemgrep  (reviewed: csv.writer is wrapped by the app.csvsafe formula guard; see docs/security/bandit-suppressions.md)
        for r in rows: w.writerow([r["aname"], r["name"], r["version"], r["publisher"], r["arch"], r["os_family"], r["source"], r["last_seen"]])
    audit(u, f"software inventory CSV export ({len(rows)} rows)")
    return Response(b.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=software-inventory.csv", "Cache-Control": "no-store"})


# ---------------------------------------------------------------- patching pages
VIEW = ("Server", "ISSO", "Network", "Auditor", "PM")
def _can_write(u): return u.get("is_platform_admin") or u.get("is_admin") or "Server" in (u.get("group_list") or [])


def _asset_for_write(u, aid):
    a = q("SELECT id, name, org_id FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Not found")
    if not u.get("is_platform_admin"): ten.require_org_access(u, a.get("org_id"), write=True)
    return a


def _group(u, gid, write=False):
    g = q("SELECT * FROM patch_groups WHERE id=?", (gid,), one=True)
    ten.object_or_404(g)
    if write and not u.get("is_platform_admin"): ten.owned_write(u, g.get("org_id"))
    return g


def _members(gid): return [r["asset_id"] for r in q("SELECT asset_id FROM patch_group_members WHERE group_id=?", (gid,))]


@router.get("/patching", response_class=HTMLResponse)
def patching(request: Request, msg: str = "", group: int = 0, os: str = "", u=Depends(user)):
    require(u, *VIEW)
    rows = servers(group, os if os in ("linux", "windows") else "")
    groups = q("SELECT * FROM patch_groups ORDER BY lower(name)")
    allrows = servers()
    for g in groups:
        mem = set(_members(g["id"])); g["stats"] = group_stats([r for r in allrows if r["id"] in mem])
    jobs = q("SELECT j.*, a.name aname, g.name gname FROM patch_jobs j LEFT JOIN assets a ON a.id=j.asset_id LEFT JOIN patch_groups g ON g.id=j.group_id ORDER BY j.id DESC LIMIT 50")
    return render(request, "patching.html", u, rows=rows, stats=group_stats(rows), pgroups=groups, jobs=jobs, msg=msg, fgroup=group, fos=os,
                  can_write=_can_write(u), kinds=JOB_KINDS, reboot=REBOOT, scopes=OS_SCOPES, days=DAYS, orgs=ten.writable_orgs(u), edit=None, members=set(), all_servers=allrows)


@router.get("/patching/groups/{gid}", response_class=HTMLResponse)
def group_edit(request: Request, gid: int, u=Depends(user)):
    require(u, *VIEW)
    g = _group(u, gid) if gid else {"id": 0, "name": "", "description": "", "os_scope": "all", "maint_day": "Sunday", "maint_time": "02:00", "reboot_policy": "manual", "auto_enabled": 0, "org_id": None}
    return render(request, "patching.html", u, edit=g, members=set(_members(gid)) if gid else set(), all_servers=servers(), can_write=_can_write(u),
                  reboot=REBOOT, scopes=OS_SCOPES, days=DAYS, orgs=ten.writable_orgs(u), rows=[], pgroups=[], jobs=[], stats=None, msg="", kinds=JOB_KINDS, fgroup=0, fos="")


@router.post("/patching/groups/save")
async def group_save(request: Request, u=Depends(user)):
    require(u, "Server")
    f = await request.form(); gid = int(f.get("id") or 0)
    name = (f.get("name") or "").strip()[:80]
    if not name: return go("/patching/groups/0", "Group name is required")
    vals = dict(name=name, description=(f.get("description") or "").strip()[:500], os_scope=f.get("os_scope") if f.get("os_scope") in OS_SCOPES else "all",
                maint_day=f.get("maint_day") if f.get("maint_day") in DAYS else "Sunday",
                maint_time=(f.get("maint_time") or "02:00")[:5] if len(f.get("maint_time") or "") >= 4 else "02:00",
                reboot_policy=f.get("reboot_policy") if f.get("reboot_policy") in REBOOT else "manual",
                auto_enabled=1 if f.get("auto_enabled") == "1" else 0, updated=now(), who=u["username"])
    vtuple = (vals["name"], vals["description"], vals["os_scope"], vals["maint_day"], vals["maint_time"], vals["reboot_policy"], vals["auto_enabled"], vals["updated"], vals["who"])
    if gid:
        g = _group(u, gid, write=True)
        ex("UPDATE patch_groups SET name=?, description=?, os_scope=?, maint_day=?, maint_time=?, reboot_policy=?, auto_enabled=?, updated=?, who=? WHERE id=?", vtuple + (gid,))
    else:
        oid = ten.target_org(u, f.get("org_id") or "")
        gid = ex("INSERT INTO patch_groups(name, description, os_scope, maint_day, maint_time, reboot_policy, auto_enabled, updated, who, org_id, created) VALUES(?,?,?,?,?,?,?,?,?,?,?)", vtuple + (oid, now()))
    ids = []
    for x in f.getlist("assets"):
        if str(x).isdigit():
            a = q("SELECT id FROM assets WHERE id=?", (int(x),), one=True)
            if a: ids.append(a["id"])
    ex("DELETE FROM patch_group_members WHERE group_id=?", (gid,))
    for a in ids: ex("INSERT OR IGNORE INTO patch_group_members(group_id, asset_id) VALUES(?,?)", (gid, a))
    audit(u, f"patch group #{gid} '{name}' saved ({len(ids)} servers, schedule {'ON' if vals['auto_enabled'] else 'off'})")
    return go("/patching", f"Patch group '{name}' saved ({len(ids)} servers)")


@router.post("/patching/groups/{gid}/delete")
def group_delete(gid: int, u=Depends(user)):
    require(u, "Server"); g = _group(u, gid, write=True)
    ex("DELETE FROM patch_group_members WHERE group_id=?", (gid,)); ex("DELETE FROM patch_groups WHERE id=?", (gid,))
    audit(u, f"patch group #{gid} '{g['name']}' deleted"); return go("/patching", f"Patch group '{g['name']}' deleted")


def queue(aid, kind, who, group_id=None, change_id=None, reboot_policy=None):
    if kind not in JOB_KINDS: raise HTTPException(400, "unknown job type")
    dup = q("SELECT id FROM patch_jobs WHERE asset_id=? AND kind=? AND status IN ('Queued','Sent')", (aid, kind), one=True)
    if dup: return dup["id"]
    return ex("INSERT INTO patch_jobs(asset_id, group_id, kind, status, reboot_policy, requested_by, created, change_id) VALUES(?,?,?,?,?,?,?,?)",
              (aid, group_id, kind, "Queued", reboot_policy or "manual", who, now(), change_id))


def _targets(u, asset_id, group_id):
    if group_id:
        g = _group(u, group_id, write=True); scope = g["os_scope"]
        rows = [r for r in servers(group_id) if scope == "all" or r["os_family"] == scope]
        return [r["id"] for r in rows], g
    return [_asset_for_write(u, asset_id)["id"]], None


@router.post("/patching/queue")
def queue_job(u=Depends(user), kind: str = Form(...), asset_id: int = Form(0), group_id: int = Form(0), confirm: str = Form("")):
    require(u, "Server")
    if kind not in PATCH_PAGE_KINDS: raise HTTPException(400, "unknown job type")
    if kind == "patch_apply" and confirm.strip().upper() != "PATCH": return go("/patching", "Type PATCH to confirm a patch run (it installs updates on the server)")
    ids, g = _targets(u, asset_id, group_id)
    jids = [queue(a, kind, u["username"], group_id or None, reboot_policy=(g or {}).get("reboot_policy")) for a in ids]
    audit(u, f"patching: queued {kind} for {len(ids)} server(s) (jobs {', '.join(map(str, jids))})")
    return go("/patching", f"{JOB_KINDS[kind]} queued for {len(ids)} server(s); the agent picks it up on its next check-in (about a minute)")


def change_text(names, rows, kind="patch_apply", g=None):
    L = [f"Server patching from MMIT ({'group ' + g['name'] if g else 'single server'}). Network devices are planned separately in MMIT Network patching.", ""]
    if g: L.append(f"Maintenance window: {g['maint_day']} {g['maint_time']} · reboot policy: {REBOOT.get(g['reboot_policy'], g['reboot_policy'])}")
    for r in rows:
        st = q("SELECT pending_json FROM asset_patch_status WHERE asset_id=?", (r["id"],), one=True)
        pend = json.loads(st["pending_json"] or "[]") if st else []
        L.append(f"- {r['name']}: {len(pend)} pending ({sum(1 for p in pend if p['security'])} security){' · reboot required' if r.get('reboot_required') else ''}")
        for p in pend[:40]: L.append(f"    {p['name']} {p.get('current') or ''} -> {p.get('available') or ''}{' [security]' if p['security'] else ''}")
    L += ["", "Plan: 1) Dry-run / preview in MMIT Server patching. 2) Queue patch run after approval. 3) Review the captured output in patch history.",
          "Verification: MMIT shows 0 pending security updates for each server after the post-patch inventory refresh; services and monitoring normal."]
    return "\n".join(L)


@router.post("/patching/change")
def patch_change(u=Depends(user), asset_id: int = Form(0), group_id: int = Form(0)):
    require(u, "Server")
    ids, g = _targets(u, asset_id, group_id)
    rows = [r for r in servers() if r["id"] in ids]
    if not rows: return go("/patching", "No servers to include")
    from ..main import _add_approvals
    oid = g["org_id"] if g else q("SELECT org_id FROM assets WHERE id=?", (ids[0],), one=True)["org_id"]
    title = f"Server patching: {g['name'] if g else rows[0]['name']}"
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (title, change_text([r["name"] for r in rows], rows, g=g), "Normal", "Medium", u["username"], "Draft",
              "Restore the pre-patch VM snapshot / backup, or roll back the packages (apt: install the previous version; dnf history undo; Windows: uninstall the KB).", oid))
    for r in rows: ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", r["id"], r["name"]))
    _add_approvals(cid, "Server")
    audit(u, f"patching: change #{cid} drafted for {len(rows)} server(s)")
    return go(f"/changes/{cid}", f"Change #{cid} drafted for {len(rows)} server(s)")


@router.get("/patching/jobs/{jid}", response_class=HTMLResponse)
def job_detail(request: Request, jid: int, u=Depends(user)):
    require(u, *VIEW)
    j = q("SELECT j.*, a.name aname FROM patch_jobs j JOIN assets a ON a.id=j.asset_id WHERE j.id=?", (jid,), one=True)
    ten.object_or_404(j)
    return render(request, "patching_job.html", u, j=j, kinds=JOB_KINDS)


@router.get("/patching/compliance.csv")
def compliance_csv(request: Request, group: int = 0, u=Depends(user)):
    require(u, *VIEW)
    rows = servers(group)
    b = io.StringIO(); w = csv.writer(b)
    w.writerow(["Server", "IP", "OS family", "OS", "Patch groups", "Pending security", "Pending regular", "Reboot required", "Last checked", "Last patched", "Compliant", "Agent version"])
    for r in rows:
        w.writerow([r["name"], r["ip"] or "", r["os_family"], r.get("os_name") or r.get("os_version") or "", "; ".join(g["name"] for g in r["groups"]),
                    r.get("pending_security") or 0, r["pending_regular"], "yes" if r.get("reboot_required") else "no", r.get("last_checked") or "",
                    r.get("last_patched") or "", {True: "yes", False: "no", None: "not checked"}[r["compliant"]], r.get("agent_version") or ""])
    audit(u, f"patch compliance CSV export ({len(rows)} servers)")
    return Response(b.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=patch-compliance.csv", "Cache-Control": "no-store"})


# ---------------------------------------------------------------- opt-in group schedule (OFF by default; never catches up)
def due(g, t=None):
    t = t or dt.datetime.now()
    if not int(g.get("auto_enabled") or 0) or WEEKDAY.get(g.get("maint_day")) != t.weekday(): return False
    try: hh, mm = [int(x) for x in (g.get("maint_time") or "02:00").split(":")[:2]]
    except ValueError: return False
    start = t.replace(hour=hh, minute=mm, second=0, microsecond=0)
    return start <= t < start + dt.timedelta(minutes=30) and (g.get("last_auto_run") or "")[:10] != t.date().isoformat()


def tick():
    for g in q("SELECT * FROM patch_groups WHERE auto_enabled=1"):
        if not due(g): continue
        ex("UPDATE patch_groups SET last_auto_run=? WHERE id=?", (now(), g["id"]))
        scope = g["os_scope"]
        for r in servers(g["id"]):
            if scope == "all" or r["os_family"] == scope: queue(r["id"], "patch_apply", "schedule", g["id"], reboot_policy=g["reboot_policy"])
        audit(None, f"patching: scheduled patch run queued for group #{g['id']} '{g['name']}'")


# ── Pillar 144: Server Fleet Patching Job & SLA Compliance Hygiene ────────────

def audit_server_patching_fleet(*, top_n: int = 25) -> dict:
    """Audit asset_patch_status and patch_jobs for hosts with pending security updates, pending reboots, and failed patch jobs."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        statuses = [dict(r) for r in q("SELECT asset_id, os_name, pending_total, pending_security, reboot_required, pending_error FROM asset_patch_status LIMIT 500")]
    except Exception:
        statuses = []
    try:
        jobs = [dict(r) for r in q("SELECT id, asset_id, kind, status, exit_code FROM patch_jobs ORDER BY id DESC LIMIT 500")]
    except Exception:
        jobs = []
    sec_pending = [x for x in statuses if int(x.get("pending_security") or 0) > 0]
    reboot_req = [x for x in statuses if int(x.get("reboot_required") or 0) == 1]
    failed_jobs = [j for j in jobs if (j.get("status") or "").lower() in ("failed", "error") or (j.get("exit_code") is not None and int(j.get("exit_code") or 0) != 0)]
    findings = []
    for x in sec_pending[:top_n]:
        findings.append({
            "severity": "high",
            "category": "server_pending_security_patches",
            "asset_id": x.get("asset_id"),
            "detail": f"Server asset #{x.get('asset_id')} ({x.get('os_name')}) has {x.get('pending_security')} pending security patches.",
        })
    for j in failed_jobs[:top_n]:
        findings.append({
            "severity": "high",
            "category": "server_patch_job_failed",
            "job_id": j.get("id"),
            "detail": f"Patch job #{j.get('id')} ({j.get('kind')}) on asset #{j.get('asset_id')} failed (status='{j.get('status')}', exit_code={j.get('exit_code')}).",
        })
    for x in reboot_req[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "server_reboot_required",
            "asset_id": x.get("asset_id"),
            "detail": f"Server asset #{x.get('asset_id')} ({x.get('os_name')}) requires a reboot to complete patching.",
        })
    score = 100
    score -= min(40, len(sec_pending) * 15)
    score -= min(35, len(failed_jobs) * 15)
    score -= min(25, len(reboot_req) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.server_patching_fleet.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "tracked_assets": len(statuses),
            "assets_pending_security": len(sec_pending),
            "assets_reboot_required": len(reboot_req),
            "total_patch_jobs": len(jobs),
            "failed_patch_jobs": len(failed_jobs),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/server-patching-fleet-audit")
def api_server_patching_fleet_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_server_patching_fleet(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Server Fleet Patching Job & SLA Compliance Hygiene ({data['grade']} / {data['score']})",
            f"- Assets: {sm['tracked_assets']} (security pending {sm['assets_pending_security']}, reboot req {sm['assets_reboot_required']}) | Failed Jobs: {sm['failed_patch_jobs']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
FIRST_EPSS_API_URL = "https://api.first.org/data/v1/epss"
_EPSS_MAX_BYTES = 256 * 1024


def fetch_first_epss_scores(cves: list[str], *, http_get=None, timeout: int = 10) -> dict[str, dict]:
    """Fetch live zero-key FIRST EPSS exploitation probability scores for up to 50 validated CVE IDs."""
    import re as _re
    import urllib.parse as _up

    clean = []
    seen = set()
    for raw in cves or []:
        cid = str(raw or "").strip().upper()
        if _re.fullmatch(r"CVE-\d{4}-\d{4,7}", cid) and cid not in seen:
            seen.add(cid)
            clean.append(cid)
        if len(clean) >= 50:
            break
    if not clean:
        return {}
    url = f"{FIRST_EPSS_API_URL}?{_up.urlencode({'cve': ','.join(clean)})}"
    if http_get is not None:
        raw_resp = http_get(url)
        data = raw_resp if isinstance(raw_resp, dict) else json.loads(raw_resp)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-Patch-EPSS/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _EPSS_MAX_BYTES + 1]
        if len(body) > _EPSS_MAX_BYTES:
            raise ValueError("FIRST EPSS response exceeded 256 KiB cap")
        data = json.loads(body.decode("utf-8"))
    out: dict[str, dict] = {}
    for row in data.get("data") or []:
        cid = str(row.get("cve") or "").upper()
        if not cid:
            continue
        out[cid] = {
            "epss": float(row.get("epss") or 0.0),
            "percentile": float(row.get("percentile") or 0.0),
            "date": str(row.get("date") or ""),
        }
    return out


def prioritize_patch_queue_by_epss(
    queue_items: list[dict],
    *,
    emergency_threshold: float = 0.70,
    high_threshold: float = 0.50,
    medium_threshold: float = 0.10,
    http_get=None,
) -> dict:
    """Rank pending server patch items by live FIRST EPSS exploitation probability and CISA KEV status."""
    all_cves = []
    for item in queue_items or []:
        for cid in item.get("cves") or []:
            all_cves.append(str(cid))
    scores = fetch_first_epss_scores(all_cves, http_get=http_get)
    ranked = []
    tier_counts = {"emergency": 0, "high": 0, "medium": 0, "routine": 0}
    for item in queue_items or []:
        cves = [str(c).upper() for c in (item.get("cves") or [])]
        is_kev = bool(item.get("in_kev"))
        max_epss = max((scores.get(c, {}).get("epss", 0.0) for c in cves), default=0.0)
        max_pct = max((scores.get(c, {}).get("percentile", 0.0) for c in cves), default=0.0)
        if is_kev or max_epss >= emergency_threshold:
            tier, sla_days = "emergency", 2
        elif max_epss >= high_threshold:
            tier, sla_days = "high", 7
        elif max_epss >= medium_threshold:
            tier, sla_days = "medium", 14
        else:
            tier, sla_days = "routine", 30
        tier_counts[tier] += 1
        ranked.append({
            "host": str(item.get("host") or ""),
            "package": str(item.get("package") or ""),
            "cves": cves,
            "in_kev": is_kev,
            "max_epss": round(max_epss, 5),
            "max_percentile": round(max_pct, 5),
            "priority_tier": tier,
            "target_sla_days": sla_days,
        })
    order = {"emergency": 0, "high": 1, "medium": 2, "routine": 3}
    ranked.sort(key=lambda x: (order[x["priority_tier"]], -x["max_epss"], x["host"]))
    return {
        "schema": "mmit.server.patch_epss_priority.v1",
        "source_url": FIRST_EPSS_API_URL,
        "total_items": len(ranked),
        "tier_counts": tier_counts,
        "ranked_queue": ranked,
    }
GITHUB_ADVISORIES_API_URL = "https://api.github.com/advisories"
_GHSA_ECOSYSTEMS = frozenset({"pip", "npm", "go", "rust", "maven", "nuget", "rubygems", "composer", "actions"})
_GHSA_SEVERITIES = frozenset({"critical", "high", "medium", "low"})
_GHSA_MAX_BYTES = 2 * 1024 * 1024


def fetch_github_security_advisories(
    *,
    ecosystem: str = "pip",
    severity: str = "critical",
    per_page: int = 20,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official GitHub Global Security Advisories (GHSA) JSON (zero-key, SSRF-locked, 2 MiB max)."""
    import json as _json
    import urllib.parse as _up

    eco = (ecosystem or "pip").strip().lower()
    sev = (severity or "critical").strip().lower()
    if eco not in _GHSA_ECOSYSTEMS:
        raise ValueError(f"Unsupported GHSA ecosystem: {ecosystem!r}")
    if sev not in _GHSA_SEVERITIES:
        raise ValueError(f"Unsupported GHSA severity: {severity!r}")
    lim = max(1, min(int(per_page), 50))
    url = f"{GITHUB_ADVISORIES_API_URL}?{_up.urlencode({'ecosystem': eco, 'severity': sev, 'per_page': str(lim)})}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, list) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "MMIT-GHSA/1.0",
            },
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _GHSA_MAX_BYTES + 1]
        if len(body) > _GHSA_MAX_BYTES:
            raise ValueError("GitHub Advisories response exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    advisories = []
    for a in data or []:
        pkgs = []
        for v in a.get("vulnerabilities") or []:
            pkg = v.get("package") if isinstance(v.get("package"), dict) else {}
            name = str(pkg.get("name") or "").strip().lower()
            if name:
                pkgs.append({
                    "name": name,
                    "ecosystem": str(pkg.get("ecosystem") or eco).lower(),
                    "patched": str(v.get("first_patched_version") or ""),
                })
        advisories.append({
            "ghsa_id": str(a.get("ghsa_id") or ""),
            "cve_id": str(a.get("cve_id") or ""),
            "severity": str(a.get("severity") or sev).lower(),
            "summary": str(a.get("summary") or "")[:200],
            "packages": pkgs,
        })
    return {
        "source_url": url,
        "ecosystem": eco,
        "severity": sev,
        "count": len(advisories),
        "advisories": advisories,
    }


def correlate_server_packages_with_ghsa(
    server_packages: list[dict],
    *,
    severity: str = "critical",
    http_get=None,
) -> dict:
    """Correlate installed server runtime packages against live GitHub Global Security Advisories."""
    by_eco: dict[str, list[dict]] = {}
    for row in server_packages or []:
        eco = str(row.get("ecosystem") or "pip").strip().lower()
        if eco in _GHSA_ECOSYSTEMS:
            by_eco.setdefault(eco, []).append(row)

    matched = []
    advisories_fetched = 0
    for eco, items in sorted(by_eco.items()):
        feed = fetch_github_security_advisories(ecosystem=eco, severity=severity, per_page=30, http_get=http_get)
        advisories_fetched += feed["count"]
        pkg_index: dict[str, list[dict]] = {}
        for adv in feed["advisories"]:
            for pk in adv["packages"]:
                pkg_index.setdefault(pk["name"], []).append({
                    "ghsa_id": adv["ghsa_id"],
                    "cve_id": adv["cve_id"],
                    "severity": adv["severity"],
                    "patched": pk["patched"],
                })
        for item in items:
            pname = str(item.get("package") or "").strip().lower()
            for hit in pkg_index.get(pname, []):
                matched.append({
                    "severity": hit["severity"],
                    "host": str(item.get("host") or ""),
                    "ecosystem": eco,
                    "package": pname,
                    "installed_version": str(item.get("version") or ""),
                    "ghsa_id": hit["ghsa_id"],
                    "cve_id": hit["cve_id"],
                    "first_patched_version": hit["patched"],
                })

    crit = sum(1 for m in matched if m["severity"] == "critical")
    high = sum(1 for m in matched if m["severity"] == "high")
    score = max(0, 100 - crit * 25 - high * 15)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.ghsa_package_exposure.v1",
        "ecosystems_checked": sorted(by_eco.keys()),
        "advisories_fetched": advisories_fetched,
        "matched_count": len(matched),
        "critical_count": crit,
        "high_count": high,
        "score": score,
        "grade": grade,
        "findings": matched,
    }
MSRC_UPDATES_API_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
_MSRC_MAX_BYTES = 2 * 1024 * 1024
_MSRC_MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}


def _msrc_cycle_index(cycle_id: str) -> int | None:
    parts = str(cycle_id or "").strip().split("-")
    if len(parts) != 2 or not parts[0].isdigit():
        return None
    m = _MSRC_MONTHS.get(parts[1][:3].lower())
    if not m:
        return None
    return int(parts[0]) * 12 + (m - 1)


def fetch_msrc_patch_tuesday_updates(*, limit: int = 12, http_get=None, timeout: int = 12) -> dict:
    """Fetch official Microsoft MSRC CVRF v3.0 Patch Tuesday release index (zero-key, SSRF-locked, 2 MiB max)."""
    import json as _json

    if http_get is not None:
        raw = http_get(MSRC_UPDATES_API_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            MSRC_UPDATES_API_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-MSRC/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _MSRC_MAX_BYTES + 1]
        if len(body) > _MSRC_MAX_BYTES:
            raise ValueError("MSRC updates response exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    updates = []
    for row in data.get("value") or []:
        cid = str(row.get("ID") or "").strip()
        idx = _msrc_cycle_index(cid)
        if idx is None:
            continue
        updates.append({
            "id": cid,
            "cycle_index": idx,
            "document_title": str(row.get("DocumentTitle") or ""),
            "initial_release_date": str(row.get("InitialReleaseDate") or ""),
            "current_release_date": str(row.get("CurrentReleaseDate") or ""),
        })
    updates.sort(key=lambda x: x["cycle_index"], reverse=True)
    lim = max(1, min(int(limit), 60))
    top = updates[:lim]
    return {
        "source_url": MSRC_UPDATES_API_URL,
        "total_cycles": len(updates),
        "latest_cycle": top[0]["id"] if top else "",
        "updates": top,
    }


def audit_windows_server_patch_tuesday_currency(
    windows_hosts: list[dict],
    *,
    max_months_behind: int = 1,
    http_get=None,
) -> dict:
    """Audit Windows Server fleet Patch Tuesday currency against live Microsoft MSRC CVRF v3.0 releases."""
    feed = fetch_msrc_patch_tuesday_updates(limit=24, http_get=http_get)
    latest_id = feed["latest_cycle"]
    latest_idx = _msrc_cycle_index(latest_id)
    findings = []

    for row in windows_hosts or []:
        host = str(row.get("host") or "")
        os_ver = str(row.get("os") or "Windows Server")
        installed = str(row.get("installed_patch_cycle") or "").strip()
        inst_idx = _msrc_cycle_index(installed)
        if latest_idx is None:
            continue
        if inst_idx is None:
            findings.append({
                "severity": "critical",
                "host": host,
                "os": os_ver,
                "installed_patch_cycle": installed or "unknown",
                "latest_cycle": latest_id,
                "months_behind": None,
                "reason": "Missing or unrecognized Windows Server Patch Tuesday baseline",
            })
            continue
        behind = max(0, latest_idx - inst_idx)
        if behind > int(max_months_behind):
            findings.append({
                "severity": "critical" if behind >= 3 else "high",
                "host": host,
                "os": os_ver,
                "installed_patch_cycle": installed,
                "latest_cycle": latest_id,
                "months_behind": behind,
                "reason": f"Host is {behind} Patch Tuesday cycles behind {latest_id}",
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 25 - high * 15)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.msrc_patch_tuesday_currency.v1",
        "latest_cycle": latest_id,
        "hosts_audited": len(windows_hosts or []),
        "non_compliant_hosts": len(findings),
        "critical_count": crit,
        "high_count": high,
        "score": score,
        "grade": grade,
        "findings": findings,
    }
HASHICORP_RELEASES_BASE = "https://api.releases.hashicorp.com/v1/releases"
_HASHICORP_PRODUCTS = frozenset({"vault", "terraform", "consul", "nomad", "packer", "boundary", "vagrant"})
_HASHICORP_MAX_BYTES = 1024 * 1024


def _parse_semver_core(ver: str) -> tuple[int, int, int] | None:
    import re as _sv_re
    m = _sv_re.match(r"^v?(\d+)\.(\d+)\.(\d+)", str(ver or "").strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def fetch_hashicorp_releases(product: str, *, limit: int = 10, http_get=None, timeout: int = 12) -> dict:
    """Fetch official HashiCorp Releases v1 API feed for an infra product (zero-key, SSRF-locked, 1 MiB max)."""
    import json as _json

    prod = (product or "").strip().lower()
    if prod not in _HASHICORP_PRODUCTS:
        raise ValueError(f"Unsupported HashiCorp product: {product!r}")
    lim = max(1, min(int(limit), 30))
    url = f"{HASHICORP_RELEASES_BASE}/{prod}?limit={lim}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, list) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-HashiCorpDrift/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _HASHICORP_MAX_BYTES + 1]
        if len(body) > _HASHICORP_MAX_BYTES:
            raise ValueError("HashiCorp Releases response exceeded 1 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    releases = []
    latest_stable = ""
    for row in data or []:
        ver = str(row.get("version") or "").strip()
        is_pre = bool(row.get("is_prerelease", False))
        if ver:
            releases.append({
                "version": ver,
                "is_prerelease": is_pre,
                "timestamp_created": str(row.get("timestamp_created") or ""),
            })
            if not is_pre and not latest_stable:
                latest_stable = ver
    return {
        "source_url": url,
        "product": prod,
        "latest_stable": latest_stable,
        "count": len(releases),
        "releases": releases,
    }


def audit_hashicorp_server_fleet_drift(deployments: list[dict], *, http_get=None) -> dict:
    """Audit deployed Vault/Terraform/Consul/Nomad/Packer/Boundary server versions against live HashiCorp Releases v1."""
    by_prod: dict[str, list[dict]] = {}
    for row in deployments or []:
        prod = str(row.get("product") or "").strip().lower()
        if prod in _HASHICORP_PRODUCTS:
            by_prod.setdefault(prod, []).append(row)

    latest_by_prod: dict[str, str] = {}
    findings = []

    for prod, nodes in sorted(by_prod.items()):
        feed = fetch_hashicorp_releases(prod, limit=15, http_get=http_get)
        latest = feed["latest_stable"]
        latest_by_prod[prod] = latest
        lat_t = _parse_semver_core(latest)
        for n in nodes:
            host = str(n.get("host") or "")
            inst = str(n.get("version") or "").strip()
            inst_t = _parse_semver_core(inst)
            if not lat_t or not inst_t:
                continue
            if "-" in inst:
                findings.append({
                    "severity": "high",
                    "type": "prerelease_binary_in_production",
                    "host": host,
                    "product": prod,
                    "installed_version": inst,
                    "latest_stable": latest,
                })
            elif inst_t[0] < lat_t[0]:
                findings.append({
                    "severity": "critical",
                    "type": "major_version_drift",
                    "host": host,
                    "product": prod,
                    "installed_version": inst,
                    "latest_stable": latest,
                })
            elif inst_t[1] + 2 <= lat_t[1]:
                findings.append({
                    "severity": "high",
                    "type": "minor_version_lag",
                    "host": host,
                    "product": prod,
                    "installed_version": inst,
                    "latest_stable": latest,
                })
            elif inst_t < lat_t:
                findings.append({
                    "severity": "medium",
                    "type": "patch_version_lag",
                    "host": host,
                    "product": prod,
                    "installed_version": inst,
                    "latest_stable": latest,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 6)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.hashicorp_release_drift.v1",
        "products_checked": sorted(by_prod.keys()),
        "latest_by_product": latest_by_prod,
        "nodes_audited": sum(len(v) for v in by_prod.values()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
CNCF_CORE_DAEMON_REPOS = {
    "prometheus": "prometheus/prometheus",
    "etcd": "etcd-io/etcd",
    "containerd": "containerd/containerd",
    "envoy": "envoyproxy/envoy",
    "traefik": "traefik/traefik",
    "caddy": "caddyserver/caddy",
    "grafana": "grafana/grafana",
    "argocd": "argoproj/argo-cd",
    "cilium": "cilium/cilium",
    "coredns": "coredns/coredns",
}
_CNCF_GH_MAX_BYTES = 512 * 1024


def fetch_cncf_daemon_latest_release(daemon: str, *, http_get=None, timeout: int = 12) -> dict:
    """Fetch latest stable GitHub release for a core CNCF/Linux server daemon (zero-key, SSRF-locked, 512 KiB max)."""
    import json as _json

    key = (daemon or "").strip().lower()
    slug = CNCF_CORE_DAEMON_REPOS.get(key)
    if not slug:
        raise ValueError(f"Unsupported CNCF server daemon: {daemon!r}")
    url = f"https://api.github.com/repos/{slug}/releases/latest"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "MMIT-CNCFDrift/1.0",
            },
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _CNCF_GH_MAX_BYTES + 1]
        if len(body) > _CNCF_GH_MAX_BYTES:
            raise ValueError("GitHub latest release response exceeded 512 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    tag = str(data.get("tag_name") or "").strip()
    return {
        "source_url": url,
        "daemon": key,
        "repo": slug,
        "latest_version": tag.lstrip("v"),
        "tag_name": tag,
        "published_at": str(data.get("published_at") or ""),
    }


def audit_cncf_server_daemon_drift(deployments: list[dict], *, http_get=None) -> dict:
    """Audit deployed CNCF/Linux server daemons (etcd, containerd, prometheus, envoy, etc.) for release drift."""
    by_daemon: dict[str, list[dict]] = {}
    for row in deployments or []:
        d = str(row.get("daemon") or "").strip().lower()
        if d in CNCF_CORE_DAEMON_REPOS:
            by_daemon.setdefault(d, []).append(row)

    latest_by_daemon: dict[str, str] = {}
    findings = []

    for d, nodes in sorted(by_daemon.items()):
        rel = fetch_cncf_daemon_latest_release(d, http_get=http_get)
        latest = rel["latest_version"]
        latest_by_daemon[d] = latest
        lat_t = _parse_semver_core(latest)
        for n in nodes:
            host = str(n.get("host") or "")
            inst = str(n.get("version") or "").strip().lstrip("v")
            inst_t = _parse_semver_core(inst)
            if not lat_t or not inst_t:
                continue
            if inst_t[0] < lat_t[0]:
                findings.append({
                    "severity": "critical",
                    "type": "daemon_major_version_drift",
                    "host": host,
                    "daemon": d,
                    "installed_version": inst,
                    "latest_version": latest,
                })
            elif inst_t[1] + 2 <= lat_t[1]:
                findings.append({
                    "severity": "high",
                    "type": "daemon_minor_version_lag",
                    "host": host,
                    "daemon": d,
                    "installed_version": inst,
                    "latest_version": latest,
                })
            elif inst_t < lat_t:
                findings.append({
                    "severity": "medium",
                    "type": "daemon_patch_version_lag",
                    "host": host,
                    "daemon": d,
                    "installed_version": inst,
                    "latest_version": latest,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 6)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.cncf_daemon_drift.v1",
        "daemons_checked": sorted(by_daemon.keys()),
        "latest_by_daemon": latest_by_daemon,
        "nodes_audited": sum(len(v) for v in by_daemon.values()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
ADOPTIUM_RELEASES_URL = "https://api.adoptium.net/v3/info/available_releases"
_ADOPTIUM_MAX_BYTES = 256 * 1024


def fetch_adoptium_openjdk_releases(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official Eclipse Adoptium OpenJDK v3 available & LTS release metadata (zero-key, SSRF-locked, 256 KiB)."""
    import json as _json

    if http_get is not None:
        raw = http_get(ADOPTIUM_RELEASES_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            ADOPTIUM_RELEASES_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-AdoptiumAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _ADOPTIUM_MAX_BYTES + 1]
        if len(body) > _ADOPTIUM_MAX_BYTES:
            raise ValueError("Adoptium OpenJDK response exceeded 256 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    lts = sorted({int(x) for x in (data.get("available_lts_releases") or [])})
    avail = sorted({int(x) for x in (data.get("available_releases") or [])})
    return {
        "source_url": ADOPTIUM_RELEASES_URL,
        "available_lts_releases": lts,
        "available_releases": avail,
        "most_recent_lts": int(data.get("most_recent_lts") or (lts[-1] if lts else 0)),
        "most_recent_feature_release": int(data.get("most_recent_feature_release") or 0),
        "tip_version": int(data.get("tip_version") or 0),
    }


def audit_server_openjdk_lts_currency(
    jvm_hosts: list[dict],
    *,
    min_lts_major: int = 17,
    http_get=None,
) -> dict:
    """Audit enterprise Java/OpenJDK server fleet against live Eclipse Adoptium LTS & feature release policy."""
    rel = fetch_adoptium_openjdk_releases(http_get=http_get)
    lts_set = set(rel["available_lts_releases"])
    latest_feat = rel["most_recent_feature_release"]
    findings = []

    for row in jvm_hosts or []:
        host = str(row.get("host") or "")
        maj_raw = row.get("jdk_major")
        try:
            maj = int(maj_raw)
        except (TypeError, ValueError):
            findings.append({
                "severity": "high",
                "type": "unknown_jvm_major_version",
                "host": host,
                "jdk_major": maj_raw,
            })
            continue
        if maj not in lts_set and maj != latest_feat:
            findings.append({
                "severity": "critical",
                "type": "eol_non_lts_jdk_major",
                "host": host,
                "jdk_major": maj,
                "available_lts_releases": rel["available_lts_releases"],
            })
        elif maj in lts_set and maj < int(min_lts_major):
            findings.append({
                "severity": "high",
                "type": "legacy_lts_jdk_below_floor",
                "host": host,
                "jdk_major": maj,
                "min_lts_major": int(min_lts_major),
                "most_recent_lts": rel["most_recent_lts"],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 30 - high * 15)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.openjdk_lts_currency.v1",
        "available_lts_releases": rel["available_lts_releases"],
        "most_recent_lts": rel["most_recent_lts"],
        "min_lts_major": int(min_lts_major),
        "hosts_audited": len(jvm_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
POSTGRESQL_VERSIONS_URL = "https://www.postgresql.org/versions.json"
_PG_MAX_BYTES = 256 * 1024


def fetch_postgresql_official_versions(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official PostgreSQL release support & minor-patch currency metadata (zero-key, SSRF-locked, 256 KiB)."""
    import json as _json

    if http_get is not None:
        raw = http_get(POSTGRESQL_VERSIONS_URL)
        rows = raw if isinstance(raw, list) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            POSTGRESQL_VERSIONS_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-PostgreSQLAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _PG_MAX_BYTES + 1]
        if len(body) > _PG_MAX_BYTES:
            raise ValueError("PostgreSQL versions.json response exceeded 256 KiB safety limit")
        rows = _json.loads(body.decode("utf-8"))

    by_major = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        maj = str(row.get("major") or "").strip()
        if not maj:
            continue
        by_major[maj] = {
            "major": maj,
            "supported": bool(row.get("supported")),
            "current": bool(row.get("current")),
            "latest_minor": str(row.get("latestMinor") or ""),
            "eol_date": str(row.get("eolDate") or ""),
        }
    supported_majors = sorted(
        (m for m, info in by_major.items() if info["supported"]),
        key=lambda x: [int(p) if p.isdigit() else 0 for p in x.split(".")],
        reverse=True,
    )
    return {
        "source_url": POSTGRESQL_VERSIONS_URL,
        "by_major": by_major,
        "supported_majors": supported_majors,
    }


def audit_postgresql_server_fleet_currency(
    pg_hosts: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit enterprise PostgreSQL database servers against live postgresql.org support & minor-patch currency."""
    pg = fetch_postgresql_official_versions(http_get=http_get)
    by_major = pg["by_major"]
    findings = []

    for row in pg_hosts or []:
        host = str(row.get("host") or "")
        raw_ver = str(row.get("pg_version") or "").strip()
        parts = raw_ver.split(".")
        maj = parts[0] if parts and parts[0].isdigit() and int(parts[0]) >= 10 else (
            f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else raw_ver
        )
        installed_minor = parts[1] if (parts and parts[0].isdigit() and int(parts[0]) >= 10 and len(parts) >= 2) else (
            parts[2] if len(parts) >= 3 else ""
        )
        info = by_major.get(maj)
        if not info:
            findings.append({
                "severity": "high",
                "type": "unknown_postgresql_major",
                "host": host,
                "pg_version": raw_ver,
            })
            continue
        if not info["supported"]:
            findings.append({
                "severity": "critical",
                "type": "eol_postgresql_major",
                "host": host,
                "major": maj,
                "pg_version": raw_ver,
                "eol_date": info["eol_date"],
            })
        elif installed_minor and info["latest_minor"].isdigit() and installed_minor.isdigit():
            if int(installed_minor) < int(info["latest_minor"]):
                findings.append({
                    "severity": "high",
                    "type": "outdated_postgresql_minor_patch",
                    "host": host,
                    "major": maj,
                    "installed_version": raw_ver,
                    "latest_version": f"{maj}.{info['latest_minor']}",
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 30 - high * 15)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.postgresql_currency.v1",
        "supported_majors": pg["supported_majors"],
        "hosts_audited": len(pg_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
DOTNET_RELEASES_INDEX_URL = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json"
_DOTNET_MAX_BYTES = 256 * 1024


def fetch_dotnet_official_releases(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official Microsoft .NET release-metadata index (zero-key, SSRF-locked, 256 KiB)."""
    import json as _json

    if http_get is not None:
        raw = http_get(DOTNET_RELEASES_INDEX_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            DOTNET_RELEASES_INDEX_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-DotNetAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _DOTNET_MAX_BYTES + 1]
        if len(body) > _DOTNET_MAX_BYTES:
            raise ValueError("Microsoft .NET releases-index response exceeded 256 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    by_channel = {}
    for row in (data.get("releases-index") or []):
        if not isinstance(row, dict):
            continue
        ch = str(row.get("channel-version") or "").strip()
        if not ch:
            continue
        by_channel[ch] = {
            "channel": ch,
            "release_type": str(row.get("release-type") or "").lower(),
            "support_phase": str(row.get("support-phase") or "").lower(),
            "latest_release": str(row.get("latest-release") or ""),
            "eol_date": str(row.get("eol-date") or ""),
            "security": bool(row.get("security")),
        }
    active_channels = sorted(
        (c for c, m in by_channel.items() if m["support_phase"] in ("active", "maintenance")),
        key=lambda x: [int(p) if p.isdigit() else 0 for p in x.split(".")],
        reverse=True,
    )
    return {
        "source_url": DOTNET_RELEASES_INDEX_URL,
        "by_channel": by_channel,
        "active_channels": active_channels,
    }


def _ver_tuple(v: str) -> tuple[int, ...]:
    import re as _re
    nums = _re.findall(r"\d+", str(v or ""))
    return tuple(int(n) for n in nums[:3]) if nums else (0,)


def audit_server_dotnet_runtime_currency(
    dotnet_hosts: list[dict],
    *,
    require_lts: bool = False,
    http_get=None,
) -> dict:
    """Audit Windows & Linux server .NET runtimes against live Microsoft release-metadata support & patch currency."""
    dn = fetch_dotnet_official_releases(http_get=http_get)
    by_channel = dn["by_channel"]
    findings = []

    for row in dotnet_hosts or []:
        host = str(row.get("host") or "")
        raw_ver = str(row.get("dotnet_version") or "").strip()
        parts = raw_ver.split(".")
        ch = f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else raw_ver
        info = by_channel.get(ch)
        if not info:
            findings.append({
                "severity": "high",
                "type": "unknown_dotnet_channel",
                "host": host,
                "dotnet_version": raw_ver,
            })
            continue
        phase = info["support_phase"]
        if phase == "eol":
            findings.append({
                "severity": "critical",
                "type": "eol_dotnet_runtime",
                "host": host,
                "channel": ch,
                "dotnet_version": raw_ver,
                "eol_date": info["eol_date"],
            })
            continue
        if phase in ("preview", "go-live"):
            findings.append({
                "severity": "high",
                "type": "prerelease_dotnet_in_server_fleet",
                "host": host,
                "channel": ch,
                "support_phase": phase,
            })
            continue
        if require_lts and info["release_type"] != "lts":
            findings.append({
                "severity": "medium",
                "type": "non_lts_sts_dotnet_channel",
                "host": host,
                "channel": ch,
                "release_type": info["release_type"],
            })
        if info["latest_release"] and _ver_tuple(raw_ver) < _ver_tuple(info["latest_release"]):
            findings.append({
                "severity": "high",
                "type": "outdated_dotnet_security_patch",
                "host": host,
                "channel": ch,
                "installed_version": raw_ver,
                "latest_release": info["latest_release"],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.dotnet_runtime_currency.v1",
        "active_channels": dn["active_channels"],
        "hosts_audited": len(dotnet_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
APACHE_RELEASES_URL = "https://projects.apache.org/json/foundation/releases.json"
_APACHE_MAX_BYTES = 4 * 1024 * 1024
_APACHE_CORE_PROJECTS = frozenset({
    "httpd", "tomcat", "kafka", "zookeeper", "activemq", "solr", "cassandra", "guacamole",
})


def _extract_semver(label: str) -> tuple[int, int, int] | None:
    import re as _re
    m = _re.search(r"(\d+)\.(\d+)\.(\d+)", str(label or ""))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def fetch_apache_foundation_releases(
    projects: list[str] | None = None,
    *,
    http_get=None,
    timeout: int = 15,
) -> dict:
    """Fetch official Apache Software Foundation releases.json metadata (zero-key, SSRF-locked, 4 MiB)."""
    import json as _json

    if http_get is not None:
        raw = http_get(APACHE_RELEASES_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            APACHE_RELEASES_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-ASFAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _APACHE_MAX_BYTES + 1]
        if len(body) > _APACHE_MAX_BYTES:
            raise ValueError("Apache releases.json response exceeded 4 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    wanted = set(projects) if projects else set(_APACHE_CORE_PROJECTS)
    by_project = {}
    for proj in sorted(wanted):
        rels = data.get(proj)
        if not isinstance(rels, dict):
            continue
        by_branch: dict[str, tuple[tuple[int, int, int], str, str]] = {}
        for label, rdate in rels.items():
            sv = _extract_semver(label)
            if not sv:
                continue
            br = f"{sv[0]}.{sv[1]}"
            prev = by_branch.get(br)
            if prev is None or sv > prev[0]:
                by_branch[br] = (sv, f"{sv[0]}.{sv[1]}.{sv[2]}", str(rdate or ""))
        if by_branch:
            top_sv = max(v[0] for v in by_branch.values())
            by_project[proj] = {
                "latest_overall": f"{top_sv[0]}.{top_sv[1]}.{top_sv[2]}",
                "by_branch": {br: {"version": v[1], "date": v[2]} for br, v in by_branch.items()},
            }
    return {
        "source_url": APACHE_RELEASES_URL,
        "total_asf_projects": len(data or {}),
        "by_project": by_project,
    }


def audit_apache_server_middleware_currency(
    apache_hosts: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit enterprise Apache httpd/Tomcat/Kafka/ZooKeeper server middleware against live ASF releases.json."""
    wanted = sorted({str(r.get("project") or "").strip().lower() for r in (apache_hosts or []) if r.get("project")})
    asf = fetch_apache_foundation_releases(wanted or None, http_get=http_get)
    by_proj = asf["by_project"]
    findings = []

    for row in apache_hosts or []:
        host = str(row.get("host") or "")
        proj = str(row.get("project") or "").strip().lower()
        ver = str(row.get("version") or "").strip()
        sv = _extract_semver(ver)
        pinfo = by_proj.get(proj)
        if not sv or not pinfo:
            findings.append({
                "severity": "medium",
                "type": "unknown_apache_project_or_version",
                "host": host,
                "project": proj,
                "version": ver,
            })
            continue
        br = f"{sv[0]}.{sv[1]}"
        binfo = pinfo["by_branch"].get(br)
        if not binfo:
            findings.append({
                "severity": "critical",
                "type": "eol_or_retired_apache_branch",
                "host": host,
                "project": proj,
                "installed_version": ver,
                "latest_overall": pinfo["latest_overall"],
            })
        else:
            latest_sv = _extract_semver(binfo["version"])
            if latest_sv and sv < latest_sv:
                sev = "critical" if (latest_sv[2] - sv[2]) >= 5 else "high"
                findings.append({
                    "severity": sev,
                    "type": "outdated_apache_middleware_patch",
                    "host": host,
                    "project": proj,
                    "branch": br,
                    "installed_version": ver,
                    "latest_branch_version": binfo["version"],
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.apache_asf_currency.v1",
        "hosts_audited": len(apache_hosts or []),
        "projects_checked": sorted(by_proj.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
_NPM_PKG_RE = r"^(@[a-z0-9][a-z0-9._-]{0,63}/)?[a-z0-9][a-z0-9._-]{0,127}$"
_NPM_MAX_BYTES = 4 * 1024 * 1024


def fetch_npm_package_metadata(
    package: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official npm registry abbreviated metadata for latest dist-tag & deprecated releases (zero-key, SSRF-locked)."""
    import json as _json
    import re as _re
    from urllib.parse import quote as _quote

    name = str(package or "").strip().lower()
    if not _re.match(_NPM_PKG_RE, name):
        raise ValueError(f"Invalid npm package name: {name!r}")
    url = f"https://registry.npmjs.org/{_quote(name, safe='@')}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={
                "Accept": "application/vnd.npm.install-v1+json",
                "User-Agent": "MMIT-NPMAudit/1.0",
            },
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _NPM_MAX_BYTES + 1]
        if len(body) > _NPM_MAX_BYTES:
            raise ValueError("npm registry metadata response exceeded 4 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    dist_tags = data.get("dist-tags") if isinstance(data.get("dist-tags"), dict) else {}
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    deprecated_versions = {
        str(v): str(m.get("deprecated") or "")
        for v, m in versions.items()
        if isinstance(m, dict) and m.get("deprecated")
    }
    return {
        "source_url": url,
        "name": str(data.get("name") or name),
        "latest_version": str(dist_tags.get("latest") or ""),
        "total_versions": len(versions),
        "deprecated_versions": deprecated_versions,
    }


def audit_server_npm_dependencies_deprecated_and_drift(
    deps: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit Node.js server dependencies against live npm registry for deprecated releases & major/minor drift."""
    cache: dict[str, dict] = {}
    findings = []

    for row in deps or []:
        host = str(row.get("host") or "")
        pkg = str(row.get("package") or "").strip().lower()
        ver = str(row.get("version") or "").strip()
        if not pkg:
            continue
        if pkg not in cache:
            cache[pkg] = fetch_npm_package_metadata(pkg, http_get=http_get)
        meta = cache[pkg]
        if ver in meta["deprecated_versions"]:
            findings.append({
                "severity": "critical",
                "type": "deprecated_npm_release_deployed",
                "host": host,
                "package": meta["name"],
                "installed_version": ver,
                "deprecated_reason": meta["deprecated_versions"][ver],
                "latest_version": meta["latest_version"],
            })
        elif meta["latest_version"]:
            iv = _ver_tuple(ver)
            lv = _ver_tuple(meta["latest_version"])
            if iv[0] < lv[0]:
                findings.append({
                    "severity": "high",
                    "type": "major_npm_version_drift",
                    "host": host,
                    "package": meta["name"],
                    "installed_version": ver,
                    "latest_version": meta["latest_version"],
                })
            elif iv < lv:
                findings.append({
                    "severity": "medium",
                    "type": "minor_npm_version_drift",
                    "host": host,
                    "package": meta["name"],
                    "installed_version": ver,
                    "latest_version": meta["latest_version"],
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.npm_deprecated_drift.v1",
        "dependencies_audited": len(deps or []),
        "packages_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
_GO_MOD_RE = r"^[a-z0-9][a-z0-9._/-]{1,200}$"
_GOPROXY_MAX_BYTES = 64 * 1024


def _escape_go_module_path(mod: str) -> str:
    return "".join(f"!{ch.lower()}" if ch.isupper() else ch for ch in mod)


def fetch_go_proxy_latest_module(
    module_path: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Go Module Proxy (@latest) version & VCS origin metadata (zero-key, SSRF-locked, 64 KiB)."""
    import json as _json
    import re as _re

    raw_mod = str(module_path or "").strip()
    if not raw_mod or ".." in raw_mod or not _re.match(_GO_MOD_RE, raw_mod.lower()):
        raise ValueError(f"Invalid Go module path: {raw_mod!r}")
    escaped = _escape_go_module_path(raw_mod)
    url = f"https://proxy.golang.org/{escaped}/@latest"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-GoProxyAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _GOPROXY_MAX_BYTES + 1]
        if len(body) > _GOPROXY_MAX_BYTES:
            raise ValueError("Go Module Proxy response exceeded 64 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    origin = data.get("Origin") if isinstance(data.get("Origin"), dict) else {}
    return {
        "source_url": url,
        "module": raw_mod,
        "latest_version": str(data.get("Version") or ""),
        "published_time": str(data.get("Time") or ""),
        "origin_url": str(origin.get("URL") or ""),
    }


def audit_server_go_modules_proxy_drift(
    deps: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit Go server daemon module dependencies against live proxy.golang.org @latest releases."""
    cache: dict[str, dict] = {}
    findings = []

    for row in deps or []:
        host = str(row.get("host") or "")
        mod = str(row.get("module") or "").strip()
        ver = str(row.get("version") or "").strip()
        if not mod:
            continue
        if mod not in cache:
            cache[mod] = fetch_go_proxy_latest_module(mod, http_get=http_get)
        meta = cache[mod]
        latest = meta["latest_version"]
        if not latest:
            continue
        iv = _ver_tuple(ver)
        lv = _ver_tuple(latest)
        if iv[0] < lv[0] or (iv[0] == 0 and lv[0] == 0 and (lv[1] - iv[1]) >= 5):
            findings.append({
                "severity": "critical",
                "type": "severe_go_module_version_drift",
                "host": host,
                "module": mod,
                "installed_version": ver,
                "latest_version": latest,
            })
        elif iv[:2] < lv[:2]:
            findings.append({
                "severity": "high",
                "type": "minor_go_module_version_drift",
                "host": host,
                "module": mod,
                "installed_version": ver,
                "latest_version": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "patch_go_module_version_drift",
                "host": host,
                "module": mod,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.goproxy_module_drift.v1",
        "dependencies_audited": len(deps or []),
        "modules_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_RUBYGEMS_NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
_RUBYGEMS_PRERELEASE_RE = r"(?:^|[.-])(?:alpha|beta|rc|pre|preview|dev)(?:[0-9.-]|$)"
_RUBYGEMS_MAX_BYTES = 512 * 1024  # 512 KiB bounded read


def _parse_rubygem_semver(ver: str) -> tuple[int, int, int]:
    """Parse a RubyGems version string into a comparable (major, minor, patch) tuple."""
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", str(ver or ""))[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_rubygems_gem_metadata(
    gem_name: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official RubyGems v1 gem metadata from rubygems.org (zero-key, SSRF-locked, 512 KiB)."""
    import json as _json
    import re as _re

    name = str(gem_name or "").strip()
    if not name or ".." in name or not _re.match(_RUBYGEMS_NAME_RE, name):
        raise ValueError(f"Invalid RubyGems package name: {gem_name!r}")
    url = f"https://rubygems.org/api/v1/gems/{name}.json"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-RubyGemsAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _RUBYGEMS_MAX_BYTES + 1]
        if len(body) > _RUBYGEMS_MAX_BYTES:
            raise ValueError("RubyGems metadata response exceeded 512 KiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    if not isinstance(payload, dict) or not payload.get("version"):
        raise ValueError(f"Unexpected RubyGems response for {name!r}")
    return {
        "name": str(payload.get("name") or name),
        "latest_version": str(payload.get("version") or ""),
        "version_created_at": str(payload.get("version_created_at") or ""),
        "yanked": bool(payload.get("yanked", False)),
        "licenses": list(payload.get("licenses") or []),
        "downloads": int(payload.get("downloads") or 0),
        "sha": str(payload.get("sha") or ""),
        "source_url": url,
    }


def audit_server_rubygems_dependencies_drift(
    deps: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit Ruby/Rails/Chef/Puppet server gem dependencies for yanked, prerelease, and version drift."""
    import re as _re

    _fetch = fetcher or fetch_rubygems_gem_metadata
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in deps or []:
        host = str(item.get("host") or "unknown-server")
        gem = str(item.get("gem") or item.get("package") or "").strip()
        ver = str(item.get("version") or "").strip()
        if not gem or not ver:
            continue
        if gem not in cache:
            cache[gem] = _fetch(gem)
        meta = cache[gem]
        latest = str(meta.get("latest_version") or "")
        if meta.get("yanked"):
            findings.append({
                "severity": "critical",
                "type": "yanked_rubygem_deployed",
                "host": host,
                "gem": gem,
                "installed_version": ver,
                "latest_version": latest,
            })
            continue
        if "-" in ver or _re.search(_RUBYGEMS_PRERELEASE_RE, ver, _re.IGNORECASE):
            findings.append({
                "severity": "high",
                "type": "prerelease_rubygem_deployed",
                "host": host,
                "gem": gem,
                "installed_version": ver,
                "latest_version": latest,
            })
            continue
        if not latest:
            continue
        iv = _parse_rubygem_semver(ver)
        lv = _parse_rubygem_semver(latest)
        if iv[0] < lv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_rubygem_version_drift",
                "host": host,
                "gem": gem,
                "installed_version": ver,
                "latest_version": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_rubygem_drift",
                "host": host,
                "gem": gem,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.rubygems_drift.v1",
        "dependencies_audited": len(deps or []),
        "gems_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_TF_PROVIDER_RE = r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?/[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$"
_TF_PRERELEASE_RE = r"(?:^|[.-])(?:alpha|beta|rc|pre|dev)(?:[0-9.-]|$)"
_TF_PROVIDER_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB bounded read


def _parse_tf_semver(ver: str) -> tuple[int, int, int]:
    """Parse a Terraform provider version string into a comparable (major, minor, patch) tuple."""
    import re as _re
    cleaned = str(ver or "").strip().lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_terraform_registry_provider(
    provider_id: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Terraform Registry v1 provider metadata (zero-key, SSRF-locked, 2 MiB)."""
    import json as _json
    import re as _re

    pid = str(provider_id or "").strip().lower()
    if not pid or ".." in pid or not _re.match(_TF_PROVIDER_RE, pid):
        raise ValueError(f"Invalid Terraform provider ID: {provider_id!r}")
    url = f"https://registry.terraform.io/v1/providers/{pid}"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-TerraformAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _TF_PROVIDER_MAX_BYTES + 1]
        if len(body) > _TF_PROVIDER_MAX_BYTES:
            raise ValueError("Terraform Registry response exceeded 2 MiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    if not isinstance(payload, dict) or not payload.get("version"):
        raise ValueError(f"Unexpected Terraform Registry response for {pid!r}")
    return {
        "provider": f"{payload.get('namespace') or pid.split('/')[0]}/{payload.get('name') or pid.split('/')[1]}",
        "latest_version": str(payload.get("version") or ""),
        "published_at": str(payload.get("published_at") or ""),
        "tier": str(payload.get("tier") or ""),
        "downloads": int(payload.get("downloads") or 0),
        "warning": str(payload.get("warning") or ""),
        "source_url": url,
    }


def audit_server_terraform_providers_drift(
    providers: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit IaC server provisioning Terraform provider pins for registry warnings, prereleases & drift."""
    import re as _re

    _fetch = fetcher or fetch_terraform_registry_provider
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in providers or []:
        stack = str(item.get("stack") or item.get("host") or "unknown-stack")
        pid = str(item.get("provider") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if not pid or not ver:
            continue
        if pid not in cache:
            cache[pid] = _fetch(pid)
        meta = cache[pid]
        latest = str(meta.get("latest_version") or "")
        if meta.get("warning"):
            findings.append({
                "severity": "high",
                "type": "terraform_provider_registry_warning",
                "stack": stack,
                "provider": pid,
                "installed_version": ver,
                "latest_version": latest,
                "warning": str(meta.get("warning") or ""),
            })
        if "-" in ver or _re.search(_TF_PRERELEASE_RE, ver.lstrip("vV"), _re.IGNORECASE):
            findings.append({
                "severity": "high",
                "type": "prerelease_terraform_provider_pinned",
                "stack": stack,
                "provider": pid,
                "installed_version": ver,
                "latest_version": latest,
            })
            continue
        if not latest:
            continue
        iv = _parse_tf_semver(ver)
        lv = _parse_tf_semver(latest)
        if iv[0] < lv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_terraform_provider_drift",
                "stack": stack,
                "provider": pid,
                "installed_version": ver,
                "latest_version": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_terraform_provider_drift",
                "stack": stack,
                "provider": pid,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.terraform_provider_drift.v1",
        "providers_audited": len(providers or []),
        "providers_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_HOMEBREW_FORMULA_RE = r"^[a-z0-9][a-z0-9@_.-]{0,127}$"
_HOMEBREW_MAX_BYTES = 512 * 1024  # 512 KiB bounded read


def _parse_homebrew_semver(ver: str) -> tuple[int, int, int]:
    """Parse a Homebrew formula version string into a comparable (major, minor, patch) tuple."""
    import re as _re
    cleaned = str(ver or "").strip().split("_")[0].lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_homebrew_formula_metadata(
    formula_name: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Homebrew Formulae API metadata (zero-key, SSRF-locked, 512 KiB)."""
    import json as _json
    import re as _re

    name = str(formula_name or "").strip().lower()
    if not name or ".." in name or not _re.match(_HOMEBREW_FORMULA_RE, name):
        raise ValueError(f"Invalid Homebrew formula name: {formula_name!r}")
    url = f"https://formulae.brew.sh/api/formula/{name}.json"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-HomebrewAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _HOMEBREW_MAX_BYTES + 1]
        if len(body) > _HOMEBREW_MAX_BYTES:
            raise ValueError("Homebrew Formulae response exceeded 512 KiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    versions = payload.get("versions") if isinstance(payload, dict) else None
    stable = str((versions or {}).get("stable") or "") if isinstance(versions, dict) else ""
    if not isinstance(payload, dict) or not stable:
        raise ValueError(f"Unexpected Homebrew Formulae response for {name!r}")
    return {
        "formula": str(payload.get("name") or name),
        "stable_version": stable,
        "license": str(payload.get("license") or ""),
        "deprecated": bool(payload.get("deprecated", False)),
        "deprecation_reason": str(payload.get("deprecation_reason") or ""),
        "disabled": bool(payload.get("disabled", False)),
        "disable_reason": str(payload.get("disable_reason") or ""),
        "source_url": url,
    }


def audit_server_homebrew_formulae_drift(
    packages: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit macOS/Linux Homebrew server & ops workstation formulae for disabled, deprecated & drift states."""
    _fetch = fetcher or fetch_homebrew_formula_metadata
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in packages or []:
        host = str(item.get("host") or "unknown-host")
        formula = str(item.get("formula") or item.get("package") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if not formula or not ver:
            continue
        if formula not in cache:
            cache[formula] = _fetch(formula)
        meta = cache[formula]
        stable = str(meta.get("stable_version") or "")
        if meta.get("disabled"):
            findings.append({
                "severity": "critical",
                "type": "disabled_homebrew_formula_installed",
                "host": host,
                "formula": formula,
                "installed_version": ver,
                "stable_version": stable,
                "reason": str(meta.get("disable_reason") or "disabled"),
            })
            continue
        if meta.get("deprecated"):
            findings.append({
                "severity": "high",
                "type": "deprecated_homebrew_formula_installed",
                "host": host,
                "formula": formula,
                "installed_version": ver,
                "stable_version": stable,
                "reason": str(meta.get("deprecation_reason") or "deprecated"),
            })
        if not stable:
            continue
        iv = _parse_homebrew_semver(ver)
        sv = _parse_homebrew_semver(stable)
        if iv[0] < sv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_homebrew_formula_drift",
                "host": host,
                "formula": formula,
                "installed_version": ver,
                "stable_version": stable,
            })
        elif iv < sv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_homebrew_formula_drift",
                "host": host,
                "formula": formula,
                "installed_version": ver,
                "stable_version": stable,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.homebrew_formula_drift.v1",
        "packages_audited": len(packages or []),
        "formulae_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_WP_VERSION_CHECK_URL = "https://api.wordpress.org/core/version-check/1.7/"
_WP_API_MAX_BYTES = 256 * 1024  # 256 KiB bounded read


def _parse_wp_semver(ver: str) -> tuple[int, int, int]:
    """Parse a WordPress/PHP/MySQL version string into a comparable (major, minor, patch) tuple."""
    import re as _re
    cleaned = str(ver or "").strip().lstrip("vV")
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_wordpress_core_releases(
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official WordPress.org Core version-check v1.7 releases & PHP/MySQL floors (zero-key, SSRF-locked)."""
    import json as _json

    url = _WP_VERSION_CHECK_URL
    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-WordPressAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _WP_API_MAX_BYTES + 1]
        if len(body) > _WP_API_MAX_BYTES:
            raise ValueError("WordPress.org version-check response exceeded 256 KiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    offers = payload.get("offers") if isinstance(payload, dict) else None
    if not isinstance(offers, list) or not offers:
        raise ValueError("Unexpected WordPress.org version-check response")

    branch_latest: dict[str, str] = {}
    latest_version = ""
    min_php = ""
    min_mysql = ""
    for offer in offers:
        if not isinstance(offer, dict):
            continue
        cur = str(offer.get("current") or "").strip()
        if not cur:
            continue
        maj, minor, _ = _parse_wp_semver(cur)
        branch = f"{maj}.{minor}"
        if branch not in branch_latest or _parse_wp_semver(cur) > _parse_wp_semver(branch_latest[branch]):
            branch_latest[branch] = cur
        if not latest_version or _parse_wp_semver(cur) > _parse_wp_semver(latest_version):
            latest_version = cur
            min_php = str(offer.get("php_version") or min_php)
            min_mysql = str(offer.get("mysql_version") or min_mysql)

    return {
        "latest_version": latest_version,
        "min_php_version": min_php,
        "min_mysql_version": min_mysql,
        "supported_branches": sorted(branch_latest.keys(), key=_parse_wp_semver, reverse=True),
        "branch_latest": branch_latest,
        "source_url": url,
    }


def audit_wordpress_server_fleet_currency(
    sites: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit WordPress web-server fleets for unsupported core branches, patch lag & PHP/MySQL floor violations."""
    meta = (fetcher or fetch_wordpress_core_releases)()
    latest = str(meta.get("latest_version") or "")
    min_php = str(meta.get("min_php_version") or "")
    min_mysql = str(meta.get("min_mysql_version") or "")
    branch_latest: dict[str, str] = dict(meta.get("branch_latest") or {})
    findings: list[dict] = []

    for item in sites or []:
        host = str(item.get("host") or item.get("site") or "unknown-wp-server")
        ver = str(item.get("version") or "").strip()
        php_ver = str(item.get("php_version") or "").strip()
        mysql_ver = str(item.get("mysql_version") or "").strip()
        if ver:
            iv = _parse_wp_semver(ver)
            branch = f"{iv[0]}.{iv[1]}"
            if branch_latest and branch not in branch_latest:
                findings.append({
                    "severity": "critical",
                    "type": "unsupported_wordpress_core_branch",
                    "host": host,
                    "installed_version": ver,
                    "latest_version": latest,
                })
            else:
                target = branch_latest.get(branch) or latest
                if target and iv < _parse_wp_semver(target):
                    findings.append({
                        "severity": "high",
                        "type": "outdated_wordpress_core_patch",
                        "host": host,
                        "installed_version": ver,
                        "target_version": target,
                    })
        if php_ver and min_php and _parse_wp_semver(php_ver) < _parse_wp_semver(min_php):
            findings.append({
                "severity": "high",
                "type": "unsupported_php_for_wordpress_core",
                "host": host,
                "php_version": php_ver,
                "min_php_version": min_php,
            })
        if mysql_ver and min_mysql and _parse_wp_semver(mysql_ver) < _parse_wp_semver(min_mysql):
            findings.append({
                "severity": "medium",
                "type": "unsupported_mysql_for_wordpress_core",
                "host": host,
                "mysql_version": mysql_ver,
                "min_mysql_version": min_mysql,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.wordpress_core_currency.v1",
        "sites_audited": len(sites or []),
        "latest_version": latest,
        "supported_branches": list(meta.get("supported_branches") or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_BODHI_CURRENT_RELEASES_URL = "https://bodhi.fedoraproject.org/releases/?state=current"
_BODHI_MAX_BYTES = 512 * 1024  # 512 KiB bounded read


def _parse_bodhi_ver(ver: str) -> tuple[int, int]:
    """Parse a Fedora/EPEL version string (e.g. '45' or '10.3') into (major, minor)."""
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", str(ver or ""))[:2]]
    while len(nums) < 2:
        nums.append(0)
    return (nums[0], nums[1])


def fetch_fedora_bodhi_current_releases(
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Fedora & EPEL current supported releases from Bodhi (zero-key, SSRF-locked, 512 KiB)."""
    import json as _json

    url = _BODHI_CURRENT_RELEASES_URL
    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-BodhiAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _BODHI_MAX_BYTES + 1]
        if len(body) > _BODHI_MAX_BYTES:
            raise ValueError("Fedora Bodhi response exceeded 512 KiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    releases = payload.get("releases") if isinstance(payload, dict) else None
    if not isinstance(releases, list) or not releases:
        raise ValueError("Unexpected Fedora Bodhi releases response")

    fedora_versions: set[str] = set()
    epel_versions: set[str] = set()
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        prefix = str(rel.get("id_prefix") or "").upper()
        name = str(rel.get("name") or "").upper()
        ver = str(rel.get("version") or "").strip()
        if not ver:
            continue
        if "EPEL" in prefix or name.startswith("EPEL"):
            epel_versions.add(ver)
            epel_versions.add(ver.split(".")[0])
        elif prefix == "FEDORA" and (name.startswith("F") and not name.startswith("F") is False):
            # Standard Fedora Linux releases (e.g. F44, F45)
            if name.startswith("F") and name[1:].isdigit():
                fedora_versions.add(ver)

    return {
        "fedora_current_versions": sorted(fedora_versions, key=_parse_bodhi_ver, reverse=True),
        "epel_current_versions": sorted(epel_versions, key=_parse_bodhi_ver, reverse=True),
        "total_current_entries": len(releases),
        "source_url": url,
    }


def audit_fedora_epel_server_fleet_lifecycle(
    servers: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit Fedora & RHEL/Rocky/Alma EPEL server fleets against official Bodhi current-release lifecycle."""
    meta = (fetcher or fetch_fedora_bodhi_current_releases)()
    fed_supported = list(meta.get("fedora_current_versions") or [])
    epel_supported = list(meta.get("epel_current_versions") or [])
    fed_set = set(fed_supported)
    epel_set = set(epel_supported)
    latest_fed = fed_supported[0] if fed_supported else ""
    findings: list[dict] = []

    for item in servers or []:
        host = str(item.get("host") or "unknown-linux-server")
        family = str(item.get("family") or item.get("distro") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if not family or not ver:
            continue
        if "fedora" in family:
            if fed_set and ver not in fed_set:
                findings.append({
                    "severity": "critical",
                    "type": "eol_fedora_release_deployed",
                    "host": host,
                    "installed_version": ver,
                    "supported_versions": fed_supported,
                })
            elif latest_fed and _parse_bodhi_ver(ver) < _parse_bodhi_ver(latest_fed):
                findings.append({
                    "severity": "medium",
                    "type": "non_latest_fedora_release_deployed",
                    "host": host,
                    "installed_version": ver,
                    "latest_version": latest_fed,
                })
        elif any(k in family for k in ("epel", "rhel", "rocky", "alma", "centos")):
            major = ver.split(".")[0]
            if epel_set and ver not in epel_set and major not in epel_set:
                findings.append({
                    "severity": "critical",
                    "type": "eol_epel_release_deployed",
                    "host": host,
                    "family": family,
                    "installed_version": ver,
                    "supported_epel_versions": epel_supported,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.fedora_epel_bodhi_lifecycle.v1",
        "servers_audited": len(servers or []),
        "fedora_current_versions": fed_supported,
        "epel_current_versions": epel_supported,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_ARCH_PKG_RE = r"^[a-z0-9][a-z0-9@._+-]{0,127}$"
_ARCH_API_MAX_BYTES = 512 * 1024  # 512 KiB bounded read


def _parse_arch_ver(ver: str) -> tuple[int, int, int]:
    """Parse an Arch Linux pkgver (e.g. '4.1.1-1' or '1:2.3.4-2') into (major, minor, patch)."""
    import re as _re
    cleaned = str(ver or "").strip()
    if ":" in cleaned:
        cleaned = cleaned.split(":", 1)[1]
    cleaned = cleaned.split("-")[0]
    nums = [int(x) for x in _re.findall(r"\d+", cleaned)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_archlinux_package_metadata(
    package_name: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Arch Linux Package Search v2 metadata (zero-key, SSRF-locked, 512 KiB)."""
    import json as _json
    import re as _re

    pkg = str(package_name or "").strip().lower()
    if not pkg or ".." in pkg or not _re.match(_ARCH_PKG_RE, pkg):
        raise ValueError(f"Invalid Arch Linux package name: {package_name!r}")
    url = f"https://archlinux.org/packages/search/json/?name={pkg}"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-ArchPkgAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _ARCH_API_MAX_BYTES + 1]
        if len(body) > _ARCH_API_MAX_BYTES:
            raise ValueError("Arch Linux package API response exceeded 512 KiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or not results:
        raise ValueError(f"No Arch Linux package found for {pkg!r}")
    entry = next((e for e in results if isinstance(e, dict) and e.get("repo") in ("core", "extra")), results[0])
    pkgver = str(entry.get("pkgver") or "")
    pkgrel = str(entry.get("pkgrel") or "")
    latest_full = f"{pkgver}-{pkgrel}" if pkgrel else pkgver
    return {
        "package": str(entry.get("pkgname") or pkg),
        "repo": str(entry.get("repo") or ""),
        "arch": str(entry.get("arch") or ""),
        "pkgver": pkgver,
        "latest_version": latest_full,
        "flag_date": str(entry.get("flag_date") or ""),
        "last_update": str(entry.get("last_update") or ""),
        "source_url": url,
    }


def audit_archlinux_server_packages_drift(
    packages: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit Arch Linux servers & containers for upstream out-of-date flags and package version drift."""
    _fetch = fetcher or fetch_archlinux_package_metadata
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in packages or []:
        host = str(item.get("host") or "unknown-arch-host")
        pkg = str(item.get("package") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if not pkg or not ver:
            continue
        if pkg not in cache:
            cache[pkg] = _fetch(pkg)
        meta = cache[pkg]
        latest = str(meta.get("pkgver") or meta.get("latest_version") or "")
        if meta.get("flag_date"):
            findings.append({
                "severity": "high",
                "type": "archlinux_package_flagged_out_of_date",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_version": latest,
                "flag_date": str(meta.get("flag_date") or ""),
            })
        if not latest:
            continue
        iv = _parse_arch_ver(ver)
        lv = _parse_arch_ver(latest)
        if iv[0] < lv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_archlinux_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_version": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_archlinux_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.archlinux_pkg_drift.v1",
        "packages_audited": len(packages or []),
        "packages_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_HOMEBREW_CASK_RE = r"^[a-z0-9][a-z0-9@._-]{0,127}$"
_HOMEBREW_CASK_MAX_BYTES = 512 * 1024  # 512 KiB bounded read


def fetch_homebrew_cask_metadata(
    cask_token: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Homebrew Cask API metadata for macOS endpoint apps (zero-key, SSRF-locked, 512 KiB)."""
    import json as _json
    import re as _re

    token = str(cask_token or "").strip().lower()
    if not token or ".." in token or not _re.match(_HOMEBREW_CASK_RE, token):
        raise ValueError(f"Invalid Homebrew cask token: {cask_token!r}")
    url = f"https://formulae.brew.sh/api/cask/{token}.json"

    if http_get is not None:
        raw = http_get(url)
        payload = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-HomebrewCaskAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _HOMEBREW_CASK_MAX_BYTES + 1]
        if len(body) > _HOMEBREW_CASK_MAX_BYTES:
            raise ValueError("Homebrew Cask API response exceeded 512 KiB safety cap")
        payload = _json.loads(body.decode("utf-8"))

    ver = str(payload.get("version") or "").strip() if isinstance(payload, dict) else ""
    if not isinstance(payload, dict) or not ver:
        raise ValueError(f"Unexpected Homebrew Cask response for {token!r}")
    return {
        "token": str(payload.get("token") or token),
        "latest_version": ver.split(",")[0].strip(),
        "auto_updates": bool(payload.get("auto_updates", False)),
        "deprecated": bool(payload.get("deprecated", False)),
        "deprecation_reason": str(payload.get("deprecation_reason") or ""),
        "disabled": bool(payload.get("disabled", False)),
        "disable_reason": str(payload.get("disable_reason") or ""),
        "source_url": url,
    }


def audit_endpoint_homebrew_casks_drift(
    apps: list[dict],
    *,
    fetcher=None,
) -> dict:
    """Audit macOS enterprise endpoint Homebrew Casks for disabled, deprecated & version drift states."""
    _fetch = fetcher or fetch_homebrew_cask_metadata
    cache: dict[str, dict] = {}
    findings: list[dict] = []

    for item in apps or []:
        host = str(item.get("host") or "unknown-mac-endpoint")
        token = str(item.get("cask") or item.get("token") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if not token or not ver:
            continue
        if token not in cache:
            cache[token] = _fetch(token)
        meta = cache[token]
        latest = str(meta.get("latest_version") or "")
        if meta.get("disabled"):
            findings.append({
                "severity": "critical",
                "type": "disabled_homebrew_cask_installed",
                "host": host,
                "cask": token,
                "installed_version": ver,
                "latest_version": latest,
                "reason": str(meta.get("disable_reason") or "disabled"),
            })
            continue
        if meta.get("deprecated"):
            findings.append({
                "severity": "high",
                "type": "deprecated_homebrew_cask_installed",
                "host": host,
                "cask": token,
                "installed_version": ver,
                "latest_version": latest,
                "reason": str(meta.get("deprecation_reason") or "deprecated"),
            })
        if not latest or latest.lower() == "latest":
            continue
        iv = _parse_homebrew_semver(ver)
        lv = _parse_homebrew_semver(latest)
        if iv[0] < lv[0]:
            findings.append({
                "severity": "critical",
                "type": "major_homebrew_cask_drift",
                "host": host,
                "cask": token,
                "installed_version": ver,
                "latest_version": latest,
            })
        elif iv < lv:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_homebrew_cask_drift",
                "host": host,
                "cask": token,
                "installed_version": ver,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.homebrew_cask_drift.v1",
        "apps_audited": len(apps or []),
        "casks_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3260: Live Zero-Key Official Grafana Plugins Registry Observability Auditor
# ---------------------------------------------------------------------------

GRAFANA_PLUGIN_URL_TEMPLATE = "https://grafana.com/api/plugins/{slug}"
_GRAFANA_SLUG_PATTERN = r"^[a-z0-9][a-z0-9-]{1,63}$"


def _parse_grafana_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_grafana_plugin_metadata(
    slug: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official Grafana Plugins Registry metadata for an observability plugin."""
    import json
    import re
    import httpx

    clean_slug = str(slug or "").strip().lower()
    if not re.match(_GRAFANA_SLUG_PATTERN, clean_slug):
        raise ValueError(f"Invalid Grafana plugin slug: {slug!r}")
    url = GRAFANA_PLUGIN_URL_TEMPLATE.format(slug=clean_slug)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not data.get("slug"):
        raise ValueError(f"Unexpected Grafana plugin payload for {clean_slug!r}")
    return {
        "schema": "mmit.server.grafana_plugin.v1",
        "source": url,
        "slug": str(data.get("slug") or clean_slug),
        "name": str(data.get("name") or ""),
        "type_code": str(data.get("typeCode") or ""),
        "status": str(data.get("status") or ""),
        "latest_version": str(data.get("version") or ""),
        "version_status": str(data.get("versionStatus") or ""),
        "signature_type": str(data.get("versionSignatureType") or ""),
        "signed_by_org": str(data.get("versionSignedByOrgName") or ""),
    }


def audit_server_grafana_plugins_drift(
    installed_plugins: list[dict],
    registry_snapshots: dict,
) -> dict:
    """Audit observability-server Grafana plugins for deprecation, unsigned status, and version drift."""
    findings: list[dict] = []
    snaps = registry_snapshots or {}
    for item in installed_plugins or []:
        slug = str(item.get("slug") or "").strip().lower()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "grafana-01")
        snap = snaps.get(slug) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "grafana_plugin_metadata_missing",
                "host": host,
                "slug": slug,
                "installed_version": installed,
            })
            continue
        status = str(snap.get("status") or "").strip().lower()
        if status and status != "active":
            findings.append({
                "severity": "critical",
                "type": "inactive_or_deprecated_grafana_plugin",
                "host": host,
                "slug": slug,
                "status": status,
                "installed_version": installed,
            })
        sig_type = str(snap.get("signature_type") or "").strip().lower()
        if sig_type not in ("grafana", "commercial", "community"):
            findings.append({
                "severity": "high",
                "type": "unsigned_or_unverified_grafana_plugin",
                "host": host,
                "slug": slug,
                "signature_type": sig_type or "unsigned",
            })
        inst_t = _parse_grafana_ver_tuple(installed)
        lat_t = _parse_grafana_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_grafana_plugin_drift",
                "host": host,
                "slug": slug,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_grafana_plugin_drift",
                "host": host,
                "slug": slug,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.grafana_plugins_drift.v1",
        "plugins_audited": len(installed_plugins or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3280: Live Zero-Key Official Debian Sources Suite-Currency Server Auditor
# ---------------------------------------------------------------------------

DEBIAN_SOURCES_URL_TEMPLATE = "https://sources.debian.org/api/src/{package}/"
_DEBIAN_SRC_PKG_PATTERN = r"^[a-z0-9][a-z0-9+.-]{1,127}$"


def _parse_deb_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    clean = str(ver or "").split(":", 1)[-1].split("~", 1)[0]
    nums = [int(x) for x in re.findall(r"\d+", clean)]
    return tuple(nums[:5]) if nums else (0,)


def fetch_debian_sources_package_suites(
    package: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official Debian Sources API suite versions for a server source package."""
    import json
    import re
    import httpx

    pkg = str(package or "").strip().lower()
    if not re.match(_DEBIAN_SRC_PKG_PATTERN, pkg) or ".." in pkg:
        raise ValueError(f"Invalid Debian source package name: {package!r}")
    url = DEBIAN_SOURCES_URL_TEMPLATE.format(package=pkg)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("error"):
        raise ValueError(f"Unexpected Debian Sources payload for {pkg!r}")
    suite_latest: dict = {}
    versions = data.get("versions") or []
    for entry in versions:
        if not isinstance(entry, dict):
            continue
        ver = str(entry.get("version") or "").strip()
        if not ver:
            continue
        for suite in entry.get("suites") or []:
            s = str(suite or "").strip().lower()
            if s and s not in suite_latest:
                suite_latest[s] = ver
    return {
        "schema": "mmit.server.debian_sources_package.v1",
        "source": url,
        "package": str(data.get("package") or pkg),
        "versions_count": len(versions),
        "suite_latest": suite_latest,
    }


def audit_debian_server_packages_suite_currency(
    installed_packages: list[dict],
    debian_snapshots: dict,
) -> dict:
    """Audit Debian server packages against official Debian Sources per-suite latest versions."""
    findings: list[dict] = []
    snaps = debian_snapshots or {}
    for item in installed_packages or []:
        pkg = str(item.get("package") or "").strip().lower()
        suite = str(item.get("suite") or "bookworm").strip().lower()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "debian-01")
        snap = snaps.get(pkg) or {}
        suite_map = snap.get("suite_latest") or {}
        latest = str(suite_map.get(suite) or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "debian_suite_package_missing_or_eol",
                "host": host,
                "package": pkg,
                "suite": suite,
                "installed_version": installed,
            })
            continue
        if installed == latest:
            continue
        inst_t = _parse_deb_ver_tuple(installed)
        lat_t = _parse_deb_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_debian_suite_package_drift",
                "host": host,
                "package": pkg,
                "suite": suite,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t or installed != latest:
            findings.append({
                "severity": "medium",
                "type": "debian_suite_security_or_point_lag",
                "host": host,
                "package": pkg,
                "suite": suite,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.debian_sources_currency.v1",
        "packages_audited": len(installed_packages or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3300: Live Zero-Key Official Conda-Forge (AI/ML) Server Package Auditor
# ---------------------------------------------------------------------------

CONDA_FORGE_PACKAGE_URL_TEMPLATE = "https://api.anaconda.org/package/conda-forge/{package}"
_CONDA_PKG_PATTERN = r"^[a-z0-9][a-z0-9._-]{0,63}$"


def _parse_conda_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_conda_forge_package_metadata(
    package: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official Conda-Forge metadata for an AI/ML server package."""
    import json
    import re
    import httpx

    pkg = str(package or "").strip().lower()
    if not re.match(_CONDA_PKG_PATTERN, pkg) or ".." in pkg:
        raise ValueError(f"Invalid Conda-Forge package name: {package!r}")
    url = CONDA_FORGE_PACKAGE_URL_TEMPLATE.format(package=pkg)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 10 * 1024 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not data.get("name"):
        raise ValueError(f"Unexpected Conda-Forge payload for {pkg!r}")
    versions = data.get("versions") or []
    return {
        "schema": "mmit.server.conda_forge_package.v1",
        "source": url,
        "package": str(data.get("name") or pkg),
        "latest_version": str(data.get("latest_version") or ""),
        "license": str(data.get("license") or ""),
        "public": bool(data.get("public", True)),
        "versions_count": len(versions) if isinstance(versions, list) else 0,
    }


def audit_server_conda_forge_packages_drift(
    installed_packages: list[dict],
    conda_snapshots: dict,
) -> dict:
    """Audit AI/ML server Conda-Forge packages for version drift, missing metadata, and license gaps."""
    findings: list[dict] = []
    snaps = conda_snapshots or {}
    for item in installed_packages or []:
        pkg = str(item.get("package") or "").strip().lower()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "ml-server-01")
        snap = snaps.get(pkg) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "conda_forge_package_metadata_missing",
                "host": host,
                "package": pkg,
                "installed_version": installed,
            })
            continue
        inst_t = _parse_conda_ver_tuple(installed)
        lat_t = _parse_conda_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_conda_forge_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_conda_forge_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": installed,
                "latest_version": latest,
            })
        if not str(snap.get("license") or "").strip():
            findings.append({
                "severity": "low",
                "type": "conda_forge_package_license_missing",
                "host": host,
                "package": pkg,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.conda_forge_drift.v1",
        "packages_audited": len(installed_packages or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3320: Live Zero-Key Official JSR (Deno / TypeScript) Server Package Auditor
# ---------------------------------------------------------------------------

JSR_META_URL_TEMPLATE = "https://jsr.io/@{scope}/{name}/meta.json"
_JSR_IDENT_PATTERN = r"^[a-z0-9][a-z0-9-]{0,63}$"


def _parse_jsr_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_jsr_package_metadata(
    scope: str,
    name: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official JSR Registry meta.json for a Deno/TypeScript server package."""
    import json
    import re
    import httpx

    sc = str(scope or "").strip().lstrip("@").lower()
    pkg = str(name or "").strip().lower()
    if not re.match(_JSR_IDENT_PATTERN, sc) or not re.match(_JSR_IDENT_PATTERN, pkg):
        raise ValueError(f"Invalid JSR package identifier: @{scope}/{name}")
    url = JSR_META_URL_TEMPLATE.format(scope=sc, name=pkg)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not data.get("latest"):
        raise ValueError(f"Unexpected JSR payload for @{sc}/{pkg}")
    versions = data.get("versions") or {}
    yanked = sorted(
        k for k, v in versions.items()
        if isinstance(v, dict) and bool(v.get("yanked"))
    )
    return {
        "schema": "mmit.server.jsr_package.v1",
        "source": url,
        "package": f"@{data.get('scope') or sc}/{data.get('name') or pkg}",
        "scope": str(data.get("scope") or sc),
        "name": str(data.get("name") or pkg),
        "latest_version": str(data.get("latest") or ""),
        "versions_count": len(versions) if isinstance(versions, dict) else 0,
        "yanked_versions": yanked,
    }


def audit_server_jsr_packages_drift(
    installed_packages: list[dict],
    jsr_snapshots: dict,
) -> dict:
    """Audit Deno/TypeScript server JSR packages for yanked releases, missing metadata, and drift."""
    findings: list[dict] = []
    snaps = jsr_snapshots or {}
    for item in installed_packages or []:
        sc = str(item.get("scope") or "").strip().lstrip("@").lower()
        name = str(item.get("name") or "").strip().lower()
        pkg_id = f"@{sc}/{name}" if sc and name else str(item.get("package") or "").strip().lower()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "deno-server-01")
        snap = snaps.get(pkg_id) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "jsr_package_metadata_missing",
                "host": host,
                "package": pkg_id,
                "installed_version": installed,
            })
            continue
        yanked = set(snap.get("yanked_versions") or [])
        if installed in yanked:
            findings.append({
                "severity": "critical",
                "type": "yanked_jsr_package_version_installed",
                "host": host,
                "package": pkg_id,
                "installed_version": installed,
                "latest_version": latest,
            })
        inst_t = _parse_jsr_ver_tuple(installed)
        lat_t = _parse_jsr_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_jsr_package_drift",
                "host": host,
                "package": pkg_id,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_jsr_package_drift",
                "host": host,
                "package": pkg_id,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.jsr_packages_drift.v1",
        "packages_audited": len(installed_packages or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3340: Live Zero-Key Official Puppet Forge v3 Server Config-Mgmt Auditor
# ---------------------------------------------------------------------------

PUPPET_FORGE_MODULE_URL_TEMPLATE = "https://forgeapi.puppet.com/v3/modules/{slug}"
_PUPPET_SLUG_PATTERN = r"^[a-z0-9]+-[a-z0-9_]+$"


def _parse_puppet_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_puppet_forge_module_metadata(
    slug: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official Puppet Forge v3 metadata for an enterprise config-mgmt module."""
    import json
    import re
    import httpx

    clean_slug = str(slug or "").strip().lower().replace("/", "-")
    if not re.match(_PUPPET_SLUG_PATTERN, clean_slug) or len(clean_slug) > 128:
        raise ValueError(f"Invalid Puppet Forge module slug: {slug!r}")
    url = PUPPET_FORGE_MODULE_URL_TEMPLATE.format(slug=clean_slug)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 1024 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not data.get("slug"):
        raise ValueError(f"Unexpected Puppet Forge payload for {clean_slug!r}")
    cr = data.get("current_release") or {}
    superseded = data.get("superseded_by") or {}
    return {
        "schema": "mmit.server.puppet_forge_module.v1",
        "source": url,
        "slug": str(data.get("slug") or clean_slug),
        "latest_version": str(cr.get("version") or ""),
        "supported": bool(data.get("supported", False)),
        "deprecated": bool(data.get("deprecated_at")),
        "deprecated_for": str(data.get("deprecated_for") or ""),
        "superseded_by": str(superseded.get("slug") or "") if isinstance(superseded, dict) else "",
        "downloads": int(data.get("downloads") or 0),
    }


def audit_server_puppet_forge_modules_drift(
    installed_modules: list[dict],
    forge_snapshots: dict,
) -> dict:
    """Audit enterprise Puppet server modules for deprecation, supersession, missing metadata, and drift."""
    findings: list[dict] = []
    snaps = forge_snapshots or {}
    for item in installed_modules or []:
        slug = str(item.get("slug") or "").strip().lower().replace("/", "-")
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "puppet-primary-01")
        snap = snaps.get(slug) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "puppet_forge_module_metadata_missing",
                "host": host,
                "slug": slug,
                "installed_version": installed,
            })
            continue
        if snap.get("deprecated") or snap.get("superseded_by"):
            findings.append({
                "severity": "critical",
                "type": "deprecated_or_superseded_puppet_module",
                "host": host,
                "slug": slug,
                "installed_version": installed,
                "superseded_by": str(snap.get("superseded_by") or ""),
            })
        inst_t = _parse_puppet_ver_tuple(installed)
        lat_t = _parse_puppet_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_puppet_forge_module_drift",
                "host": host,
                "slug": slug,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_puppet_forge_module_drift",
                "host": host,
                "slug": slug,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.puppet_forge_drift.v1",
        "modules_audited": len(installed_modules or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3360: Live Zero-Key Official Chef Supermarket v1 Server Cookbook Auditor
# ---------------------------------------------------------------------------

CHEF_SUPERMARKET_COOKBOOK_URL_TEMPLATE = "https://supermarket.chef.io/api/v1/cookbooks/{name}"
_CHEF_COOKBOOK_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,63}$"


def _parse_chef_ver_tuple(ver: str) -> tuple[int, ...]:
    import re
    nums = [int(x) for x in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums[:4]) if nums else (0,)


def fetch_chef_supermarket_cookbook_metadata(
    cookbook: str,
    *,
    timeout: float = 15.0,
) -> dict:
    """Fetch live zero-key official Chef Supermarket v1 metadata for a server cookbook."""
    import json
    import re
    import httpx

    cb = str(cookbook or "").strip().lower()
    if not re.match(_CHEF_COOKBOOK_PATTERN, cb):
        raise ValueError(f"Invalid Chef Supermarket cookbook name: {cookbook!r}")
    url = CHEF_SUPERMARKET_COOKBOOK_URL_TEMPLATE.format(name=cb)
    resp = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Auditor/1.0"},
    )
    resp.raise_for_status()
    raw = resp.content[: 512 * 1024]
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not data.get("name"):
        raise ValueError(f"Unexpected Chef Supermarket payload for {cb!r}")
    latest_raw = str(data.get("latest_version") or "").strip()
    latest_ver = latest_raw.rsplit("/versions/", 1)[-1] if "/versions/" in latest_raw else latest_raw
    versions = data.get("versions") or []
    return {
        "schema": "mmit.server.chef_supermarket_cookbook.v1",
        "source": url,
        "cookbook": str(data.get("name") or cb),
        "maintainer": str(data.get("maintainer") or ""),
        "latest_version": latest_ver,
        "deprecated": bool(data.get("deprecated", False)),
        "replacement": str(data.get("replacement") or ""),
        "versions_count": len(versions) if isinstance(versions, list) else 0,
    }


def audit_server_chef_cookbooks_drift(
    installed_cookbooks: list[dict],
    chef_snapshots: dict,
) -> dict:
    """Audit enterprise Chef server cookbooks for deprecation, missing metadata, and version drift."""
    findings: list[dict] = []
    snaps = chef_snapshots or {}
    for item in installed_cookbooks or []:
        cb = str(item.get("cookbook") or "").strip().lower()
        installed = str(item.get("installed_version") or "").strip()
        host = str(item.get("host") or "chef-server-01")
        snap = snaps.get(cb) or {}
        latest = str(snap.get("latest_version") or "").strip()
        if not latest:
            findings.append({
                "severity": "high",
                "type": "chef_cookbook_metadata_missing",
                "host": host,
                "cookbook": cb,
                "installed_version": installed,
            })
            continue
        if snap.get("deprecated"):
            findings.append({
                "severity": "critical",
                "type": "deprecated_chef_cookbook_installed",
                "host": host,
                "cookbook": cb,
                "installed_version": installed,
                "replacement": str(snap.get("replacement") or ""),
            })
        inst_t = _parse_chef_ver_tuple(installed)
        lat_t = _parse_chef_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_chef_cookbook_drift",
                "host": host,
                "cookbook": cb,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_chef_cookbook_drift",
                "host": host,
                "cookbook": cb,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.chef_supermarket_drift.v1",
        "cookbooks_audited": len(installed_cookbooks or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3380: Live zero-key Clojars JVM/Clojure server library auditor
#          + AWS Secrets Manager / SSM / DynamoDB server app-tier posture (Moto-verified) ─
_CLOJARS_COORD_PAT = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
_SENSITIVE_SSM_TOKENS = ("password", "secret", "token", "api_key", "apikey", "private_key", "credential")


def fetch_clojars_artifact_metadata(
    group_name: str,
    artifact_name: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official Clojars metadata for a JVM/Clojure server artifact.

    Zero-key public endpoint: https://clojars.org/api/artifacts/{group}/{artifact}
    SSRF-locked, follow_redirects=False, 512 KiB bounded.
    """
    import re as _re
    import httpx

    grp = (group_name or "").strip()
    art = (artifact_name or "").strip()
    if not _re.match(_CLOJARS_COORD_PAT, grp) or ".." in grp:
        raise ValueError(f"Invalid Clojars group_name: {group_name!r}")
    if not _re.match(_CLOJARS_COORD_PAT, art) or ".." in art:
        raise ValueError(f"Invalid Clojars artifact_name: {artifact_name!r}")

    url = f"https://clojars.org/api/artifacts/{grp}/{art}"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Clojars-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Clojars API returned HTTP {resp.status_code} for {grp}/{art}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("Clojars response exceeded 512 KiB cap")

    payload = resp.json()
    return {
        "schema": "mmit.server.clojars_metadata.v1",
        "source": url,
        "group_name": str(payload.get("group_name") or grp),
        "artifact_name": str(payload.get("jar_name") or art),
        "latest_release": str(payload.get("latest_release") or ""),
        "latest_version": str(payload.get("latest_version") or ""),
        "downloads": int(payload.get("downloads") or 0),
        "homepage": str(payload.get("homepage") or ""),
    }


def _clojars_semver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_clojars_artifacts_drift(
    installed_artifacts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit JVM/Clojure server dependencies against Clojars upstream release metadata."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_artifacts or []:
        host = str(item.get("host") or "unknown-server")
        coord = str(item.get("artifact") or "").strip().lower()
        installed = str(item.get("version") or "").strip()

        if "snapshot" in installed.lower() or "-alpha" in installed.lower():
            findings.append({
                "severity": "high",
                "type": "clojars_snapshot_or_prerelease_deployed",
                "host": host,
                "artifact": coord,
                "installed_version": installed,
            })

        snap = norm_up.get(coord)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "clojars_metadata_missing",
                "host": host,
                "artifact": coord,
            })
            continue

        latest = str(snap.get("latest_release") or snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _clojars_semver_tuple(installed)
        lat_t = _clojars_semver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_clojars_artifact_drift",
                "host": host,
                "artifact": coord,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_clojars_artifact_drift",
                "host": host,
                "artifact": coord,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.clojars_drift.v1",
        "artifacts_audited": len(installed_artifacts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_secrets_ssm_dynamodb_server_posture(
    *,
    secrets_client: object,
    ssm_client: object,
    dynamodb_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS Secrets Manager rotation, SSM Parameter Store SecureString hygiene, and DynamoDB SSE/PITR.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    secrets_checked = 0
    params_checked = 0
    tables_checked = 0

    for sec in (secrets_client.list_secrets() or {}).get("SecretList") or []:
        secrets_checked += 1
        name = str(sec.get("Name") or "")
        if not bool(sec.get("RotationEnabled", False)):
            findings.append({
                "severity": "medium",
                "type": "aws_secretsmanager_rotation_disabled",
                "region": region,
                "resource_id": name,
            })

    for param in (ssm_client.describe_parameters() or {}).get("Parameters") or []:
        params_checked += 1
        pname = str(param.get("Name") or "")
        ptype = str(param.get("Type") or "")
        lower_name = pname.lower()
        if ptype != "SecureString" and any(tok in lower_name for tok in _SENSITIVE_SSM_TOKENS):
            findings.append({
                "severity": "critical",
                "type": "aws_ssm_sensitive_param_plaintext",
                "region": region,
                "resource_id": pname,
                "param_type": ptype,
            })

    for tname in (dynamodb_client.list_tables() or {}).get("TableNames") or []:
        tables_checked += 1
        tdesc = (dynamodb_client.describe_table(TableName=tname) or {}).get("Table") or {}
        sse = tdesc.get("SSEDescription") or {}
        if str(sse.get("Status") or "").upper() != "ENABLED":
            findings.append({
                "severity": "high",
                "type": "aws_dynamodb_sse_disabled",
                "region": region,
                "resource_id": tname,
            })
        cb = (dynamodb_client.describe_continuous_backups(TableName=tname) or {}).get("ContinuousBackupsDescription") or {}
        pitr = cb.get("PointInTimeRecoveryDescription") or {}
        if str(pitr.get("PointInTimeRecoveryStatus") or "").upper() != "ENABLED":
            findings.append({
                "severity": "medium",
                "type": "aws_dynamodb_pitr_disabled",
                "region": region,
                "resource_id": tname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_secrets_ssm_dynamodb_posture.v1",
        "region": region,
        "secrets_checked": secrets_checked,
        "params_checked": params_checked,
        "tables_checked": tables_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3400: Live zero-key endoflife.date v1 universal server OS & runtime lifecycle auditor
#          + AWS CloudWatch Logs / SNS / EFS server telemetry/messaging/storage posture (Moto-verified) ─
_EOL_PRODUCT_PAT = r"^[a-z0-9][a-z0-9._-]{0,47}$"


def fetch_endoflife_product_cycles(
    product: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official endoflife.date v1 release lifecycle cycles for any server OS or middleware.

    Zero-key public endpoint: https://endoflife.date/api/{product}.json
    SSRF-locked, follow_redirects=False, 512 KiB bounded.
    """
    import re as _re
    import httpx

    clean = (product or "").strip().lower()
    if not _re.match(_EOL_PRODUCT_PAT, clean) or ".." in clean:
        raise ValueError(f"Invalid endoflife.date product slug: {product!r}")

    url = f"https://endoflife.date/api/{clean}.json"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-EOL-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"endoflife.date API returned HTTP {resp.status_code} for {clean}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("endoflife.date response exceeded 512 KiB cap")

    raw_cycles = resp.json()
    if not isinstance(raw_cycles, list):
        raise ValueError("Unexpected endoflife.date payload shape")

    cycles: dict[str, dict] = {}
    for entry in raw_cycles:
        cyc = str(entry.get("cycle") or "").strip()
        if not cyc:
            continue
        cycles[cyc] = {
            "cycle": cyc,
            "lts": bool(entry.get("lts", False)),
            "eol": entry.get("eol"),
            "latest": str(entry.get("latest") or ""),
            "release_date": str(entry.get("releaseDate") or ""),
            "extended_support": entry.get("extendedSupport"),
        }

    return {
        "schema": "mmit.server.endoflife_cycles.v1",
        "source": url,
        "product": clean,
        "cycle_count": len(cycles),
        "cycles": cycles,
    }


def audit_server_os_runtime_eol_posture(
    deployed_assets: list[dict],
    upstream_products: dict[str, dict],
    *,
    as_of_date: str = "2026-12-28",
    warn_within_days: int = 180,
) -> dict:
    """Audit enterprise server OS & middleware cycles against endoflife.date EOL windows."""
    from datetime import date as _date

    ref_date = _date.fromisoformat(as_of_date)
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_products or {}).items()}

    for item in deployed_assets or []:
        host = str(item.get("host") or "unknown-server")
        prod = str(item.get("product") or "").strip().lower()
        cyc = str(item.get("cycle") or "").strip()

        snap = norm_up.get(prod)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "eol_product_metadata_missing",
                "host": host,
                "product": prod,
                "cycle": cyc,
            })
            continue

        info = (snap.get("cycles") or {}).get(cyc)
        if not info:
            findings.append({
                "severity": "high",
                "type": "eol_cycle_unknown",
                "host": host,
                "product": prod,
                "cycle": cyc,
            })
            continue

        eol_val = info.get("eol")
        if eol_val is True:
            findings.append({
                "severity": "critical",
                "type": "server_os_or_runtime_eol_reached",
                "host": host,
                "product": prod,
                "cycle": cyc,
            })
        elif isinstance(eol_val, str) and len(eol_val) >= 10:
            try:
                eol_d = _date.fromisoformat(eol_val[:10])
                days_left = (eol_d - ref_date).days
                if days_left < 0:
                    findings.append({
                        "severity": "critical",
                        "type": "server_os_or_runtime_eol_reached",
                        "host": host,
                        "product": prod,
                        "cycle": cyc,
                        "eol_date": eol_val[:10],
                        "days_overdue": -days_left,
                    })
                elif days_left <= int(warn_within_days):
                    findings.append({
                        "severity": "medium",
                        "type": "server_os_or_runtime_eol_approaching",
                        "host": host,
                        "product": prod,
                        "cycle": cyc,
                        "eol_date": eol_val[:10],
                        "days_remaining": days_left,
                    })
            except ValueError:
                pass

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.endoflife_posture.v1",
        "as_of_date": as_of_date,
        "assets_audited": len(deployed_assets or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_logs_sns_efs_server_posture(
    *,
    logs_client: object,
    sns_client: object,
    efs_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS CloudWatch Logs retention/KMS, SNS topic KMS encryption, and EFS encryption-at-rest.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    log_groups_checked = 0
    topics_checked = 0
    efs_checked = 0

    for lg in (logs_client.describe_log_groups() or {}).get("logGroups") or []:
        log_groups_checked += 1
        lg_name = str(lg.get("logGroupName") or "")
        if not lg.get("retentionInDays"):
            findings.append({
                "severity": "medium",
                "type": "aws_cwlogs_retention_unset",
                "region": region,
                "resource_id": lg_name,
            })
        if not lg.get("kmsKeyId"):
            findings.append({
                "severity": "high",
                "type": "aws_cwlogs_kms_unencrypted",
                "region": region,
                "resource_id": lg_name,
            })

    for t in (sns_client.list_topics() or {}).get("Topics") or []:
        topics_checked += 1
        arn = str(t.get("TopicArn") or "")
        attrs = (sns_client.get_topic_attributes(TopicArn=arn) or {}).get("Attributes") or {}
        if not attrs.get("KmsMasterKeyId"):
            findings.append({
                "severity": "high",
                "type": "aws_sns_topic_unencrypted",
                "region": region,
                "resource_id": arn.rsplit(":", 1)[-1],
            })

    for fs in (efs_client.describe_file_systems() or {}).get("FileSystems") or []:
        efs_checked += 1
        fs_id = str(fs.get("FileSystemId") or "")
        if not bool(fs.get("Encrypted", False)):
            findings.append({
                "severity": "high",
                "type": "aws_efs_filesystem_unencrypted",
                "region": region,
                "resource_id": fs_id,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_logs_sns_efs_posture.v1",
        "region": region,
        "log_groups_checked": log_groups_checked,
        "topics_checked": topics_checked,
        "efs_checked": efs_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3420: Live zero-key Official Hackage Haskell server package auditor
#          + AWS Step Functions / CodeBuild server CI/CD & workflow posture (Moto-verified) ─
_HACKAGE_PKG_PAT = r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$"


def fetch_hackage_package_versions(
    package_name: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official Hackage preferred/deprecated version metadata for a Haskell server package.

    Zero-key public endpoint: https://hackage.haskell.org/package/{package_name}/preferred.json
    SSRF-locked, follow_redirects=False, 512 KiB bounded.
    """
    import re as _re
    import httpx

    clean = (package_name or "").strip()
    if not _re.match(_HACKAGE_PKG_PAT, clean) or ".." in clean:
        raise ValueError(f"Invalid Hackage package name: {package_name!r}")

    url = f"https://hackage.haskell.org/package/{clean}/preferred.json"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-Hackage-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Hackage API returned HTTP {resp.status_code} for {clean}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("Hackage response exceeded 512 KiB cap")

    payload = resp.json()
    normal = [str(v) for v in (payload.get("normal-version") or []) if v]
    deprecated = [str(v) for v in (payload.get("deprecated-version") or []) if v]
    return {
        "schema": "mmit.server.hackage_metadata.v1",
        "source": url,
        "package": clean,
        "latest_version": normal[0] if normal else "",
        "normal_count": len(normal),
        "deprecated_versions": deprecated,
    }


def _hackage_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_hackage_packages_drift(
    installed_packages: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit Haskell server dependencies against Hackage deprecated and normal release lists."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_packages or []:
        host = str(item.get("host") or "unknown-server")
        pkg = str(item.get("package") or "").strip()
        installed = str(item.get("version") or "").strip()

        snap = norm_up.get(pkg.lower())
        if not snap:
            findings.append({
                "severity": "high",
                "type": "hackage_metadata_missing",
                "host": host,
                "package": pkg,
            })
            continue

        if installed and installed in set(snap.get("deprecated_versions") or []):
            findings.append({
                "severity": "critical",
                "type": "hackage_deprecated_version_installed",
                "host": host,
                "package": pkg,
                "installed_version": installed,
            })

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _hackage_ver_tuple(installed)
        lat_t = _hackage_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_hackage_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_hackage_package_drift",
                "host": host,
                "package": pkg,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.hackage_drift.v1",
        "packages_audited": len(installed_packages or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_sfn_and_codebuild_server_posture(
    *,
    sfn_client: object,
    codebuild_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS Step Functions logging/tracing and CodeBuild privilegedMode/KMS CI/CD posture.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    machines_checked = 0
    projects_checked = 0

    for sm in (sfn_client.list_state_machines() or {}).get("stateMachines") or []:
        machines_checked += 1
        arn = str(sm.get("stateMachineArn") or "")
        name = str(sm.get("name") or arn)
        desc = sfn_client.describe_state_machine(stateMachineArn=arn) or {}
        log_lvl = str((desc.get("loggingConfiguration") or {}).get("level") or "OFF").upper()
        if log_lvl == "OFF":
            findings.append({
                "severity": "medium",
                "type": "aws_sfn_logging_disabled",
                "region": region,
                "resource_id": name,
            })
        if not bool((desc.get("tracingConfiguration") or {}).get("enabled", False)):
            findings.append({
                "severity": "medium",
                "type": "aws_sfn_xray_tracing_disabled",
                "region": region,
                "resource_id": name,
            })

    proj_names = (codebuild_client.list_projects() or {}).get("projects") or []
    if proj_names:
        for proj in (codebuild_client.batch_get_projects(names=proj_names) or {}).get("projects") or []:
            projects_checked += 1
            pname = str(proj.get("name") or "")
            env = proj.get("environment") or {}
            if bool(env.get("privilegedMode", False)):
                findings.append({
                    "severity": "high",
                    "type": "aws_codebuild_privileged_mode_enabled",
                    "region": region,
                    "resource_id": pname,
                })
            if not str(proj.get("encryptionKey") or "").strip():
                findings.append({
                    "severity": "medium",
                    "type": "aws_codebuild_kms_key_missing",
                    "region": region,
                    "resource_id": pname,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_sfn_codebuild_posture.v1",
        "region": region,
        "machines_checked": machines_checked,
        "projects_checked": projects_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3440: Live zero-key Official Microsoft PowerShell Gallery v2 Windows Server module auditor
#          + AWS Config / Cognito User Pool server compliance & IAM posture (Moto-verified) ─
_PSGALLERY_MOD_PAT = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"


def fetch_psgallery_module_metadata(
    module_name: str,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official Microsoft PowerShell Gallery v2 metadata for a Windows Server PowerShell module.

    Zero-key public endpoint: https://www.powershellgallery.com/api/v2/FindPackagesById()
    SSRF-locked, follow_redirects=False, 512 KiB bounded, regex-extracted (XXE-free).
    """
    import re as _re
    import httpx

    clean = (module_name or "").strip()
    if not _re.match(_PSGALLERY_MOD_PAT, clean) or ".." in clean:
        raise ValueError(f"Invalid PowerShell Gallery module name: {module_name!r}")

    url = (
        "https://www.powershellgallery.com/api/v2/FindPackagesById()"
        f"?id=%27{clean}%27&$orderby=Version%20desc&$top=10"
    )
    resp = httpx.get(
        url,
        headers={"User-Agent": "MMIT-Server-PSGallery-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"PowerShell Gallery API returned HTTP {resp.status_code} for {clean}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("PowerShell Gallery response exceeded 512 KiB cap")

    text = resp.text
    entries = _re.findall(r"<entry\b[^>]*>(.*?)</entry>", text, flags=_re.DOTALL)
    versions: list[str] = []
    latest_version = ""
    authors = ""
    for entry in entries:
        vm = _re.search(r"<d:Version[^>]*>([^<]+)</d:Version>", entry)
        if not vm:
            continue
        ver = vm.group(1).strip()
        versions.append(ver)
        is_latest = bool(_re.search(r"<d:IsLatestVersion[^>]*>true</d:IsLatestVersion>", entry, flags=_re.IGNORECASE))
        if is_latest and not latest_version:
            latest_version = ver
        if not authors:
            am = _re.search(r"<d:Authors[^>]*>([^<]+)</d:Authors>", entry)
            if am:
                authors = am.group(1).strip()

    if not latest_version and versions:
        stable = [v for v in versions if "-" not in v]
        latest_version = stable[0] if stable else versions[0]

    return {
        "schema": "mmit.server.psgallery_metadata.v1",
        "source": url,
        "module": clean,
        "latest_version": latest_version,
        "versions_sampled": len(versions),
        "authors": authors,
    }


def _psgallery_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_psgallery_modules_drift(
    installed_modules: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit Windows Server PowerShell Gallery modules for prerelease installs and version drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_modules or []:
        host = str(item.get("host") or "unknown-win-server")
        mod = str(item.get("module") or "").strip()
        installed = str(item.get("version") or "").strip()

        if any(tag in installed.lower() for tag in ("-alpha", "-beta", "-preview", "-rc")):
            findings.append({
                "severity": "medium",
                "type": "psgallery_prerelease_installed",
                "host": host,
                "module": mod,
                "installed_version": installed,
            })

        snap = norm_up.get(mod.lower())
        if not snap:
            findings.append({
                "severity": "high",
                "type": "psgallery_metadata_missing",
                "host": host,
                "module": mod,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _psgallery_ver_tuple(installed)
        lat_t = _psgallery_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_psgallery_module_drift",
                "host": host,
                "module": mod,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_psgallery_module_drift",
                "host": host,
                "module": mod,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.psgallery_drift.v1",
        "modules_audited": len(installed_modules or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_config_events_cloudwatch_server_posture(
    *,
    config_client: object,
    events_client: object,
    cloudwatch_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS Config recorder status, EventBridge rule state, and CloudWatch Alarm notification actions.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    recorders_checked = 0
    rules_checked = 0
    alarms_checked = 0

    recorders = (config_client.describe_configuration_recorders() or {}).get("ConfigurationRecorders") or []
    if not recorders:
        findings.append({
            "severity": "high",
            "type": "aws_config_recorder_missing",
            "region": region,
            "resource_id": f"config:{region}",
        })
    else:
        statuses = {
            str(s.get("name") or ""): bool(s.get("recording", False))
            for s in ((config_client.describe_configuration_recorder_status() or {}).get("ConfigurationRecordersStatus") or [])
        }
        for rec in recorders:
            recorders_checked += 1
            rname = str(rec.get("name") or "")
            if not statuses.get(rname, False):
                findings.append({
                    "severity": "high",
                    "type": "aws_config_recorder_stopped",
                    "region": region,
                    "resource_id": rname,
                })

    for rule in (events_client.list_rules() or {}).get("Rules") or []:
        rules_checked += 1
        rname = str(rule.get("Name") or "")
        if str(rule.get("State") or "").upper() != "ENABLED":
            findings.append({
                "severity": "medium",
                "type": "aws_eventbridge_rule_disabled",
                "region": region,
                "resource_id": rname,
            })

    for alarm in (cloudwatch_client.describe_alarms() or {}).get("MetricAlarms") or []:
        alarms_checked += 1
        aname = str(alarm.get("AlarmName") or "")
        if not (alarm.get("AlarmActions") or []):
            findings.append({
                "severity": "medium",
                "type": "aws_cloudwatch_alarm_no_actions",
                "region": region,
                "resource_id": aname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_config_events_cw_posture.v1",
        "region": region,
        "recorders_checked": recorders_checked,
        "rules_checked": rules_checked,
        "alarms_checked": alarms_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3460: Live zero-key Official JetBrains Marketplace plugin auditor
#          + AWS EC2 EBS Default Encryption, IMDSv2 & Public Snapshot posture (Moto-verified) ─
_JB_PLUGIN_ID_PAT = r"^[1-9][0-9]{0,9}$"


def fetch_jetbrains_plugin_updates(
    plugin_id: str | int,
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official JetBrains Marketplace plugin update metadata for enterprise developer workstations/servers.

    Zero-key public endpoint: https://plugins.jetbrains.com/api/plugins/{plugin_id}/updates?size=5
    SSRF-locked, follow_redirects=False, 512 KiB bounded.
    """
    import re as _re
    import httpx

    pid = str(plugin_id).strip()
    if not _re.match(_JB_PLUGIN_ID_PAT, pid):
        raise ValueError(f"Invalid JetBrains plugin_id: {plugin_id!r}")

    url = f"https://plugins.jetbrains.com/api/plugins/{pid}/updates?size=5"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-JetBrains-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"JetBrains Marketplace API returned HTTP {resp.status_code} for plugin {pid}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("JetBrains Marketplace response exceeded 512 KiB cap")

    updates = resp.json()
    if not isinstance(updates, list):
        raise ValueError("Unexpected JetBrains Marketplace payload shape")

    latest = updates[0] if updates else {}
    return {
        "schema": "mmit.server.jetbrains_plugin_metadata.v1",
        "source": url,
        "plugin_id": pid,
        "latest_version": str(latest.get("version") or ""),
        "approved": bool(latest.get("approve", False)),
        "since_build": str(latest.get("since") or ""),
        "updates_sampled": len(updates),
    }


def _jb_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_jetbrains_plugins_drift(
    installed_plugins: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise JetBrains IDE/Gateway server plugins for unapproved builds and version drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_plugins or []:
        host = str(item.get("host") or "unknown-dev-host")
        pid = str(item.get("plugin_id") or "").strip()
        installed = str(item.get("version") or "").strip()

        snap = norm_up.get(pid)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "jetbrains_plugin_metadata_missing",
                "host": host,
                "plugin_id": pid,
            })
            continue

        if not bool(snap.get("approved", True)):
            findings.append({
                "severity": "high",
                "type": "jetbrains_plugin_unapproved",
                "host": host,
                "plugin_id": pid,
            })

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _jb_ver_tuple(installed)
        lat_t = _jb_ver_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_jetbrains_plugin_drift",
                "host": host,
                "plugin_id": pid,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_jetbrains_plugin_drift",
                "host": host,
                "plugin_id": pid,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.jetbrains_plugins_drift.v1",
        "plugins_audited": len(installed_plugins or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ec2_ebs_default_imds_server_posture(
    *,
    ec2_client: object,
    region: str = "us-east-1",
    snapshot_ids: list[str] | None = None,
) -> dict:
    """Audit AWS EC2 EBS encryption-by-default, instance IMDSv2 enforcement, and public EBS snapshots.

    Accepts a live boto3 EC2 client (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    instances_checked = 0
    snapshots_checked = 0

    if not bool((ec2_client.get_ebs_encryption_by_default() or {}).get("EbsEncryptionByDefault", False)):
        findings.append({
            "severity": "high",
            "type": "aws_ec2_ebs_encryption_by_default_disabled",
            "region": region,
            "resource_id": f"ec2-ebs-default:{region}",
        })

    for res in (ec2_client.describe_instances() or {}).get("Reservations") or []:
        for inst in res.get("Instances") or []:
            instances_checked += 1
            iid = str(inst.get("InstanceId") or "")
            http_tokens = str((inst.get("MetadataOptions") or {}).get("HttpTokens") or "optional").lower()
            if http_tokens != "required":
                findings.append({
                    "severity": "high",
                    "type": "aws_ec2_imdsv2_not_required",
                    "region": region,
                    "resource_id": iid,
                    "http_tokens": http_tokens,
                })

    snap_kwargs = {"SnapshotIds": list(snapshot_ids)} if snapshot_ids else {"OwnerIds": ["self"]}
    for snap in (ec2_client.describe_snapshots(**snap_kwargs) or {}).get("Snapshots") or []:
        sid = str(snap.get("SnapshotId") or "")
        if not sid:
            continue
        snapshots_checked += 1
        perms = (
            ec2_client.describe_snapshot_attribute(SnapshotId=sid, Attribute="createVolumePermission") or {}
        ).get("CreateVolumePermissions") or []
        if any(str(p.get("Group") or "").lower() == "all" for p in perms):
            findings.append({
                "severity": "critical",
                "type": "aws_ebs_snapshot_publicly_shared",
                "region": region,
                "resource_id": sid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ec2_ebs_imds_posture.v1",
        "region": region,
        "instances_checked": instances_checked,
        "snapshots_checked": snapshots_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3480: Live zero-key Official Microsoft VS Code Server release & SHA-256 auditor
#          + AWS IAM Console MFA, Multi-Key & Direct-Policy server posture (Moto-verified) ─
_VSCODE_ALLOWED_PLATFORMS = frozenset({
    "server-linux-x64",
    "server-linux-arm64",
    "server-linux-alpine",
    "server-alpine-arm64",
    "linux-x64",
    "win32-x64",
    "darwin-arm64",
})
_VSCODE_ALLOWED_CHANNELS = frozenset({"stable", "insider"})


def fetch_vscode_server_release(
    platform: str = "server-linux-x64",
    *,
    channel: str = "stable",
    timeout: float = 8.0,
) -> dict:
    """Fetch official Microsoft VS Code Server release metadata and SHA-256 digest.

    Zero-key public endpoint:
      https://update.code.visualstudio.com/api/update/{platform}/{channel}/latest
    SSRF-locked allowlist, follow_redirects=False, 256 KiB bounded.
    """
    import httpx

    plat = (platform or "").strip().lower()
    chan = (channel or "").strip().lower()
    if plat not in _VSCODE_ALLOWED_PLATFORMS:
        raise ValueError(f"Unsupported VS Code platform: {platform!r}")
    if chan not in _VSCODE_ALLOWED_CHANNELS:
        raise ValueError(f"Unsupported VS Code channel: {channel!r}")

    url = f"https://update.code.visualstudio.com/api/update/{plat}/{chan}/latest"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-VSCode-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"VS Code Update API returned HTTP {resp.status_code} for {plat}/{chan}")
    if len(resp.content) > 256 * 1024:
        raise ValueError("VS Code Update API response exceeded 256 KiB cap")

    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Unexpected VS Code Update API payload shape")

    return {
        "schema": "mmit.server.vscode_release_metadata.v1",
        "source": url,
        "platform": plat,
        "channel": chan,
        "product_version": str(data.get("productVersion") or data.get("name") or ""),
        "commit": str(data.get("version") or ""),
        "sha256": str(data.get("sha256hash") or ""),
    }


def _vsc_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_vscode_drift(
    installed_hosts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise Linux/jumpbox VS Code Server deployments for version drift and SHA-256 mismatch."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown-jumpbox")
        plat = str(item.get("platform") or "server-linux-x64").strip().lower()
        installed = str(item.get("product_version") or "").strip()
        observed_sha = str(item.get("sha256") or "").strip().lower()

        snap = norm_up.get(plat)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "vscode_release_metadata_missing",
                "host": host,
                "platform": plat,
            })
            continue

        latest = str(snap.get("product_version") or "").strip()
        expected_sha = str(snap.get("sha256") or "").strip().lower()
        if observed_sha and expected_sha and installed == latest and observed_sha != expected_sha:
            findings.append({
                "severity": "critical",
                "type": "vscode_server_sha256_mismatch",
                "host": host,
                "platform": plat,
                "product_version": installed,
            })

        if not latest or not installed:
            continue
        inst_t = _vsc_ver_tuple(installed)
        lat_t = _vsc_ver_tuple(latest)
        if inst_t[0] < lat_t[0] or (inst_t[0] == lat_t[0] and lat_t[1] - inst_t[1] >= 2):
            findings.append({
                "severity": "high",
                "type": "major_vscode_server_drift",
                "host": host,
                "platform": plat,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_vscode_server_drift",
                "host": host,
                "platform": plat,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.vscode_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_iam_users_mfa_and_keys_server_posture(
    *,
    iam_client: object,
) -> dict:
    """Audit AWS IAM users for console MFA, multiple active access keys, and directly attached policies.

    CIS AWS Foundations 1.10 / 1.12 / 1.15. Works identically against real AWS or Moto local simulator.
    """
    findings: list[dict] = []
    users_checked = 0

    for u in (iam_client.list_users() or {}).get("Users") or []:
        uname = str(u.get("UserName") or "")
        if not uname:
            continue
        users_checked += 1

        has_console = False
        try:
            iam_client.get_login_profile(UserName=uname)
            has_console = True
        except Exception:
            has_console = False

        if has_console:
            mfas = (iam_client.list_mfa_devices(UserName=uname) or {}).get("MFADevices") or []
            if not mfas:
                findings.append({
                    "severity": "critical",
                    "type": "aws_iam_console_user_missing_mfa",
                    "resource_id": uname,
                })

        keys = (iam_client.list_access_keys(UserName=uname) or {}).get("AccessKeyMetadata") or []
        active_keys = [k for k in keys if str(k.get("Status") or "").lower() == "active"]
        if len(active_keys) > 1:
            findings.append({
                "severity": "high",
                "type": "aws_iam_user_multiple_active_access_keys",
                "resource_id": uname,
                "active_key_count": len(active_keys),
            })

        attached = (iam_client.list_attached_user_policies(UserName=uname) or {}).get("AttachedPolicies") or []
        inline = (iam_client.list_user_policies(UserName=uname) or {}).get("PolicyNames") or []
        if attached or inline:
            findings.append({
                "severity": "medium",
                "type": "aws_iam_user_direct_policy_attached",
                "resource_id": uname,
                "direct_policy_count": len(attached) + len(inline),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_iam_users_mfa_keys_posture.v1",
        "users_checked": users_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3500: Live zero-key Official Rust Toolchain Release Channel auditor
#          + AWS ACM, ELBv2 HTTP-vs-HTTPS & Route 53 Query Logging posture (Moto-verified) ─
_RUST_ALLOWED_CHANNELS = frozenset({"stable", "beta", "nightly"})


def fetch_rust_toolchain_channel(
    channel: str = "stable",
    *,
    timeout: float = 10.0,
) -> dict:
    """Fetch official Rust release channel manifest (rustc + cargo versions) for Linux build servers.

    Zero-key public endpoint: https://static.rust-lang.org/dist/channel-rust-{channel}.toml
    SSRF-locked allowlist, follow_redirects=False, 2 MiB bounded, stdlib tomllib parsing.
    """
    import tomllib
    import httpx

    chan = (channel or "").strip().lower()
    if chan not in _RUST_ALLOWED_CHANNELS:
        raise ValueError(f"Unsupported Rust toolchain channel: {channel!r}")

    url = f"https://static.rust-lang.org/dist/channel-rust-{chan}.toml"
    resp = httpx.get(
        url,
        headers={"Accept": "text/plain", "User-Agent": "MMIT-Server-Rust-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 20.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Rust release manifest returned HTTP {resp.status_code} for {chan}")
    if len(resp.content) > 2 * 1024 * 1024:
        raise ValueError("Rust release manifest exceeded 2 MiB cap")

    data = tomllib.loads(resp.text)
    pkg = data.get("pkg") if isinstance(data.get("pkg"), dict) else {}
    rustc_raw = str((pkg.get("rustc") or {}).get("version") or "")
    cargo_raw = str((pkg.get("cargo") or {}).get("version") or "")
    return {
        "schema": "mmit.server.rust_toolchain_channel.v1",
        "source": url,
        "channel": chan,
        "release_date": str(data.get("date") or ""),
        "rustc_version": rustc_raw.split()[0] if rustc_raw else "",
        "cargo_version": cargo_raw.split()[0] if cargo_raw else "",
    }


def _rust_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_rust_toolchains_drift(
    installed_hosts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise Linux build/CI servers for Rust toolchain (rustc) drift across release channels."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown-build-host")
        chan = str(item.get("channel") or "stable").strip().lower()
        installed = str(item.get("rustc_version") or "").strip()

        snap = norm_up.get(chan)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "rust_channel_metadata_missing",
                "host": host,
                "channel": chan,
            })
            continue

        latest = str(snap.get("rustc_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _rust_ver_tuple(installed)
        lat_t = _rust_ver_tuple(latest)
        if inst_t[0] < lat_t[0] or (inst_t[0] == lat_t[0] and lat_t[1] - inst_t[1] >= 3):
            findings.append({
                "severity": "high",
                "type": "major_rust_toolchain_drift",
                "host": host,
                "channel": chan,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_rust_toolchain_drift",
                "host": host,
                "channel": chan,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.rust_toolchains_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_acm_elbv2_and_route53_server_posture(
    *,
    acm_client: object,
    elbv2_client: object,
    route53_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS ACM certificate status, ELBv2 cleartext HTTP listeners without HTTPS redirect, and Route 53 query logs.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    certs_checked = 0
    listeners_checked = 0
    zones_checked = 0

    for c in (acm_client.list_certificates() or {}).get("CertificateSummaryList") or []:
        arn = str(c.get("CertificateArn") or "")
        if not arn:
            continue
        certs_checked += 1
        det = (acm_client.describe_certificate(CertificateArn=arn) or {}).get("Certificate") or {}
        status = str(det.get("Status") or "").upper()
        if status and status != "ISSUED":
            findings.append({
                "severity": "high",
                "type": "aws_acm_certificate_not_issued",
                "region": region,
                "resource_id": arn,
                "status": status,
            })

    for lb in (elbv2_client.describe_load_balancers() or {}).get("LoadBalancers") or []:
        lb_arn = str(lb.get("LoadBalancerArn") or "")
        if not lb_arn:
            continue
        for lst in (elbv2_client.describe_listeners(LoadBalancerArn=lb_arn) or {}).get("Listeners") or []:
            listeners_checked += 1
            proto = str(lst.get("Protocol") or "").upper()
            if proto == "HTTP":
                actions = lst.get("DefaultActions") or []
                redirects_https = any(
                    str(a.get("Type") or "").lower() == "redirect"
                    and str((a.get("RedirectConfig") or {}).get("Protocol") or "").upper() == "HTTPS"
                    for a in actions
                )
                if not redirects_https:
                    findings.append({
                        "severity": "high",
                        "type": "aws_elbv2_http_listener_missing_https_redirect",
                        "region": region,
                        "resource_id": str(lst.get("ListenerArn") or lb_arn),
                    })

    qlogs = (route53_client.list_query_logging_configs() or {}).get("QueryLoggingConfigs") or []
    logged_zones = {str(q.get("HostedZoneId") or "").split("/")[-1] for q in qlogs}
    for z in (route53_client.list_hosted_zones() or {}).get("HostedZones") or []:
        if bool((z.get("Config") or {}).get("PrivateZone", False)):
            continue
        zid = str(z.get("Id") or "").split("/")[-1]
        if not zid:
            continue
        zones_checked += 1
        if zid not in logged_zones:
            findings.append({
                "severity": "medium",
                "type": "aws_route53_public_zone_missing_query_logging",
                "region": region,
                "resource_id": zid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_acm_elbv2_r53_posture.v1",
        "region": region,
        "certs_checked": certs_checked,
        "listeners_checked": listeners_checked,
        "zones_checked": zones_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3520: Live zero-key Official Deno Runtime release auditor
#          + AWS CloudWatch Logs KMS, Unattached EBS FinOps & IAM Wildcard Trust posture (Moto-verified) ─
_DENO_CHANNELS = {
    "stable": "https://dl.deno.land/release-latest.txt",
    "canary": "https://dl.deno.land/canary-latest.txt",
}


def fetch_deno_runtime_release(
    channel: str = "stable",
    *,
    timeout: float = 8.0,
) -> dict:
    """Fetch official Deno runtime latest release tag for enterprise JS/TS edge & app servers.

    Zero-key public endpoint: https://dl.deno.land/release-latest.txt
    SSRF-locked allowlist, follow_redirects=False, 4 KiB bounded.
    """
    import httpx

    chan = (channel or "").strip().lower()
    url = _DENO_CHANNELS.get(chan)
    if not url:
        raise ValueError(f"Unsupported Deno release channel: {channel!r}")

    resp = httpx.get(
        url,
        headers={"Accept": "text/plain", "User-Agent": "MMIT-Server-Deno-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Deno release endpoint returned HTTP {resp.status_code} for {chan}")
    if len(resp.content) > 4096:
        raise ValueError("Deno release response exceeded 4 KiB cap")

    tag = resp.text.strip()
    if not tag:
        raise ValueError("Empty Deno release tag")
    return {
        "schema": "mmit.server.deno_release_metadata.v1",
        "source": url,
        "channel": chan,
        "latest_version": tag.lstrip("v"),
        "tag": tag,
    }


def _deno_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def audit_server_deno_runtimes_drift(
    installed_hosts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise Linux/edge servers for Deno runtime version drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown-edge-host")
        chan = str(item.get("channel") or "stable").strip().lower()
        installed = str(item.get("version") or "").strip()

        snap = norm_up.get(chan)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "deno_release_metadata_missing",
                "host": host,
                "channel": chan,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _deno_ver_tuple(installed)
        lat_t = _deno_ver_tuple(latest)
        if inst_t[0] < lat_t[0] or (inst_t[0] == lat_t[0] and lat_t[1] - inst_t[1] >= 2):
            findings.append({
                "severity": "high",
                "type": "major_deno_runtime_drift",
                "host": host,
                "channel": chan,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_or_patch_deno_runtime_drift",
                "host": host,
                "channel": chan,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.deno_runtimes_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_logs_kms_ebs_orphan_iam_trust_posture(
    *,
    logs_client: object,
    ec2_client: object,
    iam_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS CloudWatch Log Group KMS encryption, unattached EBS volumes, and IAM wildcard trust roles.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    import json as _json

    findings: list[dict] = []
    log_groups_checked = 0
    volumes_checked = 0
    roles_checked = 0

    for lg in (logs_client.describe_log_groups() or {}).get("logGroups") or []:
        log_groups_checked += 1
        lg_name = str(lg.get("logGroupName") or "")
        if not lg.get("kmsKeyId"):
            findings.append({
                "severity": "high",
                "type": "aws_cloudwatch_log_group_missing_kms",
                "region": region,
                "resource_id": lg_name,
            })

    for vol in (ec2_client.describe_volumes() or {}).get("Volumes") or []:
        volumes_checked += 1
        if str(vol.get("State") or "").lower() == "available":
            findings.append({
                "severity": "medium",
                "type": "aws_ebs_unattached_volume_finops_hygiene",
                "region": region,
                "resource_id": str(vol.get("VolumeId") or ""),
                "size_gib": int(vol.get("Size") or 0),
            })

    for role in (iam_client.list_roles() or {}).get("Roles") or []:
        roles_checked += 1
        rname = str(role.get("RoleName") or "")
        doc = role.get("AssumeRolePolicyDocument") or {}
        if isinstance(doc, str):
            try:
                doc = _json.loads(doc)
            except Exception:
                doc = {}
        stmts = doc.get("Statement") or []
        if isinstance(stmts, dict):
            stmts = [stmts]
        for st in stmts:
            if str(st.get("Effect") or "").lower() != "allow":
                continue
            if st.get("Condition"):
                continue
            princ = st.get("Principal")
            is_wild = False
            if princ == "*":
                is_wild = True
            elif isinstance(princ, dict):
                aws_p = princ.get("AWS")
                if aws_p == "*" or (isinstance(aws_p, list) and "*" in aws_p):
                    is_wild = True
            if is_wild:
                findings.append({
                    "severity": "critical",
                    "type": "aws_iam_role_unconditioned_wildcard_trust",
                    "region": region,
                    "resource_id": rname,
                })
                break

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_logs_kms_ebs_iam_trust_posture.v1",
        "region": region,
        "log_groups_checked": log_groups_checked,
        "volumes_checked": volumes_checked,
        "roles_checked": roles_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3540: Live zero-key Official Fedora CoreOS immutable OS stream & SHA-256 auditor
#          + AWS DynamoDB PITR, Lambda X-Ray Tracing & API Gateway Stage Logging posture (Moto-verified) ─
_FCOS_ALLOWED_STREAMS = frozenset({"stable", "testing", "next"})
_FCOS_ALLOWED_ARCHES = frozenset({"x86_64", "aarch64", "s390x", "ppc64le"})


def fetch_fedora_coreos_stream(
    stream: str = "stable",
    *,
    arch: str = "x86_64",
    timeout: float = 8.0,
) -> dict:
    """Fetch official Fedora CoreOS immutable container-host stream release and SHA-256 digest.

    Zero-key public endpoint: https://builds.coreos.fedoraproject.org/streams/{stream}.json
    SSRF-locked allowlists, follow_redirects=False, 512 KiB bounded.
    """
    import httpx

    st = (stream or "").strip().lower()
    arc = (arch or "").strip().lower()
    if st not in _FCOS_ALLOWED_STREAMS:
        raise ValueError(f"Unsupported Fedora CoreOS stream: {stream!r}")
    if arc not in _FCOS_ALLOWED_ARCHES:
        raise ValueError(f"Unsupported Fedora CoreOS arch: {arch!r}")

    url = f"https://builds.coreos.fedoraproject.org/streams/{st}.json"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-FCOS-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 15.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"Fedora CoreOS stream API returned HTTP {resp.status_code} for {st}")
    if len(resp.content) > 512 * 1024:
        raise ValueError("Fedora CoreOS stream response exceeded 512 KiB cap")

    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Unexpected Fedora CoreOS stream payload shape")

    arch_obj = (data.get("architectures") or {}).get(arc) or {}
    qemu = (arch_obj.get("artifacts") or {}).get("qemu") or {}
    disk = ((qemu.get("formats") or {}).get("qcow2.xz") or {}).get("disk") or {}
    return {
        "schema": "mmit.server.fedora_coreos_stream.v1",
        "source": url,
        "stream": st,
        "arch": arc,
        "release": str(qemu.get("release") or ""),
        "sha256": str(disk.get("sha256") or ""),
    }


def _fcos_rel_tuple(rel: str) -> tuple[int, int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (rel or "").strip())[:4]]
    while len(nums) < 4:
        nums.append(0)
    return (nums[0], nums[1], nums[2], nums[3])


def audit_server_fedora_coreos_drift(
    installed_hosts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit immutable Fedora CoreOS container hosts for OS stream release drift and SHA-256 mismatch."""
    findings: list[dict] = []
    norm_up = {str(k).strip().lower(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown-coreos-host")
        key = f"{str(item.get('stream') or 'stable').strip().lower()}/{str(item.get('arch') or 'x86_64').strip().lower()}"
        installed = str(item.get("release") or "").strip()
        observed_sha = str(item.get("sha256") or "").strip().lower()

        snap = norm_up.get(key)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "fedora_coreos_stream_metadata_missing",
                "host": host,
                "stream_arch": key,
            })
            continue

        latest = str(snap.get("release") or "").strip()
        expected_sha = str(snap.get("sha256") or "").strip().lower()
        if observed_sha and expected_sha and installed == latest and observed_sha != expected_sha:
            findings.append({
                "severity": "critical",
                "type": "fedora_coreos_image_sha256_mismatch",
                "host": host,
                "stream_arch": key,
                "release": installed,
            })

        if not latest or not installed:
            continue
        inst_t = _fcos_rel_tuple(installed)
        lat_t = _fcos_rel_tuple(latest)
        if inst_t[0] < lat_t[0]:
            findings.append({
                "severity": "high",
                "type": "major_fedora_coreos_stream_drift",
                "host": host,
                "stream_arch": key,
                "installed_release": installed,
                "latest_release": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "minor_fedora_coreos_stream_drift",
                "host": host,
                "stream_arch": key,
                "installed_release": installed,
                "latest_release": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.fedora_coreos_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ddb_pitr_lambda_tracing_ecr_immutability_posture(
    *,
    dynamodb_client: object,
    lambda_client: object,
    ecr_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS DynamoDB PITR, Lambda active X-Ray tracing, and ECR tag immutability/scan-on-push.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    tables_checked = 0
    functions_checked = 0
    repos_checked = 0

    for tname in (dynamodb_client.list_tables() or {}).get("TableNames") or []:
        tables_checked += 1
        desc = (dynamodb_client.describe_continuous_backups(TableName=tname) or {}).get("ContinuousBackupsDescription") or {}
        pitr = (desc.get("PointInTimeRecoveryDescription") or {}).get("PointInTimeRecoveryStatus") or ""
        if str(pitr).upper() != "ENABLED":
            findings.append({
                "severity": "high",
                "type": "aws_dynamodb_pitr_disabled",
                "region": region,
                "resource_id": str(tname),
            })

    for fn in (lambda_client.list_functions() or {}).get("Functions") or []:
        functions_checked += 1
        fname = str(fn.get("FunctionName") or "")
        mode = str((fn.get("TracingConfig") or {}).get("Mode") or "PassThrough")
        if mode != "Active":
            findings.append({
                "severity": "medium",
                "type": "aws_lambda_xray_tracing_not_active",
                "region": region,
                "resource_id": fname,
                "tracing_mode": mode,
            })

    for repo in (ecr_client.describe_repositories() or {}).get("repositories") or []:
        repos_checked += 1
        rname = str(repo.get("repositoryName") or "")
        if str(repo.get("imageTagMutability") or "").upper() != "IMMUTABLE":
            findings.append({
                "severity": "high",
                "type": "aws_ecr_repository_tags_mutable",
                "region": region,
                "resource_id": rname,
            })
        if not bool((repo.get("imageScanningConfiguration") or {}).get("scanOnPush", False)):
            findings.append({
                "severity": "medium",
                "type": "aws_ecr_repository_scan_on_push_disabled",
                "region": region,
                "resource_id": rname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ddb_pitr_lambda_ecr_posture.v1",
        "region": region,
        "tables_checked": tables_checked,
        "functions_checked": functions_checked,
        "repos_checked": repos_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


# ── v3560: Live zero-key Official MongoDB Server Current Releases auditor
#          + AWS S3 KMS Default Encryption, RDS Multi-AZ HA & SNS KMS posture (Moto-verified) ─
_MONGO_SERIES_PAT = r"^[0-9]{1,2}\.[0-9]{1,2}$"


def _mongo_ver_tuple(ver: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", (ver or "").strip())[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_mongodb_current_releases(
    series: str | None = None,
    *,
    timeout: float = 10.0,
) -> dict:
    """Fetch official MongoDB Server current production release metadata for Linux/Windows DB servers.

    Zero-key public endpoint: https://downloads.mongodb.org/current.json
    SSRF-locked, follow_redirects=False, 2 MiB bounded.
    """
    import re as _re
    import httpx

    ser = (series or "").strip()
    if ser and not _re.match(_MONGO_SERIES_PAT, ser):
        raise ValueError(f"Invalid MongoDB release series: {series!r}")

    url = "https://downloads.mongodb.org/current.json"
    resp = httpx.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "MMIT-Server-MongoDB-Auditor/1.0"},
        timeout=min(max(float(timeout), 1.0), 20.0),
        follow_redirects=False,
    )
    if resp.status_code != 200:
        raise ValueError(f"MongoDB current.json returned HTTP {resp.status_code}")
    if len(resp.content) > 2 * 1024 * 1024:
        raise ValueError("MongoDB current.json response exceeded 2 MiB cap")

    data = resp.json()
    vers = data.get("versions") if isinstance(data, dict) else None
    if not isinstance(vers, list) or not vers:
        raise ValueError("Unexpected MongoDB current.json payload shape")

    prod = [v for v in vers if isinstance(v, dict) and v.get("production_release") and v.get("version")]
    if ser:
        prod = [v for v in prod if str(v.get("version") or "").startswith(f"{ser}.")]
    if not prod:
        raise ValueError(f"No MongoDB production release found for series {ser or 'latest'}")
    prod.sort(key=lambda v: _mongo_ver_tuple(str(v.get("version") or "")))
    cur = prod[-1]
    return {
        "schema": "mmit.server.mongodb_release_metadata.v1",
        "source": url,
        "series": ser or ".".join(str(cur.get("version") or "").split(".")[:2]),
        "latest_version": str(cur.get("version") or ""),
        "release_date": str(cur.get("date") or ""),
        "download_count": len(cur.get("downloads") or []),
    }


def audit_server_mongodb_instances_drift(
    installed_hosts: list[dict],
    upstream_snapshots: dict[str, dict],
) -> dict:
    """Audit enterprise MongoDB database servers for series/patch drift."""
    findings: list[dict] = []
    norm_up = {str(k).strip(): v for k, v in (upstream_snapshots or {}).items()}

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown-mongo-host")
        installed = str(item.get("version") or "").strip()
        ser = str(item.get("series") or ".".join(installed.split(".")[:2])).strip()

        snap = norm_up.get(ser)
        if not snap:
            findings.append({
                "severity": "high",
                "type": "mongodb_series_eol_or_missing",
                "host": host,
                "series": ser,
                "installed_version": installed,
            })
            continue

        latest = str(snap.get("latest_version") or "").strip()
        if not latest or not installed:
            continue
        inst_t = _mongo_ver_tuple(installed)
        lat_t = _mongo_ver_tuple(latest)
        if inst_t[0] < lat_t[0] or (inst_t[0] == lat_t[0] and inst_t[1] < lat_t[1]):
            findings.append({
                "severity": "high",
                "type": "major_mongodb_version_drift",
                "host": host,
                "series": ser,
                "installed_version": installed,
                "latest_version": latest,
            })
        elif inst_t < lat_t:
            findings.append({
                "severity": "medium",
                "type": "patch_mongodb_version_drift",
                "host": host,
                "series": ser,
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.mongodb_instances_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_s3_sse_rds_multiaz_sns_kms_posture(
    *,
    s3_client: object,
    rds_client: object,
    sns_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS S3 default KMS encryption, RDS Multi-AZ HA, and SNS Topic KMS encryption.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    buckets_checked = 0
    dbs_checked = 0
    topics_checked = 0

    for b in (s3_client.list_buckets() or {}).get("Buckets") or []:
        bname = str(b.get("Name") or "")
        if not bname:
            continue
        buckets_checked += 1
        has_kms = False
        try:
            enc = (s3_client.get_bucket_encryption(Bucket=bname) or {}).get("ServerSideEncryptionConfiguration") or {}
            for rule in enc.get("Rules") or []:
                algo = str((rule.get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm") or "")
                if algo.lower() == "aws:kms":
                    has_kms = True
                    break
        except Exception:
            has_kms = False
        if not has_kms:
            findings.append({
                "severity": "high",
                "type": "aws_s3_bucket_missing_kms_default_encryption",
                "region": region,
                "resource_id": bname,
            })

    for db in (rds_client.describe_db_instances() or {}).get("DBInstances") or []:
        dbs_checked += 1
        dbid = str(db.get("DBInstanceIdentifier") or "")
        if not bool(db.get("MultiAZ", False)):
            findings.append({
                "severity": "high",
                "type": "aws_rds_multi_az_ha_disabled",
                "region": region,
                "resource_id": dbid,
            })

    for top in (sns_client.list_topics() or {}).get("Topics") or []:
        tarn = str(top.get("TopicArn") or "")
        if not tarn:
            continue
        topics_checked += 1
        attrs = (sns_client.get_topic_attributes(TopicArn=tarn) or {}).get("Attributes") or {}
        if not attrs.get("KmsMasterKeyId"):
            findings.append({
                "severity": "medium",
                "type": "aws_sns_topic_missing_kms_encryption",
                "region": region,
                "resource_id": tarn,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_s3_sse_rds_multiaz_sns_kms_posture.v1",
        "region": region,
        "buckets_checked": buckets_checked,
        "dbs_checked": dbs_checked,
        "topics_checked": topics_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_postgresql_versions_lifecycle(
    *,
    timeout_s: float = 12.0,
    max_bytes: int = 256 * 1024,
    transport: object = None,
) -> dict:
    """Fetch official zero-key PostgreSQL server major/minor release & EOL lifecycle JSON."""
    import httpx

    url = "https://www.postgresql.org/versions.json"
    headers = {
        "User-Agent": "MMIT-Server-Auditor/1.0",
        "Accept": "application/json",
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    else:
        resp = httpx.get(url, timeout=float(timeout_s), follow_redirects=False, headers=headers)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"PostgreSQL versions response exceeds {max_bytes} bytes")
    rows = resp.json()
    if not isinstance(rows, list) or not rows:
        raise ValueError("unexpected PostgreSQL versions payload")

    by_major: dict[str, dict] = {}
    supported_majors: list[str] = []
    current_major = ""
    for row in rows:
        if not isinstance(row, dict) or not row.get("major"):
            continue
        maj = str(row.get("major") or "").strip()
        latest_minor = str(row.get("latestMinor") or "0").strip()
        supported = bool(row.get("supported"))
        current = bool(row.get("current"))
        entry = {
            "major": maj,
            "latest_minor": latest_minor,
            "latest_version": f"{maj}.{latest_minor}",
            "supported": supported,
            "current": current,
            "eol_date": str(row.get("eolDate") or ""),
            "release_date": str(row.get("relDate") or ""),
        }
        by_major[maj] = entry
        if supported:
            supported_majors.append(maj)
        if current:
            current_major = maj

    return {
        "schema": "mmit.server.postgresql_versions_lifecycle.v1",
        "total_majors": len(by_major),
        "current_major": current_major,
        "supported_majors": supported_majors,
        "by_major": by_major,
    }


def _pg_int(s: str) -> int:
    import re as _re
    m = _re.search(r"\d+", str(s or ""))
    return int(m.group(0)) if m else 0


def audit_postgresql_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    lifecycle_by_major: dict[str, dict],
) -> dict:
    """Audit PostgreSQL database servers against official supported major branches and minor patch levels."""
    findings: list[dict] = []
    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown")
        installed = str(item.get("installed_version") or "").strip()
        parts = installed.split(".")
        if len(parts) >= 2 and _pg_int(parts[0]) < 10:
            maj = f"{parts[0]}.{parts[1]}"
            inst_minor = _pg_int(parts[2]) if len(parts) >= 3 else 0
        else:
            maj = parts[0] if parts else ""
            inst_minor = _pg_int(parts[1]) if len(parts) >= 2 else 0

        info = (lifecycle_by_major or {}).get(maj)
        if not isinstance(info, dict):
            findings.append({
                "severity": "medium",
                "type": "unknown_postgresql_major_branch",
                "host": host,
                "installed_version": installed,
            })
            continue

        latest_ver = str(info.get("latest_version") or "")
        lat_minor = _pg_int(str(info.get("latest_minor") or "0"))
        if not bool(info.get("supported")):
            findings.append({
                "severity": "critical",
                "type": "eol_postgresql_major_branch",
                "host": host,
                "major": maj,
                "installed_version": installed,
                "eol_date": str(info.get("eol_date") or ""),
            })
        elif inst_minor < lat_minor:
            gap = lat_minor - inst_minor
            findings.append({
                "severity": "high" if gap >= 3 else "medium",
                "type": "postgresql_minor_patch_drift",
                "host": host,
                "major": maj,
                "installed_version": installed,
                "latest_version": latest_ver,
                "minor_gap": gap,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.postgresql_fleet_lifecycle.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


_DEPRECATED_AWS_LAMBDA_RUNTIMES = {
    "python3.6", "python3.7", "python3.8", "python3.9",
    "nodejs12.x", "nodejs14.x", "nodejs16.x", "nodejs18.x",
    "dotnetcore3.1", "dotnet6", "ruby2.7", "java8", "go1.x",
}


def audit_aws_lambda_sqs_s3_versioning_posture(
    *,
    lambda_client: object,
    sqs_client: object,
    s3_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS Lambda EOL runtimes & public policies, SQS encryption, and S3 bucket versioning.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    import json as _json

    findings: list[dict] = []
    functions_checked = 0
    queues_checked = 0
    buckets_checked = 0

    for fn in (lambda_client.list_functions() or {}).get("Functions") or []:
        functions_checked += 1
        fname = str(fn.get("FunctionName") or "")
        runtime = str(fn.get("Runtime") or "").strip().lower()
        if runtime in _DEPRECATED_AWS_LAMBDA_RUNTIMES:
            findings.append({
                "severity": "high",
                "type": "aws_lambda_runtime_eol",
                "region": region,
                "resource_id": fname,
                "runtime": runtime,
            })
        try:
            pol_raw = str((lambda_client.get_policy(FunctionName=fname) or {}).get("Policy") or "")
            pol_doc = _json.loads(pol_raw) if pol_raw else {}
        except Exception:
            pol_doc = {}
        stmts = pol_doc.get("Statement") if isinstance(pol_doc, dict) else []
        if isinstance(stmts, dict):
            stmts = [stmts]
        for st in stmts or []:
            if not isinstance(st, dict) or str(st.get("Effect") or "").lower() != "allow":
                continue
            princ = st.get("Principal")
            is_star = princ == "*" or (isinstance(princ, dict) and str(princ.get("AWS") or "") == "*")
            if is_star and not st.get("Condition"):
                findings.append({
                    "severity": "critical",
                    "type": "aws_lambda_policy_public_wildcard",
                    "region": region,
                    "resource_id": fname,
                })
                break

    for qurl in (sqs_client.list_queues() or {}).get("QueueUrls") or []:
        queues_checked += 1
        attrs = (sqs_client.get_queue_attributes(QueueUrl=qurl, AttributeNames=["All"]) or {}).get("Attributes") or {}
        has_kms = bool(attrs.get("KmsMasterKeyId"))
        has_sse = str(attrs.get("SqsManagedSseEnabled") or "").lower() == "true"
        if not (has_kms or has_sse):
            findings.append({
                "severity": "medium",
                "type": "aws_sqs_queue_unencrypted",
                "region": region,
                "resource_id": str(qurl),
            })

    for b in (s3_client.list_buckets() or {}).get("Buckets") or []:
        bname = str(b.get("Name") or "")
        if not bname:
            continue
        buckets_checked += 1
        try:
            ver = s3_client.get_bucket_versioning(Bucket=bname) or {}
            status = str(ver.get("Status") or "")
        except Exception:
            status = ""
        if status != "Enabled":
            findings.append({
                "severity": "medium",
                "type": "aws_s3_bucket_versioning_disabled",
                "region": region,
                "resource_id": bname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_lambda_sqs_s3_ver_posture.v1",
        "region": region,
        "functions_checked": functions_checked,
        "queues_checked": queues_checked,
        "buckets_checked": buckets_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _php_ver_parts(v: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", str(v or ""))[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_php_active_releases(
    *,
    timeout_s: float = 12.0,
    max_bytes: int = 128 * 1024,
    transport: object = None,
) -> dict:
    """Fetch official zero-key PHP active release branches and tarball SHA-256 digests."""
    import httpx

    url = "https://www.php.net/releases/active.php"
    headers = {
        "User-Agent": "MMIT-Server-Auditor/1.0",
        "Accept": "application/json",
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    else:
        resp = httpx.get(url, timeout=float(timeout_s), follow_redirects=False, headers=headers)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"PHP active releases response exceeds {max_bytes} bytes")
    data = resp.json()
    if not isinstance(data, dict) or not data:
        raise ValueError("unexpected PHP active releases payload")

    branches: dict[str, dict] = {}
    for _maj, minor_map in data.items():
        if not isinstance(minor_map, dict):
            continue
        for branch_key, info in minor_map.items():
            if not isinstance(info, dict):
                continue
            ver = str(info.get("version") or "").strip()
            sha256 = ""
            for src in info.get("source") or []:
                if isinstance(src, dict) and str(src.get("filename") or "").endswith(".tar.gz"):
                    sha256 = str(src.get("sha256") or "")
                    if not ver:
                        fn = str(src.get("filename") or "")
                        if fn.startswith("php-") and fn.endswith(".tar.gz"):
                            ver = fn[4:-7]
                    break
            tags = [str(t) for t in (info.get("tags") or []) if isinstance(t, str)]
            branches[str(branch_key)] = {
                "branch": str(branch_key),
                "version": ver,
                "date": str(info.get("date") or ""),
                "is_security_release": "security" in [t.lower() for t in tags],
                "tar_gz_sha256": sha256,
            }

    return {
        "schema": "mmit.server.php_active_releases.v1",
        "active_branch_count": len(branches),
        "active_branches": sorted(branches.keys()),
        "branches": branches,
    }


def audit_php_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    active_branches: dict[str, dict],
) -> dict:
    """Audit PHP web/app servers against official active PHP branches and security patch levels."""
    findings: list[dict] = []
    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown")
        installed = str(item.get("installed_version") or "").strip()
        maj, minor, patch = _php_ver_parts(installed)
        branch = f"{maj}.{minor}"
        info = (active_branches or {}).get(branch)
        if not isinstance(info, dict):
            findings.append({
                "severity": "critical",
                "type": "eol_php_branch",
                "host": host,
                "branch": branch,
                "installed_version": installed,
            })
            continue

        latest = str(info.get("version") or "")
        _, _, lat_patch = _php_ver_parts(latest)
        if patch < lat_patch:
            gap = lat_patch - patch
            sev = "high" if (bool(info.get("is_security_release")) or gap >= 3) else "medium"
            findings.append({
                "severity": sev,
                "type": "php_security_or_patch_drift",
                "host": host,
                "branch": branch,
                "installed_version": installed,
                "latest_version": latest,
                "patch_gap": gap,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.php_fleet_lifecycle.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_kms_rot_cw_alarms_efs_enc_posture(
    *,
    kms_client: object,
    cloudwatch_client: object,
    efs_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS KMS CMK auto-rotation, CloudWatch alarm coverage/actions, and EFS encryption at rest.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    cmks_checked = 0
    alarms_checked = 0
    efs_checked = 0

    for k in (kms_client.list_keys() or {}).get("Keys") or []:
        kid = str(k.get("KeyId") or "")
        if not kid:
            continue
        meta = (kms_client.describe_key(KeyId=kid) or {}).get("KeyMetadata") or {}
        if str(meta.get("KeyManager") or "").upper() != "CUSTOMER":
            continue
        if str(meta.get("KeyState") or "") != "Enabled":
            continue
        cmks_checked += 1
        try:
            rot = kms_client.get_key_rotation_status(KeyId=kid) or {}
            rot_enabled = bool(rot.get("KeyRotationEnabled"))
        except Exception:
            rot_enabled = False
        if not rot_enabled:
            findings.append({
                "severity": "high",
                "type": "aws_kms_cmk_rotation_disabled",
                "region": region,
                "resource_id": kid,
            })

    alarms = (cloudwatch_client.describe_alarms() or {}).get("MetricAlarms") or []
    alarms_checked = len(alarms)
    if alarms_checked == 0:
        findings.append({
            "severity": "medium",
            "type": "aws_cloudwatch_no_alarms_configured",
            "region": region,
            "resource_id": "cloudwatch-alarms",
        })
    else:
        for al in alarms:
            aname = str(al.get("AlarmName") or "")
            if not bool(al.get("ActionsEnabled", True)) or not (al.get("AlarmActions") or []):
                findings.append({
                    "severity": "medium",
                    "type": "aws_cloudwatch_alarm_no_actions",
                    "region": region,
                    "resource_id": aname,
                })

    for fs in (efs_client.describe_file_systems() or {}).get("FileSystems") or []:
        efs_checked += 1
        fsid = str(fs.get("FileSystemId") or "")
        if not bool(fs.get("Encrypted")):
            findings.append({
                "severity": "high",
                "type": "aws_efs_filesystem_unencrypted",
                "region": region,
                "resource_id": fsid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_kms_rot_cw_alarms_efs_enc_posture.v1",
        "region": region,
        "cmks_checked": cmks_checked,
        "alarms_checked": alarms_checked,
        "efs_checked": efs_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _graf_ver_parts(v: str) -> tuple[int, int, int]:
    import re as _re
    nums = [int(x) for x in _re.findall(r"\d+", str(v or ""))[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def fetch_grafana_server_releases(
    *,
    timeout_s: float = 15.0,
    max_bytes: int = 2 * 1024 * 1024,
    transport: object = None,
) -> dict:
    """Fetch official zero-key Grafana Server release catalog from grafana.com."""
    import re as _re
    import httpx

    url = "https://grafana.com/api/grafana/versions"
    headers = {
        "User-Agent": "MMIT-Server-Auditor/1.0",
        "Accept": "application/json",
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    else:
        resp = httpx.get(url, timeout=float(timeout_s), follow_redirects=False, headers=headers)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"Grafana versions response exceeds {max_bytes} bytes")
    data = resp.json()
    items = data.get("items") if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise ValueError("unexpected Grafana versions payload")

    latest_by_series: dict[str, dict] = {}
    latest_stable = ""
    for row in items:
        if not isinstance(row, dict):
            continue
        ver = str(row.get("version") or "").strip()
        if not _re.fullmatch(r"\d+\.\d+\.\d+", ver):
            continue
        maj, minor, patch = _graf_ver_parts(ver)
        series = f"{maj}.{minor}"
        prev = latest_by_series.get(series)
        if prev is None or _graf_ver_parts(ver) > _graf_ver_parts(prev["version"]):
            latest_by_series[series] = {
                "series": series,
                "version": ver,
                "release_date": str(row.get("releaseDate") or ""),
            }
        if not latest_stable or _graf_ver_parts(ver) > _graf_ver_parts(latest_stable):
            latest_stable = ver

    return {
        "schema": "mmit.server.grafana_releases.v1",
        "total_items": len(items),
        "latest_stable": latest_stable,
        "series_count": len(latest_by_series),
        "latest_by_series": latest_by_series,
    }


def audit_grafana_server_fleet_drift(
    installed_hosts: list[dict],
    *,
    latest_stable: str,
    latest_by_series: dict[str, dict],
) -> dict:
    """Audit Grafana observability servers against official stable major/minor/patch releases."""
    findings: list[dict] = []
    lat_maj, lat_min, _ = _graf_ver_parts(latest_stable)

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown")
        installed = str(item.get("installed_version") or "").strip()
        maj, minor, patch = _graf_ver_parts(installed)
        series = f"{maj}.{minor}"
        ser_info = (latest_by_series or {}).get(series)
        if maj <= lat_maj - 2:
            findings.append({
                "severity": "critical",
                "type": "eol_grafana_major_version",
                "host": host,
                "installed_version": installed,
                "latest_stable": latest_stable,
            })
        elif maj < lat_maj:
            findings.append({
                "severity": "high",
                "type": "major_grafana_version_drift",
                "host": host,
                "installed_version": installed,
                "latest_stable": latest_stable,
            })
        elif isinstance(ser_info, dict):
            _, _, ser_patch = _graf_ver_parts(str(ser_info.get("version") or ""))
            if patch < ser_patch:
                findings.append({
                    "severity": "high" if (ser_patch - patch) >= 3 else "medium",
                    "type": "grafana_series_patch_drift",
                    "host": host,
                    "series": series,
                    "installed_version": installed,
                    "latest_in_series": str(ser_info.get("version") or ""),
                })
            elif minor < lat_min:
                findings.append({
                    "severity": "medium",
                    "type": "grafana_minor_series_behind",
                    "host": host,
                    "series": series,
                    "installed_version": installed,
                    "latest_stable": latest_stable,
                })
        else:
            findings.append({
                "severity": "medium",
                "type": "unknown_grafana_series",
                "host": host,
                "installed_version": installed,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.grafana_fleet_drift.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_backup_codebuild_eventbridge_posture(
    *,
    backup_client: object,
    codebuild_client: object,
    events_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS Backup Vault WORM lock/encryption, CodeBuild privileged/logging, and EventBridge wildcard policies.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    import json as _json

    findings: list[dict] = []
    vaults_checked = 0
    projects_checked = 0
    buses_checked = 0

    for v in (backup_client.list_backup_vaults() or {}).get("BackupVaultList") or []:
        vaults_checked += 1
        vname = str(v.get("BackupVaultName") or "")
        if not v.get("EncryptionKeyArn"):
            findings.append({
                "severity": "high",
                "type": "aws_backup_vault_unencrypted",
                "region": region,
                "resource_id": vname,
            })
        if not bool(v.get("Locked")):
            findings.append({
                "severity": "medium",
                "type": "aws_backup_vault_unlocked",
                "region": region,
                "resource_id": vname,
            })

    proj_names = (codebuild_client.list_projects() or {}).get("projects") or []
    if proj_names:
        projs = (codebuild_client.batch_get_projects(names=proj_names) or {}).get("projects") or []
        for p in projs:
            projects_checked += 1
            pname = str(p.get("name") or "")
            env = p.get("environment") or {}
            if bool(env.get("privilegedMode")):
                findings.append({
                    "severity": "high",
                    "type": "aws_codebuild_privileged_mode_enabled",
                    "region": region,
                    "resource_id": pname,
                })
            cw_logs = (p.get("logsConfig") or {}).get("cloudWatchLogs") or {}
            if str(cw_logs.get("status") or "DISABLED").upper() != "ENABLED":
                findings.append({
                    "severity": "medium",
                    "type": "aws_codebuild_logs_disabled",
                    "region": region,
                    "resource_id": pname,
                })

    for bus in (events_client.list_event_buses() or {}).get("EventBuses") or []:
        buses_checked += 1
        bname = str(bus.get("Name") or "")
        pol_raw = str(bus.get("Policy") or "")
        if not pol_raw and bname:
            try:
                pol_raw = str((events_client.describe_event_bus(Name=bname) or {}).get("Policy") or "")
            except Exception:
                pol_raw = ""
        if not pol_raw:
            continue
        try:
            pol_doc = _json.loads(pol_raw)
        except Exception:
            pol_doc = {}
        stmts = pol_doc.get("Statement") if isinstance(pol_doc, dict) else []
        if isinstance(stmts, dict):
            stmts = [stmts]
        for st in stmts or []:
            if not isinstance(st, dict) or str(st.get("Effect") or "").lower() != "allow":
                continue
            princ = st.get("Principal")
            is_star = princ == "*" or (isinstance(princ, dict) and ("*" in str(princ.get("AWS") or "")))
            if is_star and not st.get("Condition"):
                findings.append({
                    "severity": "critical",
                    "type": "aws_eventbridge_bus_public_wildcard_policy",
                    "region": region,
                    "resource_id": bname,
                })
                break

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_backup_cb_events_posture.v1",
        "region": region,
        "vaults_checked": vaults_checked,
        "projects_checked": projects_checked,
        "buses_checked": buses_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_mariadb_major_releases(
    *,
    timeout_s: float = 12.0,
    max_bytes: int = 128 * 1024,
    transport: object = None,
) -> dict:
    """Fetch official zero-key MariaDB Foundation major release status, LTS type, and EOL dates."""
    import httpx

    url = "https://downloads.mariadb.org/rest-api/mariadb/"
    headers = {
        "User-Agent": "MMIT-Server-Auditor/1.0",
        "Accept": "application/json",
    }
    if transport is not None:
        with httpx.Client(transport=transport, timeout=float(timeout_s), follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    else:
        resp = httpx.get(url, timeout=float(timeout_s), follow_redirects=False, headers=headers)

    resp.raise_for_status()
    raw = resp.content
    if len(raw) > int(max_bytes):
        raise ValueError(f"MariaDB REST API response exceeds {max_bytes} bytes")
    data = resp.json()
    rels = data.get("major_releases") if isinstance(data, dict) else None
    if not isinstance(rels, list) or not rels:
        raise ValueError("unexpected MariaDB REST API payload")

    by_series: dict[str, dict] = {}
    lts_series: list[str] = []
    for row in rels:
        if not isinstance(row, dict) or not row.get("release_id"):
            continue
        rid = str(row.get("release_id") or "").strip()
        status = str(row.get("release_status") or "").strip()
        stype = str(row.get("release_support_type") or "").strip()
        eol = str(row.get("release_eol_date") or "").strip()
        by_series[rid] = {
            "release_id": rid,
            "release_status": status,
            "release_support_type": stype,
            "release_eol_date": eol,
        }
        if "long term" in stype.lower() and status.lower() == "stable":
            lts_series.append(rid)

    return {
        "schema": "mmit.server.mariadb_major_releases.v1",
        "release_count": len(by_series),
        "lts_series": lts_series,
        "by_series": by_series,
    }


def audit_mariadb_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_series: dict[str, dict],
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit MariaDB database servers against official Stable/LTS/Rolling/Preview and EOL status."""
    import re as _re

    findings: list[dict] = []
    today = str(as_of_date or "2026-12-28")[:10]

    for item in installed_hosts or []:
        host = str(item.get("host") or "unknown")
        installed = str(item.get("installed_version") or "").strip()
        nums = _re.findall(r"\d+", installed)
        ser = f"{nums[0]}.{nums[1]}" if len(nums) >= 2 else ""
        info = (by_series or {}).get(ser)
        if not isinstance(info, dict):
            findings.append({
                "severity": "critical",
                "type": "eol_or_unsupported_mariadb_series",
                "host": host,
                "series": ser,
                "installed_version": installed,
            })
            continue

        status = str(info.get("release_status") or "").lower()
        stype = str(info.get("release_support_type") or "").lower()
        eol = str(info.get("release_eol_date") or "")
        if eol and today > eol:
            findings.append({
                "severity": "critical",
                "type": "eol_mariadb_series",
                "host": host,
                "series": ser,
                "installed_version": installed,
                "eol_date": eol,
            })
        elif status in ("preview", "rc", "alpha", "beta"):
            findings.append({
                "severity": "high",
                "type": "prerelease_mariadb_in_production",
                "host": host,
                "series": ser,
                "installed_version": installed,
                "release_status": status,
            })
        elif "long term" not in stype:
            findings.append({
                "severity": "medium",
                "type": "non_lts_rolling_mariadb_series",
                "host": host,
                "series": ser,
                "installed_version": installed,
                "support_type": str(info.get("release_support_type") or ""),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.mariadb_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_guardduty_config_ecr_lifecycle_posture(
    *,
    guardduty_client: object,
    config_client: object,
    ecr_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS GuardDuty detector/frequency, AWS Config recorder status, and ECR lifecycle policies.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    detectors_checked = 0
    recorders_checked = 0
    repos_checked = 0

    det_ids = (guardduty_client.list_detectors() or {}).get("DetectorIds") or []
    if not det_ids:
        findings.append({
            "severity": "critical",
            "type": "aws_guardduty_not_enabled",
            "region": region,
            "resource_id": "guardduty",
        })
    else:
        for did in det_ids:
            detectors_checked += 1
            det = guardduty_client.get_detector(DetectorId=did) or {}
            if str(det.get("Status") or "").upper() != "ENABLED":
                findings.append({
                    "severity": "high",
                    "type": "aws_guardduty_detector_disabled",
                    "region": region,
                    "resource_id": str(did),
                })
            freq = str(det.get("FindingPublishingFrequency") or "").upper()
            if freq == "SIX_HOURS":
                findings.append({
                    "severity": "medium",
                    "type": "aws_guardduty_slow_publishing",
                    "region": region,
                    "resource_id": str(did),
                    "frequency": freq,
                })

    recs = (config_client.describe_configuration_recorders() or {}).get("ConfigurationRecorders") or []
    if not recs:
        findings.append({
            "severity": "high",
            "type": "aws_config_recorder_missing",
            "region": region,
            "resource_id": "aws-config",
        })
    else:
        statuses = {
            str(s.get("name") or ""): bool(s.get("recording"))
            for s in ((config_client.describe_configuration_recorder_status() or {}).get("ConfigurationRecordersStatus") or [])
        }
        for r in recs:
            recorders_checked += 1
            rname = str(r.get("name") or "")
            if not statuses.get(rname, False):
                findings.append({
                    "severity": "high",
                    "type": "aws_config_recorder_stopped",
                    "region": region,
                    "resource_id": rname,
                })

    for repo in (ecr_client.describe_repositories() or {}).get("repositories") or []:
        repos_checked += 1
        rname = str(repo.get("repositoryName") or "")
        try:
            lp = ecr_client.get_lifecycle_policy(repositoryName=rname) or {}
            has_lp = bool(lp.get("lifecyclePolicyText"))
        except Exception:
            has_lp = False
        if not has_lp:
            findings.append({
                "severity": "medium",
                "type": "aws_ecr_repo_missing_lifecycle_policy",
                "region": region,
                "resource_id": rname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_guardduty_config_ecr_lp_posture.v1",
        "region": region,
        "detectors_checked": detectors_checked,
        "recorders_checked": recorders_checked,
        "repos_checked": repos_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_adoptium_temurin_releases(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Eclipse Adoptium / Temurin OpenJDK release & LTS metadata."""
    import httpx

    url = "https://api.adoptium.net/v3/info/available_releases"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("adoptium_releases_response_too_large")
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("adoptium_releases_unexpected_payload")

    lts = sorted(int(x) for x in (data.get("available_lts_releases") or []))
    avail = sorted(int(x) for x in (data.get("available_releases") or []))
    return {
        "schema": "mmit.server.adoptium_openjdk_releases.v1",
        "source_url": url,
        "available_lts_releases": lts,
        "available_releases": avail,
        "most_recent_lts": int(data.get("most_recent_lts") or (lts[-1] if lts else 0)),
        "most_recent_feature_release": int(data.get("most_recent_feature_release") or (avail[-1] if avail else 0)),
        "tip_version": int(data.get("tip_version") or 0),
    }


def _parse_java_major(version_str: str) -> int:
    import re as _re

    s = str(version_str or "").strip()
    m = _re.match(r"^1\.(\d+)", s)
    if m:
        return int(m.group(1))
    m2 = _re.match(r"^(\d+)", s)
    return int(m2.group(1)) if m2 else 0


def audit_openjdk_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    release_info: dict | None = None,
    min_lts_major: int = 17,
) -> dict:
    """Audit server fleet OpenJDK/Temurin runtimes against live Adoptium LTS & release data."""
    info = release_info if isinstance(release_info, dict) else fetch_adoptium_temurin_releases()
    lts_set = {int(x) for x in (info.get("available_lts_releases") or [])}
    avail_set = {int(x) for x in (info.get("available_releases") or [])}
    tip_ver = int(info.get("tip_version") or 0)

    findings: list[dict] = []
    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        major = _parse_java_major(ver)
        is_ea = "-ea" in ver.lower() or (tip_ver > 0 and major >= tip_ver)
        if is_ea:
            findings.append({
                "severity": "high",
                "type": "java_ea_tip_in_production",
                "host": host,
                "installed_version": ver,
                "major": major,
            })
        elif major <= 0 or major not in avail_set:
            findings.append({
                "severity": "critical",
                "type": "java_eol_or_unsupported_major",
                "host": host,
                "installed_version": ver,
                "major": major,
            })
        elif major in lts_set:
            if major < int(min_lts_major):
                findings.append({
                    "severity": "high",
                    "type": "java_legacy_lts_below_baseline",
                    "host": host,
                    "installed_version": ver,
                    "major": major,
                    "min_lts_major": int(min_lts_major),
                })
        else:
            findings.append({
                "severity": "medium",
                "type": "java_non_lts_feature_release",
                "host": host,
                "installed_version": ver,
                "major": major,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.openjdk_fleet_lifecycle.v1",
        "hosts_audited": len(installed_hosts or []),
        "most_recent_lts": int(info.get("most_recent_lts") or 0),
        "min_lts_major": int(min_lts_major),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_elasticache_cwlogs_flowlogs_posture(
    *,
    elasticache_client: object,
    logs_client: object,
    ec2_client: object,
    region: str = "us-east-1",
    min_log_retention_days: int = 30,
    vpc_ids: list[str] | None = None,
) -> dict:
    """Audit AWS ElastiCache encryption/HA, CloudWatch Logs retention/KMS, and VPC Flow Logs.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    replication_groups_checked = 0
    log_groups_checked = 0
    vpcs_checked = 0

    for rg in (elasticache_client.describe_replication_groups() or {}).get("ReplicationGroups") or []:
        replication_groups_checked += 1
        rg_id = str(rg.get("ReplicationGroupId") or "")
        if not bool(rg.get("AtRestEncryptionEnabled")):
            findings.append({
                "severity": "high",
                "type": "aws_elasticache_no_at_rest_encryption",
                "region": region,
                "resource_id": rg_id,
            })
        if not bool(rg.get("TransitEncryptionEnabled")):
            findings.append({
                "severity": "high",
                "type": "aws_elasticache_no_transit_encryption",
                "region": region,
                "resource_id": rg_id,
            })
        if str(rg.get("AutomaticFailover") or "").lower() != "enabled":
            findings.append({
                "severity": "medium",
                "type": "aws_elasticache_no_auto_failover",
                "region": region,
                "resource_id": rg_id,
            })

    for lg in (logs_client.describe_log_groups() or {}).get("logGroups") or []:
        log_groups_checked += 1
        lg_name = str(lg.get("logGroupName") or "")
        ret = lg.get("retentionInDays")
        if ret is None:
            findings.append({
                "severity": "medium",
                "type": "aws_cwlogs_missing_retention_policy",
                "region": region,
                "resource_id": lg_name,
            })
        elif int(ret) < int(min_log_retention_days):
            findings.append({
                "severity": "medium",
                "type": "aws_cwlogs_short_retention_policy",
                "region": region,
                "resource_id": lg_name,
                "retention_days": int(ret),
            })
        if not lg.get("kmsKeyId"):
            findings.append({
                "severity": "medium",
                "type": "aws_cwlogs_no_kms_encryption",
                "region": region,
                "resource_id": lg_name,
            })

    if vpc_ids is not None:
        target_vpcs = [str(v) for v in vpc_ids]
    else:
        target_vpcs = [
            str(v.get("VpcId") or "")
            for v in ((ec2_client.describe_vpcs() or {}).get("Vpcs") or [])
            if v.get("VpcId")
        ]

    flow_by_vpc: dict[str, list[dict]] = {}
    for fl in (ec2_client.describe_flow_logs() or {}).get("FlowLogs") or []:
        rid = str(fl.get("ResourceId") or "")
        if str(fl.get("FlowLogStatus") or "").upper() == "ACTIVE":
            flow_by_vpc.setdefault(rid, []).append(fl)

    for vid in target_vpcs:
        vpcs_checked += 1
        active = flow_by_vpc.get(vid) or []
        if not active:
            findings.append({
                "severity": "high",
                "type": "aws_vpc_missing_flow_logs",
                "region": region,
                "resource_id": vid,
            })
        elif not any(str(fl.get("TrafficType") or "").upper() == "ALL" for fl in active):
            findings.append({
                "severity": "medium",
                "type": "aws_vpc_flow_logs_partial_traffic",
                "region": region,
                "resource_id": vid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_elasticache_cwlogs_flowlogs_posture.v1",
        "region": region,
        "replication_groups_checked": replication_groups_checked,
        "log_groups_checked": log_groups_checked,
        "vpcs_checked": vpcs_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_python_peps_release_cycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Official Python PEPs Release Cycle JSON (peps.python.org)."""
    import httpx

    url = "https://peps.python.org/api/release-cycle.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("python_release_cycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, dict):
        raise ValueError("python_release_cycle_unexpected_payload")

    by_series: dict[str, dict] = {}
    bugfix_series: list[str] = []
    security_series: list[str] = []
    for series, meta in raw.items():
        if not isinstance(meta, dict):
            continue
        status = str(meta.get("status") or "").lower()
        by_series[str(series)] = {
            "series": str(series),
            "status": status,
            "first_release": str(meta.get("first_release") or ""),
            "end_of_life": str(meta.get("end_of_life") or ""),
            "pep": meta.get("pep"),
        }
        if status == "bugfix":
            bugfix_series.append(str(series))
        elif status == "security":
            security_series.append(str(series))

    return {
        "schema": "mmit.server.python_peps_release_cycle.v1",
        "source_url": url,
        "series_count": len(by_series),
        "bugfix_series": sorted(bugfix_series, reverse=True),
        "security_series": sorted(security_series, reverse=True),
        "by_series": by_series,
    }


def audit_python_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_series: dict | None = None,
) -> dict:
    """Audit server fleet Python runtimes against official peps.python.org release-cycle data."""
    import re as _re

    series_map = by_series if isinstance(by_series, dict) else fetch_python_peps_release_cycle()["by_series"]
    findings: list[dict] = []
    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        series = m.group(1) if m else ""
        info = series_map.get(series) if series else None
        if not info:
            findings.append({
                "severity": "critical",
                "type": "python_eol_or_unknown_series",
                "host": host,
                "installed_version": ver,
                "series": series,
            })
            continue
        status = str(info.get("status") or "").lower()
        if status == "end-of-life":
            findings.append({
                "severity": "critical",
                "type": "python_eol_series",
                "host": host,
                "installed_version": ver,
                "series": series,
                "end_of_life": str(info.get("end_of_life") or ""),
            })
        elif status in ("feature", "prerelease"):
            findings.append({
                "severity": "high",
                "type": "python_prerelease_in_production",
                "host": host,
                "installed_version": ver,
                "series": series,
                "status": status,
            })
        elif status == "security":
            findings.append({
                "severity": "medium",
                "type": "python_security_only_series",
                "host": host,
                "installed_version": ver,
                "series": series,
                "end_of_life": str(info.get("end_of_life") or ""),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.python_fleet_lifecycle.v1",
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ebs_default_eks_aurora_posture(
    *,
    ec2_client: object,
    eks_client: object,
    rds_client: object,
    region: str = "us-east-1",
    min_backup_retention_days: int = 7,
) -> dict:
    """Audit AWS EC2 EBS default encryption, EKS control-plane hardening, and Aurora clusters.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    eks_checked = 0
    aurora_checked = 0

    ebs_dflt = bool((ec2_client.get_ebs_encryption_by_default() or {}).get("EbsEncryptionByDefault"))
    if not ebs_dflt:
        findings.append({
            "severity": "high",
            "type": "aws_ec2_ebs_default_encryption_disabled",
            "region": region,
            "resource_id": f"ec2/{region}",
        })

    for cname in (eks_client.list_clusters() or {}).get("clusters") or []:
        eks_checked += 1
        cl = (eks_client.describe_cluster(name=cname) or {}).get("cluster") or {}
        vpc_cfg = cl.get("resourcesVpcConfig") or {}
        pub = bool(vpc_cfg.get("endpointPublicAccess"))
        cidrs = vpc_cfg.get("publicAccessCidrs") or []
        if pub and (not cidrs or "0.0.0.0/0" in cidrs):
            findings.append({
                "severity": "critical",
                "type": "aws_eks_public_endpoint_unrestricted",
                "region": region,
                "resource_id": str(cname),
            })
        log_entries = ((cl.get("logging") or {}).get("clusterLogging") or [])
        enabled_types: set[str] = set()
        for le in log_entries:
            if isinstance(le, dict) and bool(le.get("enabled")):
                enabled_types.update(str(t) for t in (le.get("types") or []))
        if not {"audit", "authenticator"}.issubset(enabled_types):
            findings.append({
                "severity": "medium",
                "type": "aws_eks_control_plane_logging_incomplete",
                "region": region,
                "resource_id": str(cname),
            })
        enc_cfg = cl.get("encryptionConfig") or []
        has_secrets_kms = any(
            isinstance(ec, dict) and "secrets" in (ec.get("resources") or [])
            for ec in enc_cfg
        )
        if not has_secrets_kms:
            findings.append({
                "severity": "high",
                "type": "aws_eks_secrets_encryption_disabled",
                "region": region,
                "resource_id": str(cname),
            })

    for dbcl in (rds_client.describe_db_clusters() or {}).get("DBClusters") or []:
        aurora_checked += 1
        cid = str(dbcl.get("DBClusterIdentifier") or "")
        if not bool(dbcl.get("StorageEncrypted")):
            findings.append({
                "severity": "high",
                "type": "aws_aurora_cluster_not_encrypted",
                "region": region,
                "resource_id": cid,
            })
        if not bool(dbcl.get("DeletionProtection")):
            findings.append({
                "severity": "medium",
                "type": "aws_aurora_deletion_protection_disabled",
                "region": region,
                "resource_id": cid,
            })
        ret = int(dbcl.get("BackupRetentionPeriod") or 0)
        if ret < int(min_backup_retention_days):
            findings.append({
                "severity": "medium",
                "type": "aws_aurora_short_backup_retention",
                "region": region,
                "resource_id": cid,
                "retention_days": ret,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ebsdflt_eks_aurora_posture.v1",
        "region": region,
        "ebs_default_encryption": ebs_dflt,
        "eks_clusters_checked": eks_checked,
        "aurora_clusters_checked": aurora_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_ubuntu_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Ubuntu LTS & interim release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/ubuntu.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("ubuntu_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("ubuntu_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    lts_cycles: list[str] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        is_lts = bool(item.get("lts"))
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "lts": is_lts,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "codename": str(item.get("codename") or ""),
        }
        if is_lts:
            lts_cycles.append(cycle)

    return {
        "schema": "mmit.server.ubuntu_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "lts_cycles": lts_cycles,
        "by_cycle": by_cycle,
    }


def audit_ubuntu_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Ubuntu server fleet against live Ubuntu LTS & EOL lifecycle data."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_ubuntu_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({
                "severity": "critical",
                "type": "ubuntu_eol_or_unknown_cycle",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
            })
            continue
        eol_str = str(info.get("eol") or "")
        is_eol = bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today)
        if is_eol:
            findings.append({
                "severity": "critical",
                "type": "ubuntu_eol_release",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
                "eol_date": eol_str,
            })
            continue
        if not bool(info.get("lts")):
            findings.append({
                "severity": "medium",
                "type": "ubuntu_non_lts_interim_on_server",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
            })
        latest = str(info.get("latest") or "")
        if latest and ver != latest and _re.match(r"^\d+\.\d+\.\d+$", latest):
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({
                    "severity": "medium",
                    "type": "ubuntu_point_release_drift",
                    "host": host,
                    "installed_version": ver,
                    "latest_version": latest,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.ubuntu_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_ecs_taskdef_ecr_opensearch_posture(
    *,
    ecs_client: object,
    ecr_client: object,
    opensearch_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS ECS task-definition hardening, ECR immutability/scanning, and OpenSearch domains.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    task_defs_checked = 0
    repos_checked = 0
    domains_checked = 0

    for td_arn in (ecs_client.list_task_definitions() or {}).get("taskDefinitionArns") or []:
        task_defs_checked += 1
        td = (ecs_client.describe_task_definition(taskDefinition=td_arn) or {}).get("taskDefinition") or {}
        fam = str(td.get("family") or td_arn)
        for c in td.get("containerDefinitions") or []:
            cname = str(c.get("name") or "container")
            rid = f"{fam}/{cname}"
            if bool(c.get("privileged")):
                findings.append({
                    "severity": "critical",
                    "type": "aws_ecs_container_privileged",
                    "region": region,
                    "resource_id": rid,
                })
            if not bool(c.get("readonlyRootFilesystem")):
                findings.append({
                    "severity": "medium",
                    "type": "aws_ecs_container_writable_rootfs",
                    "region": region,
                    "resource_id": rid,
                })
            if not c.get("logConfiguration"):
                findings.append({
                    "severity": "medium",
                    "type": "aws_ecs_container_missing_log_config",
                    "region": region,
                    "resource_id": rid,
                })

    for repo in (ecr_client.describe_repositories() or {}).get("repositories") or []:
        repos_checked += 1
        rname = str(repo.get("repositoryName") or "")
        if str(repo.get("imageTagMutability") or "").upper() != "IMMUTABLE":
            findings.append({
                "severity": "medium",
                "type": "aws_ecr_mutable_image_tags",
                "region": region,
                "resource_id": rname,
            })
        if not bool((repo.get("imageScanningConfiguration") or {}).get("scanOnPush")):
            findings.append({
                "severity": "high",
                "type": "aws_ecr_scan_on_push_disabled",
                "region": region,
                "resource_id": rname,
            })

    for dom in (opensearch_client.list_domain_names() or {}).get("DomainNames") or []:
        dname = str(dom.get("DomainName") or "")
        if not dname:
            continue
        domains_checked += 1
        st = (opensearch_client.describe_domain(DomainName=dname) or {}).get("DomainStatus") or {}
        if not bool((st.get("EncryptionAtRestOptions") or {}).get("Enabled")):
            findings.append({
                "severity": "high",
                "type": "aws_opensearch_no_at_rest_encryption",
                "region": region,
                "resource_id": dname,
            })
        if not bool((st.get("NodeToNodeEncryptionOptions") or {}).get("Enabled")):
            findings.append({
                "severity": "high",
                "type": "aws_opensearch_no_node_to_node_encryption",
                "region": region,
                "resource_id": dname,
            })
        ep = st.get("DomainEndpointOptions") or {}
        if not bool(ep.get("EnforceHTTPS")):
            findings.append({
                "severity": "high",
                "type": "aws_opensearch_https_not_enforced",
                "region": region,
                "resource_id": dname,
            })
        tls_pol = str(ep.get("TLSSecurityPolicy") or "")
        if tls_pol and "1-0" in tls_pol:
            findings.append({
                "severity": "medium",
                "type": "aws_opensearch_legacy_tls_policy",
                "region": region,
                "resource_id": dname,
                "tls_policy": tls_pol,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_ecstd_ecr_opensearch_posture.v1",
        "region": region,
        "task_defs_checked": task_defs_checked,
        "repos_checked": repos_checked,
        "domains_checked": domains_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_rocky_linux_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Rocky Linux release & EOL lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/rocky-linux.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("rocky_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("rocky_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
        }

    return {
        "schema": "mmit.server.rocky_linux_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_rocky_linux_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Rocky Linux server fleet against live Rocky Linux release & EOL lifecycle data."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_rocky_linux_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({
                "severity": "critical",
                "type": "rocky_eol_or_unknown_cycle",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
            })
            continue
        eol_str = str(info.get("eol") or "")
        is_eol = bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today)
        if is_eol:
            findings.append({
                "severity": "critical",
                "type": "rocky_eol_release",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
                "eol_date": eol_str,
            })
            continue
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:2])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:2])
            if v_nums < l_nums:
                findings.append({
                    "severity": "medium",
                    "type": "rocky_minor_release_drift",
                    "host": host,
                    "installed_version": ver,
                    "latest_version": latest,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.rocky_linux_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_mq_codepipeline_emr_posture(
    *,
    mq_client: object,
    codepipeline_client: object,
    emr_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS MQ brokers, CodePipeline KMS artifact encryption, and EMR cluster security/logging.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    brokers_checked = 0
    pipelines_checked = 0
    emr_clusters_checked = 0

    for b in (mq_client.list_brokers() or {}).get("BrokerSummaries") or []:
        bid = str(b.get("BrokerId") or "")
        if not bid:
            continue
        brokers_checked += 1
        det = mq_client.describe_broker(BrokerId=bid) or {}
        bname = str(det.get("BrokerName") or bid)
        if bool(det.get("PubliclyAccessible")):
            findings.append({
                "severity": "critical",
                "type": "aws_mq_broker_publicly_accessible",
                "region": region,
                "resource_id": bname,
            })
        if not bool(det.get("AutoMinorVersionUpgrade")):
            findings.append({
                "severity": "medium",
                "type": "aws_mq_auto_minor_upgrade_disabled",
                "region": region,
                "resource_id": bname,
            })
        logs_cfg = det.get("Logs") or {}
        if not bool(logs_cfg.get("Audit")) or not bool(logs_cfg.get("General")):
            findings.append({
                "severity": "medium",
                "type": "aws_mq_audit_or_general_logs_disabled",
                "region": region,
                "resource_id": bname,
            })

    for p in (codepipeline_client.list_pipelines() or {}).get("pipelines") or []:
        pname = str(p.get("name") or "")
        if not pname:
            continue
        pipelines_checked += 1
        pipe = (codepipeline_client.get_pipeline(name=pname) or {}).get("pipeline") or {}
        store = pipe.get("artifactStore") or {}
        stores = pipe.get("artifactStores") or {}
        has_kms = bool(store.get("encryptionKey")) or (
            bool(stores) and all(bool((s or {}).get("encryptionKey")) for s in stores.values())
        )
        if not has_kms:
            findings.append({
                "severity": "high",
                "type": "aws_codepipeline_artifact_store_no_kms",
                "region": region,
                "resource_id": pname,
            })

    for cl in (emr_client.list_clusters() or {}).get("Clusters") or []:
        cid = str(cl.get("Id") or "")
        if not cid:
            continue
        emr_clusters_checked += 1
        det = (emr_client.describe_cluster(ClusterId=cid) or {}).get("Cluster") or {}
        cname = str(det.get("Name") or cid)
        if not det.get("SecurityConfiguration"):
            findings.append({
                "severity": "high",
                "type": "aws_emr_missing_security_configuration",
                "region": region,
                "resource_id": cname,
            })
        if not det.get("LogUri"):
            findings.append({
                "severity": "medium",
                "type": "aws_emr_missing_s3_log_uri",
                "region": region,
                "resource_id": cname,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_mq_codepipeline_emr_posture.v1",
        "region": region,
        "brokers_checked": brokers_checked,
        "pipelines_checked": pipelines_checked,
        "emr_clusters_checked": emr_clusters_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_nginx_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Nginx mainline & stable release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/nginx.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("nginx_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("nginx_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
        }

    return {
        "schema": "mmit.server.nginx_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_nginx_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Nginx web/reverse-proxy server fleet against live release lifecycle data."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_nginx_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({
                "severity": "critical",
                "type": "nginx_eol_or_unknown_cycle",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
            })
            continue
        eol_str = str(info.get("eol") or "")
        is_eol = bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today)
        if is_eol:
            findings.append({
                "severity": "critical",
                "type": "nginx_eol_branch",
                "host": host,
                "installed_version": ver,
                "cycle": cycle,
                "eol_date": eol_str,
            })
            continue
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({
                    "severity": "medium",
                    "type": "nginx_patch_drift",
                    "host": host,
                    "installed_version": ver,
                    "latest_version": latest,
                })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.nginx_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_subnet_lambda_env_rds_monitoring_posture(
    *,
    ec2_client: object,
    lambda_client: object,
    rds_client: object,
    region: str = "us-east-1",
    subnet_ids: list[str] | None = None,
) -> dict:
    """Audit AWS EC2 subnet auto-public-IP, Lambda env-var KMS encryption, and RDS monitoring/upgrades.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    subnets_checked = 0
    functions_checked = 0
    rds_checked = 0

    sn_resp = (
        ec2_client.describe_subnets(SubnetIds=subnet_ids)
        if subnet_ids is not None
        else ec2_client.describe_subnets()
    ) or {}
    for sn in sn_resp.get("Subnets") or []:
        subnets_checked += 1
        sid = str(sn.get("SubnetId") or "")
        if bool(sn.get("MapPublicIpOnLaunch")):
            findings.append({
                "severity": "medium",
                "type": "aws_ec2_subnet_auto_assign_public_ip",
                "region": region,
                "resource_id": sid,
            })

    sensitive_tokens = ("PASSWORD", "SECRET", "API_KEY", "TOKEN", "PRIVATE_KEY")
    for fn in (lambda_client.list_functions() or {}).get("Functions") or []:
        functions_checked += 1
        fname = str(fn.get("FunctionName") or "")
        env_vars = (fn.get("Environment") or {}).get("Variables") or {}
        has_kms = bool(fn.get("KMSKeyArn"))
        if env_vars and not has_kms:
            sensitive_keys = [
                k for k in env_vars.keys()
                if any(tok in str(k).upper() for tok in sensitive_tokens)
            ]
            if sensitive_keys:
                findings.append({
                    "severity": "high",
                    "type": "aws_lambda_sensitive_env_no_kms",
                    "region": region,
                    "resource_id": fname,
                    "keys": sorted(sensitive_keys),
                })

    for db in (rds_client.describe_db_instances() or {}).get("DBInstances") or []:
        rds_checked += 1
        dbid = str(db.get("DBInstanceIdentifier") or "")
        if not bool(db.get("AutoMinorVersionUpgrade")):
            findings.append({
                "severity": "medium",
                "type": "aws_rds_auto_minor_upgrade_disabled",
                "region": region,
                "resource_id": dbid,
            })
        if not bool(db.get("CopyTagsToSnapshot")):
            findings.append({
                "severity": "medium",
                "type": "aws_rds_copy_tags_to_snapshot_disabled",
                "region": region,
                "resource_id": dbid,
            })
        if int(db.get("MonitoringInterval") or 0) <= 0:
            findings.append({
                "severity": "medium",
                "type": "aws_rds_enhanced_monitoring_disabled",
                "region": region,
                "resource_id": dbid,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_subnet_lambda_rdsmon_posture.v1",
        "region": region,
        "subnets_checked": subnets_checked,
        "functions_checked": functions_checked,
        "rds_instances_checked": rds_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_haproxy_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key HAProxy release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/haproxy.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("haproxy_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("haproxy_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": bool(item.get("lts")),
        }

    return {
        "schema": "mmit.server.haproxy_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_haproxy_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit HAProxy load-balancer fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_haproxy_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "haproxy_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "haproxy_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "haproxy_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "medium", "type": "haproxy_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.haproxy_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_kmsrot_smrot_imdsv2_posture(
    *,
    kms_client: object,
    secretsmanager_client: object,
    ec2_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS KMS customer-key rotation, Secrets Manager rotation, and EC2 IMDSv2 enforcement.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    keys_checked = 0
    secrets_checked = 0
    instances_checked = 0

    for k in (kms_client.list_keys() or {}).get("Keys") or []:
        kid = str(k.get("KeyId") or "")
        meta = (kms_client.describe_key(KeyId=kid) or {}).get("KeyMetadata") or {}
        if str(meta.get("KeyManager") or "") != "CUSTOMER":
            continue
        if str(meta.get("KeyState") or "") != "Enabled":
            continue
        if str(meta.get("KeySpec") or "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
            continue
        keys_checked += 1
        rot = kms_client.get_key_rotation_status(KeyId=kid) or {}
        if not bool(rot.get("KeyRotationEnabled")):
            findings.append({"severity": "medium", "type": "aws_kms_cmk_rotation_disabled",
                             "region": region, "resource_id": kid})

    for s in (secretsmanager_client.list_secrets() or {}).get("SecretList") or []:
        secrets_checked += 1
        name = str(s.get("Name") or "")
        if not bool(s.get("RotationEnabled")):
            findings.append({"severity": "medium", "type": "aws_secretsmanager_rotation_disabled",
                             "region": region, "resource_id": name})

    for res in (ec2_client.describe_instances() or {}).get("Reservations") or []:
        for inst in res.get("Instances") or []:
            state = str((inst.get("State") or {}).get("Name") or "")
            if state in ("terminated", "shutting-down"):
                continue
            instances_checked += 1
            iid = str(inst.get("InstanceId") or "")
            mo = inst.get("MetadataOptions") or {}
            if str(mo.get("HttpEndpoint") or "enabled") == "enabled" and str(mo.get("HttpTokens") or "optional") != "required":
                findings.append({"severity": "high", "type": "aws_ec2_imdsv2_not_enforced",
                                 "region": region, "resource_id": iid})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_kmsrot_smrot_imdsv2_posture.v1",
        "region": region,
        "kms_keys_checked": keys_checked,
        "secrets_checked": secrets_checked,
        "instances_checked": instances_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_apache_httpd_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Apache HTTP Server release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/apache-http-server.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("httpd_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("httpd_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
        }

    return {
        "schema": "mmit.server.apache_httpd_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_apache_httpd_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Apache HTTP Server fleet against live release lifecycle data."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_apache_httpd_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "httpd_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "httpd_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "medium", "type": "httpd_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.apache_httpd_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_defsg_ec2pubip_iamuserpol_posture(
    *,
    ec2_client: object,
    iam_client: object,
    region: str = "us-east-1",
    vpc_ids: list[str] | None = None,
) -> dict:
    """Audit AWS default security groups with rules, EC2 instances with public IPs, and IAM policies attached directly to users.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    filters = [{"Name": "group-name", "Values": ["default"]}]
    if vpc_ids is not None:
        filters.append({"Name": "vpc-id", "Values": list(vpc_ids)})

    default_sgs = (ec2_client.describe_security_groups(Filters=filters) or {}).get("SecurityGroups") or []
    for sg in default_sgs:
        n_in = len(sg.get("IpPermissions") or [])
        n_out = len(sg.get("IpPermissionsEgress") or [])
        if n_in or n_out:
            findings.append({"severity": "medium", "type": "aws_default_sg_not_restricted",
                             "region": region, "resource_id": str(sg.get("GroupId") or ""),
                             "vpc_id": str(sg.get("VpcId") or ""),
                             "ingress_rules": n_in, "egress_rules": n_out})

    inst_filters = [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
    if vpc_ids is not None:
        inst_filters.append({"Name": "vpc-id", "Values": list(vpc_ids)})
    instances_checked = 0
    for res in (ec2_client.describe_instances(Filters=inst_filters) or {}).get("Reservations") or []:
        for inst in res.get("Instances") or []:
            instances_checked += 1
            if inst.get("PublicIpAddress"):
                findings.append({"severity": "medium", "type": "aws_ec2_instance_public_ip",
                                 "region": region, "resource_id": str(inst.get("InstanceId") or "")})

    users_checked = 0
    for u in (iam_client.list_users() or {}).get("Users") or []:
        users_checked += 1
        name = str(u.get("UserName") or "")
        attached = (iam_client.list_attached_user_policies(UserName=name) or {}).get("AttachedPolicies") or []
        inline = (iam_client.list_user_policies(UserName=name) or {}).get("PolicyNames") or []
        if attached or inline:
            findings.append({"severity": "medium", "type": "aws_iam_user_direct_policy",
                             "region": "global", "resource_id": name,
                             "attached_count": len(attached), "inline_count": len(inline)})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_defsg_ec2pubip_iamuserpol_posture.v1",
        "region": region,
        "default_sgs_checked": len(default_sgs),
        "instances_checked": instances_checked,
        "users_checked": users_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_mysql_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key MySQL release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/mysql.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("mysql_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("mysql_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.mysql_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_mysql_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit MySQL database server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_mysql_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "mysql_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "mysql_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "mysql_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "high", "type": "mysql_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.mysql_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_rdsiamauth_rdspi_ec2termprot_posture(
    *,
    rds_client: object,
    ec2_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS RDS IAM database authentication, RDS Performance Insights, and EC2 API termination protection.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    db_instances_checked = 0
    instances_checked = 0

    for db in (rds_client.describe_db_instances() or {}).get("DBInstances") or []:
        db_instances_checked += 1
        dbid = str(db.get("DBInstanceIdentifier") or "")
        if not bool(db.get("IAMDatabaseAuthenticationEnabled")):
            findings.append({"severity": "medium", "type": "aws_rds_iam_db_auth_disabled",
                             "region": region, "resource_id": dbid})
        if not bool(db.get("PerformanceInsightsEnabled")):
            findings.append({"severity": "low", "type": "aws_rds_performance_insights_disabled",
                             "region": region, "resource_id": dbid})

    for res in (ec2_client.describe_instances() or {}).get("Reservations") or []:
        for inst in res.get("Instances") or []:
            state = str((inst.get("State") or {}).get("Name") or "")
            if state in ("terminated", "shutting-down"):
                continue
            instances_checked += 1
            iid = str(inst.get("InstanceId") or "")
            attr = ec2_client.describe_instance_attribute(InstanceId=iid, Attribute="disableApiTermination") or {}
            if not bool((attr.get("DisableApiTermination") or {}).get("Value")):
                findings.append({"severity": "medium", "type": "aws_ec2_termination_protection_disabled",
                                 "region": region, "resource_id": iid})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_rdsiamauth_rdspi_ec2termprot_posture.v1",
        "region": region,
        "db_instances_checked": db_instances_checked,
        "instances_checked": instances_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_varnish_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Varnish release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/varnish.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("varnish_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("varnish_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.varnish_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_varnish_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Varnish HTTP cache server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_varnish_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "varnish_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "varnish_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "varnish_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "high", "type": "varnish_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.varnish_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_rdsstorageauto_ec2shutdown_ec2metadatatags_posture(
    *,
    rds_client: object,
    ec2_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS RDS storage autoscaling, EC2 OS shutdown behavior, and EC2 instance metadata tags.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    db_instances_checked = 0
    instances_checked = 0

    for db in (rds_client.describe_db_instances() or {}).get("DBInstances") or []:
        # Cluster engines with automatically managed storage do not use MaxAllocatedStorage.
        if str(db.get("Engine") or "").lower().startswith(("aurora", "docdb", "neptune")):
            continue
        db_instances_checked += 1
        dbid = str(db.get("DBInstanceIdentifier") or "")
        allocated = int(db.get("AllocatedStorage") or 0)
        max_allocated = int(db.get("MaxAllocatedStorage") or 0)
        if max_allocated <= allocated:
            findings.append({"severity": "medium", "type": "aws_rds_storage_autoscaling_disabled",
                             "region": region, "resource_id": dbid})

    for res in (ec2_client.describe_instances() or {}).get("Reservations") or []:
        for inst in res.get("Instances") or []:
            state = str((inst.get("State") or {}).get("Name") or "")
            if state in ("terminated", "shutting-down"):
                continue
            instances_checked += 1
            iid = str(inst.get("InstanceId") or "")
            attr = ec2_client.describe_instance_attribute(
                InstanceId=iid, Attribute="instanceInitiatedShutdownBehavior") or {}
            behavior = str((attr.get("InstanceInitiatedShutdownBehavior") or {}).get("Value") or "")
            if behavior == "terminate":
                findings.append({"severity": "medium", "type": "aws_ec2_shutdown_terminates_instance",
                                 "region": region, "resource_id": iid})
            metadata = inst.get("MetadataOptions") or {}
            if str(metadata.get("InstanceMetadataTags") or "").lower() == "enabled":
                findings.append({"severity": "low", "type": "aws_ec2_instance_metadata_tags_enabled",
                                 "region": region, "resource_id": iid})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_rdsstorageauto_ec2shutdown_ec2metadatatags_posture.v1",
        "region": region,
        "db_instances_checked": db_instances_checked,
        "instances_checked": instances_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_couchdb_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key CouchDB release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/couchdb.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("couchdb_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("couchdb_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.couchdb_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_couchdb_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit CouchDB document database server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_couchdb_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        # Older CouchDB cycles, such as 1.x, are listed by major version only.
        if not info and cycle:
            major = cycle.split(".")[0]
            if major in cycles:
                cycle = major
                info = cycles[major]
        if not info:
            findings.append({"severity": "critical", "type": "couchdb_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "couchdb_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "couchdb_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "high", "type": "couchdb_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.couchdb_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_s3replication_iamboundary_lambdaconcurrency_posture(
    *,
    s3_client: object,
    iam_client: object,
    lambda_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS S3 bucket replication, IAM role permissions boundaries, and Lambda reserved concurrency.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    findings: list[dict] = []
    buckets_checked = 0
    roles_checked = 0
    functions_checked = 0

    bucket_kw: dict = {}
    while True:
        page = s3_client.list_buckets(**bucket_kw) or {}
        for bucket in page.get("Buckets") or []:
            buckets_checked += 1
            name = str(bucket.get("Name") or "")
            try:
                replication = s3_client.get_bucket_replication(Bucket=name) or {}
            except Exception as exc:
                response = getattr(exc, "response", None)
                error = response.get("Error") if isinstance(response, dict) else None
                if not isinstance(error, dict) or error.get("Code") != "ReplicationConfigurationNotFoundError":
                    raise
                replication = {}
            rules = (replication.get("ReplicationConfiguration") or {}).get("Rules") or []
            if not any(str(rule.get("Status") or "") == "Enabled" for rule in rules if isinstance(rule, dict)):
                findings.append({"severity": "medium", "type": "aws_s3_bucket_replication_disabled",
                                 "region": region, "resource_id": name})
        token = page.get("ContinuationToken")
        if not token:
            break
        bucket_kw = {"ContinuationToken": token}

    role_kw: dict = {}
    while True:
        page = iam_client.list_roles(**role_kw) or {}
        for role in page.get("Roles") or []:
            # AWS-managed service-linked roles cannot have customer permissions boundaries.
            if str(role.get("Path") or "").startswith("/aws-service-role/"):
                continue
            roles_checked += 1
            name = str(role.get("RoleName") or "")
            # GetRole returns the authoritative permissions boundary.
            detail = (iam_client.get_role(RoleName=name) or {}).get("Role") or {}
            boundary = detail.get("PermissionsBoundary") or {}
            if not boundary.get("PermissionsBoundaryArn"):
                findings.append({"severity": "medium", "type": "aws_iam_role_permissions_boundary_missing",
                                 "region": region, "resource_id": name})
        marker = page.get("Marker")
        if not page.get("IsTruncated") or not marker:
            break
        role_kw = {"Marker": marker}

    fn_kw: dict = {}
    while True:
        page = lambda_client.list_functions(**fn_kw) or {}
        for fn in page.get("Functions") or []:
            functions_checked += 1
            name = str(fn.get("FunctionName") or "")
            concurrency = lambda_client.get_function_concurrency(FunctionName=name) or {}
            reserved = concurrency.get("ReservedConcurrentExecutions")
            if reserved is None:
                findings.append({"severity": "low", "type": "aws_lambda_reserved_concurrency_missing",
                                 "region": region, "resource_id": name})
        marker = page.get("NextMarker")
        if not marker:
            break
        fn_kw = {"Marker": marker}

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_s3replication_iamboundary_lambdaconcurrency_posture.v1",
        "region": region,
        "buckets_checked": buckets_checked,
        "roles_checked": roles_checked,
        "functions_checked": functions_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_keycloak_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key Keycloak release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/keycloak.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("keycloak_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("keycloak_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.keycloak_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_keycloak_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit Keycloak identity server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_keycloak_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        if _re.match(r"^v\d", ver):
            ver = ver[1:]
        m = _re.match(r"^(\d+\.\d+)", ver)
        cycle = m.group(1) if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "keycloak_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "keycloak_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "keycloak_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            v_nums = tuple(int(x) for x in _re.findall(r"\d+", ver)[:3])
            l_nums = tuple(int(x) for x in _re.findall(r"\d+", latest)[:3])
            if v_nums < l_nums:
                findings.append({"severity": "high", "type": "keycloak_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.keycloak_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_s3accountblock_ecspublicip_rdsclustersnap_posture(
    *,
    s3control_client: object,
    ecs_client: object,
    rds_client: object,
    account_id: str,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS account-level S3 Block Public Access, ECS service public IPs, and public RDS cluster snapshots.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    """
    account = str(account_id or "").strip()
    if not account:
        raise ValueError("aws_account_id_required")
    findings: list[dict] = []

    try:
        block = (s3control_client.get_public_access_block(AccountId=account) or {}).get("PublicAccessBlockConfiguration") or {}
    except Exception as exc:
        response = getattr(exc, "response", None)
        error = response.get("Error") if isinstance(response, dict) else None
        if not isinstance(error, dict) or error.get("Code") != "NoSuchPublicAccessBlockConfiguration":
            raise
        block = {}
    missing = [
        key for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        if block.get(key) is not True
    ]
    if missing:
        # Account-wide protection is a defense-in-depth layer over bucket settings.
        findings.append({"severity": "high" if len(missing) == 4 else "medium",
                         "type": "aws_s3_account_public_access_block_incomplete",
                         "region": region, "resource_id": account, "disabled_settings": missing})

    services_checked = 0
    cluster_kw: dict = {"maxResults": 100}
    while True:
        page = ecs_client.list_clusters(**cluster_kw) or {}
        for cluster in page.get("clusterArns") or []:
            for strategy in ("REPLICA", "DAEMON"):
                service_kw: dict = {"cluster": cluster, "maxResults": 100, "schedulingStrategy": strategy}
                while True:
                    services_page = ecs_client.list_services(**service_kw) or {}
                    arns = services_page.get("serviceArns") or []
                    for start in range(0, len(arns), 10):
                        batch = arns[start:start + 10]
                        detail = ecs_client.describe_services(cluster=cluster, services=batch) or {}
                        if detail.get("failures"):
                            raise RuntimeError("aws_ecs_describe_services_incomplete")
                        for service in detail.get("services") or []:
                            if str(service.get("status") or "") == "INACTIVE":
                                continue
                            services_checked += 1
                            vpc = (service.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
                            if str(vpc.get("assignPublicIp") or "DISABLED").upper() == "ENABLED":
                                findings.append({"severity": "medium", "type": "aws_ecs_service_public_ip_enabled",
                                                 "region": region,
                                                 "resource_id": str(service.get("serviceArn") or service.get("serviceName") or ""),
                                                 "cluster": str(cluster)})
                    token = services_page.get("nextToken")
                    if not token:
                        break
                    service_kw = {"cluster": cluster, "maxResults": 100, "schedulingStrategy": strategy, "nextToken": token}
        token = page.get("nextToken")
        if not token:
            break
        cluster_kw = {"maxResults": 100, "nextToken": token}

    snapshots_checked = 0
    # Only manual cluster snapshots can be shared.
    snapshot_kw: dict = {"SnapshotType": "manual", "IncludeShared": False, "IncludePublic": False}
    while True:
        page = rds_client.describe_db_cluster_snapshots(**snapshot_kw) or {}
        for snapshot in page.get("DBClusterSnapshots") or []:
            name = str(snapshot.get("DBClusterSnapshotIdentifier") or "")
            snapshots_checked += 1
            attrs = (rds_client.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=name) or {})
            attrs = (attrs.get("DBClusterSnapshotAttributesResult") or {}).get("DBClusterSnapshotAttributes") or []
            if any(
                str(attr.get("AttributeName") or "") == "restore" and "all" in (attr.get("AttributeValues") or [])
                for attr in attrs if isinstance(attr, dict)
            ):
                findings.append({"severity": "high", "type": "aws_rds_cluster_snapshot_public",
                                 "region": region, "resource_id": name})
        marker = page.get("Marker")
        if not marker:
            break
        snapshot_kw = {"SnapshotType": "manual", "IncludeShared": False, "IncludePublic": False, "Marker": marker}

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_s3accountblock_ecspublicip_rdsclustersnap_posture.v1",
        "region": region,
        "accounts_checked": 1,
        "services_checked": services_checked,
        "cluster_snapshots_checked": snapshots_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_zookeeper_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key ZooKeeper release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/zookeeper.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("zookeeper_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("zookeeper_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.zookeeper_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_zookeeper_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit ZooKeeper coordination server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_zookeeper_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        if _re.match(r"^v\d", ver):
            ver = ver[1:]
        m = _re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[-.]?(?:alpha|beta|rc)[A-Za-z0-9.]*)?", ver, _re.IGNORECASE)
        cycle = f"{m.group(1)}.{m.group(2)}" if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "zookeeper_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "zookeeper_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "zookeeper_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            def _numeric(value: str) -> tuple[int, ...]:
                prefix = _re.match(r"\d+(?:\.\d+)*", value)
                nums = [int(x) for x in prefix.group(0).split(".")[:3]] if prefix else []
                return tuple(nums + [0] * (3 - len(nums)))

            v_nums = _numeric(ver)
            l_nums = _numeric(latest)
            if v_nums < l_nums or (v_nums == l_nums and _re.search(r"[A-Za-z]", ver) and not _re.search(r"[A-Za-z]", latest)):
                findings.append({"severity": "high", "type": "zookeeper_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.zookeeper_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_s3accesspoints_vpcendpointservices_ecrregistry_posture(
    *,
    s3control_client: object,
    ec2_client: object,
    ecr_client: object,
    account_id: str,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS public S3 access point policies, VPC endpoint services open to any principal, and ECR registry policy.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    Verified in the Moto sandbox only.
    """
    import json as _json

    account = str(account_id or "").strip()
    if not account:
        raise ValueError("aws_account_id_required")
    findings: list[dict] = []

    def _pages(call, items_key: str, **base):
        kwargs = dict(base)
        seen: set[str] = set()
        while True:
            page = call(**kwargs) or {}
            yield from page.get(items_key) or []
            token = page.get("NextToken")
            if not token:
                break
            if token in seen:
                raise RuntimeError("aws_pagination_repeated_token")
            seen.add(token)
            kwargs = {**base, "NextToken": token}

    def _optional(call, missing_code: str, **kwargs) -> dict:
        try:
            return call(**kwargs) or {}
        except Exception as exc:
            response = getattr(exc, "response", None)
            error = response.get("Error") if isinstance(response, dict) else None
            if not isinstance(error, dict) or error.get("Code") != missing_code:
                raise
            return {}

    def _is_public(policy) -> bool:
        if isinstance(policy, str):
            policy = _json.loads(policy)
        if not isinstance(policy, dict):
            raise ValueError("aws_resource_policy_unexpected_payload")
        statements = policy.get("Statement") or []
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            raise ValueError("aws_resource_policy_unexpected_payload")
        for stmt in statements:
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            principal = stmt.get("Principal")
            principals = principal.get("AWS") if isinstance(principal, dict) else principal
            if isinstance(principals, str):
                principals = [principals]
            wildcard = isinstance(principals, list) and "*" in principals
            if not wildcard and "NotPrincipal" not in stmt:
                continue
            conditions = stmt.get("Condition") or {}
            restricted = False
            if isinstance(conditions, dict):
                for operator, values in conditions.items():
                    op = str(operator)
                    if op not in ("StringEquals", "StringLike", "ArnEquals", "ArnLike", "IpAddress"):
                        continue
                    if not isinstance(values, dict):
                        continue
                    for cond_key, cond_val in values.items():
                        ck = str(cond_key).lower()
                        allowed = (
                            (op == "IpAddress" and ck in ("aws:sourceip", "aws:vpcsourceip"))
                            or (op != "IpAddress" and ck in (
                                "aws:principalaccount", "aws:principalarn", "aws:principalorgid",
                                "aws:principalorgpaths", "aws:sourceaccount", "aws:sourcearn",
                                "aws:sourceorgid", "aws:sourceorgpaths", "aws:sourcevpc",
                                "aws:sourcevpce", "aws:userid", "aws:principalservicename",
                                "s3:dataaccesspointaccount",
                            ))
                        )
                        vals = cond_val if isinstance(cond_val, list) else [cond_val]
                        if allowed and vals and all(
                            isinstance(v, str) and v.strip()
                            and v.strip() not in ("0.0.0.0/0", "::/0")
                            and "*" not in v and "?" not in v
                            for v in vals
                        ):
                            restricted = True
            if not restricted:
                return True
        return False

    access_points_checked = 0
    for access_point in _pages(s3control_client.list_access_points, "AccessPointList", AccountId=account):
        name = str(access_point.get("Name") or "")
        access_points_checked += 1
        result = _optional(s3control_client.get_access_point_policy, "NoSuchAccessPointPolicy",
                           AccountId=account, Name=name)
        policy = result.get("Policy")
        if policy and _is_public(policy):
            detail = s3control_client.get_access_point(AccountId=account, Name=name) or {}
            block = detail.get("PublicAccessBlockConfiguration") or {}
            # RestrictPublicBuckets limits an existing public policy to same-account access.
            contained = block.get("RestrictPublicBuckets") is True
            findings.append({
                "severity": "low" if contained else "high",
                "type": "aws_s3_access_point_public_policy",
                "region": region,
                "resource_id": str(access_point.get("AccessPointArn") or name),
                "bucket": str(access_point.get("Bucket") or ""),
                "public_access_restricted": contained,
            })

    endpoint_services_checked = 0
    for service in _pages(ec2_client.describe_vpc_endpoint_service_configurations, "ServiceConfigurations"):
        if str(service.get("ServiceState") or "").lower() in ("deleting", "deleted"):
            continue
        service_id = str(service.get("ServiceId") or "")
        endpoint_services_checked += 1
        open_to_all = False
        for allowed in _pages(ec2_client.describe_vpc_endpoint_service_permissions, "AllowedPrincipals",
                              ServiceId=service_id):
            principal = str(allowed.get("Principal") or "").strip() if isinstance(allowed, dict) else str(allowed)
            if principal == "*" or principal.endswith(":iam::*:root") or principal.endswith(":iam::*:user/*"):
                open_to_all = True
        if open_to_all:
            acceptance_required = service.get("AcceptanceRequired") is True
            findings.append({
                "severity": "medium" if acceptance_required else "high",
                "type": "aws_vpc_endpoint_service_open_to_any_principal",
                "region": region,
                "resource_id": service_id,
                "acceptance_required": acceptance_required,
            })

    registry = _optional(ecr_client.get_registry_policy, "RegistryPolicyNotFoundException")
    registry_policy = registry.get("policyText")
    if registry_policy and _is_public(registry_policy):
        findings.append({
            "severity": "high",
            "type": "aws_ecr_registry_policy_public",
            "region": region,
            "resource_id": str(registry.get("registryId") or account),
        })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_s3accesspoints_vpcendpointservices_ecrregistry_posture.v1",
        "region": region,
        "environment_tier": "sandbox",
        "access_points_checked": access_points_checked,
        "endpoint_services_checked": endpoint_services_checked,
        "registries_checked": 1,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def fetch_etcd_release_lifecycle(timeout_s: float = 10.0) -> dict:
    """Fetch live zero-key etcd release lifecycle JSON."""
    import httpx

    url = "https://endoflife.date/api/etcd.json"
    resp = httpx.get(url, timeout=timeout_s, follow_redirects=False)
    resp.raise_for_status()
    if len(resp.content) > 512_000:
        raise ValueError("etcd_lifecycle_response_too_large")
    raw = resp.json()
    if not isinstance(raw, list):
        raise ValueError("etcd_lifecycle_unexpected_payload")

    by_cycle: dict[str, dict] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cycle = str(item.get("cycle") or "").strip()
        if not cycle:
            continue
        eol_val = item.get("eol")
        eol_str = "" if isinstance(eol_val, bool) else str(eol_val or "")
        lts_val = item.get("lts")
        # endoflife.date reports lts as a bool, or as the date LTS status began/ended.
        lts = bool(lts_val) if isinstance(lts_val, (bool, str)) else False
        by_cycle[cycle] = {
            "cycle": cycle,
            "eol": eol_str,
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": str(item.get("latest") or ""),
            "lts": lts,
        }

    return {
        "schema": "mmit.server.etcd_release_lifecycle.v1",
        "source_url": url,
        "cycle_count": len(by_cycle),
        "by_cycle": by_cycle,
    }


def audit_etcd_server_fleet_lifecycle(
    installed_hosts: list[dict],
    *,
    by_cycle: dict | None = None,
    as_of_date: str = "2026-12-28",
) -> dict:
    """Audit etcd distributed key-value server fleet against live release lifecycle data (EOL, patch drift, non-LTS)."""
    import re as _re

    cycles = by_cycle if isinstance(by_cycle, dict) else fetch_etcd_release_lifecycle()["by_cycle"]
    today = str(as_of_date or "2026-12-28")
    findings: list[dict] = []
    # Only flag non-LTS when the feed has at least one LTS branch.
    feed_has_lts = any(bool(c.get("lts")) for c in cycles.values() if isinstance(c, dict))

    for entry in (installed_hosts or []):
        host = str(entry.get("host") or "")
        ver = str(entry.get("installed_version") or "").strip()
        if _re.match(r"^v\d", ver):
            ver = ver[1:]
        m = _re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[-.]?(?:alpha|beta|rc)[A-Za-z0-9.]*)?", ver, _re.IGNORECASE)
        cycle = f"{m.group(1)}.{m.group(2)}" if m else ""
        info = cycles.get(cycle) if cycle else None
        if not info:
            findings.append({"severity": "critical", "type": "etcd_eol_or_unknown_cycle",
                             "host": host, "installed_version": ver, "cycle": cycle})
            continue
        eol_str = str(info.get("eol") or "")
        if bool(info.get("eol_flag")) or (bool(eol_str) and eol_str < today):
            findings.append({"severity": "critical", "type": "etcd_eol_branch",
                             "host": host, "installed_version": ver, "cycle": cycle, "eol_date": eol_str})
            continue
        if feed_has_lts and not bool(info.get("lts")):
            findings.append({"severity": "low", "type": "etcd_non_lts_branch",
                             "host": host, "installed_version": ver, "cycle": cycle})
        latest = str(info.get("latest") or "")
        if latest:
            def _numeric(value: str) -> tuple[int, ...]:
                prefix = _re.match(r"\d+(?:\.\d+)*", value)
                nums = [int(x) for x in prefix.group(0).split(".")[:3]] if prefix else []
                return tuple(nums + [0] * (3 - len(nums)))

            v_nums = _numeric(ver)
            l_nums = _numeric(latest)
            if v_nums < l_nums or (v_nums == l_nums and _re.search(r"[A-Za-z]", ver) and not _re.search(r"[A-Za-z]", latest)):
                findings.append({"severity": "high", "type": "etcd_patch_drift",
                                 "host": host, "installed_version": ver, "latest_version": latest})

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.etcd_fleet_lifecycle.v1",
        "as_of_date": today,
        "hosts_audited": len(installed_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def audit_aws_kinesispolicies_sesidentities_efsaccesspoints_posture(
    *,
    kinesis_client: object,
    sesv2_client: object,
    efs_client: object,
    region: str = "us-east-1",
) -> dict:
    """Audit AWS public Kinesis stream policies, public SES email identity policies, and EFS access points without restricted user identities or root directories.

    Accepts live boto3 clients (works identically against real AWS or Moto local simulator).
    Verified in the Moto sandbox only.
    """
    import json as _json

    findings: list[dict] = []

    def _pages(call, items_key: str, **base):
        kwargs = dict(base)
        seen: set[str] = set()
        while True:
            page = call(**kwargs) or {}
            yield from page.get(items_key) or []
            token = page.get("NextToken")
            if not token:
                break
            if token in seen:
                raise RuntimeError("aws_pagination_repeated_token")
            seen.add(token)
            kwargs = {**base, "NextToken": token}

    def _streams():
        kwargs: dict = {}
        seen: set[tuple[str, str]] = set()
        while True:
            page = kinesis_client.list_streams(**kwargs) or {}
            summaries = page.get("StreamSummaries") or []
            names = page.get("StreamNames") or []
            if summaries:
                yield from summaries
            else:
                for name in names:
                    detail = kinesis_client.describe_stream_summary(StreamName=name) or {}
                    yield detail.get("StreamDescriptionSummary") or {"StreamName": name}
            token = page.get("NextToken")
            if token:
                key = ("NextToken", str(token))
            elif page.get("HasMoreStreams"):
                last = names[-1] if names else (summaries[-1].get("StreamName") if summaries else "")
                if not last:
                    raise RuntimeError("aws_pagination_missing_token")
                key = ("ExclusiveStartStreamName", str(last))
            else:
                break
            if key in seen:
                raise RuntimeError("aws_pagination_repeated_token")
            seen.add(key)
            kwargs = {key[0]: key[1]}

    def _is_public(policy) -> bool:
        if isinstance(policy, str):
            policy = _json.loads(policy)
        if not isinstance(policy, dict):
            raise ValueError("aws_resource_policy_unexpected_payload")
        statements = policy.get("Statement") or []
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            raise ValueError("aws_resource_policy_unexpected_payload")
        for stmt in statements:
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            principal = stmt.get("Principal")
            principals = principal.get("AWS") if isinstance(principal, dict) else principal
            if isinstance(principals, str):
                principals = [principals]
            wildcard = isinstance(principals, list) and "*" in principals
            if not wildcard and "NotPrincipal" not in stmt:
                continue
            conditions = stmt.get("Condition") or {}
            restricted = False
            if isinstance(conditions, dict):
                for operator, values in conditions.items():
                    op = str(operator)
                    if op not in ("StringEquals", "StringLike", "ArnEquals", "ArnLike", "IpAddress"):
                        continue
                    if not isinstance(values, dict):
                        continue
                    for cond_key, cond_val in values.items():
                        ck = str(cond_key).lower()
                        allowed = (
                            (op == "IpAddress" and ck in ("aws:sourceip", "aws:vpcsourceip"))
                            or (op != "IpAddress" and ck in (
                                "aws:principalaccount", "aws:principalarn", "aws:principalorgid",
                                "aws:principalorgpaths", "aws:sourceaccount", "aws:sourcearn",
                                "aws:sourceorgid", "aws:sourceorgpaths", "aws:sourcevpc",
                                "aws:sourcevpce", "aws:userid", "aws:principalservicename",
                            ))
                        )
                        vals = cond_val if isinstance(cond_val, list) else [cond_val]
                        if allowed and vals and all(
                            isinstance(v, str) and v.strip()
                            and v.strip() not in ("0.0.0.0/0", "::/0")
                            and "*" not in v and "?" not in v
                            for v in vals
                        ):
                            restricted = True
            if not restricted:
                return True
        return False

    streams_checked = 0
    for stream in _streams():
        if str(stream.get("StreamStatus") or "").upper() == "DELETING":
            continue
        arn = str(stream.get("StreamARN") or "")
        if not arn:
            raise ValueError("aws_kinesis_stream_arn_missing")
        streams_checked += 1
        result = kinesis_client.get_resource_policy(ResourceARN=arn) or {}
        policy = result.get("Policy")
        if policy and _is_public(policy):
            findings.append({
                "severity": "high",
                "type": "aws_kinesis_stream_public_policy",
                "region": region,
                "resource_id": arn,
            })

    email_identities_checked = 0
    for identity in _pages(sesv2_client.list_email_identities, "EmailIdentities"):
        name = str(identity.get("IdentityName") or "")
        email_identities_checked += 1
        result = sesv2_client.get_email_identity_policies(EmailIdentity=name) or {}
        policies = result.get("Policies") or {}
        if not isinstance(policies, dict):
            raise ValueError("aws_resource_policy_unexpected_payload")
        public_policies = sorted(
            str(policy_name) for policy_name, policy in policies.items()
            if policy and _is_public(policy)
        )
        if public_policies:
            findings.append({
                "severity": "high",
                "type": "aws_ses_email_identity_public_policy",
                "region": region,
                "resource_id": name,
                "policies": public_policies,
            })

    access_points_checked = 0
    for access_point in _pages(efs_client.describe_access_points, "AccessPoints"):
        if str(access_point.get("LifeCycleState") or "").lower() in ("deleting", "deleted"):
            continue
        access_points_checked += 1
        resource_id = str(access_point.get("AccessPointArn") or access_point.get("AccessPointId") or "")
        posix = access_point.get("PosixUser") or {}
        root = str((access_point.get("RootDirectory") or {}).get("Path") or "/")
        if not posix:
            findings.append({
                "severity": "medium",
                "type": "aws_efs_access_point_identity_not_enforced",
                "region": region,
                "resource_id": resource_id,
                "file_system_id": str(access_point.get("FileSystemId") or ""),
            })
        elif (
            posix.get("Uid") in (None, 0, "0")
            or posix.get("Gid") in (None, 0, "0")
            or any(g in (0, "0") for g in (posix.get("SecondaryGids") or []))
        ):
            findings.append({
                "severity": "medium",
                "type": "aws_efs_access_point_root_identity",
                "region": region,
                "resource_id": resource_id,
                "file_system_id": str(access_point.get("FileSystemId") or ""),
            })
        elif not root.strip("/"):
            findings.append({
                "severity": "low",
                "type": "aws_efs_access_point_unrestricted_root_directory",
                "region": region,
                "resource_id": resource_id,
                "file_system_id": str(access_point.get("FileSystemId") or ""),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    score = max(0, 100 - crit * 30 - high * 18 - med * 8 - low * 3)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.aws_kinesispolicies_sesidentities_efsaccesspoints_posture.v1",
        "region": region,
        "environment_tier": "sandbox",
        "kinesis_streams_checked": streams_checked,
        "email_identities_checked": email_identities_checked,
        "efs_access_points_checked": access_points_checked,
        "score": score,
        "grade": grade,
        "findings": findings,
    }
