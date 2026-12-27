"""Scheduled config change check (unapproved-change alerts), built on the config backup store in netcfg.py.

Each new backup is compared with the backup before it (both are already normalised by netcfg.normalize(), which drops timestamps,
prompts and other volatile header lines). When the config changed:
  * an approved change ticket that lists the device and whose window overlaps the time between the two backups -> the change is
    recorded as Authorized and linked to that ticket; no alert;
  * no such ticket -> one CONFIG_UNAPPROVED_CHANGE alert (owned by the device's tenant) with a link to the side-by-side diff.
One check row per backup version, so re-running the check never raises a second alert. An engineer can link an approved change
ticket afterwards or acknowledge the change with a note; either closes the alert.
This complements netcfg's baseline drift (current config vs approved baseline): this check looks at each change as it happens."""
import datetime as dt
import json
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse
from ..db import q, ex, now
from .. import alerts
from ..main import user, require, render, audit
from ..main_p2 import go
from . import netcfg as nc

SCHEMA = """
CREATE TABLE IF NOT EXISTS cfg_change_checks(id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL, org_id INTEGER, version_id INTEGER NOT NULL, prev_id INTEGER NOT NULL,
  ts TEXT, window_from TEXT, window_to TEXT, added INTEGER, removed INTEGER, status TEXT NOT NULL CHECK(status IN ('Authorized','Unapproved','Acknowledged')),
  change_id INTEGER, alert_id INTEGER, who TEXT, decided_by TEXT, decided_ts TEXT, note TEXT, version_sha TEXT, prev_sha TEXT);
CREATE INDEX IF NOT EXISTS ix_ccc_asset ON cfg_change_checks(asset_id, id);
CREATE INDEX IF NOT EXISTS ix_ccc_version ON cfg_change_checks(version_id);
"""
router = APIRouter()

LEGACY_KIND = "config-drift"

def _add_sha_cols(c):
    """Backup ids (cfg_versions.id) are plain rowids: once retention or a device removal deletes the newest backups, SQLite hands the
    same ids to later backups, possibly of another device. The old table-wide UNIQUE(version_id) then refused the new check row, and
    a lookup by version_id alone took the old row as "already checked", so no CONFIG_UNAPPROVED_CHANGE alert fired. Drop that
    UNIQUE, and record each backup's content hash (version_sha) and the previous backup's hash (prev_sha) so a check is matched to
    the exact backup. Safe to run again."""
    stale = [r[1] for r in c.execute("PRAGMA index_list(cfg_change_checks)") if r[2] and r[3] != "pk"
             and [x[2] for x in c.execute(f"PRAGMA index_info('{r[1]}')")] in (["version_id"], ["asset_id", "version_id"])]
    if stale:
        cols0 = [r[1] for r in c.execute("PRAGMA table_info(cfg_change_checks)")]
        ddl = SCHEMA.split("CREATE INDEX")[0].replace("CREATE TABLE IF NOT EXISTS cfg_change_checks", "CREATE TABLE cfg_change_checks_new", 1)
        c.execute("DROP TABLE IF EXISTS cfg_change_checks_new"); c.execute(ddl)
        c.execute(
            "INSERT INTO cfg_change_checks_new("
            "id, asset_id, org_id, version_id, prev_id, ts, window_from, window_to, "
            "added, removed, status, change_id, alert_id, who, decided_by, decided_ts, note) "
            "SELECT id, asset_id, org_id, version_id, prev_id, ts, window_from, window_to, "
            "added, removed, status, change_id, alert_id, who, decided_by, decided_ts, note "
            "FROM cfg_change_checks ORDER BY id"
        )
        c.execute("DROP TABLE cfg_change_checks"); c.execute("ALTER TABLE cfg_change_checks_new RENAME TO cfg_change_checks")
        c.execute("CREATE INDEX IF NOT EXISTS ix_ccc_asset ON cfg_change_checks(asset_id, id)")
    c.execute("CREATE INDEX IF NOT EXISTS ix_ccc_version ON cfg_change_checks(version_id)")
    cols = [r[1] for r in c.execute("PRAGMA table_info(cfg_change_checks)")]
    for col in ("version_sha", "prev_sha"):
        if col not in cols: c.execute(f"ALTER TABLE cfg_change_checks ADD COLUMN {col} TEXT")
    if "cfg_versions" in {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
        c.execute("""UPDATE cfg_change_checks SET
            version_sha=COALESCE(version_sha, (SELECT v.sha FROM cfg_versions v WHERE v.id=cfg_change_checks.version_id AND v.asset_id=cfg_change_checks.asset_id AND v.ts IS cfg_change_checks.window_to)),
            prev_sha=COALESCE(prev_sha, (SELECT v.sha FROM cfg_versions v WHERE v.id=cfg_change_checks.prev_id AND v.asset_id=cfg_change_checks.asset_id AND v.ts IS cfg_change_checks.window_from))""")


def migrate():
    """Retiring the legacy config-drift alert: alert routing rules and tenant webhooks that named it now name
    CONFIG_UNAPPROVED_CHANGE, so people who got config-change alerts keep getting them. Safe to run again.
    Old config-drift alert rows are left as history."""
    from ..db import conn
    moved = 0
    with conn() as c:
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "notify_routes" in tables:
            moved += c.execute("UPDATE notify_routes SET match_kind=? WHERE TRIM(match_kind)=?", (KIND, LEGACY_KIND)).rowcount
        if "webhooks" in tables:
            for hid, ev in c.execute("SELECT id, events FROM webhooks WHERE events LIKE ?", (f"%{LEGACY_KIND}%",)).fetchall():
                parts = [p.strip() for p in (ev or "").split(",")]
                new = []
                for p in parts:
                    p = KIND if p == LEGACY_KIND else p
                    if p and p not in new: new.append(p)
                c.execute("UPDATE webhooks SET events=? WHERE id=?", (",".join(new), hid)); moved += 1
        if moved: c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"alert rules: moved {moved} rule(s) from {LEGACY_KIND} to {KIND}"))
        if "cfg_change_checks" in tables: _add_sha_cols(c)
    return moved
KIND = "CONFIG_UNAPPROVED_CHANGE"
APPROVED = ("Approved", "Completed", "Implemented", "Implementing", "In Progress", "Scheduled")
RUNNING = ("In Progress", "Implementing")
VIEW_ROLES = ("Auditor", "ISSO", "Network")
EARLY, LATE = dt.timedelta(hours=1), dt.timedelta(minutes=30)   # same grace as netcfg.open_change_for
STATUS_LABEL = {"Authorized": "Approved change", "Unapproved": "No approved change", "Acknowledged": "Acknowledged"}


def _t(v):
    if not v: return None
    try: return dt.datetime.fromisoformat(str(v).strip().replace("T", " ")[:19])
    except ValueError: return None


def covering_change(aid, t_from, t_to):
    """The newest approved change ticket listing this device whose window overlaps (t_from, t_to], with 1 h early / 30 min late grace.
    A ticket with no planned start only counts while it is in progress."""
    a, b = _t(t_from), _t(t_to)
    if not b: return None
    for c in q("""SELECT c.* FROM changes c JOIN change_items i ON i.change_id=c.id AND i.kind='asset' AND i.ref_id=?
                  WHERE c.status IN (SELECT value FROM json_each(?)) ORDER BY c.id DESC""", (aid, json.dumps(list(APPROVED)))):
        start = _t(c.get("actual_start")) or _t(c.get("start"))
        end = _t(c.get("actual_end")) or _t(c.get("end")) or (_t(c.get("closed_ts")) if c["status"] in ("Completed", "Implemented") else None)
        if not start and c["status"] not in RUNNING: continue
        if start and start - EARLY > b: continue          # window starts after the newer backup
        if end is None and c["status"] in ("Completed", "Implemented"): continue
        if end is not None and a is not None and end + LATE < a: continue   # window ended before the older backup
        return c
    return None


def diff_link(aid, prev_id, vid): return f"/netcfg/{aid}/diff?a={prev_id}&b={vid}&mode=side"


def _done(aid, cur):
    """The check row for this exact backup, if it was checked already. version_id alone is not enough: SQLite reuses the ids of
    deleted backups. A row matches when its stored content hash equals the backup's; legacy rows without a hash match on the
    backup timestamp."""
    return q("""SELECT k.* FROM cfg_change_checks k JOIN cfg_versions v ON v.id=? WHERE k.version_id=? AND k.asset_id=?
                AND (k.version_sha=v.sha OR (k.version_sha IS NULL AND k.window_to IS v.ts)) ORDER BY k.id DESC LIMIT 1""",
             (cur["id"], cur["id"], aid), one=True)


def check_asset(aid, who="scheduler"):
    """Compare the latest backup with the one before it. -> None (fewer than two backups or no change) or the check row."""
    vs = q("SELECT id, ts, sha, body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 2", (aid,))
    if len(vs) < 2: return None
    cur, prev = vs
    done = _done(aid, cur)
    if done: return done
    if nc.normalize(cur["body"]) == nc.normalize(prev["body"]): return None
    a = q("SELECT id, name, org_id FROM assets WHERE id=?", (aid,), one=True)
    if not a: return None
    add, rem = nc.diff_counts(nc.normalize(prev["body"]), nc.normalize(cur["body"]))
    ch = covering_change(aid, prev["ts"], cur["ts"])
    st = "Authorized" if ch else "Unapproved"
    try:
        cid = ex("""INSERT INTO cfg_change_checks(asset_id,org_id,version_id,prev_id,ts,window_from,window_to,added,removed,status,change_id,who,version_sha,prev_sha)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (aid, a.get("org_id"), cur["id"], prev["id"], now(), prev["ts"], cur["ts"], add, rem, st, ch["id"] if ch else None, who, cur["sha"], prev["sha"]))
    except Exception:
        row = _done(aid, cur)
        if row: return row   # another worker recorded it first
        raise
    row = q("SELECT * FROM cfg_change_checks WHERE id=?", (cid,), one=True)
    if ch:
        ex("UPDATE cfg_versions SET change_id=COALESCE(change_id, ?) WHERE id=?", (ch["id"], cur["id"]))
    else:
        key = f"cfgchg:{aid}:{cur['id']}:{(cur['sha'] or '')[:12]}"
        msg = (f"Config changed on {a['name']} with no approved change ticket: +{add}/-{rem} lines between the backups of {prev['ts']} and {cur['ts']}. "
               f"Side-by-side diff: {diff_link(aid, prev['id'], cur['id'])}")
        alerts.fire(KIND, "High", msg, org_id=a.get("org_id"), asset_id=aid, dedupe_key=key)
        al = q("SELECT id FROM alerts WHERE kind=? AND dedupe_key=? ORDER BY id DESC LIMIT 1", (KIND, key), one=True)
        if al: ex("UPDATE cfg_change_checks SET alert_id=? WHERE id=?", (al["id"], cid))
    return q("SELECT * FROM cfg_change_checks WHERE id=?", (cid,), one=True)


def check_all(who="scheduler"):
    """Callable and scheduled. In a request only the signed-in user's tenants' devices are visible (scope hook)."""
    n = {"checked": 0, "Authorized": 0, "Unapproved": 0}
    for r in q("SELECT DISTINCT v.asset_id FROM cfg_versions v JOIN assets a ON a.id=v.asset_id"):
        n["checked"] += 1
        row = check_asset(r["asset_id"], who)
        if row and row["ts"] and row["status"] in n and row.get("who") == who: n[row["status"]] += 1
    return n


def tick():
    """Runs after the backup scheduler: only devices whose newest backup has no check row yet are compared (cheap, idempotent)."""
    for r in q("""SELECT v.asset_id FROM cfg_versions v WHERE v.id=(SELECT MAX(id) FROM cfg_versions x WHERE x.asset_id=v.asset_id)
                  AND NOT EXISTS (SELECT 1 FROM cfg_change_checks k WHERE k.version_id=v.id AND k.asset_id=v.asset_id
                                  AND (k.version_sha=v.sha OR (k.version_sha IS NULL AND k.window_to IS v.ts)))
                  AND (SELECT COUNT(*) FROM cfg_versions y WHERE y.asset_id=v.asset_id) >= 2"""):
        check_asset(r["asset_id"])


def _resolve_alert(row):
    if row.get("alert_id"): ex("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (now(), row["alert_id"]))


def _guard(u, kid):
    """Network/ISSO, a device the user can see (404 otherwise), and write access on its tenant."""
    row = q("SELECT k.*, a.name aname FROM cfg_change_checks k JOIN assets a ON a.id=k.asset_id WHERE k.id=?", (kid,), one=True)   # SCOPE_HOOK
    if not row: raise HTTPException(404, "Not found")
    nc._asset_guard(u, row["asset_id"], write=True)
    return row


@router.get("/netcfg/changes", response_class=HTMLResponse)
def changes_page(request: Request, status: str = "", asset: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW_ROLES)
    sql = "SELECT k.*, a.name aname, c.change_key, c.title ctitle FROM cfg_change_checks k JOIN assets a ON a.id=k.asset_id LEFT JOIN changes c ON c.id=k.change_id WHERE 1=1"; args = []
    if status in STATUS_LABEL: sql += " AND k.status=?"; args.append(status)
    if asset.isdigit(): sql += " AND k.asset_id=?"; args.append(int(asset))
    rows = q(sql + " ORDER BY CASE k.status WHEN 'Unapproved' THEN 0 ELSE 1 END, k.id DESC LIMIT 500", args)
    for r in rows: r["diff"] = diff_link(r["asset_id"], r["prev_id"], r["version_id"])
    cand = q("SELECT id, change_key, title, status FROM changes WHERE status IN (SELECT value FROM json_each(?)) ORDER BY id DESC LIMIT 50", (json.dumps(list(APPROVED)),))
    assets = q("SELECT DISTINCT a.id, a.name FROM cfg_change_checks k JOIN assets a ON a.id=k.asset_id ORDER BY a.name COLLATE NOCASE")
    can = bool(u.get("is_platform_admin") or u.get("is_admin") or any(g in u["group_list"] for g in nc.NET_ROLES))
    return render(request, "netcfg_changes.html", u, rows=rows, labels=STATUS_LABEL, f=dict(status=status, asset=asset), assets=assets, cand=cand, can_edit=can, msg=msg)


@router.post("/netcfg/changes/check")
def changes_check(u=Depends(user)):
    require(u, *nc.NET_ROLES)
    n = check_all(who=u["username"])
    audit(u, f"config change check: devices={n['checked']} approved={n['Authorized']} unapproved={n['Unapproved']}")
    return go("/netcfg/changes", f"Checked {n['checked']} device(s): {n['Authorized']} new change(s) matched an approved ticket, {n['Unapproved']} had none.")


@router.post("/netcfg/changes/{kid}/link")
def changes_link(kid: int, request: Request, u=Depends(user), change: str = Form(...), back: str = Form("")):
    row = _guard(u, kid)
    from .qol import change_ref
    dest = back if back.startswith("/netcfg/") else "/netcfg/changes"
    c = change_ref(change)   # SCOPE_HOOK: other tenants' change tickets are invisible
    if not c: return go(dest, "Not linked: change ticket not found (use a change number you can open).")
    if c["status"] not in APPROVED: return go(dest, f"Not linked: {c.get('change_key') or 'that change'} is {c['status']}; only an approved change can cover a config change.")
    ex("UPDATE cfg_change_checks SET status='Authorized', change_id=?, decided_by=?, decided_ts=?, note=COALESCE(note, 'linked after the change') WHERE id=?", (c["id"], u["username"], now(), kid))
    ex("UPDATE cfg_versions SET change_id=COALESCE(change_id, ?) WHERE id=?", (c["id"], row["version_id"]))
    ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (c["id"], "asset", row["asset_id"], row["aname"]))
    _resolve_alert(row)
    audit(u, f"config change on {row['aname']} ({row['window_to']}) linked to change {c.get('change_key') or c['id']}")
    return go(dest, f"Linked to {c.get('change_key') or 'the approved change'}. The alert is closed.")


@router.post("/netcfg/changes/{kid}/ack")
def changes_ack(kid: int, u=Depends(user), note: str = Form(""), back: str = Form("")):
    row = _guard(u, kid)
    dest = back if back.startswith("/netcfg/") else "/netcfg/changes"
    if not note.strip(): return go(dest, "Not saved: say why this change is acceptable.")
    ex("UPDATE cfg_change_checks SET status='Acknowledged', decided_by=?, decided_ts=?, note=? WHERE id=?", (u["username"], now(), note.strip()[:500], kid))
    _resolve_alert(row)
    audit(u, f"config change on {row['aname']} ({row['window_to']}) acknowledged: {note.strip()[:100]}")
    return go(dest, "Acknowledged. The alert is closed.")


def for_version(vid):
    """The check row for a backup version (shown on the diff page)."""
    return q("""SELECT k.*, c.change_key, c.title ctitle FROM cfg_change_checks k LEFT JOIN changes c ON c.id=k.change_id
                JOIN cfg_versions v ON v.id=k.version_id AND v.asset_id=k.asset_id WHERE k.version_id=?
                AND (k.version_sha=v.sha OR (k.version_sha IS NULL AND k.window_to IS v.ts)) ORDER BY k.id DESC LIMIT 1""", (vid,), one=True) if vid else None
JINJA = {"cfgchange_for_version": for_version, "cfgchange_labels": STATUS_LABEL}


# ── Pillar 82: Configuration Change Integrity & Drift-Check Auditor ──────────
def audit_cfg_change_integrity(org_id: int | None = None) -> dict:
    from app import db as _db
    if org_id is not None:
        rows = _db.q("SELECT id, asset_id, status, change_id, who, decided_by, version_sha, prev_sha, ts FROM cfg_change_checks WHERE org_id=? OR org_id IS NULL ORDER BY id DESC LIMIT 500", (org_id,))
    else:
        rows = _db.q("SELECT id, asset_id, status, change_id, who, decided_by, version_sha, prev_sha, ts FROM cfg_change_checks ORDER BY id DESC LIMIT 500")

    unapproved = 0
    missing_change_ticket = 0
    sod_self_decided = 0
    missing_sha = 0
    findings = []

    for r in rows:
        st = (r.get("status") or "").strip()
        if st == "Unapproved":
            unapproved += 1
            findings.append({"severity": "high", "control": "NIST CM-3 / CIS 4.1",
                             "item": f"cfg-check:{r.get('id')}:asset:{r.get('asset_id')}",
                             "issue": "Unapproved configuration change detected without authorization"})
        if st == "Authorized" and not r.get("change_id"):
            missing_change_ticket += 1
            findings.append({"severity": "medium", "control": "NIST CM-3",
                             "item": f"cfg-check:{r.get('id')}:asset:{r.get('asset_id')}",
                             "issue": "Authorized configuration change missing linked change ticket ID"})
        who = (r.get("who") or "").strip()
        dec = (r.get("decided_by") or "").strip()
        if who and dec and who.lower() == dec.lower() and who.lower() not in ("system", "seed", "builtin"):
            sod_self_decided += 1
            findings.append({"severity": "high", "control": "NIST AC-5 / CM-3",
                             "item": f"cfg-check:{r.get('id')}",
                             "issue": f"Separation-of-duties violation: change decided by same actor ({who})"})
        if not (r.get("version_sha") or "").strip():
            missing_sha += 1
            findings.append({"severity": "medium", "control": "NIST CM-6 / SI-7",
                             "item": f"cfg-check:{r.get('id')}",
                             "issue": "Configuration check missing cryptographic version SHA digest"})

    score = max(0, 100 - unapproved * 18 - sod_self_decided * 15 - missing_change_ticket * 10 - min(missing_sha, 5) * 6)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "cfg_change_integrity",
        "score": score,
        "grade": grade,
        "controls": ["NIST CM-3", "NIST CM-6", "NIST AC-5", "CIS v8 4.1"],
        "summary": {
            "total_checks": len(rows),
            "unapproved_changes": unapproved,
            "missing_change_tickets": missing_change_ticket,
            "sod_violations": sod_self_decided,
            "missing_sha_digests": missing_sha,
        },
        "findings": findings[:50],
    }


def _cfg_change_integrity_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Configuration Change Integrity & Drift-Check Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Checks audited: {s['total_checks']}",
        f"- Unapproved changes: {s['unapproved_changes']} | Missing change tickets: {s['missing_change_tickets']}",
        f"- SoD violations: {s['sod_violations']} | Missing SHA digests: {s['missing_sha_digests']}",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/cfg-change-integrity-audit")
def api_v1_cfg_change_integrity_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_cfg_change_integrity(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_cfg_change_integrity_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
