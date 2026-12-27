"""Closed loops that join monitoring and vulnerability scanning to tickets and changes (live lab drills 2026-12-11).

* Monitoring: alerts carry the asset they are about. When a DOWN asset reports again, MMIT fires DEVICE_RECOVERED, marks the
  open DEVICE_DOWN alert(s) resolved, and writes the recovery onto any incident opened from those alerts, so the engineer
  sees "service is back" on the ticket instead of having to check the dashboard.
* Credentialed vulnerability scan (vs_findings): a finding can open a remediation ticket (plain-language fix included);
  when a change linked to that ticket is Completed, the affected hosts are re-scanned and the result is written on the ticket
  (Fixed, or still open with the installed vs fixed version)."""
import json
import threading, logging
from fastapi import APIRouter, Depends, HTTPException, Form
from ..db import q, ex, now, conn
from ..main import user, require, audit
from ..main_p2 import go
from .. import alerts

router = APIRouter()
log = logging.getLogger("mmit.opsloop")

def migrate():
    with conn() as c:
        ac = [r[1] for r in c.execute("PRAGMA table_info(alerts)")]
        for col, typ in (("asset_id", "INTEGER"), ("ticket_id", "INTEGER"), ("resolved_ts", "TEXT"), ("dedupe_key", "TEXT")):
            if col not in ac: c.execute(f"ALTER TABLE alerts ADD COLUMN {col} {typ}")
        if c.execute("SELECT 1 FROM sqlite_master WHERE name='vs_findings'").fetchone():
            if "ticket_id" not in [r[1] for r in c.execute("PRAGMA table_info(vs_findings)")]: c.execute("ALTER TABLE vs_findings ADD COLUMN ticket_id INTEGER")

def _note(tid, who, text):
    ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), who, text, "system", "internal"))

# ---------- monitoring ----------
def link_alert_ticket(alert_id, tid):
    ex("UPDATE alerts SET ticket_id=? WHERE id=?", (tid, alert_id))
    a = q("SELECT asset_id FROM alerts WHERE id=?", (alert_id,), one=True)
    if a and a["asset_id"]: ex("UPDATE tickets SET asset_id=COALESCE(asset_id, ?) WHERE id=?", (a["asset_id"], tid))

def on_recovered(a, source):
    """a = asset row as it was (status 'down'); called once on the down -> up/warn transition."""
    t = now()
    opened = q("SELECT id, ts, ticket_id FROM alerts WHERE asset_id=? AND kind='DEVICE_DOWN' AND resolved_ts IS NULL", (a["id"],))
    ex("UPDATE alerts SET resolved_ts=? WHERE asset_id=? AND kind='DEVICE_DOWN' AND resolved_ts IS NULL", (t, a["id"]))
    since = opened[0]["ts"] if opened else None
    alerts.fire("DEVICE_RECOVERED", "info", f"{a['name']} ({a['ip']}) is UP again via {source}" + (f" (down since {since})" if since else ""), asset_id=a["id"])
    tick = sorted({o["ticket_id"] for o in opened if o["ticket_id"]})
    if tick:   # the recovery alert points at the same incident as the outage
        rec = q("SELECT id FROM alerts WHERE asset_id=? AND kind='DEVICE_RECOVERED' ORDER BY id DESC LIMIT 1", (a["id"],), one=True)
        if rec: ex("UPDATE alerts SET ticket_id=?, resolved_ts=? WHERE id=?", (tick[-1], t, rec["id"]))
    for tid in sorted({o["ticket_id"] for o in opened if o["ticket_id"]}):
        _note(tid, "monitoring", f"Monitoring: {a['name']} is reporting again via {source} at {t}" + (f" (alert raised {since})" if since else "") +
              ". The DOWN alert is resolved; confirm the fix and resolve this incident.")

# ---------- credentialed vulnerability scan ----------
def _fix_hint(f, eco):
    pkg, fx = f["pkg"], f["fixed"] or "the fixed version"
    if (eco or "").lower().startswith(("ubuntu", "debian")): cmd = f"sudo apt-get update && sudo apt-get install --only-upgrade {pkg}"
    elif (eco or "").startswith(("RPM:", "Red Hat", "Rocky Linux", "AlmaLinux", "Fedora")): cmd = f"sudo dnf upgrade {pkg}"
    else: cmd = f"update {pkg} with the vendor's installer"
    return f"Update {pkg} from {f['installed']} to {fx} or later ({cmd}), then complete the linked change: MMIT re-scans the host and closes the finding when the fixed version is seen."

def finding_ticket(fid, who):
    f = q("SELECT f.*, t.host, t.ecosystem FROM vs_findings f JOIN vs_targets t ON t.id=f.target_id WHERE f.id=?", (fid,), one=True)
    if not f: raise HTTPException(404, "Finding not found")
    if f.get("ticket_id") and q("SELECT 1 FROM tickets WHERE id=?", (f["ticket_id"],), one=True): return f["ticket_id"], False
    a = q("SELECT name, owner_group, org_id FROM assets WHERE id=?", (f["asset_id"],), one=True) if f["asset_id"] else None
    pr = {"P1": "P1", "P2": "P2", "P3": "P3"}.get(f["priority"], "P4")
    title = f"{f['cve']} in {f['pkg']} on {(a or {}).get('name') or f['host']}"[:150]
    desc = "\n".join([f"Vulnerability scan finding #{fid} (priority {f['priority']}, CVSS {f['cvss']}, EPSS {f['epss']}, KEV {'yes' if f['kev'] else 'no'}).",
                      f"Host: {f['host']} · package {f['pkg']} installed {f['installed']} · fixed in {f['fixed'] or 'see advisory'}",
                      "", "What to do: " + _fix_hint(f, f["ecosystem"])])
    from ..main_p2 import _new_ticket
    tid = _new_ticket(title, desc, pr, (a or {}).get("owner_group") or "Server", who, f["asset_id"], None, org_id=(a or {}).get("org_id"))
    ex("UPDATE vs_findings SET ticket_id=? WHERE id=?", (tid, fid))
    _note(tid, who, f"opened from vulnerability finding #{fid} ({f['cve']})")
    return tid, True

def package_ticket(target_id, pkg, who):
    """One remediation ticket for every open, fixable CVE of one package on one host (the package-grouped view)."""
    fs = q("""SELECT id FROM vs_findings WHERE target_id=? AND pkg=? AND status='Open' AND COALESCE(fixed,'')!='' ORDER BY risk DESC, id""", (target_id, pkg))
    if not fs: raise HTTPException(404, "No open findings with a fix for that package")
    tid, new = finding_ticket(fs[0]["id"], who)
    ex("UPDATE vs_findings SET ticket_id=? WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) AND ticket_id IS NULL", (tid, json.dumps([int(f["id"]) for f in fs])))
    if new and len(fs) > 1:
        from . import vulnscan
        allf = q("SELECT cve, fixed FROM vs_findings WHERE ticket_id=?", (tid,))
        import functools
        top = max((f["fixed"] for f in allf), key=functools.cmp_to_key(vulnscan.generic_cmp))
        _note(tid, who, f"This ticket covers {len(allf)} CVEs in {pkg}: {', '.join(sorted(f['cve'] for f in allf))}. Updating {pkg} to {top} or later fixes all of them.")
    return tid, new

@router.post("/vulnscan/packages/ticket")
def vs_pkg_ticket(u=Depends(user), target_id: int = Form(...), pkg: str = Form(...)):
    require(u, "Server", "ISSO")
    tid, new = package_ticket(target_id, pkg, u["username"])
    if new: audit(u, f"vulnscan: {pkg} on target {target_id} -> ticket {tid}")
    return go(f"/tickets/{tid}", f"Ticket #{tid} {'opened' if new else 'already open'} for {pkg}")

@router.post("/vulnscan/findings/{fid}/ticket")
def vs_ticket(fid: int, u=Depends(user)):
    require(u, "Server", "ISSO")
    tid, new = finding_ticket(fid, u["username"])
    if new: audit(u, f"vulnscan: finding {fid} -> ticket {tid}")
    return go(f"/tickets/{tid}", f"Ticket #{tid} {'opened' if new else 'already open'} for finding #{fid}")

def verify_targets_for_change(cid):
    return sorted({r["target_id"] for r in q("""SELECT DISTINCT f.target_id FROM vs_findings f JOIN ticket_changes tc ON tc.ticket_id=f.ticket_id
                                                 WHERE tc.change_id=?""", (cid,))})

def verify_change(cid, who):
    """Re-scan hosts whose findings are on tickets linked to this change; note the outcome on each ticket. Returns run id."""
    tids = verify_targets_for_change(cid)
    if not tids: return None
    from . import vulnscan
    rid = vulnscan.run_scan(f"verify change #{cid}", tids)
    for t in sorted({r["ticket_id"] for r in q("SELECT DISTINCT f.ticket_id FROM vs_findings f JOIN ticket_changes tc ON tc.ticket_id=f.ticket_id WHERE tc.change_id=?", (cid,))}):
        fs = q("SELECT id, cve, pkg, installed, fixed, status FROM vs_findings WHERE ticket_id=?", (t,))
        if rid is None: _note(t, who, f"Verification scan for change #{cid} could not start (another scan is running); run it from Vulnerability scan."); continue
        ok = all(f["status"] == "Fixed" for f in fs)
        _note(t, who, f"Verification scan run #{rid} after change #{cid}: " + "; ".join(f"#{f['id']} {f['cve']} {f['pkg']} → {f['status']}" + ("" if f["status"] == "Fixed" else f" (installed {f['installed']}, fixed {f['fixed']})") for f in fs)
              + (". All findings fixed — resolve this ticket." if ok else ". Not fixed yet."))
    return rid

def on_change_status(cid, status, who):
    if status == "Completed" and verify_targets_for_change(cid):
        threading.Thread(target=verify_change, args=(cid, who), daemon=True).start()
        return True
