"""ISSO closed-loop remediation: finding -> ticket -> change -> fix job -> verification rescan -> ISSO sign-off,
plus manual-fix / risk-acceptance / POA&M dispositions, lifecycle timelines, evidence packages and POA&M export."""
import json
import os, io, json, zipfile, datetime as dt
from .db import q, ex, now, conn, DATA_DIR
from . import scanner, alerts

FCOLS = {"isso_status": "TEXT", "isso_by": "TEXT", "isso_ts": "TEXT", "isso_comment": "TEXT", "disposition": "TEXT", "disp_just": "TEXT", "milestone": "TEXT",
         "disp_by": "TEXT", "disp_ts": "TEXT", "verify_job": "INTEGER", "verify_result": "TEXT", "verify_ts": "TEXT", "before_evidence": "TEXT"}
SCHEMA = """CREATE TABLE IF NOT EXISTS finding_evidence(id INTEGER PRIMARY KEY, finding_id INTEGER, fname TEXT, path TEXT, size INTEGER, note TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS finding_events(id INTEGER PRIMARY KEY, finding_id INTEGER, ts TEXT, who TEXT, stage TEXT, text TEXT);"""
EVID_DIR = os.path.join(DATA_DIR, "evidence")
# finding source -> scan type that can re-check it
RESCAN = {"nmap-sV": "vuln", "oval": "vuln", "winrm-inventory": "vuln", "config-audit": "compliance", "oscap": "compliance", "winrm-check": "compliance", "cert-scan": "cert"}
DISPOSITIONS = ["Manual Fix", "Risk Acceptance", "POA&M"]
STAGES = ["Identified", "Assigned", "Change", "Fixed", "Verified"]

def init12():
    with conn() as c:
        c.executescript(SCHEMA)
        cols = [r[1] for r in c.execute("PRAGMA table_info(findings)")]
        for k, t in FCOLS.items():
            if k not in cols: c.execute(f"ALTER TABLE findings ADD COLUMN {k} {t}")

def event(fid, who, stage, text): ex("INSERT INTO finding_events(finding_id,ts,who,stage,text) VALUES(?,?,?,?,?)", (fid, now(), who, stage, text))

def _tnote(tid, who, text, vis="internal"):
    ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), who, text, "system", vis))

def tickets_of(fid): return [r["ticket_id"] for r in q("SELECT ticket_id FROM ticket_findings WHERE finding_id=?", (fid,))]
def changes_of(fid): return [r["change_id"] for r in q("SELECT change_id FROM change_findings WHERE finding_id=?", (fid,))]

# ---------- lifecycle ----------
def lifecycle(f):
    """-> list of (stage, ts or None, state) with state in done|current|todo|bad."""
    t = q("SELECT MIN(ts) ts FROM ticket_findings WHERE finding_id=?", (f["id"],), one=True)["ts"]
    c = q("SELECT MIN(ts) ts FROM change_findings WHERE finding_id=?", (f["id"],), one=True)["ts"]
    fixed = f["verify_ts"] if f["verify_result"] == "Fixed" else (f["fixed_ts"] or (f["disp_ts"] if f["disposition"] else None))
    ver = f["isso_ts"] if f["isso_status"] in ("Verified", "POA&M Approved", "Risk Accepted") else None
    ts = [f["first_seen"] or f["ts"], t, c, fixed if f["status"] != "Open" or f["disposition"] else None, ver]
    out, cur = [], False
    for i, (s, x) in enumerate(zip(STAGES, ts)):
        if x: out.append((s, x, "done")); continue
        if s == "Change" and ts[3]: out.append((s, None, "skipped")); continue
        st = "current" if not cur else "todo"; cur = True
        if s == "Fixed" and f["verify_result"] == "Still Open": st = "bad"
        if s == "Verified" and f["isso_status"] == "Rejected": st = "bad"
        out.append((s, None, st))
    return out

def stage_of(f, in_change=None, assigned=None):
    """in_change / assigned: optional precomputed finding-id sets (dashboard passes them to avoid 2 queries per finding)."""
    if f["isso_status"] in ("Verified", "POA&M Approved", "Risk Accepted"): return "Verified"
    if f["isso_status"] == "Pending": return "Awaiting ISSO"
    if f["status"] == "Pending Verification" or f["disposition"] in DISPOSITIONS and f["isso_status"] != "Pending": return "Awaiting verification"
    if (f["id"] in in_change) if in_change is not None else changes_of(f["id"]): return "In change"
    if (f["id"] in assigned) if assigned is not None else tickets_of(f["id"]): return "Assigned"
    return "Identified" if f["status"] == "Open" else f["status"]

def agg_lifecycle(fs):
    """ticket/change view: per stage how many of the linked findings reached it."""
    out = []
    for i, s in enumerate(STAGES):
        n = sum(1 for f in fs if lifecycle(f)[i][2] in ("done", "skipped"))
        out.append((s, n, len(fs)))
    return out

# ---------- verification rescan ----------
def verification_scan(cid, who, finding_ids=None):
    """Targeted rescan of the change's affected assets, only the scan types that can re-check its linked findings."""
    fs = q("SELECT f.* FROM change_findings x JOIN findings f ON f.id=x.finding_id WHERE x.change_id=?", (cid,)) if finding_ids is None else \
         q("SELECT * FROM findings WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps([int(x) for x in finding_ids]),))
    fs = [f for f in fs if f["status"] in ("Open", "Pending Verification", "Fixed") and f["isso_status"] not in ("Verified",)]
    types = sorted({RESCAN[f["source"]] for f in fs if f["source"] in RESCAN})
    assets = sorted({f["asset_id"] for f in fs if f["source"] in RESCAN})
    manual = [f["id"] for f in fs if f["source"] not in RESCAN]
    for f in fs:
        if f["source"] not in RESCAN and f["status"] == "Open": ex("UPDATE findings SET status='Pending Verification', status_note=? WHERE id=?", (f"change #{cid} completed — {f['source']} cannot be re-scanned automatically; upload evidence for ISSO", f["id"]))
    if not types: return None, manual
    jid = scanner.queue(f"Verify change #{cid}", types, {"assets": assets}, "", {"verify_change": cid, "verify_findings": [f["id"] for f in fs if f["source"] in RESCAN], "include_demo": True}, who)
    for f in fs:
        if f["source"] in RESCAN:
            ex("UPDATE findings SET verify_job=?, status=CASE WHEN status='Open' THEN 'Pending Verification' ELSE status END WHERE id=?", (jid, f["id"]))
            event(f["id"], who, "Fixed", f"verification scan #{jid} queued ({','.join(types)}) after change #{cid}")
    for t in q("SELECT ticket_id FROM ticket_changes WHERE change_id=?", (cid,)): _tnote(t["ticket_id"], who, f"Change #{cid} completed → verification scan #{jid} queued for {len(assets)} asset(s)")
    return jid, manual

def after_scan(jid):
    """Called by the scanner when any job ends; resolves verification results for findings tied to this job."""
    r = q("SELECT * FROM scan_jobs WHERE id=?", (jid,), one=True); opts = json.loads(r["options"] or "{}")
    ids = opts.get("verify_findings") or []
    if not ids: return
    fixed = still = 0
    for f in q("SELECT * FROM findings WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps([int(x) for x in ids]),)):
        if r["status"] != "Done":
            ex("UPDATE findings SET verify_result='Scan failed', verify_ts=? WHERE id=?", (now(), f["id"])); continue
        if f["status"] == "Pending Verification" and (f["last_job"] or 0) != jid:
            ex("UPDATE findings SET verify_result='Inconclusive', verify_ts=? WHERE id=?", (now(), f["id"]))
            event(f["id"], "scanner", "Fixed", f"verification scan #{jid} could not re-check this finding — upload evidence for ISSO"); continue
        ok = f["status"] == "Fixed" and (f["last_job"] or 0) != jid
        if ok:
            fixed += 1; ex("UPDATE findings SET verify_result='Fixed', verify_ts=?, isso_status='Pending' WHERE id=?", (now(), f["id"]))
            event(f["id"], "scanner", "Fixed", f"verification scan #{jid}: not found any more → awaiting ISSO sign-off")
        else:
            still += 1; ex("UPDATE findings SET verify_result='Still Open', verify_ts=?, status='Open', isso_status=NULL WHERE id=?", (now(), f["id"]))
            event(f["id"], "scanner", "Fixed", f"verification scan #{jid}: STILL PRESENT — returned to engineer")
        for t in tickets_of(f["id"]):
            _tnote(t, "scanner", f"Verification scan #{jid}: finding #{f['id']} {'fixed — awaiting ISSO verification' if ok else 'STILL OPEN'}")
            if not ok: ex("UPDATE tickets SET status='In Progress', closed=NULL WHERE id=? AND status IN ('Resolved','Closed','Waiting')", (t,))
    alerts.fire("REMEDIATION", "warning" if still else "info", f"Verification scan #{jid}: {fixed} fixed (awaiting ISSO), {still} still open")

def on_change_status(cid, status, who):
    if status == "Completed" and q("SELECT 1 FROM change_findings WHERE change_id=?", (cid,), one=True):
        return verification_scan(cid, who)

def maybe_complete_change(cid):
    """Runner hook: after live (non-dry-run) remediation jobs all succeed, the change completes and verification starts."""
    js = q("SELECT status FROM ansible_jobs WHERE change_id=? AND status NOT LIKE 'Preview%'", (cid,))
    if js and all(j["status"] == "OK" for j in js):
        c = q("SELECT status FROM changes WHERE id=?", (cid,), one=True)
        if c and c["status"] in ("Approved", "Scheduled", "Implemented"):
            full = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
            ex("UPDATE changes SET status='Completed' WHERE id=?", (cid,))
            try:
                from .p4 import chgctl; chgctl.after_transition(full, "Completed", "runner", "Successful", "All automated remediation jobs succeeded"); chgctl.sysnote(cid, "runner", "state → Completed (Successful): all automated jobs OK")
            except Exception: pass
            return on_change_status(cid, "Completed", "runner")

# ---------- dispositions + ISSO sign-off ----------
def set_disposition(fid, kind, just, milestone, who):
    if kind not in DISPOSITIONS: raise ValueError("bad disposition")
    if not just.strip(): raise ValueError("A justification is required")
    milestone = (milestone or "").strip()
    if kind in ("Risk Acceptance", "POA&M") and not milestone: raise ValueError("A milestone / review date is required")
    if milestone:
        try:
            md = dt.date.fromisoformat(milestone)
        except ValueError: raise ValueError("The milestone / review date must be a date (YYYY-MM-DD)")
        milestone = md.isoformat()
    f = q("SELECT * FROM findings WHERE id=?", (fid,), one=True)
    status = "Pending Verification" if kind == "Manual Fix" else f["status"]
    isso = "Pending" if kind != "Manual Fix" else None   # risk/POA&M go straight to ISSO; manual fix needs rescan or evidence first
    ex("UPDATE findings SET disposition=?, disp_just=?, milestone=?, disp_by=?, disp_ts=?, status=?, isso_status=? WHERE id=?", (kind, just.strip(), milestone or None, who, now(), status, isso, fid))
    event(fid, who, "Fixed", f"{kind}: {just.strip()[:300]}" + (f" (milestone {milestone})" if milestone else ""))
    for t in tickets_of(fid): _tnote(t, who, f"Finding #{fid}: {kind} — {just.strip()[:200]}")

def add_evidence(fid, fname, data, note, who):
    os.makedirs(os.path.join(EVID_DIR, str(fid)), exist_ok=True)
    safe = "".join(ch if ch.isalnum() or ch in "._- " else "_" for ch in os.path.basename(fname))[:120] or "evidence"
    path = os.path.join(EVID_DIR, str(fid), f"{int(dt.datetime.now().timestamp())}_{safe}"); open(path, "wb").write(data)
    ex("INSERT INTO finding_evidence(finding_id,fname,path,size,note,who,ts) VALUES(?,?,?,?,?,?,?)", (fid, safe, path, len(data), note, who, now()))
    f = q("SELECT * FROM findings WHERE id=?", (fid,), one=True)
    if f["status"] == "Pending Verification" and f["isso_status"] != "Pending":
        ex("UPDATE findings SET isso_status='Pending' WHERE id=?", (fid,))
    event(fid, who, "Fixed", f"evidence uploaded: {safe}" + (f" — {note}" if note else ""))

def can_verify(f):
    if f["isso_status"] != "Pending": return False, "not awaiting ISSO"
    if f["disposition"] in ("Risk Acceptance", "POA&M"): return True, ""
    if f["verify_result"] == "Fixed" or f["status"] == "Fixed": return True, ""
    if q("SELECT 1 FROM finding_evidence WHERE finding_id=?", (f["id"],), one=True): return True, ""
    return False, "needs a verification rescan or uploaded evidence"

def isso_decide(fid, decision, comment, who):
    f = q("SELECT * FROM findings WHERE id=?", (fid,), one=True)
    ok, why = can_verify(f)
    if decision == "Verified" and not ok: raise ValueError(why)
    if decision == "Rejected" and not comment.strip(): raise ValueError("A comment is required to reject")
    if decision == "Verified":
        new_st = {"Risk Acceptance": "Accepted Risk", "POA&M": "Open"}.get(f["disposition"], "Fixed")
        isso = {"Risk Acceptance": "Risk Accepted", "POA&M": "POA&M Approved"}.get(f["disposition"], "Verified")
        ex("UPDATE findings SET status=?, isso_status=?, isso_by=?, isso_ts=?, isso_comment=?, fixed_ts=CASE WHEN ?='Fixed' THEN COALESCE(fixed_ts, ?) ELSE fixed_ts END WHERE id=?",
           (new_st, isso, who, now(), comment.strip(), new_st, now(), fid))
    else:
        ex("UPDATE findings SET status='Open', isso_status='Rejected', isso_by=?, isso_ts=?, isso_comment=?, verify_result=NULL WHERE id=?", (who, now(), comment.strip(), fid))
    event(fid, who, "Verified", f"ISSO {decision}: {comment.strip()[:300]}")
    closed = []
    for t in tickets_of(fid):
        _tnote(t, who, f"ISSO {decision} finding #{fid}" + (f": {comment.strip()}" if comment.strip() else ""), "customer")
        if decision == "Rejected": ex("UPDATE tickets SET status='In Progress', closed=NULL WHERE id=?", (t,)); continue
        rest = q("SELECT f.isso_status FROM ticket_findings x JOIN findings f ON f.id=x.finding_id WHERE x.ticket_id=?", (t,))
        if all(r["isso_status"] in ("Verified", "Risk Accepted", "POA&M Approved") for r in rest):
            ex("UPDATE tickets SET status='Closed', closed=? WHERE id=?", (now(), t)); _tnote(t, who, "All linked findings verified by ISSO — ticket closed", "customer"); closed.append(t)
    return closed

# ---------- dashboard ----------
def dashboard():
    fs = q("""SELECT f.*, a.name aname FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.status IN ('Open','Pending Verification') OR f.isso_status IS NOT NULL
              OR EXISTS(SELECT 1 FROM ticket_findings x WHERE x.finding_id=f.id)""")
    order = ["Identified", "Assigned", "In change", "Awaiting verification", "Awaiting ISSO", "Verified"]
    buckets = [("0–7 d", 0, 7), ("8–30 d", 8, 30), ("31–90 d", 31, 90), ("> 90 d", 91, 10 ** 6)]
    stats = {s: {"n": 0, "age": [0] * 4} for s in order}; today = dt.date.today()
    in_change = {r["finding_id"] for r in q("SELECT DISTINCT finding_id FROM change_findings")}
    assigned = {r["finding_id"] for r in q("SELECT DISTINCT finding_id FROM ticket_findings")}
    for f in fs:
        s = stage_of(f, in_change, assigned)
        if s not in stats: continue
        if s == "Verified" and (f["isso_ts"] or "")[:10] < (today - dt.timedelta(days=30)).isoformat(): continue
        stats[s]["n"] += 1
        try: age = (today - dt.date.fromisoformat((f["first_seen"] or f["ts"])[:10])).days
        except (TypeError, ValueError): age = 0
        for i, (_, lo, hi) in enumerate(buckets):
            if lo <= age <= hi: stats[s]["age"][i] += 1
    return order, stats, [b[0] for b in buckets]

def queue():
    rows = q("""SELECT f.*, a.name aname, a.ip aip FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.isso_status='Pending' ORDER BY f.disp_ts, f.verify_ts""")
    for r in rows:
        r["can"], r["why"] = can_verify(r)
        r["evidence"] = q("SELECT * FROM finding_evidence WHERE finding_id=? ORDER BY id", (r["id"],))
        r["after"] = _after_text(r)
        r["tickets"] = tickets_of(r["id"]); r["changes"] = changes_of(r["id"])
    return rows

def _after_text(f):
    if f["verify_job"]:
        j = q("SELECT id, status, finished, log FROM scan_jobs WHERE id=?", (f["verify_job"],), one=True)
        if j:
            lines = [l for l in (j["log"] or "").splitlines() if f.get("aname", "") in l or "Finished" in l][-8:]
            return f"Verification scan #{j['id']} {j['status']} {j['finished'] or ''}: result {f['verify_result'] or 'pending'}\n" + "\n".join(lines)
    return f["disp_just"] or ""

# ---------- POA&M + evidence package ----------
def poam_rows():
    return q("""SELECT f.id, a.name asset, a.ip, f.severity, f.kind, f.source, f.ref, f.cve, f.title, f.status, f.disposition, f.disp_just justification, f.milestone,
                f.isso_status, f.isso_by, f.first_seen, f.solution, (SELECT group_concat(ticket_id) FROM ticket_findings WHERE finding_id=f.id) tickets,
                (SELECT group_concat(change_id) FROM change_findings WHERE finding_id=f.id) changes
                FROM findings f JOIN assets a ON a.id=f.asset_id
                WHERE f.status IN ('Open','Pending Verification') OR f.disposition IN ('POA&M','Risk Acceptance') ORDER BY f.milestone IS NULL, f.milestone, f.severity""")

def poam_xlsx():
    from openpyxl import Workbook
    wb = Workbook(); ws = wb.active; ws.title = "POA&M"
    hdr = ["POA&M ID", "Weakness", "Asset", "IP", "Severity", "Source / ref", "CVE", "Status", "Disposition", "Justification", "Scheduled completion (milestone)", "Remediation", "ISSO", "Tickets", "Changes", "Identified"]
    ws.append(hdr)
    for r in poam_rows():
        ws.append([f"F-{r['id']}", r["title"], r["asset"], r["ip"], r["severity"], f"{r['source']} {r['ref'] or ''}", r["cve"], r["status"], r["disposition"], r["justification"],
                   r["milestone"], (r["solution"] or "")[:2000], f"{r['isso_status'] or ''} {r['isso_by'] or ''}".strip(), r["tickets"], r["changes"], r["first_seen"]])
    for col in ws.columns: ws.column_dimensions[col[0].column_letter].width = 22
    b = io.BytesIO(); wb.save(b); return b.getvalue()

def _pdf(sections, title):
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Preformatted
    from xml.sax.saxutils import escape
    st = getSampleStyleSheet(); b = io.BytesIO(); story = [Paragraph(escape(title), st["Title"]), Paragraph(f"Generated {now()} by MMIT", st["Normal"]), Spacer(1, 10)]
    for h, body in sections:
        story.append(Paragraph(escape(h), st["Heading2"]))
        for chunk in [body[i:i + 6000] for i in range(0, min(len(body), 60000), 6000)] or ["—"]:
            story.append(Preformatted(chunk, st["Code"], maxLineLength=110))
        story.append(Spacer(1, 6))
    SimpleDocTemplate(b, pagesize=letter, title=title).build(story); return b.getvalue()

def _finding_sections(fid, z):
    f = q("SELECT f.*, a.name aname, a.ip aip, a.type atype FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?", (fid,), one=True)
    S = []
    S.append((f"Finding #{fid}", "\n".join(f"{k}: {f[k]}" for k in ("aname", "aip", "atype", "severity", "kind", "source", "ref", "cve", "title", "status", "first_seen", "last_seen", "fixed_ts",
                                                                  "disposition", "disp_just", "milestone", "verify_result", "verify_ts", "isso_status", "isso_by", "isso_ts", "isso_comment") if f[k])))
    S.append(("Original evidence (at assignment)", f["before_evidence"] or f["evidence"] or "—"))
    S.append(("Lifecycle", "\n".join(f"{s:<11} {ts or '':<20} {state}" for s, ts, state in lifecycle(f))))
    S.append(("Event log", "\n".join(f"{e['ts']}  {e['who']:<12} [{e['stage']}] {e['text']}" for e in q("SELECT * FROM finding_events WHERE finding_id=? ORDER BY id", (fid,))) or "—"))
    import re as _re
    m = _re.search(r"#(\d+)", f["scan_file"] or ""); first = int(m.group(1)) if m else None
    for jid, label in ((first, "original"), (f["verify_job"], "verification")):
        if not jid: continue
        j = q("SELECT * FROM scan_jobs WHERE id=?", (jid,), one=True)
        if not j: continue
        z.writestr(f"finding-{fid}/{label}-scan-{jid}.log", j["log"] or "")
        d = os.path.join(scanner.SCAN_DIR, f"job{jid}")
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d))[:30]:
                p = os.path.join(d, fn)
                if os.path.isfile(p) and os.path.getsize(p) < 30_000_000: z.write(p, f"finding-{fid}/{label}-scan-{jid}/{fn}")
        if label == "verification": S.append((f"Verification scan #{jid} ({j['status']}, {j['finished'] or ''})", (j["log"] or "")[-4000:]))
    for e in q("SELECT * FROM finding_evidence WHERE finding_id=?", (fid,)):
        if os.path.exists(e["path"]): z.write(e["path"], f"finding-{fid}/evidence/{e['fname']}")
    S.append(("Uploaded evidence", "\n".join(f"{e['ts']} {e['who']}: {e['fname']} ({e['size']} bytes) {e['note'] or ''}" for e in q("SELECT * FROM finding_evidence WHERE finding_id=?", (fid,))) or "—"))
    S.append(("ISSO sign-off", f"{f['isso_status'] or 'not signed'} by {f['isso_by'] or '—'} at {f['isso_ts'] or '—'}\n{f['isso_comment'] or ''}"))
    z.writestr(f"finding-{fid}/finding.json", json.dumps(dict(f), indent=1, default=str))
    return S, f

def _ticket_sections(tid, z):
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True); S = []
    S.append((f"Ticket #{tid}: {t['title']}", f"status {t['status']} · team {t['group_name']} · assignee {t['assignee'] or '—'} · requester {t['requester']} · created {t['created']} · closed {t['closed'] or '—'}\n\n{t['description'] or ''}"))
    notes = q("SELECT * FROM ticket_notes WHERE ticket_id=? ORDER BY ts, id", (tid,))
    S.append(("Ticket timeline / notes", "\n".join(f"{n['ts']}  {n['author']:<12} [{n['kind'] or 'note'}/{n['visibility'] or 'internal'}] {n['note']}" for n in notes) or "—"))
    z.writestr(f"ticket-{tid}/notes.json", json.dumps(notes, indent=1, default=str)); return S

def _change_sections(cid, z):
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True); S = []
    ap = q("SELECT * FROM change_approvals WHERE change_id=? ORDER BY step", (cid,))
    S.append((f"Change #{cid}: {c['title']}", f"type {c['change_type']} · risk {c['risk']} · status {c['status']} · window {c['start']} → {c['end']} · requester {c['requester']}\nBackout: {c['backout']}\n\n{c['description'] or ''}"))
    S.append(("Approvals", "\n".join(f"step {a['step']} {a['group_name']:<10} {a['decision']:<9} {a['approver'] or '':<12} {a['ts'] or ''} {a['comment'] or ''}" for a in ap) or "—"))
    jobs = q("SELECT * FROM ansible_jobs WHERE change_id=? ORDER BY id", (cid,))
    for j in jobs: z.writestr(f"change-{cid}/ansible-job-{j['id']}.log", j["output"] or "")
    S.append(("Remediation jobs (Ansible: check-mode preview, then real run)", "\n\n".join(f"job #{j['id']} {os.path.basename(j['playbook'] or '')} {j['status']} {j['finished'] or ''}\n{(j['output'] or '')[-3000:]}" for j in jobs) or "—"))
    z.writestr(f"change-{cid}/change.json", json.dumps({"change": c, "approvals": ap}, indent=1, default=str)); return S

def package(kind, oid):
    """Remediation Evidence Package: zip containing package.pdf + raw artifacts."""
    b = io.BytesIO(); secs = []
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        if kind == "finding":
            fids = [oid]; tids = tickets_of(oid); cids = changes_of(oid); title = f"Remediation Evidence Package — Finding #{oid}"
        else:
            fids = [r["finding_id"] for r in q("SELECT finding_id FROM ticket_findings WHERE ticket_id=?", (oid,))]; tids = [oid]
            cids = sorted({r["change_id"] for r in q("SELECT change_id FROM ticket_changes WHERE ticket_id=?", (oid,))} | {c for f in fids for c in changes_of(f)})
            title = f"Remediation Evidence Package — Ticket #{oid}"
        for fid in fids: s, _ = _finding_sections(fid, z); secs += s
        for t in tids: secs += _ticket_sections(t, z)
        for c in cids: secs += _change_sections(c, z)
        pdf = _pdf(secs, title); z.writestr("package.pdf", pdf)
        z.writestr("README.txt", f"{title}\nGenerated {now()}.\npackage.pdf = human-readable record; folders hold raw scan output, job logs, uploaded evidence and JSON records.\n")
    return b.getvalue(), pdf
