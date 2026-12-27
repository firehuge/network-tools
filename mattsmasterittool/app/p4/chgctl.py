"""Change Enablement (ITIL 4 practice, carried into ITIL Version 5 unchanged in purpose):
"ensure risks are properly assessed, authorize changes to proceed and manage a change schedule".

One place holds the rules every change path uses (form, list bulk edit, record Save, API-less automation):
  * change authority by type + risk (authority()): standard changes from an approved model are pre-authorized;
    normal changes get approvers proportional to risk (peer review -> + ISSO -> + CAB); emergency changes go to the ECAB
    and may be implemented first, with retrospective authorization and a mandatory post-implementation review (PIR);
  * readiness before authorization (readiness()): planned window, implementation plan, backout plan; test plan for high risk;
  * state gates (check_transition()): nothing is "Approved" by hand, nothing starts unauthorized, nothing non-emergency
    starts inside a change freeze, closure always carries a close code;
  * change models / standard change catalog, change freezes (blackout windows), incidents caused by a change,
    unauthorized change detection (config drift with no authorized change) and practice metrics."""
import json, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from .. import nav as _nav
from ..main_p2 import go as _go_plain
def go(url, msg=None):
    """redirect with ?msg= placed before any #fragment (so the message survives the tab anchor)"""
    path, _, frag = url.partition("#"); r = _go_plain(path, msg)
    if frag: r.headers["location"] = r.headers["location"] + "#" + frag
    return r
from .. import alerts

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS change_models(id INTEGER PRIMARY KEY, name TEXT, description TEXT, impl_plan TEXT, backout TEXT, test_plan TEXT,
  owner_group TEXT, max_hours INTEGER DEFAULT 4, status TEXT DEFAULT 'Proposed', created_by TEXT, created_ts TEXT, approved_by TEXT, approved_ts TEXT,
  review_due TEXT, esign_id INTEGER, uses INTEGER DEFAULT 0, starter INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS change_freeze(id INTEGER PRIMARY KEY, name TEXT, start TEXT, end TEXT, reason TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS change_incidents(change_id INTEGER, ticket_id INTEGER, who TEXT, ts TEXT, PRIMARY KEY(change_id, ticket_id));
"""
CHANGE_COLS = {"model_id": "INTEGER", "impl_plan": "TEXT", "test_plan": "TEXT", "risk_answers": "TEXT", "risk_score": "INTEGER", "close_code": "TEXT",
               "close_notes": "TEXT", "pir_status": "TEXT", "pir_notes": "TEXT", "pir_outcome": "TEXT", "pir_by": "TEXT", "pir_ts": "TEXT", "created": "TEXT",
               "submitted_ts": "TEXT", "approved_ts": "TEXT", "actual_start": "TEXT", "actual_end": "TEXT", "closed_ts": "TEXT", "retro": "INTEGER DEFAULT 0"}
STAFF_EDIT = ("Network", "Server", "ISSO", "Admin", "PM")
CLOSE_CODES = ["Successful", "Successful with issues", "Unsuccessful", "Backed out"]
FAILED = ("Unsuccessful", "Backed out")
PIR_OUTCOMES = ["Objectives met", "Partially met", "Not met"]
ACTIVE = ("Draft", "Pending Approval", "Approved", "Scheduled", "In Progress")
CLOSED = ("Completed", "Failed - Backed Out")
MODEL_REVIEW_DAYS = 365

# ---- risk assessment: 5 questions + 2 facts read from the affected CIs ----
RISK_Q = [("outage", "Service impact during the window", [("none", "No user-visible impact", 0), ("degraded", "Degraded / brief blip", 2), ("outage", "Planned outage", 4)]),
          ("tested", "Tested first (lab / non-production)?", [("yes", "Yes, same steps", 0), ("partly", "Partly", 1), ("no", "No", 3)]),
          ("backout", "Backout", [("quick", "Tested, under 15 minutes", 0), ("documented", "Documented, not tested", 1), ("hard", "Slow or no easy backout", 4)]),
          ("done", "Done this before successfully?", [("often", "Many times", 0), ("once", "Once or twice", 1), ("first", "First time", 2)]),
          ("hours", "When", [("off", "Outside business hours", 0), ("business", "During business hours", 2)])]
def risk_level(score): return "High" if score >= 8 else "Medium" if score >= 4 else "Low"
def assess(answers, imp):
    """-> (score, level, reasons). Unknown answers count as the riskiest option (no silent Low)."""
    score, why = 0, []
    for key, label, opts in RISK_Q:
        o = next((o for o in opts if o[0] == answers.get(key)), opts[-1])
        score += o[2]
        if o[2]: why.append(f"{label}: {o[1]} (+{o[2]})")
    if imp.get("high"): score += 2; why.append(f"{imp['high']} high-criticality CI(s) affected (+2)")
    if imp.get("n_assets", 0) > 10: score += 2; why.append(f"{imp['n_assets']} CIs affected (+2)")
    return score, risk_level(score), why

# ---- change authority (ITIL 4 / ISO/IEC 20000-1 Clause 8.5.1) ----
def set_org_customer_approval(org_id, enabled, risks="Medium,High", actor="admin"):
    """Configure whether changes in org_id require a Customer approval step."""
    ex(
        "INSERT INTO change_org_policy(org_id,require_customer_approval,customer_approval_risks,updated_by,updated_ts) VALUES(?,?,?,?,?) "
        "ON CONFLICT(org_id) DO UPDATE SET require_customer_approval=excluded.require_customer_approval, "
        "customer_approval_risks=excluded.customer_approval_risks, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts",
        (int(org_id), 1 if enabled else 0, str(risks or "Medium,High"), actor, now()),
    )

def org_requires_customer_approval(org_id, risk="Medium"):
    if org_id is None: return False
    from . import tenancy as _ten
    try:
        rows = _ten.q_raw("SELECT require_customer_approval, customer_approval_risks FROM change_org_policy WHERE org_id=?", (int(org_id),))
    except Exception:
        return False
    if not rows or not rows[0]["require_customer_approval"]: return False
    allowed = {x.strip().lower() for x in (rows[0].get("customer_approval_risks") or "Medium,High").split(",") if x.strip()}
    return (risk or "Medium").strip().lower() in allowed or "all" in allowed

def authority(ctype, risk, owner, model=None, *, asset_owner_groups=None, security_sensitive=False, require_customer=False):
    """[(group, label)] approval steps (ITIL 4 / ISO 20000-1 Clause 8.5.1).
    [] = pre-authorized (standard change from an approved, in-review model)."""
    if ctype == "Standard" and model and model_ok(model): return []
    if ctype == "Emergency":
        out = [("Admin", "ECAB (emergency change authority)")]
        if security_sensitive: out.insert(0, ("ISSO", "Security review (ISSO)"))
        return out
    out = [(owner, f"Peer review ({owner})" if (ctype == "Standard" or risk == "Low") else f"Technical review ({owner})")]
    seen = {owner}
    for og in (asset_owner_groups or ()):
        og = (og or "").strip()
        if og and og not in seen and og not in ("Admin", "ISSO", "Customer"):
            out.append((og, f"Device / CI owner ({og})"))
            seen.add(og)
    if (ctype != "Standard" and risk in ("Medium", "High")) or security_sensitive:
        if "ISSO" not in seen:
            out.append(("ISSO", "Security review (ISSO)"))
            seen.add("ISSO")
    if require_customer and "Customer" not in seen:
        out.append(("Customer", "Customer approval"))
        seen.add("Customer")
    if ctype != "Standard" and risk == "High" and "Admin" not in seen:
        out.append(("Admin", "CAB (change advisory board)"))
        seen.add("Admin")
    return out
POLICY = [("Standard (approved model)", "Any", "Pre-authorized by the model's approval; no per-change approval", "Model reviewed every 12 months"),
          ("Standard (no model)", "Any", "Peer review by the owning team", "Treated like a low-risk normal change"),
          ("Normal", "Low", "Peer review by the owning team", ""),
          ("Normal", "Medium", "Owning team, then ISSO security review", ""),
          ("Normal", "High", "Owning team, ISSO, then CAB (Admin)", "Test plan required"),
          ("Emergency", "Any", "ECAB (Admin); can be implemented first and authorized retrospectively", "PIR always required")]

def model_ok(m):
    return bool(m) and m.get("status") == "Approved" and (not m.get("review_due") or m["review_due"] >= dt.date.today().isoformat())
def model(mid): return q("SELECT * FROM change_models WHERE id=?", (mid,), one=True) if mid else None

def migrate():
    from ..db import conn
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(changes)")]
        for k, t in CHANGE_COLS.items():
            if k not in cols: c.execute(f"ALTER TABLE changes ADD COLUMN {k} {t}")
        if "label" not in [r[1] for r in c.execute("PRAGMA table_info(change_approvals)")]: c.execute("ALTER TABLE change_approvals ADD COLUMN label TEXT")
        c.execute("""CREATE TRIGGER IF NOT EXISTS trg_change_created AFTER INSERT ON changes WHEN NEW.created IS NULL
                     BEGIN UPDATE changes SET created=datetime('now','localtime') WHERE id=NEW.id; END""")
        if not c.execute("SELECT 1 FROM change_models LIMIT 1").fetchone():
            for n, d, ip, bo, tp, g in STARTER_MODELS:
                c.execute("INSERT INTO change_models(name,description,impl_plan,backout,test_plan,owner_group,status,created_by,created_ts,starter) VALUES(?,?,?,?,?,?,?,?,?,1)",
                          (n, d, ip, bo, tp, g, "Proposed", "system", now()))
STARTER_MODELS = [
    ("Add or edit a firewall address object / group", "Add or rename an address object or group membership. No security rule changes.",
     "1. Back up the running config.\n2. Add or edit the object/group.\n3. Commit (Panorama: push to the device group).", "Restore the backed-up config, or delete the new object and commit.",
     "Object resolves to the expected IPs; commit succeeds with no warnings; a new config backup shows only the object change.", "Network"),
    ("Dynamic content update (apps, threats, AV)", "Install vendor content/signature updates on firewalls already on an approved schedule.",
     "1. Confirm HA is in sync.\n2. Download and install the content version.\n3. Check the content version on each peer.", "Revert to the previous content version.",
     "Content version matches on all peers; no new application or threat alerts in 30 minutes.", "Network"),
    ("Rotate a local admin or service account password", "Rotate one account password and update the vault entry.",
     "1. Set the new password on the device.\n2. Update the MMIT vault credential.\n3. Run a credential Test.", "Set the previous password from the vault history.",
     "MMIT credential Test passes; the old password no longer works.", "Server"),
    ("Change an access switch port VLAN / description", "Change the access VLAN or description of one user access port (no trunks, no uplinks).",
     "1. Back up the config.\n2. Change the port VLAN/description.\n3. Save the config.", "Put the port back to the old VLAN/description from the backup.",
     "Device on the port gets an address in the new VLAN; uplinks untouched in the config diff.", "Network")]

# ---- readiness / freeze / authorization ----
def window_hours(c):
    try: return (dt.datetime.fromisoformat(c["end"]) - dt.datetime.fromisoformat(c["start"])).total_seconds() / 3600
    except Exception: return None
def freezes_for(start, end):
    if not start or not end: return []
    return q("SELECT * FROM change_freeze WHERE start < ? AND end > ? ORDER BY start", (end, start))
def readiness(c):
    """-> (blocking, advisory) lists of plain-language gaps for authorization."""
    blk, adv = [], []
    if c.get("change_type") == "Emergency":
        for k, lbl in (("impl_plan", "implementation plan"), ("backout", "backout plan")):
            if not (c.get(k) or "").strip(): adv.append(f"Add the {lbl} (can follow after an emergency, before the PIR)")
        return blk, adv
    if not c.get("start") or not c.get("end"): blk.append("Set a planned start and end")
    elif (window_hours(c) or 0) <= 0: blk.append("Planned end must be after the planned start")
    if not ((c.get("impl_plan") or "").strip() or (c.get("description") or "").strip()): blk.append("Add an implementation plan")
    if not (c.get("backout") or "").strip(): blk.append("Add a backout plan")
    if c.get("risk") == "High" and not (c.get("test_plan") or "").strip(): blk.append("High risk: add a test plan")
    if not (c.get("impl_plan") or "").strip() and (c.get("description") or "").strip(): adv.append("No separate implementation plan; the description is used")
    if not (c.get("test_plan") or "").strip() and c.get("risk") != "High": adv.append("Add a test / verification plan")
    if c.get("change_type") == "Normal" and c.get("risk_score") is None: adv.append("Run the risk assessment")
    for f in freezes_for(c.get("start"), c.get("end")): blk.append(f"Window overlaps change freeze '{f['name']}' ({f['start']} to {f['end']}); move it, or raise an emergency change")
    return blk, adv

def steps(cid): return q("SELECT * FROM change_approvals WHERE change_id=? ORDER BY step", (cid,))
def authorized(c, st=None):
    st = steps(c["id"]) if st is None else st
    if any(s["decision"] == "Rejected" for s in st): return False
    if st: return all(s["decision"] == "Approved" for s in st)
    return model_ok(model(c.get("model_id"))) and c.get("change_type") == "Standard"
def authority_text(c):
    m = model(c.get("model_id"))
    if c.get("change_type") == "Standard" and model_ok(m): return f"Pre-authorized: standard change model “{m['name']}” (approved by {m['approved_by']} {(m['approved_ts'] or '')[:10]})"
    return " → ".join(lbl for _g, lbl in authority(c.get("change_type"), c.get("risk"), (steps(c["id"]) or [{"group_name": "owning team"}])[0]["group_name"], m))

def adopt_org(cid):
    """changes opened from drift, findings, tickets, certs etc. inherit the org of their asset/ticket (else the default org),
    so the person who opened one can see it right away (org-less rows are platform-admin only)"""
    from . import tenancy as ten
    ex("""UPDATE changes SET org_id=COALESCE(
            (SELECT a.org_id FROM change_items i JOIN assets a ON a.id=i.ref_id WHERE i.change_id=changes.id AND i.kind='asset' AND a.org_id IS NOT NULL LIMIT 1),
            (SELECT t.org_id FROM tickets t WHERE t.id=changes.ticket_id),
            (SELECT CAST(v AS INTEGER) FROM settings WHERE k='default_org_id' AND v GLOB '[0-9]*' AND (SELECT COUNT(*) FROM orgs)=1))
          WHERE id=? AND org_id IS NULL""", (cid,))
    return ten.q_raw("SELECT * FROM changes WHERE id=?", (cid,))[0]

def set_steps(cid, owner, *, security_sensitive=False, require_customer=None, asset_ids=None):
    c = adopt_org(cid)
    from . import tenancy as _ten
    # Collect distinct Device / CI owner groups from affected assets
    aids = [int(a) for a in (asset_ids or ())]
    aids += [int(r["ref_id"]) for r in _ten.q_raw("SELECT ref_id FROM change_items WHERE change_id=? AND kind='asset'", (cid,))]
    aog = []
    if aids:
        for r in _ten.q_raw("SELECT DISTINCT owner_group FROM assets WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) AND owner_group IS NOT NULL AND owner_group!=''", (json.dumps(sorted(set(int(x) for x in aids))),)):
            if r["owner_group"] not in aog: aog.append(r["owner_group"])
    if not security_sensitive and c.get("ticket_id"):
        trows = _ten.q_raw("SELECT t.form_data, cat.security_sensitive, cat.item_key FROM tickets t JOIN catalog cat ON cat.id=t.catalog_id WHERE t.id=?", (c["ticket_id"],))
        if trows and trows[0].get("security_sensitive"):
            if (trows[0].get("item_key") or "") == "dns_change":
                try: fd = json.loads(trows[0].get("form_data") or "{}")
                except ValueError: fd = {}
                security_sensitive = "internal" not in str(fd.get("scope") or "").lower()
            else:
                security_sensitive = True
    req_cust = org_requires_customer_approval(c.get("org_id"), c.get("risk")) if require_customer is None else bool(require_customer)
    ex("DELETE FROM change_approvals WHERE change_id=?", (cid,))
    for i, (g, lbl) in enumerate(authority(c["change_type"], c["risk"], owner, model(c.get("model_id")),
                                           asset_owner_groups=aog, security_sensitive=security_sensitive, require_customer=req_cust)):
        ex("INSERT INTO change_approvals(change_id,step,group_name,label) VALUES(?,?,?,?)", (cid, i + 1, g, lbl))
def owner_of(cid):
    s = q("SELECT group_name FROM change_approvals WHERE change_id=? AND group_name NOT IN ('ISSO','Admin') ORDER BY step LIMIT 1", (cid,), one=True)
    return s["group_name"] if s else "Network"
def sysnote(cid, who, text): ex("INSERT INTO change_notes(change_id,ts,author,note,kind) VALUES(?,?,?,?,?)", (cid, now(), who, text, "system"))

def pir_needed(c, n_inc=None):
    n_inc = n_inc if n_inc is not None else (q("SELECT COUNT(*) n FROM change_incidents WHERE change_id=?", (c["id"],), one=True) or {"n": 0})["n"]
    return c.get("change_type") == "Emergency" or c.get("retro") == 2 or (c.get("close_code") or "") not in ("", "Successful") or c.get("risk") == "High" or n_inc > 0

def check_transition(c, new, close_code=""):
    """-> error text or None. The only place that decides whether a state change is allowed."""
    old = c["status"]
    if new == old: return None
    if old in CLOSED: return "Closed changes can't be reopened; raise a new change (link it under Related)"
    if old == "In Progress" and new in ("Draft", "Pending Approval", "Cancelled", "Scheduled", "Approved"): return "Work has started: close it with a close code (Closure tab)"
    emerg = c.get("change_type") == "Emergency"; auth = authorized(c)
    if new == "Approved":
        return None if auth else "A change is approved by its change authority (Approvals tab), not by setting the state"
    if new == "Pending Approval":
        if old not in ("Draft", "Rejected", "Cancelled"): return f"Only a Draft change can be sent for approval (it is {old})"
        blk, _ = readiness(c); return ("Not ready for approval: " + "; ".join(blk)) if blk else None
    if new in ("Scheduled", "In Progress"):
        if not auth and not emerg: return "Not authorized yet: finish the approval steps first"
        if not emerg:
            blk, _ = readiness(c)
            if blk: return "Not ready: " + "; ".join(blk)
        return None
    if new in CLOSED:
        if old in ("Draft", "Rejected", "Cancelled"): return f"A {old} change was never implemented; cancel it instead"
        if not auth and not emerg: return "Not authorized: an unapproved normal or standard change can't be closed as implemented; cancel it, or record the work as an emergency change"
        if close_code and close_code not in CLOSE_CODES: return "Unknown close code"
        if new == "Completed" and close_code in FAILED: return "Close code says it failed; close it as Failed - Backed Out"
        return None
    return None

def after_transition(c, new, who, close_code="", close_notes=""):
    """timestamps, close code, PIR flag, retrospective emergency flag, notifications."""
    cid = c["id"]; t = now(); sets = {}
    if new == "Pending Approval":
        sets["submitted_ts"] = t
        nxt = q("SELECT group_name, label FROM change_approvals WHERE change_id=? AND decision='Pending' ORDER BY step LIMIT 1", (cid,), one=True)
        if nxt: alerts.fire("CHANGE_APPROVAL_REQUESTED", "info", f"Change #{cid} '{c['title']}' needs approval from {nxt['label'] or nxt['group_name']}", org_id=c.get("org_id"))
    if new == "In Progress":
        sets["actual_start"] = c.get("actual_start") or t
        if c.get("change_type") == "Emergency" and not authorized(c):
            sets["retro"] = 1; sysnote(cid, who, "Emergency change started before authorization: retrospective ECAB approval and a PIR are required")
            alerts.fire("CHANGE_EMERGENCY_STARTED", "warning", f"Emergency change #{cid} '{c['title']}' started before ECAB authorization", org_id=c.get("org_id"))
    if new in CLOSED:
        code = close_code or c.get("close_code") or ("Successful" if new == "Completed" else "Backed out")
        sets.update(closed_ts=t, actual_end=c.get("actual_end") or t, close_code=code, actual_start=c.get("actual_start") or c.get("start") or t)
        if close_notes: sets["close_notes"] = close_notes
        if c.get("change_type") == "Emergency" and not authorized(c): sets["retro"] = c.get("retro") or 1
        merged = dict(c, **sets)
        if pir_needed(merged) and not c.get("pir_ts"): sets["pir_status"] = "Required"
    if sets:
        m = {
            "submitted_ts": sets.get("submitted_ts", c.get("submitted_ts")),
            "actual_start": sets.get("actual_start", c.get("actual_start")),
            "retro": sets.get("retro", c.get("retro")),
            "closed_ts": sets.get("closed_ts", c.get("closed_ts")),
            "actual_end": sets.get("actual_end", c.get("actual_end")),
            "close_code": sets.get("close_code", c.get("close_code")),
            "close_notes": sets.get("close_notes", c.get("close_notes")),
            "pir_status": sets.get("pir_status", c.get("pir_status")),
        }
        ex(
            "UPDATE changes SET submitted_ts=?, actual_start=?, retro=?, closed_ts=?, actual_end=?, close_code=?, close_notes=?, pir_status=? WHERE id=?",
            (m["submitted_ts"], m["actual_start"], m["retro"], m["closed_ts"], m["actual_end"], m["close_code"], m["close_notes"], m["pir_status"], cid),
        )
    if new == "Completed":
        try:
            from . import auto_evidence
            _code = close_code or c.get("close_code") or "Successful"
            auto_evidence.emit_operational_evidence(
                org_id=int(c.get("org_id") or 1),
                event_type="change_completed",
                source_id=f"change:{cid}",
                title=f"Approved Change #{cid} Completed: {c.get('title') or ''}",
                summary=f"Change #{cid} ({c.get('change_type') or 'Normal'}) completed with close code {_code}",
                actor=str(who or "system"),
                controls=("CM-3",),
                payload={
                    "change_id": int(cid),
                    "change_key": c.get("change_key") or "",
                    "change_type": c.get("change_type") or "",
                    "risk": c.get("risk") or "",
                    "close_code": _code,
                    "close_notes": close_notes or "",
                    "status": new,
                },
            )
        except Exception:
            pass

def on_decided(cid, decision, who):
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    if not c: return
    implemented = c["status"] in ("In Progress",) + CLOSED
    if decision == "Rejected" and implemented:
        ex("UPDATE changes SET retro=2, pir_status=CASE WHEN pir_ts IS NULL THEN 'Required' ELSE pir_status END WHERE id=?", (cid,))
        sysnote(cid, who, "Retrospective authorization REJECTED; PIR required (state kept: the work already happened)"); return "keep"
    if decision == "Approved" and authorized(c):
        ex("UPDATE changes SET approved_ts=? WHERE id=?", (now(), cid))
        if implemented: sysnote(cid, who, "Retrospective emergency authorization complete"); return "keep"
    return None

def on_edit(c, change_type, risk, who):
    """type/risk changed after approvals started -> re-route to the matching change authority and re-authorize."""
    if (c["change_type"] == change_type and c["risk"] == risk) or c["status"] not in ("Pending Approval", "Approved", "Scheduled"): return None
    owner = owner_of(c["id"]); started = any(s["decision"] != "Pending" for s in steps(c["id"]))
    set_steps(c["id"], owner)
    if started or c["status"] != "Pending Approval":
        ex("UPDATE changes SET status='Pending Approval', approved_ts=NULL WHERE id=?", (c["id"],))
        sysnote(c["id"], who, f"Type/risk changed to {change_type}/{risk}: approvals reset and re-routed ({authority_text(dict(c, change_type=change_type, risk=risk))})")
        return "reset"
    sysnote(c["id"], who, f"Approval route updated for {change_type}/{risk}"); return "rerouted"

def unauthorized_drift(since=None):
    """config drift detected with no authorized change covering the device = unauthorized change (ITIL)"""
    sql = "SELECT d.*, a.name FROM cfg_drift d JOIN assets a ON a.id=d.asset_id WHERE COALESCE(d.expected,0)=0"
    try: return q(sql + (" AND d.ts>=?" if since else "") + " ORDER BY d.id DESC LIMIT 500", (since,) if since else ())
    except Exception: return []

def metrics(days=90):
    since = (dt.datetime.now() - dt.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    made = q("SELECT id, change_type, model_id, created, submitted_ts, approved_ts FROM changes WHERE COALESCE(created,'') >= ?", (since,))
    closed = q("SELECT id, close_code, change_type, risk, pir_status, pir_ts, retro FROM changes WHERE status IN ('Completed','Failed - Backed Out') AND COALESCE(closed_ts,'') >= ?", (since,))
    inc = q("SELECT DISTINCT i.change_id FROM change_incidents i JOIN changes c ON c.id=i.change_id WHERE i.ts >= ?", (since,))
    n = len(made); nc = len(closed)
    ok = sum(1 for c in closed if (c["close_code"] or "Successful") in ("Successful", "Successful with issues"))
    def hrs(a, b):
        try: return (dt.datetime.fromisoformat(b) - dt.datetime.fromisoformat(a)).total_seconds() / 3600
        except Exception: return None
    lead = [h for h in (hrs(c["submitted_ts"], c["approved_ts"]) for c in made) if h is not None]
    drift = unauthorized_drift(since)
    pct = lambda a, b: round(100 * a / b) if b else None
    return dict(days=days, created=n, closed=nc, success=pct(ok, nc), failed=nc - ok,
                emergency=pct(sum(1 for c in made if c["change_type"] == "Emergency"), n), standard=pct(sum(1 for c in made if c["change_type"] == "Standard" and c["model_id"]), n),
                lead_h=round(sum(lead) / len(lead), 1) if lead else None, lead_n=len(lead), caused_inc=len(inc), caused_pct=pct(len(inc), nc),
                pir_open=(q("SELECT COUNT(*) n FROM changes WHERE pir_status='Required'", one=True) or {"n": 0})["n"],
                retro_open=(q("SELECT COUNT(*) n FROM changes WHERE retro=1 AND change_type='Emergency' AND EXISTS(SELECT 1 FROM change_approvals a WHERE a.change_id=changes.id AND a.decision='Pending')", one=True) or {"n": 0})["n"],
                drift=len(drift), drift_open=sum(1 for d in drift if d["status"] == "Open"))

# ---------------- routes ----------------
def _staff(u):
    if _nav.is_customer_only(u): raise HTTPException(403, "Staff only")
def _chg(u, cid):
    from ..main import _change_for_write
    _change_for_write(u, cid); _staff(u)
    return q("SELECT * FROM changes WHERE id=?", (cid,), one=True)

@router.post("/changes/{cid}/request")
def change_request(cid: int, u=Depends(user)):
    c = _chg(u, cid)
    if not steps(cid) and not (c["change_type"] == "Standard" and model_ok(model(c.get("model_id")))): set_steps(cid, "Network")
    from ..main import change_status
    return change_status(cid, u, "Pending Approval")

@router.post("/changes/{cid}/risk")
async def change_risk(cid: int, request: Request, u=Depends(user)):
    c = _chg(u, cid); f = await request.form()
    from ..main_p3 import impact
    answers = {k: f.get(k, "") for k, _l, _o in RISK_Q}
    score, level, why = assess(answers, impact(cid))
    ex("UPDATE changes SET risk_answers=?, risk_score=? WHERE id=?", (json.dumps(answers), score, cid))
    sysnote(cid, u["username"], f"Risk assessment: {level} (score {score})" + (": " + "; ".join(why) if why else ""))
    msg = f"Risk assessed: {level} (score {score})"
    if level != c["risk"]:
        ex("UPDATE changes SET risk=? WHERE id=?", (level, cid)); r = on_edit(c, c["change_type"], level, u["username"])
        if c["status"] == "Draft": set_steps(cid, owner_of(cid))
        msg += f"; risk {c['risk']} → {level}" + ("; approvals re-routed" if r else "")
    audit(u, f"change {cid} risk assessed {level} ({score})"); return go(f"/changes/{cid}#tab-risk", msg)

@router.post("/changes/{cid}/close")
def change_close(cid: int, u=Depends(user), close_code: str = Form(...), close_notes: str = Form("")):
    c = _chg(u, cid)
    if close_code not in CLOSE_CODES: return go(f"/changes/{cid}", "Pick a close code")
    if close_code != "Successful" and not close_notes.strip(): return go(f"/changes/{cid}#tab-close", "Close notes are required unless the change was fully successful")
    from ..main import change_status
    return change_status(cid, u, "Failed - Backed Out" if close_code in FAILED else "Completed", close_code=close_code, close_notes=close_notes.strip())

@router.post("/changes/{cid}/pir")
def change_pir(cid: int, u=Depends(user), pir_outcome: str = Form(...), pir_notes: str = Form("")):
    c = _chg(u, cid); require(u, *STAFF_EDIT)
    if c["status"] not in CLOSED: return go(f"/changes/{cid}", "Close the change before recording its review")
    if pir_outcome not in PIR_OUTCOMES or not pir_notes.strip(): return go(f"/changes/{cid}#tab-close", "PIR needs an outcome and what was learned")
    ex("UPDATE changes SET pir_status='Done', pir_outcome=?, pir_notes=?, pir_by=?, pir_ts=? WHERE id=?", (pir_outcome, pir_notes.strip(), u["username"], now(), cid))
    sysnote(cid, u["username"], f"Post-implementation review: {pir_outcome}"); audit(u, f"change {cid} PIR {pir_outcome}")
    return go(f"/changes/{cid}#tab-close", "Post-implementation review recorded")

@router.post("/changes/{cid}/incident")
def change_incident(cid: int, u=Depends(user), ticket_id: int = Form(...), remove: str = Form("")):
    c = _chg(u, cid)
    if remove:
        ex("DELETE FROM change_incidents WHERE change_id=? AND ticket_id=?", (cid, ticket_id)); audit(u, f"change {cid} unlinked caused incident {ticket_id}")
        return go(f"/changes/{cid}#tab-related", f"Unlinked incident #{ticket_id}")
    if not q("SELECT 1 FROM tickets WHERE id=?", (ticket_id,), one=True): return go(f"/changes/{cid}#tab-related", f"Ticket #{ticket_id} not found")
    ex("INSERT OR IGNORE INTO change_incidents(change_id,ticket_id,who,ts) VALUES(?,?,?,?)", (cid, ticket_id, u["username"], now()))
    ex("INSERT OR IGNORE INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (ticket_id, cid))
    if c["status"] in CLOSED and not c.get("pir_ts"): ex("UPDATE changes SET pir_status='Required' WHERE id=?", (cid,))
    sysnote(cid, u["username"], f"Incident #{ticket_id} recorded as caused by this change"); audit(u, f"change {cid} caused incident {ticket_id}")
    return go(f"/changes/{cid}#tab-related", f"Incident #{ticket_id} linked as caused by this change")

def incidents(cid): return q("SELECT t.id, t.title, t.status, t.priority FROM change_incidents i JOIN tickets t ON t.id=i.ticket_id WHERE i.change_id=? ORDER BY t.id", (cid,))

# ---- standard change catalog (change models) ----
def _template_org(u, org_id=""):
    """Owner of a new template: global admins create shared templates (no customer) unless they pick one; tenant staff create
    templates for their own customer (their single customer, or the one they name)."""
    from . import tenancy as _ten
    if u.get("is_platform_admin"):
        return int(org_id) if str(org_id).strip().isdigit() else None
    if str(org_id).strip().isdigit(): return _ten.require_create_org(u, org_id)
    allowed = sorted((_ten.scope_for_user(u["username"]) or {}).get("allowed") or [])
    if len(allowed) == 1: return _ten.require_org_access(u, allowed[0], write=True)
    raise HTTPException(400, "Choose which customer this template belongs to")

def _model_write(u, m):
    """Shared templates (no customer) keep the existing staff edit rules; a customer's own template only by that customer's staff."""
    from . import tenancy as _ten
    if u.get("is_platform_admin"): return
    if m.get("org_id") is None: return
    _ten.require_org_access(u, m["org_id"], write=True)

@router.get("/change/models", response_class=HTMLResponse)
def models_page(request: Request, u=Depends(user), edit: int = 0):
    _staff(u)
    ms = q("SELECT * FROM change_models ORDER BY CASE status WHEN 'Approved' THEN 0 WHEN 'Proposed' THEN 1 ELSE 2 END, name")
    for m in ms: m["ok"] = model_ok(m)
    return render(request, "change_models.html", u, models=ms, edit=model(edit) if edit else None, msg=request.query_params.get("msg", ""), today=dt.date.today().isoformat())

@router.post("/change/models/save")
def model_save(u=Depends(user), mid: str = Form(""), name: str = Form(...), description: str = Form(""), impl_plan: str = Form(...), backout: str = Form(...),
               test_plan: str = Form(""), owner_group: str = Form("Network"), max_hours: str = Form("4"), category: str = Form(""), org_id: str = Form("")):
    require(u, *STAFF_EDIT)
    from . import tenancy as _ten
    category = category.strip()[:40] or None
    if not (name.strip() and impl_plan.strip() and backout.strip()): return go("/change/models", "A model needs a name, implementation plan and backout plan")
    hrs = int(max_hours) if max_hours.isdigit() and 0 < int(max_hours) <= 72 else 4
    vals = (name.strip(), description, impl_plan, backout, test_plan, owner_group, hrs)
    if mid.isdigit() and model(int(mid)):
        _model_write(u, model(int(mid)))
        ex("UPDATE change_models SET category=? WHERE id=?", (category, int(mid)))
        # any edit puts the model back to Proposed: pre-authorization covers exactly what was approved
        ex("UPDATE change_models SET name=?, description=?, impl_plan=?, backout=?, test_plan=?, owner_group=?, max_hours=?, status='Proposed', approved_by=NULL, approved_ts=NULL, review_due=NULL, created_by=? WHERE id=?",
           (*vals, u["username"], int(mid))); audit(u, f"change model {mid} edited (back to Proposed)")
        return go("/change/models", f"Model #{mid} saved; it needs approval again before it pre-authorizes changes")
    oid = _template_org(u, org_id)
    nid = ex("INSERT INTO change_models(name,description,impl_plan,backout,test_plan,owner_group,max_hours,status,created_by,created_ts,category,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
             (*vals, "Proposed", u["username"], now(), category, oid))
    audit(u, f"change model {nid} proposed"); return go("/change/models", f"Model #{nid} proposed; an Admin (change manager) approves it")

@router.post("/change/models/{mid}/approve")
def model_approve(mid: int, u=Depends(user), password: str = Form(""), decision: str = Form("Approved")):
    require(u, "Admin"); m = model(mid)
    if not m: raise HTTPException(404)
    _model_write(u, m)
    if decision not in ("Approved", "Retired"): raise HTTPException(400)
    from . import approvals
    sig, err = approvals.sign(u, password, "chgmodel", mid, decision, f"standard change model: {m['name']}", force=True)
    if err: return go("/change/models", err)
    if decision == "Approved":
        due = (dt.date.today() + dt.timedelta(days=MODEL_REVIEW_DAYS)).isoformat()
        ex("UPDATE change_models SET status='Approved', approved_by=?, approved_ts=?, review_due=?, esign_id=? WHERE id=?", (u["username"], now(), due, sig["id"] if sig else None, mid))
        audit(u, f"change model {mid} approved (pre-authorized until {due})"); return go("/change/models", f"“{m['name']}” approved as a standard change until {due}")
    ex("UPDATE change_models SET status='Retired' WHERE id=?", (mid,)); audit(u, f"change model {mid} retired"); return go("/change/models", f"“{m['name']}” retired")

@router.post("/change/models/{mid}/use")
def model_use(mid: int, u=Depends(user), title: str = Form(""), start: str = Form(...), end: str = Form(""), asset_id: str = Form(""), org_id: str = Form("")):
    require(u, *STAFF_EDIT); m = model(mid)
    if not m: raise HTTPException(404)
    if not model_ok(m): return go("/change/models", "That model is not approved (or is past its review date), so it can't pre-authorize a change")
    s = start.replace("T", " ")[:16]
    try: sd = dt.datetime.fromisoformat(s)
    except ValueError: return go("/change/models", "Pick a start time")
    e = end.replace("T", " ")[:16] if end else (sd + dt.timedelta(hours=m["max_hours"] or 4)).strftime("%Y-%m-%d %H:%M")
    if (dt.datetime.fromisoformat(e) - sd).total_seconds() > (m["max_hours"] or 4) * 3600: return go("/change/models", f"This model allows windows up to {m['max_hours']} h")
    fz = freezes_for(s, e)
    if fz: return go("/change/models", f"Window overlaps change freeze '{fz[0]['name']}' ({fz[0]['start']} to {fz[0]['end']})")
    from ..main_p3 import _order_org
    oid = _order_org(u, [asset_id] if asset_id.isdigit() else [], org_id)
    if m.get("org_id") is not None and oid is not None and int(oid) != int(m["org_id"]): return go("/change/models", "That standard change template belongs to another customer")
    if m.get("org_id") is not None and oid is None: oid = m["org_id"]
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,impl_plan,test_plan,model_id,org_id,submitted_ts,approved_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (f"{m['name']}: {title.strip()}" if title.strip() else m["name"], m["description"], "Standard", "Low", u["username"], s, e, "Scheduled", m["backout"], m["impl_plan"], m["test_plan"], mid, oid, now(), now()))
    if asset_id.isdigit(): ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (cid, "asset", int(asset_id)))
    ex("UPDATE change_models SET uses=COALESCE(uses,0)+1 WHERE id=?", (mid,))
    sysnote(cid, u["username"], f"Standard change from model #{mid}: pre-authorized by {m['approved_by']} on {(m['approved_ts'] or '')[:10]} (review due {m['review_due']})")
    audit(u, f"new change {cid} from standard model {mid}"); return go(f"/changes/{cid}", f"Standard change #{cid} scheduled (pre-authorized)")

# ---- policy, freezes, metrics ----
@router.get("/change/policy", response_class=HTMLResponse)
def policy_page(request: Request, u=Depends(user)):
    _staff(u)
    return render(request, "change_policy.html", u, policy=POLICY, freezes=q("SELECT * FROM change_freeze ORDER BY start DESC"), close_codes=CLOSE_CODES,
                  risk_q=RISK_Q, msg=request.query_params.get("msg", ""), nowts=now())

@router.post("/change/freeze/save")
def freeze_save(u=Depends(user), name: str = Form(...), start: str = Form(...), end: str = Form(...), reason: str = Form("")):
    require(u, "Admin"); s, e = start.replace("T", " ")[:16], end.replace("T", " ")[:16]
    if not name.strip() or not s or not e or e <= s: return go("/change/policy", "A freeze needs a name and an end after its start")
    fid = ex("INSERT INTO change_freeze(name,start,end,reason,who,ts) VALUES(?,?,?,?,?,?)", (name.strip(), s, e, reason, u["username"], now()))
    hit = q("SELECT id FROM changes WHERE status IN ('Pending Approval','Approved','Scheduled') AND change_type!='Emergency' AND start < ? AND end > ?", (e, s))
    audit(u, f"change freeze {fid} '{name}' {s} to {e}")
    return go("/change/policy", f"Freeze saved" + (f"; {len(hit)} planned change(s) now fall inside it: " + ", ".join(f"#{h['id']}" for h in hit) if hit else ""))

@router.post("/change/freeze/{fid}/delete")
def freeze_delete(fid: int, u=Depends(user)):
    require(u, "Admin"); ex("DELETE FROM change_freeze WHERE id=?", (fid,)); audit(u, f"change freeze {fid} deleted"); return go("/change/policy", "Freeze removed")

@router.get("/change/metrics", response_class=HTMLResponse)
def metrics_page(request: Request, u=Depends(user), days: int = 90):
    _staff(u); days = days if days in (30, 90, 180, 365) else 90
    pir = q("SELECT id, title, change_type, close_code, closed_ts FROM changes WHERE pir_status='Required' ORDER BY closed_ts")
    retro = q("SELECT id, title, status, start FROM changes WHERE retro=1 AND change_type='Emergency' AND EXISTS(SELECT 1 FROM change_approvals a WHERE a.change_id=changes.id AND a.decision='Pending')")
    return render(request, "change_metrics.html", u, m=metrics(days), pir=pir, retro=retro, drift=unauthorized_drift()[:50])

NEXT = {"Draft": ["Pending Approval", "Cancelled"], "Pending Approval": ["Draft", "Cancelled"], "Approved": ["Scheduled", "In Progress", "Cancelled"],
        "Scheduled": ["In Progress", "Cancelled"], "In Progress": ["Completed", "Failed - Backed Out"], "Rejected": ["Draft", "Cancelled"], "Cancelled": ["Draft"]}
def next_states(c):
    """states offered in the record's State field: the current one plus the natural next steps (the server re-checks every move)"""
    nx = list(NEXT.get(c["status"], []))
    if c.get("change_type") == "Emergency" and c["status"] in ("Draft", "Pending Approval"): nx.insert(0, "In Progress")
    return [c["status"]] + nx

def answers(c):
    try: return json.loads(c.get("risk_answers") or "{}")
    except ValueError: return {}

def freeze_list(): return q("SELECT * FROM change_freeze WHERE end >= ? ORDER BY start", (now()[:16],))
JINJA = {"chg_readiness": readiness, "chg_authority": authority_text, "chg_incidents": incidents, "chg_model": model, "chg_freezes": freezes_for,
         "chg_risk_q": RISK_Q, "chg_close_codes": CLOSE_CODES, "chg_pir_outcomes": PIR_OUTCOMES, "chg_pir_needed": pir_needed, "chg_authorized": authorized, "chg_next_states": next_states, "chg_answers": answers}


# ---------------------------------------------------------------------------
# Pillar 79: Change Freeze Governance, Standard Model & Change-Incident Auditor
# ---------------------------------------------------------------------------
def audit_change_freeze_cab(org_id=None) -> dict:
    """Audit standard change model backout/test plan discipline, SoD, overdue reviews, and change-caused incidents."""
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)
    today_iso = now.date().isoformat()

    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    models = _safe("SELECT id, name, backout, test_plan, status, created_by, approved_by, review_due FROM change_models", ())
    freezes = _safe("SELECT id, name, start, end FROM change_freeze", ())
    chg_incs = _safe("SELECT change_id, ticket_id, ts FROM change_incidents", ())

    findings = []
    score = 100

    incomplete_models = 0
    overdue_models = 0
    sod_models = 0
    for m in models:
        st = (m.get("status") or "").lower()
        if st in ("retired", "archived"):
            continue
        if not (m.get("backout") or "").strip() or not (m.get("test_plan") or "").strip():
            incomplete_models += 1
            score -= 12
            findings.append({
                "severity": "high",
                "code": "CHG_MODEL_MISSING_BACKOUT_OR_TEST",
                "model_id": m.get("id"),
                "detail": f"Change model '{m.get('name')}' lacks a documented backout or test plan.",
                "remediation": "Require verified backout and post-change test plans on all standard change models.",
            })
        rd = (m.get("review_due") or "").strip()[:10]
        if rd and rd < today_iso:
            overdue_models += 1
            score -= 8
            findings.append({
                "severity": "medium",
                "code": "CHG_MODEL_REVIEW_OVERDUE",
                "model_id": m.get("id"),
                "detail": f"Change model '{m.get('name')}' periodic review was due on {rd}.",
                "remediation": "Re-validate and re-approve standard change model through CAB.",
            })
        cb = (m.get("created_by") or "").strip().lower()
        ab = (m.get("approved_by") or "").strip().lower()
        if st == "approved" and cb and ab and cb == ab:
            sod_models += 1
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "CHG_MODEL_SELF_APPROVED_SOD",
                "model_id": m.get("id"),
                "detail": f"Approved change model '{m.get('name')}' was self-approved by '{m.get('approved_by')}'.",
                "remediation": "Enforce CAB separation of duties between change author and approver (SOC 2 CC8.1).",
            })

    if len(chg_incs) > 0:
        score -= min(24, len(chg_incs) * 8)
        findings.append({
            "severity": "high" if len(chg_incs) >= 3 else "medium",
            "code": "CHG_CAUSED_INCIDENTS_RECORDED",
            "count": len(chg_incs),
            "detail": f"{len(chg_incs)} production incident(s) are linked as change-caused.",
            "remediation": "Conduct post-implementation reviews and tighten pre-change validation gates.",
        })

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["ITIL v4 Change Enablement", "SOC 2 CC8.1", "NIST SP 800-53 CM-3"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "change_models": len(models),
            "incomplete_models": incomplete_models,
            "overdue_models": overdue_models,
            "sod_violations": sod_models,
            "freeze_windows": len(freezes),
            "change_caused_incidents": len(chg_incs),
            "findings_count": len(findings),
        },
        "findings": findings,
    }


from fastapi import Request

@router.get("/api/v1/compliance/change-freeze-cab-audit")
def api_v1_change_freeze_cab_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_change_freeze_cab(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# Change Freeze Governance, Standard Model & Change-Incident Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **Change Models:** {s['change_models']} (Incomplete: {s['incomplete_models']}, Overdue: {s['overdue_models']}, SoD Violations: {s['sod_violations']})",
            f"- **Freeze Windows:** {s['freeze_windows']} | **Change-Caused Incidents:** {s['change_caused_incidents']}",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)
