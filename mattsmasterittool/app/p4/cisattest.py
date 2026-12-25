"""ISSO attestation for CIS items a device cannot decide (registry mode semi/human, or Manual items with no registry check).

Flow: a Network/ISSO/Admin user proposes a status with evidence on the device checklist → an ISSO signs (password re-check, e-signature
hash chain via approvals.sign, separation of duties: the proposer cannot sign) → the checklist status is set with an expiry.
Expired attestations return the item to Not Reviewed and raise an alert. When the device facts behind a semi check change (new config
backup or compliance scan), a signed attestation is flagged for re-review and the item returns to Not Reviewed."""
import datetime as dt, hashlib, json
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from .. import content

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS cis_attest(id INTEGER PRIMARY KEY, asset_id INTEGER, control_pk INTEGER, ctrl_id TEXT, framework_key TEXT, status TEXT, note TEXT,
  proposed_by TEXT, proposed_ts TEXT, evidence_sha TEXT, facts_sha TEXT, state TEXT DEFAULT 'proposed', decided_by TEXT, decided_ts TEXT, decision_note TEXT,
  esign_id INTEGER, expires TEXT, reason TEXT, tenant_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_cis_attest ON cis_attest(asset_id, control_pk, state);
"""
PROPOSE = ("ISSO", "Admin", "Network", "Server")
DEFAULT_EXPIRY = 365
SIGNABLE = ("NotAFinding", "Open", "Not_Applicable")

def migrate(): pass
def start(): pass

def control_check(pk):
    """(control row with framework key/version, registry Check or None)."""
    from ..compliance import cischecks
    c = q("SELECT c.id, c.ctrl_id, c.title, c.automated, f.key, f.version, f.kind FROM fw_controls c JOIN frameworks f ON f.id=c.framework_id WHERE c.id=?", (pk,), one=True)
    if not c: return None, None
    reg = cischecks.REGISTRY.get((c["key"], str(c["version"] or "")))
    return dict(c), (reg[1].get(c["ctrl_id"]) if reg else None)

def needs_attestation(c, chk):
    """Semi/human registry items, and CIS Manual items MMIT cannot check. Config-mode registry items are decided by the scan."""
    if chk is not None: return chk.mode in ("semi", "human")
    return c.get("kind") == "cis" and (c.get("automated") or "").lower() != "automated"

def row_check(fw, r):
    """Registry Check for a checklist row given its framework row (no extra query)."""
    from ..compliance import cischecks
    reg = cischecks.REGISTRY.get((fw.get("key"), str(fw.get("version") or "")))
    return reg[1].get(r["ctrl_id"]) if reg else None

def queue_state(att, need):
    """Badge for list rows: needs / proposed / signed / expiring / rereview / expired / rejected / None."""
    if att:
        st = att["state"]
        if st == "signed" and att.get("expires") and att["expires"] < (dt.datetime.now() + dt.timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S"): return "expiring"
        if st in ("proposed", "signed", "rereview", "expired", "rejected"): return st if st != "rejected" else ("needs" if need else None)
    return "needs" if need else None

def expiry_days(chk): return chk.expiry_days if chk is not None else DEFAULT_EXPIRY

def facts_sha(aid, pk):
    r = q("SELECT result, lines FROM stv_rule_art WHERE asset_id=? AND control_pk=? AND rule_id='CIS-REG'", (aid, pk), one=True)
    return hashlib.sha256((r["lines"] or "").encode()).hexdigest() if r else None

def evidence_sha(aid, pk):
    h = hashlib.sha256()
    for a in q("SELECT id, kind, text, path FROM stv_artifacts WHERE asset_id=? AND control_pk=? ORDER BY id", (aid, pk)):
        h.update(f"{a['id']}|{a['kind']}|".encode())
        if a["path"]:
            try: h.update(hashlib.sha256(open(a["path"], "rb").read()).hexdigest().encode())
            except OSError: h.update(b"missing-file")
        else: h.update((a["text"] or "").encode())
    return h.hexdigest()

def current(aid, pk):
    return q("SELECT * FROM cis_attest WHERE asset_id=? AND control_pk=? AND state IN ('proposed','signed','rereview','expired','rejected') ORDER BY id DESC LIMIT 1", (aid, pk), one=True)

def flags(aid):
    """control_pk -> latest attestation row (any state) for list badges and filters."""
    out = {}
    for r in q("SELECT * FROM cis_attest WHERE asset_id=? ORDER BY id", (aid,)): out[r["control_pk"]] = dict(r)
    return out

def propose(u, asset, pk, status, note):
    c, chk = control_check(pk)
    if not c: raise HTTPException(404)
    if status not in SIGNABLE: return None, "Pick the status the ISSO is asked to sign (Not a Finding, Open or N/A)"
    if not (note or "").strip(): return None, "Describe what was checked and where the evidence is"
    if not needs_attestation(c, chk): return None, "This item is decided by MMIT's configuration check; no attestation needed"
    ex("UPDATE cis_attest SET state='superseded' WHERE asset_id=? AND control_pk=? AND state='proposed'", (asset["id"], pk))
    aid_ = ex("""INSERT INTO cis_attest(asset_id,control_pk,ctrl_id,framework_key,status,note,proposed_by,proposed_ts,evidence_sha,facts_sha,state,tenant_id)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", (asset["id"], pk, c["ctrl_id"], f"{c['key']}@{c['version']}", status, note.strip()[:4000], u["username"], now(),
                 evidence_sha(asset["id"], pk), facts_sha(asset["id"], pk), "proposed", asset.get("org_id")))
    audit(u, f"CIS attestation proposed #{aid_}: asset #{asset['id']} control {c['ctrl_id']} -> {status}")
    return aid_, None

def decide(u, att, decision, note, password):
    from . import approvals
    if att["state"] != "proposed": return "This attestation is not waiting for a decision"
    if decision not in ("approve", "reject"): return "Pick approve or reject"
    if att["proposed_by"] == u["username"]: return "Separation of duties: you can't sign your own proposal"
    if evidence_sha(att["asset_id"], att["control_pk"]) != att["evidence_sha"]:
        return "Evidence changed after the proposal — ask the proposer to re-submit so you sign what you reviewed"
    rec, err = approvals.sign(u, password, "cisattest", att["id"], decision, note, force=True)
    if err: return err
    c, chk = control_check(att["control_pk"])
    if decision == "reject":
        ex("UPDATE cis_attest SET state='rejected', decided_by=?, decided_ts=?, decision_note=?, esign_id=? WHERE id=?",
           (u["username"], now(), note, rec["id"] if rec else None, att["id"]))
        audit(u, f"CIS attestation #{att['id']} rejected"); return None
    exp = (dt.datetime.now() + dt.timedelta(days=expiry_days(chk))).strftime("%Y-%m-%d %H:%M:%S")
    ex("UPDATE cis_attest SET state='signed', decided_by=?, decided_ts=?, decision_note=?, esign_id=?, expires=? WHERE id=?",
       (u["username"], now(), note, rec["id"] if rec else None, exp, att["id"]))
    content.set_status(att["asset_id"], att["control_pk"], att["status"], u["username"], "attested",
                       details=f"ISSO attestation #{att['id']} signed by {u['username']} (e-sign #{rec['id'] if rec else 'n/a'}), proposed by {att['proposed_by']}; expires {exp}\n{att['note']}")
    audit(u, f"CIS attestation #{att['id']} signed; expires {exp}")
    return None

def _reopen(att, state, reason):
    from .. import alerts
    ex("UPDATE cis_attest SET state=?, reason=? WHERE id=?", (state, reason, att["id"]))
    content.set_status(att["asset_id"], att["control_pk"], "Not_Reviewed", "system", f"attest-{state}", details=f"ISSO attestation #{att['id']} {reason}")
    a = q("SELECT name, org_id FROM assets WHERE id=?", (att["asset_id"],), one=True) or {"name": f"asset {att['asset_id']}", "org_id": None}
    try: alerts.fire("cis-attestation", "Medium", f"{a['name']}: CIS {att['ctrl_id']} attestation {reason} — needs a new ISSO review", org_id=a.get("org_id"))
    except Exception: pass

def expire_due(at=None):
    at = at or now(); n = 0
    for att in q("SELECT * FROM cis_attest WHERE state='signed' AND expires IS NOT NULL AND expires<? LIMIT 50", (at,)):
        _reopen(dict(att), "expired", f"expired {att['expires']}"); n += 1
    return n

def recheck(aid, results=None, source="scan"):
    """After new registry results are written (stv_rule_art CIS-REG): flag signed attestations whose device facts changed."""
    n = 0
    for att in q("SELECT * FROM cis_attest WHERE asset_id=? AND state='signed' AND facts_sha IS NOT NULL", (aid,)):
        cur = facts_sha(aid, att["control_pk"])
        if cur and cur != att["facts_sha"]:
            _reopen(dict(att), "rereview", f"device facts changed since signing ({source})"); n += 1
    return n

def after_config_change(aid, body, source="config backup"):
    """netcfg hook: re-evaluate registry facts from the newly stored config and flag drifted attestations."""
    from .. import scanner
    from . import stigview
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a or not q("SELECT 1 FROM cis_attest WHERE asset_id=? AND state='signed' LIMIT 1", (aid,), one=True): return 0
    vendor = scanner.device_vendor(dict(a))
    res = stigview.registry_results(aid, vendor, body)
    semi = [(r, c, o) for r, c, o in res if c.mode == "semi"]
    if not semi: return 0
    for row, chk, o in semi:
        ex("INSERT OR REPLACE INTO stv_rule_art VALUES(?,?,?,?,?,?,?,?)",
           (aid, row["id"], "CIS-REG", o.result, json.dumps(list(o.lines)), f"[{chk.mode}] {o.expected}", source, now()))
    return recheck(aid, source=source)

_last_tick = [0.0]
def tick():
    import time
    if time.time() - _last_tick[0] < 300: return
    _last_tick[0] = time.time(); expire_due()

# ------------------------------------------------------------------ routes
def _asset(u, aid, write):
    from .stigview import _asset as g
    return g(u, aid, write)

@router.post("/devices/{aid:int}/checklist/{pk:int}/attest/propose")
def r_propose(aid: int, pk: int, u=Depends(user), status: str = Form(...), note: str = Form("")):
    require(u, *PROPOSE); asset = _asset(u, aid, True)
    if not q("SELECT 1 FROM asset_frameworks x JOIN fw_controls c ON c.framework_id=x.framework_id WHERE x.asset_id=? AND c.id=?", (aid, pk), one=True): raise HTTPException(404)
    i, err = propose(u, dict(asset), pk, status, note)
    return go(f"/devices/{aid}/checklist?pk={pk}&fwk=cis", err or f"Attestation #{i} sent for ISSO signature")

@router.post("/devices/{aid:int}/checklist/attest/{att_id:int}/decide")
def r_decide(aid: int, att_id: int, u=Depends(user), decision: str = Form(...), note: str = Form(""), password: str = Form("")):
    require(u, "ISSO"); _asset(u, aid, True)
    att = q("SELECT * FROM cis_attest WHERE id=? AND asset_id=?", (att_id, aid), one=True)
    if not att: raise HTTPException(404)
    err = decide(u, dict(att), decision, note, password)
    return go(f"/devices/{aid}/checklist?pk={att['control_pk']}&fwk=cis", err or ("Attestation signed" if decision == "approve" else "Attestation rejected"))

@router.get("/checklists/attestations")
def r_queue(request: Request, state: str = "proposed", u=Depends(user)):
    from . import tenancy as ten
    rows = [dict(r) for r in q("""SELECT t.*, a.name asset_name, a.org_id FROM cis_attest t JOIN assets a ON a.id=t.asset_id
                                   WHERE (?='all' OR t.state=? OR (?='expiring' AND t.state='signed' AND t.expires<?)) ORDER BY t.id DESC LIMIT 500""",
                                (state, state, state, (dt.datetime.now() + dt.timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")))]
    if not u.get("is_platform_admin"):
        sc = ten.scope_for_user(u["username"]); allowed = (sc.get("allowed") or set()) if isinstance(sc, dict) else set()
        rows = [r for r in rows if r.get("org_id") is not None and int(r["org_id"]) in allowed]
    return render(request, "cis_attest.html", u, rows=rows, state=state)


# ── Pillar 88: CIS Benchmark Manual Attestation & Evidence Currency Auditor ──
def audit_cis_manual_attestation(org_id: int | None = None) -> dict:
    from datetime import datetime, timezone
    from app import db as _db
    now = datetime.now(timezone.utc)
    if org_id is not None:
        rows = _db.q("SELECT id, asset_id, ctrl_id, status, proposed_by, decided_by, state, evidence_sha, expires FROM cis_attest WHERE tenant_id=? OR tenant_id IS NULL", (org_id,))
    else:
        rows = _db.q("SELECT id, asset_id, ctrl_id, status, proposed_by, decided_by, state, evidence_sha, expires FROM cis_attest")

    expired = 0
    sod_violations = 0
    missing_evidence_sha = 0
    pending_proposals = 0
    findings = []

    for r in rows:
        ident = f"attest:{r.get('id')}:{r.get('ctrl_id') or 'ctrl'}"
        exp = (r.get("expires") or "").strip()
        if exp:
            try:
                dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt < now:
                    expired += 1
                    findings.append({"severity": "high", "control": "NIST CA-2 / CIS v8",
                                     "item": ident,
                                     "issue": f"CIS manual attestation expired on {exp[:10]}"})
            except Exception:
                pass
        pb = (r.get("proposed_by") or "").strip()
        db_actor = (r.get("decided_by") or "").strip()
        if pb and db_actor and pb.lower() == db_actor.lower() and pb.lower() not in ("system", "seed", "builtin"):
            sod_violations += 1
            findings.append({"severity": "high", "control": "NIST AC-5 / CA-2",
                             "item": ident,
                             "issue": f"Separation-of-duties violation: attestation self-approved by {pb}"})
        if (r.get("state") or "").lower() == "approved" and not (r.get("evidence_sha") or "").strip():
            missing_evidence_sha += 1
            findings.append({"severity": "medium", "control": "NIST AU-9 / CA-2",
                             "item": ident,
                             "issue": "Approved manual attestation missing supporting evidence SHA-256"})
        if (r.get("state") or "").lower() == "proposed":
            pending_proposals += 1

    score = max(0, 100 - expired * 18 - sod_violations * 20 - min(missing_evidence_sha, 5) * 10 - min(pending_proposals, 5) * 4)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "cis_manual_attestation_hygiene",
        "score": score,
        "grade": grade,
        "controls": ["NIST CA-2", "NIST AC-5", "NIST AU-9", "CIS Benchmarks"],
        "summary": {
            "total_attestations": len(rows),
            "expired_attestations": expired,
            "sod_violations": sod_violations,
            "missing_evidence_sha": missing_evidence_sha,
            "pending_proposals": pending_proposals,
        },
        "findings": findings[:50],
    }


def _cis_manual_attestation_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# CIS Benchmark Manual Attestation & Evidence Currency Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Attestations: {s['total_attestations']} (expired: {s['expired_attestations']}, pending: {s['pending_proposals']})",
        f"- SoD self-approvals: {s['sod_violations']} | Approved missing evidence SHA: {s['missing_evidence_sha']}",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/cis-manual-attestation-audit")
def api_v1_cis_manual_attestation_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_cis_manual_attestation(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_cis_manual_attestation_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
