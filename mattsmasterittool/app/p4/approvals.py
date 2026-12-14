"""Approval workflows with separation of duties and 21 CFR Part 11-style e-signatures.
Every approval decision (CAB change step, risk acceptance / POA&M approval, ISSO fix sign-off, ConMon deviation request) needs:
  * separation of duties: the requester (and anyone who already signed an earlier step of the same item) can't sign;
  * re-authentication: the signer types their password again, which is checked against the stored hash (failures are audited and
    5 failures in 15 minutes lock e-signing for that user);
  * a signature record: UTC timestamp, signer + full name, meaning, decision, SHA-256 of the object snapshot, prev_hash -> hash chain,
    and an Ed25519 signature over the hash (server key kept Fernet-encrypted; public key published at /approvals/pubkey.pem).
GET /approvals/verify re-walks the whole chain and every signature."""
import os, json, hashlib, base64, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import Response, JSONResponse
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from ..db import q, ex, now, checkpw
from ..main import user, require, render, audit
from ..main_p2 import go, setting
from .. import cloud
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS esign(id INTEGER PRIMARY KEY, ts TEXT, signer TEXT, signer_name TEXT, kind TEXT, ref TEXT, decision TEXT, meaning TEXT,
  comment TEXT, obj_hash TEXT, prev_hash TEXT, hash TEXT, sig TEXT);
CREATE TABLE IF NOT EXISTS esign_fail(id INTEGER PRIMARY KEY, username TEXT, ts TEXT);
"""
_ORG_SQL = {   # kind -> SQL returning the owning customer for ref (None/NULL = MSP-internal)
    "change": "SELECT org_id FROM changes WHERE id=?",
    "risk": "SELECT a.org_id FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?",
    "poam": "SELECT a.org_id FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?",
    "isso": "SELECT a.org_id FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?",
    "dr": "SELECT s.org_id FROM conmon_dr d JOIN grc_systems s ON s.id=d.system_id WHERE d.id=?",
    "cisattest": "SELECT a.org_id FROM cis_attest c JOIN assets a ON a.id=c.asset_id WHERE c.id=?",
    "finreq": "SELECT org_id FROM fin_requests WHERE id=?", "finpo": "SELECT org_id FROM fin_orders WHERE id=?",
    "pmgate": "SELECT p.org_id FROM tasks t JOIN projects p ON p.id=t.project_id WHERE t.id=?",
    "pmaccept": "SELECT p.org_id FROM tasks t JOIN projects p ON p.id=t.project_id WHERE t.id=?",
    "cdrl": "SELECT org_id FROM cmp_cdrl WHERE id=?", "accessreview": "SELECT org_id FROM cmp_ar_campaigns WHERE id=?",
    "policyack": "SELECT org_id FROM cmp_policies WHERE id=?",
}   # chgmodel / bidnobid stay NULL: MSP-internal

def _raw(sql, args=()):
    from .. import db
    with db.conn() as c: return [dict(r) for r in c.execute(sql, args).fetchall()]

def owner_org(kind, ref):
    """Owning customer id of the signed object (unscoped lookup) or None."""
    sql = _ORG_SQL.get(kind)
    if not sql: return None
    try:
        r = _raw(sql, (int(ref),))
        return r[0]["org_id"] if r else None
    except Exception: return None

def migrate():
    """Idempotent: add esign.org_id and backfill it from the signed object. org_id is NOT part of the signed hash body, so the chain is untouched."""
    from .. import db
    with db.conn() as c:
        if "org_id" not in {r[1] for r in c.execute("PRAGMA table_info(esign)").fetchall()}: c.execute("ALTER TABLE esign ADD COLUMN org_id INTEGER")
        rows = c.execute("SELECT id, kind, ref FROM esign WHERE org_id IS NULL").fetchall()
    for r in rows:
        o = owner_org(r[1], r[2])
        if o is not None:
            with db.conn() as c: c.execute("UPDATE esign SET org_id=? WHERE id=? AND org_id IS NULL", (o, r[0]))
GENESIS = "0" * 64
MEANING = {"change": "I approve / reject this change as a CAB member", "risk": "I accept / reject this risk on behalf of the authorizing official",
           "poam": "I approve / reject this POA&M item and its milestone", "isso": "I certify the remediation has been verified / rejected",
           "dr": "I approve / reject this deviation request",
           "cisattest": "I attest / reject this CIS benchmark item based on the evidence attached to it",
           "chgmodel": "I approve this standard change model as pre-authorized (or retire it) as change manager",
           "finreq": "I approve / reject this purchase request as a spending approver",
           "finpo": "I approve issuing this purchase order on behalf of Finance",
           "pmgate": "I approve / reject this project stage gate as its accountable owner",
           "pmaccept": "I accept / reject this project deliverable on behalf of the customer",
           "bidnobid": "I approve this bid / no-bid decision on behalf of the business",
           "cdrl": "I accept this contract deliverable on behalf of the customer", "accessreview": "I certify this access review is complete and every decision is correct",
           "policyack": "I have read, understand and agree to follow this policy / training"}

def enforced(): return setting("approvals_enforce", "on") == "on"

def _key():
    row = q("SELECT v FROM settings WHERE k='esign_key'", one=True)
    if row: return Ed25519PrivateKey.from_private_bytes(base64.b64decode(cloud.dec(row["v"])["k"]))
    k = Ed25519PrivateKey.generate()
    raw = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ex("INSERT OR IGNORE INTO settings(k,v) VALUES('esign_key',?)", (cloud.enc({"k": base64.b64encode(raw).decode()}),))
    return _key()
def pubkey_pem(): return _key().public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

def canon(d): return json.dumps(d, sort_keys=True, separators=(",", ":"), default=str)
def _body(r): return canon({k: r[k] for k in ("ts", "signer", "signer_name", "kind", "ref", "decision", "meaning", "comment", "obj_hash", "prev_hash")})

def snapshot(kind, ref):
    if kind in ("pmgate", "pmaccept"):
        from . import pm; return pm.snapshot(kind, ref)
    if kind in ("cdrl", "accessreview", "policyack"):
        from . import cmppack; return cmppack.snapshot(kind, ref)
    if kind == "bidnobid":
        from . import proposals; return proposals.snapshot(kind, ref)
    if kind in ("finreq", "finpo"):
        from . import finproc; return finproc.snapshot(kind, ref)
    if kind == "change":
        o = q("SELECT * FROM changes WHERE id=?", (ref,), one=True); o = dict(o or {}); o["approvals"] = [dict(a) for a in q("SELECT step,group_name,decision,approver FROM change_approvals WHERE change_id=? ORDER BY step", (ref,))]
    elif kind == "dr": o = dict(q("SELECT * FROM conmon_dr WHERE id=?", (ref,), one=True) or {})
    elif kind == "chgmodel": o = dict(q("SELECT id,name,description,impl_plan,backout,test_plan,owner_group,max_hours,status,created_by FROM change_models WHERE id=?", (ref,), one=True) or {})
    elif kind == "cisattest": o = dict(q("SELECT id,asset_id,control_pk,ctrl_id,framework_key,status,note,proposed_by,proposed_ts,evidence_sha,facts_sha FROM cis_attest WHERE id=?", (ref,), one=True) or {})
    else: o = dict(q("SELECT id,asset_id,title,severity,status,disposition,disp_just,milestone,disp_by,verify_result FROM findings WHERE id=?", (ref,), one=True) or {})
    return o

def requester(kind, obj):
    if kind == "chgmodel": return obj.get("created_by")
    if kind == "finreq": return obj.get("requester")
    if kind in ("finpo", "pmgate", "pmaccept", "bidnobid", "cdrl", "accessreview", "policyack"): return None
    return obj.get("requester") if kind == "change" else obj.get("requested_by") if kind == "dr" else obj.get("proposed_by") if kind == "cisattest" else obj.get("disp_by")

def prior_signers(kind, ref):
    return {r["signer"] for r in _raw("SELECT signer FROM esign WHERE kind=? AND ref=?", (kind, str(ref)))}

def check_sod(u, kind, ref, obj=None):
    obj = obj if obj is not None else snapshot(kind, ref)
    if requester(kind, obj) == u["username"]: return "Separation of duties: you can't approve your own request"
    if kind == "change" and u["username"] in {a["approver"] for a in q("SELECT approver FROM change_approvals WHERE change_id=? AND decision!='Pending'", (ref,))}:
        return "Separation of duties: you already signed an earlier step of this change"   # current approval round (a reset after a risk change starts a new round)
    return None

def reauth(u, password):
    since = (dt.datetime.now() - dt.timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
    if q("SELECT COUNT(*) n FROM esign_fail WHERE username=? AND ts>=?", (u["username"], since), one=True)["n"] >= 5:
        return "E-signing is locked for 15 minutes after 5 wrong passwords"
    row = q("SELECT pw_hash FROM users WHERE username=?", (u["username"],), one=True)
    ok = bool(password) and row and row["pw_hash"] and checkpw(password, row["pw_hash"])
    if not ok and password and setting("ldap_enabled") == "on":
        try:
            from ..ldap_auth import ldap_login; ok = bool(ldap_login(u["username"], password))
        except Exception: ok = False
    if not ok:
        ex("INSERT INTO esign_fail(username,ts) VALUES(?,?)", (u["username"], now())); audit(u, "e-sign: password re-check failed")
        return "E-signature failed: password required (re-enter your password to sign)"
    return None

def sign(u, password, kind, ref, decision, comment="", force=False):
    """Returns (record, None) or (None, error). Enforces SoD + re-auth, appends to the hash chain.
    force=True signs even when the approvals_enforce setting is off (CIS attestations are always e-signed)."""
    if not enforced() and not force: return None, None
    obj = snapshot(kind, ref)
    err = check_sod(u, kind, ref, obj) or reauth(u, password)
    if err: return None, err
    prev = (_raw("SELECT hash FROM esign ORDER BY id DESC LIMIT 1") or [{"hash": GENESIS}])[0]["hash"]   # the chain is global: never read it through a tenant scope
    r = {"ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "signer": u["username"], "signer_name": u.get("name") or u["username"],
         "kind": kind, "ref": str(ref), "decision": decision, "meaning": MEANING.get(kind, "I sign this decision"), "comment": comment or "",
         "obj_hash": hashlib.sha256(canon(obj).encode()).hexdigest(), "prev_hash": prev}
    r["hash"] = hashlib.sha256(_body(r).encode()).hexdigest()
    r["sig"] = base64.b64encode(_key().sign(r["hash"].encode())).decode()
    r["id"] = ex("INSERT INTO esign(ts,signer,signer_name,kind,ref,decision,meaning,comment,obj_hash,prev_hash,hash,sig,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 tuple(r[k] for k in ("ts", "signer", "signer_name", "kind", "ref", "decision", "meaning", "comment", "obj_hash", "prev_hash", "hash", "sig")) + (owner_org(kind, ref),))
    audit(u, f"e-signed {kind} {ref}: {decision} (#{r['id']} {r['hash'][:12]})")
    try:
        from . import tenancy; tenancy.emit("esign.created", {k: r[k] for k in ("id", "ts", "signer", "kind", "ref", "decision", "hash")})
    except Exception: pass
    return r, None

def verify():
    pub, prev, bad = _key().public_key(), GENESIS, []
    rows = _raw("SELECT * FROM esign ORDER BY id")   # integrity is checked over the whole chain, whoever asks
    for r in rows:
        r = dict(r)
        if r["prev_hash"] != prev: bad.append((r["id"], "prev_hash does not match the previous record"))
        if hashlib.sha256(_body(r).encode()).hexdigest() != r["hash"]: bad.append((r["id"], "record content was altered (hash mismatch)"))
        try: pub.verify(base64.b64decode(r["sig"]), r["hash"].encode())
        except Exception: bad.append((r["id"], "signature invalid"))
        prev = r["hash"]
    return {"records": len(rows), "ok": not bad, "problems": [{"id": i, "problem": p} for i, p in bad], "head": prev}

def verify_for(u):
    """verify() shaped for the viewer: tenants get their own record count and only the problems that concern records they can see."""
    v = verify()
    if u.get("is_platform_admin"): return v
    mine = {r["id"] for r in q("SELECT id FROM esign")}
    v = dict(v); v["records"] = len(mine); v["problems"] = [p for p in v["problems"] if p["id"] in mine]; v["head"] = ""
    return v

def open_request(kind, ref, title, u): audit(u, f"approval requested: {kind} {ref} {title}")

def inbox(u):
    g = set(u["group_list"]) | ({"*"} if u["is_admin"] else set())
    out = []
    for c in q("""SELECT c.id,c.title,c.requester,a.group_name FROM changes c JOIN change_approvals a ON a.change_id=c.id AND a.id=(SELECT id FROM change_approvals
                 WHERE change_id=c.id AND decision='Pending' ORDER BY step LIMIT 1) WHERE c.status NOT IN ('Rejected','Completed','Cancelled')"""):
        if "*" in g or c["group_name"] in g: out.append({"kind": "change", "ref": c["id"], "title": c["title"], "by": c["requester"], "step": c["group_name"], "url": f"/changes/{c['id']}"})
    if "*" in g or "ISSO" in g:
        for f in q("SELECT id,title,disposition,disp_by FROM findings WHERE isso_status='Pending' ORDER BY id"):
            k = {"Risk Acceptance": "risk", "POA&M": "poam"}.get(f["disposition"], "isso")
            out.append({"kind": k, "ref": f["id"], "title": f["title"], "by": f["disp_by"], "step": f["disposition"] or "Fix verification", "url": "/isso"})
        try:
            for d in q("SELECT id,dr_type,requested_by,system_id FROM conmon_dr WHERE status='Pending'"):
                out.append({"kind": "dr", "ref": d["id"], "title": f"DR-{d['id']} ({d['dr_type']})", "by": d["requested_by"], "step": "ISSO", "url": f"/conmon?sid={d['system_id']}"})
        except Exception: pass
    try:
        from . import finproc; out += finproc.inbox_items(u)
    except Exception: pass
    for o in out: o["mine"] = o["by"] == u["username"]
    return out

@router.get("/approvals")
def page(request: Request, u=Depends(user)):
    require(u, "ISSO", "Auditor", "Network", "Server", "Finance", "PM")
    return render(request, "approvals.html", u, items=inbox(u), sigs=q("SELECT * FROM esign ORDER BY id DESC LIMIT 200"), v=verify_for(u), enforced=enforced(),
                  msg=request.query_params.get("msg", ""))

@router.get("/approvals/verify")
def verify_route(request: Request, u=Depends(user)):
    require(u, "ISSO", "Auditor"); v = verify_for(u)
    if "text/html" in request.headers.get("accept", "") and request.query_params.get("format") != "json":
        return go("/approvals", ("Signature chain verified: " if v.get("ok") else "Signature chain PROBLEM: ") + f"{v.get('records', 0)} record(s)" + ("" if v.get("ok") else " — " + "; ".join((f"record #{x.get('id')} altered" if isinstance(x, dict) else str(x)) for x in v.get("problems", [])[:3])))
    return JSONResponse(v)

@router.get("/approvals/ledger.json")
def ledger(u=Depends(user)):
    require(u, "ISSO", "Auditor"); audit(u, "exported e-signature ledger")
    return Response(json.dumps({"public_key_pem": pubkey_pem().decode(), "verify": verify_for(u), "records": [dict(r) for r in q("SELECT * FROM esign ORDER BY id")]}, indent=1),
                    media_type="application/json", headers={"Content-Disposition": "attachment; filename=esign-ledger.json"})

@router.get("/approvals/pubkey.pem")
def pub(u=Depends(user)): return Response(pubkey_pem(), media_type="application/x-pem-file")

@router.post("/approvals/policy")
def policy(u=Depends(user), enforce: str = Form("on")):
    require(u, "Admin"); from ..main_p2 import setset
    setset("approvals_enforce", "on" if enforce == "on" else "off"); audit(u, f"approvals policy: SoD + e-sign {'on' if enforce == 'on' else 'OFF'}")
    return go("/approvals", "Policy saved")

def tick(): pass
JINJA = {"ESIGN_MEANING": MEANING}
