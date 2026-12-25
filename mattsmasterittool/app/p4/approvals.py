"""Approval workflows with separation of duties and 21 CFR Part 11-style e-signatures.
Every approval decision (CAB change step, risk acceptance / POA&M approval, ISSO fix sign-off, ConMon deviation request) needs:
  * separation of duties: the requester (and anyone who already signed an earlier step of the same item) can't sign;
  * re-authentication: the signer types their password again, which is checked against the stored hash (failures are audited and
    5 failures in 15 minutes lock e-signing for that user);
  * a signature record: UTC timestamp, signer + full name, meaning, decision, SHA-256 of the object snapshot, prev_hash -> hash chain,
    and a signature over the hash with the server's e-sign key: Ed25519, or ECDSA P-384 / SHA-384 in FIPS-strict mode or when the FIPS
    provider does not offer Ed25519 (keys kept encrypted in settings; public keys at /approvals/pubkey.pem[?alg=...]). Each record stores its algorithm.
GET /approvals/verify re-walks the whole chain and every signature. An old Ed25519 signature that this host's crypto provider cannot
check (OpenSSL FIPS provider without EdDSA) is reported as "unverifiable in FIPS mode", never as a failure or a crash."""
import os, json, hashlib, base64, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import Response, JSONResponse
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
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
    "cmmcaffirm": "SELECT org_id FROM cmmc_assessments WHERE id=?", "scwaiver": "SELECT org_id FROM sc_waivers WHERE id=?",
    "finreq": "SELECT org_id FROM fin_requests WHERE id=?", "finpo": "SELECT org_id FROM fin_orders WHERE id=?",
    "pmgate": "SELECT p.org_id FROM tasks t JOIN projects p ON p.id=t.project_id WHERE t.id=?",
    "pmaccept": "SELECT p.org_id FROM tasks t JOIN projects p ON p.id=t.project_id WHERE t.id=?",
    "cdrl": "SELECT org_id FROM cmp_cdrl WHERE id=?", "accessreview": "SELECT org_id FROM cmp_ar_campaigns WHERE id=?",
    "policyack": "SELECT org_id FROM cmp_policies WHERE id=?",
    "profile": "SELECT org_id FROM profile_assignment WHERE id=?", "profiledev": "SELECT org_id FROM profile_deviation WHERE id=?",
    "evidsign": "SELECT a.org_id FROM linux_evid_results r JOIN assets a ON a.id=r.asset_id WHERE r.id=?",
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
        cols = {r[1] for r in c.execute("PRAGMA table_info(esign)").fetchall()}
        if "org_id" not in cols: c.execute("ALTER TABLE esign ADD COLUMN org_id INTEGER")
        if "alg" not in cols: c.execute("ALTER TABLE esign ADD COLUMN alg TEXT")   # NULL = Ed25519 (every record written before the P-384 fallback)
        rows = c.execute("SELECT id, kind, ref FROM esign WHERE org_id IS NULL").fetchall()
    _cache_ed_pub()
    for r in rows:
        o = owner_org(r[1], r[2])
        if o is not None:
            with db.conn() as c: c.execute("UPDATE esign SET org_id=? WHERE id=? AND org_id IS NULL", (o, r[0]))
GENESIS = "0" * 64
MEANING = {"scwaiver": "I approve / reject this supply-chain waiver on behalf of Contracts, knowing it records an internal exception and does not replace any government waiver", "cmmcaffirm": "I affirm continuing compliance with the CMMC / NIST SP 800-171 requirements for this system", "change": "I approve / reject this change as a CAB member", "risk": "I accept / reject this risk on behalf of the authorizing official",
           "poam": "I approve / reject this POA&M item and its milestone", "isso": "I certify the remediation has been verified / rejected",
           "dr": "I approve / reject this deviation request",
           "cisattest": "I attest / reject this CIS benchmark item based on the evidence attached to it",
           "evidsign": "I sign off this control result based on the evidence attached to it",
           "chgmodel": "I approve this standard change model as pre-authorized (or retire it) as change manager",
           "finreq": "I approve / reject this purchase request as a spending approver",
           "finpo": "I approve issuing this purchase order on behalf of Finance",
           "pmgate": "I approve / reject this project stage gate as its accountable owner",
           "pmaccept": "I accept / reject this project deliverable on behalf of the customer",
           "bidnobid": "I approve this bid / no-bid decision on behalf of the business",
           "cdrl": "I accept this contract deliverable on behalf of the customer", "accessreview": "I certify this access review is complete and every decision is correct",
           "policyack": "I have read, understand and agree to follow this policy / training",
           "profile": "I apply this compliance profile to the scope shown, and I understand it changes live settings",
           "profiledev": "I approve / reject this documented deviation from the compliance profile"}

def enforced(): return setting("approvals_enforce", "on") == "on"

# ---------------- e-sign keys: Ed25519, or ECDSA P-384 / SHA-384 under FIPS ----------------
ALG_ED25519 = "Ed25519"
ALG_P384 = "ECDSA-P384-SHA384"
ALGS = (ALG_ED25519, ALG_P384)
UNVERIFIABLE = "unverifiable in FIPS mode"
_ED = {"ok": None}

def ed25519_available():
    """True when this process's crypto provider can create and check Ed25519 signatures (false under an OpenSSL FIPS provider without EdDSA)."""
    if _ED["ok"] is None:
        try:
            k = Ed25519PrivateKey.generate(); k.public_key().verify(k.sign(b"mmit"), b"mmit"); _ED["ok"] = True
        except Exception: _ED["ok"] = False
    return _ED["ok"]

def active_alg():
    """Algorithm for NEW signatures: ECDSA P-384 in FIPS-strict mode or when Ed25519 is unavailable, else Ed25519 (unchanged default)."""
    from .. import fips
    return ALG_P384 if (fips.strict_enabled() or not ed25519_available()) else ALG_ED25519

def _ed_key():
    """Ed25519 private key (created on first use). Raises when the provider has no Ed25519."""
    row = q("SELECT v FROM settings WHERE k='esign_key'", one=True)
    if row: return Ed25519PrivateKey.from_private_bytes(base64.b64decode(cloud.dec(row["v"])["k"]))
    k = Ed25519PrivateKey.generate()
    raw = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ex("INSERT OR IGNORE INTO settings(k,v) VALUES('esign_key',?)", (cloud.enc({"k": base64.b64encode(raw).decode()}),))
    _cache_ed_pub()
    return _ed_key()

def _p384_key():
    """ECDSA P-384 private key (created on first use, stored encrypted like the Ed25519 key)."""
    row = q("SELECT v FROM settings WHERE k='esign_key_p384'", one=True)
    if row: return serialization.load_pem_private_key(cloud.dec(row["v"])["pem"].encode(), password=None)
    k = ec.generate_private_key(ec.SECP384R1())
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    ex("INSERT OR IGNORE INTO settings(k,v) VALUES('esign_key_p384',?)", (cloud.enc({"pem": pem}),))
    return _p384_key()

def _cache_ed_pub():
    """Remember the Ed25519 public key (PEM) while the provider can derive it, so it stays publishable on a FIPS host."""
    if q("SELECT 1 FROM settings WHERE k='esign_pub_ed25519'", one=True) or not q("SELECT 1 FROM settings WHERE k='esign_key'", one=True): return
    try: pem = _ed_key().public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    except Exception: return
    ex("INSERT OR IGNORE INTO settings(k,v) VALUES('esign_pub_ed25519',?)", (pem,))

def _pub(alg):
    """Public key object for alg, or None when the provider cannot load it (Ed25519 under FIPS)."""
    try:
        if alg == ALG_P384: return _p384_key().public_key()
        row = q("SELECT v FROM settings WHERE k='esign_pub_ed25519'", one=True)
        if row: return serialization.load_pem_public_key(row["v"].encode())
        if not q("SELECT 1 FROM settings WHERE k='esign_key'", one=True) and not ed25519_available(): return None
        return _ed_key().public_key()
    except Exception: return None

def sign_bytes(data: bytes, alg=None):
    """(alg, base64 signature) with the active (or given) algorithm."""
    alg = alg or active_alg()
    sig = _p384_key().sign(data, ec.ECDSA(hashes.SHA384())) if alg == ALG_P384 else _ed_key().sign(data)
    return alg, base64.b64encode(sig).decode()

def verify_bytes(data: bytes, sig_b64: str, alg=None):
    """'ok' | 'bad' | UNVERIFIABLE. alg None/'' means Ed25519 (records written before algorithms were stored)."""
    alg = alg or ALG_ED25519
    if alg not in ALGS: return "bad"
    if alg == ALG_ED25519 and not ed25519_available(): return UNVERIFIABLE
    pub = _pub(alg)
    if pub is None: return UNVERIFIABLE
    try:
        sig = base64.b64decode(sig_b64 or "")
        pub.verify(sig, data, ec.ECDSA(hashes.SHA384())) if alg == ALG_P384 else pub.verify(sig, data)
        return "ok"
    except Exception as e:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        if isinstance(e, UnsupportedAlgorithm): return UNVERIFIABLE
        return "bad"

def pubkey_pem(alg=None):
    """PEM of the active (or given) algorithm's public key; b'' when it is not available on this host."""
    pub = _pub(alg or active_alg())
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo) if pub else b""

def public_keys():
    """{alg: PEM} for every algorithm this server has signed with (and the active one)."""
    algs = {active_alg()} | {r["alg"] or ALG_ED25519 for r in _raw("SELECT DISTINCT alg FROM esign")}
    try: algs |= {r["alg"] or ALG_ED25519 for r in _raw("SELECT DISTINCT alg FROM audit_anchors")}
    except Exception: pass
    return {a: (pubkey_pem(a).decode() or UNVERIFIABLE) for a in sorted(algs)}

def canon(d): return json.dumps(d, sort_keys=True, separators=(",", ":"), default=str)
def _body(r): return canon({k: r[k] for k in ("ts", "signer", "signer_name", "kind", "ref", "decision", "meaning", "comment", "obj_hash", "prev_hash")})

# Enterprise business modules register e-sign kinds at import time: SNAPSHOT_HOOKS[kind] = fn(kind, ref) -> dict,
# REQUESTER_HOOKS[kind] = fn(obj) -> username that may not sign (or None). MEANING and _ORG_SQL are extended the same way.
SNAPSHOT_HOOKS = {}
REQUESTER_HOOKS = {}

def snapshot(kind, ref):
    if kind in SNAPSHOT_HOOKS: return SNAPSHOT_HOOKS[kind](kind, ref)
    if kind in ("pmgate", "pmaccept"):
        from . import pm; return pm.snapshot(kind, ref)
    if kind in ("cdrl", "accessreview", "policyack"):
        from . import cmppack; return cmppack.snapshot(kind, ref)
    if kind == "evidsign":
        from . import evidence; return evidence.snapshot(ref)
    if kind == "cmmcaffirm":
        from . import cmmcprog; return cmmcprog.snapshot(ref)
    if kind == "scwaiver":
        from . import supplychain; return supplychain.snapshot(ref)
    if kind == "bidnobid":
        from . import proposals; return proposals.snapshot(kind, ref)
    if kind in ("finreq", "finpo"):
        from . import finproc; return finproc.snapshot(kind, ref)
    if kind in ("profile", "profiledev"):
        from . import profiles; return profiles.snapshot(kind, ref)
    if kind == "change":
        o = q("SELECT * FROM changes WHERE id=?", (ref,), one=True); o = dict(o or {}); o["approvals"] = [dict(a) for a in q("SELECT step,group_name,decision,approver FROM change_approvals WHERE change_id=? ORDER BY step", (ref,))]
    elif kind == "dr": o = dict(q("SELECT * FROM conmon_dr WHERE id=?", (ref,), one=True) or {})
    elif kind == "chgmodel": o = dict(q("SELECT id,name,description,impl_plan,backout,test_plan,owner_group,max_hours,status,created_by FROM change_models WHERE id=?", (ref,), one=True) or {})
    elif kind == "cisattest": o = dict(q("SELECT id,asset_id,control_pk,ctrl_id,framework_key,status,note,proposed_by,proposed_ts,evidence_sha,facts_sha FROM cis_attest WHERE id=?", (ref,), one=True) or {})
    else: o = dict(q("SELECT id,asset_id,title,severity,status,disposition,disp_just,milestone,disp_by,verify_result FROM findings WHERE id=?", (ref,), one=True) or {})
    return o

def requester(kind, obj):
    if kind in REQUESTER_HOOKS: return REQUESTER_HOOKS[kind](obj)
    if kind == "chgmodel": return obj.get("created_by")
    if kind == "profiledev": return obj.get("created_by")
    if kind == "profile": return None
    if kind == "finreq": return obj.get("requester")
    if kind == "scwaiver": return obj.get("requested_by")   # whoever asked for the waiver cannot sign it
    if kind == "cmmcaffirm": return obj.get("assessor")   # the affirming official is never the assessor
    if kind == "evidsign": return obj.get("requested_by")   # whoever asked for the AI proposal cannot approve it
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
    r["alg"], r["sig"] = sign_bytes(r["hash"].encode())
    r["id"] = ex("INSERT INTO esign(ts,signer,signer_name,kind,ref,decision,meaning,comment,obj_hash,prev_hash,hash,sig,org_id,alg) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 tuple(r[k] for k in ("ts", "signer", "signer_name", "kind", "ref", "decision", "meaning", "comment", "obj_hash", "prev_hash", "hash", "sig")) + (owner_org(kind, ref), r["alg"]))
    audit(u, f"e-signed {kind} {ref}: {decision} (#{r['id']} {r['hash'][:12]}, {r['alg']})")
    try:
        from . import tenancy; tenancy.emit("esign.created", {k: r[k] for k in ("id", "ts", "signer", "kind", "ref", "decision", "hash")})
    except Exception: pass
    return r, None

def verify():
    """Walk the chain. Hash links are always checked; each signature with its recorded algorithm. A signature the provider cannot check
    (Ed25519 under a FIPS provider) is listed in 'unverifiable' and does not make ok False; a wrong signature does."""
    prev, bad, unv, algs = GENESIS, [], [], {}
    rows = _raw("SELECT * FROM esign ORDER BY id")   # integrity is checked over the whole chain, whoever asks
    for r in rows:
        r = dict(r); alg = r.get("alg") or ALG_ED25519; algs[alg] = algs.get(alg, 0) + 1
        if r["prev_hash"] != prev: bad.append((r["id"], "prev_hash does not match the previous record"))
        if hashlib.sha256(_body(r).encode()).hexdigest() != r["hash"]: bad.append((r["id"], "record content was altered (hash mismatch)"))
        st = verify_bytes(r["hash"].encode(), r["sig"], alg)
        if st == "bad": bad.append((r["id"], f"signature invalid ({alg})"))
        elif st == UNVERIFIABLE: unv.append(r["id"])
        prev = r["hash"]
    return {"records": len(rows), "ok": not bad, "problems": [{"id": i, "problem": p} for i, p in bad], "head": prev, "algorithms": algs,
            "unverifiable": unv, "unverifiable_note": (f"{len(unv)} Ed25519 signature(s) are {UNVERIFIABLE}: this host's crypto provider has no Ed25519. "
            "Their hash links were checked; check the signatures on a non-FIPS host with the Ed25519 public key from the ledger.") if unv else "",
            "active_alg": active_alg()}

def verify_for(u):
    """verify() shaped for the viewer: tenants get their own record count and only the problems that concern records they can see."""
    v = verify()
    if u.get("is_platform_admin"): return v
    mine = {r["id"] for r in q("SELECT id FROM esign")}
    v = dict(v); v["records"] = len(mine); v["problems"] = [p for p in v["problems"] if p["id"] in mine]; v["head"] = ""; v["unverifiable"] = [i for i in v.get("unverifiable", []) if i in mine]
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
    return Response(json.dumps({"public_key_pem": pubkey_pem().decode(), "public_keys": public_keys(), "verify": verify_for(u), "records": [dict(r) for r in q("SELECT * FROM esign ORDER BY id")]}, indent=1),
                    media_type="application/json", headers={"Content-Disposition": "attachment; filename=esign-ledger.json"})

@router.get("/approvals/pubkey.pem")
def pub(alg: str = "", u=Depends(user)):
    if alg and alg not in ALGS: raise HTTPException(404, "unknown algorithm")
    pem = pubkey_pem(alg or None)
    if not pem: raise HTTPException(404, f"{alg or 'Ed25519'} public key is {UNVERIFIABLE} on this host")
    return Response(pem, media_type="application/x-pem-file", headers={"X-MMIT-Signature-Alg": alg or active_alg()})

@router.post("/approvals/policy")
def policy(u=Depends(user), enforce: str = Form("on")):
    require(u, "Admin"); from ..main_p2 import setset
    setset("approvals_enforce", "on" if enforce == "on" else "off"); audit(u, f"approvals policy: SoD + e-sign {'on' if enforce == 'on' else 'OFF'}")
    return go("/approvals", "Policy saved")

def tick(): pass
JINJA = {"ESIGN_MEANING": MEANING}


# ── Enterprise Electronic Signature & 21 CFR Part 11 Integrity Auditor (v6.7.0) ──

def audit_esign_approval_integrity() -> dict:
    """Audit 21 CFR Part 11 / NIST AU-10 / SOX electronic signature chain integrity,
    failed re-auth bursts, and signature meaning completeness."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    try:
        rows = [dict(r) for r in _db.q(
            "SELECT id, ts, signer, signer_name, kind, ref, decision, meaning, comment, obj_hash, prev_hash, hash, sig "
            "FROM esign ORDER BY id ASC"
        )]
    except Exception:
        rows = []
    try:
        fails = [dict(r) for r in _db.q("SELECT id, username, ts FROM esign_fail ORDER BY id ASC")]
    except Exception:
        fails = []

    findings = []
    prev_seen_hash = None
    for idx, r in enumerate(rows):
        eid = r.get("id")
        signer = (r.get("signer") or "").strip() or "unknown"
        obj_hash = (r.get("obj_hash") or "").strip()
        prev_hash = (r.get("prev_hash") or "").strip()
        cur_hash = (r.get("hash") or "").strip()
        sig = (r.get("sig") or "").strip()
        meaning = (r.get("meaning") or "").strip()

        if not cur_hash or (idx > 0 and prev_seen_hash and prev_hash != prev_seen_hash):
            findings.append({
                "check_id": "ESIGN-CHAIN-BROKEN",
                "severity": "critical",
                "control": "21 CFR 11.10(e) / NIST AU-10 / SOX ITGC",
                "target": f"esign:{eid}",
                "detail": f"Electronic signature record #{eid} by {signer} has a missing hash or broken prev_hash chain link.",
                "remediation": "Investigate potential tamper event, verify Ed25519 signature chain, and restore immutable audit continuity.",
            })
        if not obj_hash or not sig:
            findings.append({
                "check_id": "ESIGN-UNSIGNED-OR-NO-HASH",
                "severity": "high",
                "control": "21 CFR 11.50 / NIST AU-10",
                "target": f"esign:{eid}",
                "detail": f"Electronic signature #{eid} by {signer} is missing object digest or cryptographic signature.",
                "remediation": "Re-sign affected approval record with an active Ed25519/FIPS signing key and bind object SHA-256.",
            })
        if not meaning:
            findings.append({
                "check_id": "ESIGN-MISSING-MEANING",
                "severity": "medium",
                "control": "21 CFR 11.50(a)(3)",
                "target": f"esign:{eid}",
                "detail": f"Electronic signature #{eid} by {signer} omits the required signature meaning statement.",
                "remediation": "Enforce non-empty approval meaning (review, approval, authorship) on all e-sign workflows.",
            })
        prev_seen_hash = cur_hash or prev_seen_hash

    fail_counts = {}
    for f in fails:
        uname = (f.get("username") or "").strip() or "unknown"
        fail_counts[uname] = fail_counts.get(uname, 0) + 1
    for uname, cnt in sorted(fail_counts.items()):
        if cnt >= 3:
            findings.append({
                "check_id": "ESIGN-FAILED-BURST",
                "severity": "high",
                "control": "21 CFR 11.300(d) / NIST AC-7",
                "target": f"user:{uname}",
                "detail": f"Account {uname} recorded {cnt} failed e-signature re-authentication attempts (>= 3 threshold).",
                "remediation": "Review failed e-sign attempts for credential stuffing or unauthorized approval attempts and enforce lockout.",
            })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["21 CFR Part 11", "NIST SP 800-53 AU-10", "SOX ITGC", "ISO 27001 A.8.24"],
        "summary": {
            "esign_records": len(rows),
            "failed_esign_attempts": len(fails),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/esign-approval-audit")
def api_v1_esign_approval_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_esign_approval_integrity()
    _apiq.log_read(tok, "esign-approval-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# Electronic Signature & Approval Integrity Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- E-sign records: {res['summary']['esign_records']} | Failed attempts: {res['summary']['failed_esign_attempts']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
