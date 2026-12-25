"""Certificate Automation (standalone, vendored ACR core): encryption-level policy, live cert inspection, read-only device
facts, staging + renewal change requests, CA profiles, CSR signing (Internal Lab CA / manual upload), and the Change-Request-gated
push + read-back + rollback. Every action is a click (no tick, no startup work). Staging never pushes; a push needs the linked
change to be Approved / Scheduled / In Progress AND a fresh encryption-level gate, and only imports an mmit-* object (no binding)."""
import json
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from .. import certauto as engine
from ..certauto.acr import levels

router = APIRouter()
VIEW = ("Network", "Server", "ISSO", "Auditor")
EDIT = ("Network", "Server", "ISSO")
CA_KINDS = {"acme": "ACME (Let's Encrypt or internal ACME)", "adcs": "Microsoft AD CS", "internal": "MMIT internal CA", "manual": "Manual CSR (any CA)"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS certauto_runs(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER, kind TEXT, host TEXT, port INTEGER,
  level TEXT, verdict TEXT, result TEXT, cert_id INTEGER, change_id INTEGER, status TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS certauto_facts(asset_id INTEGER PRIMARY KEY, org_id INTEGER, kind TEXT, facts TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS certauto_profiles(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, kind TEXT, settings TEXT, cred_id INTEGER,
  created_by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS certauto_signed(cert_id INTEGER PRIMARY KEY, org_id INTEGER, profile_id INTEGER, method TEXT, chain_pem TEXT, sha256 TEXT,
  who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS certauto_pushes(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER, cert_id INTEGER, change_id INTEGER, kind TEXT,
  object_name TEXT, sha256 TEXT, status TEXT, previous TEXT, result TEXT, who TEXT, ts TEXT, rolled_back_by TEXT, rolled_back_ts TEXT, rollback_result TEXT);
"""
PUSH_OK_STATES = ("Approved", "Scheduled", "In Progress", "Implementing")


def _asset(u, aid, write=False):
    from . import tenancy as ten
    a = q("SELECT * FROM assets WHERE id=?", (int(aid),), one=True)
    ten.object_or_404(a)
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, a.get("org_id"), write=write)
    return a


def _kind_for(a):
    from . import netcfg
    t = q("SELECT vendor FROM cfg_targets WHERE asset_id=?", (a["id"],), one=True)
    v = (t or {}).get("vendor") or netcfg.guess_vendor(a)
    if v == "simulated" and __import__("os").environ.get("MMIT_E2E") == "1":
        return "simulated"   # isolated test harness only: in-memory device double
    return engine.VENDOR_KIND.get(v or "", "")


def _facts(aid):
    r = q("SELECT facts FROM certauto_facts WHERE asset_id=?", (aid,), one=True)
    return json.loads(r["facts"]) if r and r.get("facts") else {}


def _run(u, a, kind, host, port, level, verdict, result, status, cert_id=None, change_id=None):
    return ex("INSERT INTO certauto_runs(org_id,asset_id,kind,host,port,level,verdict,result,cert_id,change_id,status,who,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (a.get("org_id"), a["id"], kind, host, port, level, verdict, json.dumps(result, default=str)[:20000], cert_id, change_id, status, u["username"], now()))


def _runs(limit=50):
    out = []
    for r in q("SELECT r.*, a.name aname FROM certauto_runs r JOIN assets a ON a.id=r.asset_id ORDER BY r.id DESC LIMIT ?", (limit,)):
        try: r["res"] = json.loads(r["result"] or "{}")
        except Exception: r["res"] = {}
        out.append(r)
    return out


@router.get("/certauto", response_class=HTMLResponse)
def page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    return render(request, "certauto.html", u, **_ctx(u, msg))


def _ctx(u, msg="", check=None):
    assets = q("SELECT id, name, ip FROM assets WHERE ip IS NOT NULL AND ip!='' AND COALESCE(demo,0)=0 ORDER BY name")
    lids = list(levels.LEVELS)
    profiles = q("SELECT p.*, v.name cred_name FROM certauto_profiles p LEFT JOIN vault_creds v ON v.id=p.cred_id ORDER BY p.name")
    if not u.get("is_platform_admin"):
        from . import tenancy as ten
        mine = {m["org_id"] for m in ten.q_raw("SELECT org_id FROM org_members WHERE username=?", (u["username"],))}
        profiles = [p for p in profiles if p.get("org_id") in mine]
    staged = q("SELECT c.id, c.name, c.key_type, c.key_size, c.pem, c.status, c.asset_id, a.name aname, s.method smethod, s.sha256 ssha FROM certs c JOIN assets a ON a.id=c.asset_id "
               "LEFT JOIN certauto_signed s ON s.cert_id=c.id WHERE c.status LIKE '%staged by Certificate Automation%' OR s.cert_id IS NOT NULL ORDER BY c.id DESC LIMIT 50")
    for c in staged:
        r = q("SELECT change_id FROM certauto_runs WHERE cert_id=? AND change_id IS NOT NULL ORDER BY id DESC LIMIT 1", (c["id"],), one=True)
        c["change_id"] = r and r["change_id"]
        ch = q("SELECT status FROM changes WHERE id=?", (c["change_id"],), one=True) if c["change_id"] else None
        c["change_status"] = (ch or {}).get("status") or "no change"
        c["default_name"] = _default_name(c["name"], c["key_type"], c["key_size"])
    pushes = q("SELECT p.*, a.name aname FROM certauto_pushes p JOIN assets a ON a.id=p.asset_id ORDER BY p.id DESC LIMIT 50")
    return dict(msg=msg, assets=assets, staged=staged, pushes=pushes, push_ok_states=PUSH_OK_STATES, levels=engine.level_choices(), lids=lids, matrix=engine.matrix(lids),
                  presets=engine.PRESETS, adapters=engine.supported_adapters(), runs=_runs(), profiles=profiles, ca_kinds=CA_KINDS,
                  creds=q("SELECT id, name, kind FROM vault_creds ORDER BY name"), can_edit=_can(u, EDIT),
                  acr_version=engine.VENDORED_ACR_VERSION, acr_commit=engine.VENDORED_ACR_COMMIT[:7], check=check)


def _can(u, groups):
    try: require(u, *groups); return True
    except HTTPException: return False


@router.post("/certauto/check", response_class=HTMLResponse)
def check(request: Request, u=Depends(user), kind: str = Form(...), level: str = Form(...), version: str = Form(""), fips_cc: str = Form(""),
          browser_facing: str = Form(""), require_cnsa: str = Form("")):
    require(u, *VIEW)
    try: res = engine.check(kind, level, version.strip(), fips_cc == "1", browser_facing == "1", require_cnsa)
    except ValueError as e: raise HTTPException(400, str(e))
    audit(u, f"certauto policy check {kind} {version or '-'} fips={fips_cc == '1'} {level}: {res['verdict']}")
    return render(request, "certauto.html", u, **_ctx(u, "", res))


@router.post("/certauto/inspect")
def inspect(u=Depends(user), asset_id: int = Form(...), port: int = Form(443), sni: str = Form("")):
    """Manual, read-only TLS handshake to a CMDB asset's address (never an arbitrary host, never a port scan)."""
    require(u, *VIEW)
    a = _asset(u, asset_id)
    if not (1 <= port <= 65535): raise HTTPException(400, "bad port")
    kind = _kind_for(a)
    try:
        res = engine.inspect(a["ip"], port, sni=sni.strip() or None)
    except Exception as e:
        _run(u, a, kind, a["ip"], port, "", "ERROR", {"error": f"{type(e).__name__}: {str(e)[:200]}"}, "inspect-failed")
        audit(u, f"certauto inspect asset {a['id']}:{port} failed {type(e).__name__}")
        return go("/certauto", f"Could not read a certificate from {a['name']}:{port} ({type(e).__name__}). Nothing was changed.")
    f = _facts(a["id"])
    if kind and res.get("level"):
        res["gate"] = engine.check(kind, res["level"], f.get("version", ""), f.get("fips_cc", False))
    rid = _run(u, a, kind, a["ip"], port, res.get("level") or "", res.get("expiry"), res, "inspected")
    audit(u, f"certauto inspect asset {a['id']}:{port} run #{rid}: {res['key']} expires {res['not_after'][:10]} ({res['expiry']})")
    return go("/certauto", f"Inspected {a['name']}:{port}: {res['key']} {res['sig_hash']}, expires in {res['days_left']} days ({res['expiry']}). Read-only; nothing changed.")


@router.post("/certauto/facts")
def facts(u=Depends(user), asset_id: int = Form(...)):
    """Read-only device identity (version, FIPS-CC mode) with the asset's saved MMIT connection; no config change."""
    require(u, *EDIT)
    a = _asset(u, asset_id, write=True)
    from . import fwretrieve, netcfg
    kind = _kind_for(a)
    if not kind: return go("/certauto", f"{a['name']}: no certificate adapter for this device type. Use the policy check with a manual version instead.")
    cands = [c for c in fwretrieve.candidates(a) if c.get("method") in ("api", "ssh")]
    want = "ssh" if kind in ("cisco-iosxe", "vyos", "mikrotik") else "api"
    c = next((c for c in cands if c["method"] == want), None) or (cands[0] if cands else None)
    if not c: return go("/certauto", f"{a['name']}: no saved API/SSH connection. Add one under Config backups first.")
    cr = netcfg._creds({**c, "asset_id": a["id"]})
    try:
        fx = engine.preflight(kind, c.get("host") or a["ip"], c.get("port"), {"api_key": cr.get("api_key"), "username": cr.get("username"), "password": cr.get("password")}, bool(c.get("verify_tls")))
    except Exception as e:
        audit(u, f"certauto facts asset {a['id']} failed {type(e).__name__}")
        return go("/certauto", f"{a['name']}: read-only device check failed ({type(e).__name__}: {str(e)[:160]}).")
    ex("INSERT OR REPLACE INTO certauto_facts(asset_id,org_id,kind,facts,who,ts) VALUES(?,?,?,?,?,?)", (a["id"], a.get("org_id"), kind, json.dumps(fx), u["username"], now()))
    changed = recheck(a["id"], kind, fx)
    audit(u, f"certauto facts asset {a['id']} {kind} {fx['version']} mode={fx['crypto_mode']}; re-checked {len(changed)} inspection(s)")
    note = f" Re-checked {len(changed)} inspection(s): " + ", ".join(f"run #{r} {old or '-'} -> {new}" for r, old, new in changed[:5]) + "." if changed else ""
    return go("/certauto", f"{a['name']}: {fx['model']} {fx['version']}, crypto mode {fx['crypto_mode']} ({fx['crypto_mode_source']}). Read-only.{note}")


def recheck(aid, kind, fx):
    """New device facts -> re-evaluate the compatibility gate on this asset's latest inspection per port (no device call).
    Returns [(run_id, old_verdict, new_verdict)]."""
    out, seen = [], set()
    for r in q("SELECT id, port, result FROM certauto_runs WHERE asset_id=? AND status='inspected' ORDER BY id DESC", (aid,)):
        if r["port"] in seen: continue
        seen.add(r["port"])
        try: res = json.loads(r["result"] or "{}")
        except Exception: continue
        if not (kind and res.get("level")): continue
        old = (res.get("gate") or {}).get("verdict")
        res["gate"] = engine.check(kind, res["level"], fx.get("version", ""), fx.get("fips_cc", False))
        res["gate"]["rechecked"] = now()
        ex("UPDATE certauto_runs SET result=? WHERE id=?", (json.dumps(res, default=str)[:20000], r["id"]))
        out.append((r["id"], old, res["gate"]["verdict"]))
    return out


@router.post("/certauto/stage")
def stage(u=Depends(user), asset_id: int = Form(...), level: str = Form(...), cn: str = Form(""), sans: str = Form(""), port: int = Form(443),
          dry_run: str = Form("1"), confirm_untested: str = Form(""), open_change: str = Form("1")):
    """Gate -> (dry run: plan only) | (stage: key + CSR in MMIT + Pending Approval change). Never pushes to the device."""
    require(u, *EDIT)
    a = _asset(u, asset_id, write=True)
    try: levels.get(level)
    except ValueError as e: raise HTTPException(400, str(e))
    kind = _kind_for(a) or "ssh-files"
    f = _facts(a["id"])
    g = engine.check(kind, level, f.get("version", ""), f.get("fips_cc", False))
    cn = (cn or a["name"]).strip()
    res = {"gate": g, "facts": f, "plan": engine.plan_steps(kind, a["name"], level, cn), "dry_run": dry_run == "1"}
    if g["verdict"] == "BLOCK":
        rid = _run(u, a, kind, a["ip"], port, level, "BLOCK", res, "blocked")
        audit(u, f"certauto stage BLOCKED asset {a['id']} {level} on {kind} {f.get('version', '?')} fips={f.get('fips_cc', False)} run #{rid}: nothing generated or pushed")
        return go("/certauto", f"Blocked before any change: {g['label']} on {a['name']}. {g['reason']}")
    if g["verdict"] == "UNTESTED" and confirm_untested != "1":
        return go("/certauto", f"{g['label']} is not lab-tested on this device type. Tick 'I understand' to stage it anyway.")
    if dry_run == "1":
        rid = _run(u, a, kind, a["ip"], port, level, g["verdict"], res, "dry-run")
        audit(u, f"certauto dry-run asset {a['id']} {level}: {g['verdict']} run #{rid}")
        return go("/certauto", f"Dry run #{rid} ({g['verdict']}): {len(res['plan'])}-step plan recorded. Nothing generated or pushed.")
    from .. import certs as mcerts
    try:
        key_pem, csr = engine.stage_key(level, cn, [s.strip() for s in sans.split(",") if s.strip()] or [cn])
    except ValueError as e:
        return go("/certauto", f"Could not create a {level} key here: {str(e)[:200]}")
    lv = levels.get(level)
    cid = ex("INSERT INTO certs(name,subject,sans,source,status,asset_id,csr_pem,key_type,key_size,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (cn, "CN=" + cn, sans, "external-ca", "CSR pending (staged by Certificate Automation)", a["id"], csr.decode(),
              {"rsa": "RSA", "ec": "EC", "mldsa": "ML-DSA"}[lv.family], lv.size, a.get("org_id")))
    p = __import__("os").path.join(mcerts.KEY_DIR, f"cert_{cid}.key"); mcerts._w(p, key_pem)
    ex("UPDATE certs SET key_pem=? WHERE id=?", (p, cid))
    chg = None
    if open_change == "1":
        chg = _change(u, a, cn, cid, g, res["plan"])
    rid = _run(u, a, kind, a["ip"], port, level, g["verdict"], res, "staged", cid, chg)
    audit(u, f"certauto staged asset {a['id']} {level} cert #{cid} change #{chg} run #{rid} (nothing pushed)")
    return go("/certauto", f"Staged {lv.label} key + CSR as certificate #{cid}" + (f"; renewal change #{chg} is Pending Approval" if chg else "") + ". Nothing was pushed.")


def _change(u, a, cn, cid, g, plan):
    chg = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout) VALUES(?,?,?,?,?,?,?)",
             (f"Certificate renewal: {cn} on {a['name']}", f"Staged by Certificate Automation (cert #{cid or '-'}). Level {g['label']}: {g['verdict']} - {g['reason']}\n\nPlan:\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(plan, 1)),
              "Normal", "Medium", u["username"], "Pending Approval", "Rebind the previous certificate and commit"))
    ex("INSERT INTO change_approvals(change_id,step,group_name) VALUES(?,?,?)", (chg, 1, "Network"))
    ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (chg, "asset", a["id"], a["name"]))
    if a.get("org_id"): ex("UPDATE changes SET org_id=? WHERE id=?", (a["org_id"], chg))
    from . import chgctl; chgctl.adopt_org(chg)
    return chg


@router.post("/certauto/runs/{rid}/change")
def run_change(rid: int, u=Depends(user)):
    require(u, *EDIT)
    r = q("SELECT r.* FROM certauto_runs r JOIN assets a ON a.id=r.asset_id WHERE r.id=?", (rid,), one=True)
    if not r: raise HTTPException(404, "Not found")
    a = _asset(u, r["asset_id"], write=True)
    res = json.loads(r["result"] or "{}")
    lvl = r["level"] or "ec384"
    f = _facts(a["id"])
    g = res.get("gate") or engine.check(r["kind"] or "ssh-files", lvl, f.get("version", ""), f.get("fips_cc", False))
    chg = _change(u, a, res.get("cn") or a["name"], r.get("cert_id"), g, engine.plan_steps(r["kind"] or "", a["name"], lvl, res.get("cn") or a["name"]))
    ex("UPDATE certauto_runs SET change_id=? WHERE id=?", (chg, rid))
    audit(u, f"certauto renewal change #{chg} from run #{rid}")
    return go("/certauto", f"Renewal change #{chg} opened (Pending Approval). Nothing pushed.")


@router.post("/certauto/profiles")
def profile_add(u=Depends(user), name: str = Form(...), kind: str = Form(...), directory: str = Form(""), template: str = Form(""),
                cred_id: str = Form(""), org_id: str = Form("")):
    require(u, "Admin", "ISSO", "Network", "Server")
    if kind not in CA_KINDS: raise HTTPException(400, "unknown CA type")
    from . import tenancy as ten
    oid = (int(org_id) if org_id else None) if u.get("is_platform_admin") else ten.require_create_org(u, org_id)
    cid = None
    if cred_id:
        c = q("SELECT id FROM vault_creds WHERE id=?", (int(cred_id),), one=True)  # tenant-scoped: only creds the user can see
        if not c: raise HTTPException(404, "credential not found")
        cid = c["id"]
    st = {"directory": directory.strip()[:300], "template": template.strip()[:120]}
    pid = ex("INSERT INTO certauto_profiles(org_id,name,kind,settings,cred_id,created_by,ts) VALUES(?,?,?,?,?,?,?)", (oid, name.strip()[:80], kind, json.dumps(st), cid, u["username"], now()))
    audit(u, f"certauto CA profile #{pid} {kind} '{name.strip()[:80]}' cred={'vault #%s' % cid if cid else 'none'}")
    return go("/certauto", f"CA profile '{name}' saved (secrets stay in the encrypted credential vault).")


@router.post("/certauto/profiles/{pid}/delete")
def profile_del(pid: int, u=Depends(user)):
    require(u, "Admin", "ISSO", "Network", "Server")
    p = q("SELECT * FROM certauto_profiles WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404, "Not found")
    if not u.get("is_platform_admin"):
        from . import tenancy as ten; ten.require_org_access(u, p.get("org_id"), write=True)
    ex("DELETE FROM certauto_profiles WHERE id=?", (pid,))
    delete_lab_ca(pid)
    audit(u, f"certauto CA profile #{pid} deleted")
    return go("/certauto", "CA profile deleted")



# ---------------------------------------------------------------- Wave 7: sign, CR-gated push, read-back, rollback
import os as _os
import re as _re


def _default_name(cn, kt, ks):
    base = _re.sub(r"[^a-z0-9-]+", "-", (cn or "cert").lower()).strip("-")[:30] or "cert"
    return f"mmit-{base}-{(kt or '').lower()}{ks or ''}"[:60]


def _cert(u, cid, write=True):
    c = q("SELECT * FROM certs WHERE id=?", (int(cid),), one=True)
    if not c or not c.get("asset_id"): raise HTTPException(404, "Not found")
    a = _asset(u, c["asset_id"], write=write)
    return c, a


def _stage_run(cid):
    return q("SELECT * FROM certauto_runs WHERE cert_id=? AND status='staged' ORDER BY id DESC LIMIT 1", (cid,), one=True) \
        or q("SELECT * FROM certauto_runs WHERE cert_id=? ORDER BY id DESC LIMIT 1", (cid,), one=True)


CA_DIR = None


def _ca_dir():
    from ..db import DATA_DIR
    return _os.path.join(DATA_DIR, "certauto_ca")


def _lab_ca(p):
    """Per-profile Internal Lab CA; key encrypted with the vault key ring (cloud.enc) under DATA_DIR/certauto_ca (never in git)."""
    from ..cloud import enc, dec
    from ..certauto import signing
    from .. import certs as mcerts
    d = _ca_dir(); kp, cp = _os.path.join(d, f"profile_{p['id']}.key.enc"), _os.path.join(d, f"profile_{p['id']}.pem")
    if not (_os.path.exists(kp) and _os.path.exists(cp)):
        key_pem, cert_pem = signing.new_ca(f"MMIT Lab CA - {p['name']}"[:64])
        mcerts._w(kp, enc({"key": key_pem.decode()}).encode()); mcerts._w(cp, cert_pem, 0o644)
    return dec(open(kp, "rb").read().decode())["key"].encode(), open(cp, "rb").read()


def delete_lab_ca(pid):
    for f in (f"profile_{pid}.key.enc", f"profile_{pid}.pem"):
        try: _os.remove(_os.path.join(_ca_dir(), f))
        except FileNotFoundError: pass


def _store_signed(u, c, leaf, chain, method, pid=None):
    from .. import certs as mcerts
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    mcerts.attach_signed(c["id"], leaf + (chain or b""))   # checks the leaf matches the staged key
    sha = x509.load_pem_x509_certificate(leaf).fingerprint(hashes.SHA256()).hex()
    ex("INSERT OR REPLACE INTO certauto_signed(cert_id,org_id,profile_id,method,chain_pem,sha256,who,ts) VALUES(?,?,?,?,?,?,?,?)",
       (c["id"], c.get("org_id"), pid, method, (chain or b"").decode(), sha, u["username"], now()))
    ex("UPDATE certs SET status=? WHERE id=?", (f"Signed ({method}); push needs an approved change", c["id"]))
    return sha


@router.post("/certauto/certs/{cid}/sign")
def sign(cid: int, u=Depends(user), profile_id: int = Form(...), days: int = Form(90)):
    require(u, *EDIT)
    c, a = _cert(u, cid)
    if not c.get("csr_pem"): raise HTTPException(400, "This certificate has no staged CSR to sign.")
    p = q("SELECT * FROM certauto_profiles WHERE id=?", (profile_id,), one=True)
    if not p: raise HTTPException(404, "CA profile not found")
    if not u.get("is_platform_admin"):
        from . import tenancy as ten; ten.require_org_access(u, p.get("org_id"), write=True)
    if p.get("org_id") and a.get("org_id") and p["org_id"] != a["org_id"]: raise HTTPException(403, "CA profile belongs to another organization")
    from ..certauto import signing
    if p["kind"] == "manual":
        return go("/certauto", "Manual CA profile: submit the CSR to your CA, then use 'Upload signed certificate'.")
    method = "internal-lab-ca"
    if p["kind"] != "internal":
        sec = {}
        if p.get("cred_id"):
            vc = q("SELECT * FROM vault_creds WHERE id=?", (p["cred_id"],), one=True)
            if vc and vc.get("secret_enc"):
                from ..cloud import dec
                sec = dec(vc["secret_enc"]) or {}
                if vc.get("username") and not sec.get("username"):
                    sec["username"] = vc["username"]
        try:
            leaf, chain = signing.HOOKS[p["kind"]](p, c, secret=sec)
            method = f"{p['kind']}-ca"
        except signing.SignerNotWired as e:
            return go("/certauto", str(e))
        except Exception as e:
            return go("/certauto", f"CA signing ({p['kind']}) failed: {type(e).__name__}: {str(e)[:200]}")
    else:
        key, ca = _lab_ca(p)
        try: leaf, chain = signing.sign_csr(key, ca, c["csr_pem"].encode(), days)
        except ValueError as e: return go("/certauto", f"Could not sign: {e}")
    sha = _store_signed(u, c, leaf, chain, method, p["id"])
    r = _stage_run(cid) or {}
    rid = _run(u, a, r.get("kind") or _kind_for(a), a["ip"], r.get("port") or 443, r.get("level") or "", "SIGNED", {"profile": p["id"], "method": method, "sha256": sha}, "signed", cid, r.get("change_id"))
    audit(u, f"certauto signed cert #{cid} with {method} profile #{p['id']} sha256 {sha[:16]} run #{rid} (nothing pushed)")
    return go("/certauto", f"Certificate #{cid} signed by CA profile '{p['name']}' ({method}, SHA-256 {sha[:16]}...). Nothing pushed; the push/rotation needs an approved change.")


@router.post("/certauto/certs/{cid}/upload")
def upload(cid: int, u=Depends(user), pem: str = Form(...)):
    """Manual / AD CS / ACME path: paste the CA-signed leaf (+ chain). The leaf must match the staged key."""
    require(u, *EDIT)
    c, a = _cert(u, cid)
    from .. import certs as mcerts
    blocks = [b.encode() for b in _re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\s*", pem, _re.S)]
    if not blocks: raise HTTPException(400, "Paste the signed certificate in PEM form.")
    try: sha = _store_signed(u, c, blocks[0], b"".join(blocks[1:]), "manual-upload")
    except ValueError as e: return go("/certauto", f"Not stored: {e}")
    r = _stage_run(cid) or {}
    _run(u, a, r.get("kind") or _kind_for(a), a["ip"], r.get("port") or 443, r.get("level") or "", "SIGNED", {"sha256": sha, "manual": True}, "signed", cid, r.get("change_id"))
    audit(u, f"certauto signed certificate uploaded for cert #{cid} sha256 {sha[:16]}")
    return go("/certauto", f"Signed certificate stored on #{cid}. Nothing pushed.")


def _conn(a, kind, write=False):
    """Saved connection. write=True (push/rollback) prefers the device's separate write credential (device credential
    'api_write', same convention as Hardening) so a read-only monitoring/backup key is not used to change the device."""
    if kind == "simulated": return {"host": a["ip"], "port": None, "creds": {}, "verify": False, "settings": {}}
    from . import fwretrieve, netcfg
    if write:
        d = q("SELECT * FROM device_creds WHERE asset_id=? AND method='api_write' AND enabled=1", (a["id"],), one=True)
        if d:
            from ..cloud import dec
            cr = dec(d["creds_enc"]) or {}
            if (d.get("host") or "").strip() and d["host"].strip() != (a["ip"] or "").strip(): return None   # never a host other than the CMDB IP
            return {"host": a["ip"], "port": d.get("port"), "verify": bool(d.get("verify_tls")), "settings": {}, "write_cred": True,
                    "creds": {"api_key": cr.get("api_key") or cr.get("key") or cr.get("token"), "username": cr.get("username"), "password": cr.get("password")}}
    cands = [x for x in fwretrieve.candidates(a) if x.get("method") in ("api", "ssh")]
    want = "ssh" if kind in ("cisco-iosxe", "vyos", "mikrotik") else "api"
    x = next((x for x in cands if x["method"] == want), None) or (cands[0] if cands else None)
    if not x: return None
    bad = fwretrieve.check(a, x)[0]
    if bad: return None
    cr = netcfg._creds({**x, "asset_id": a["id"]})
    creds = {"api_key": cr.get("api_key"), "username": cr.get("username"), "password": cr.get("password")}
    return {"host": x.get("host") or a["ip"], "port": x.get("port"), "creds": creds, "verify": bool(x.get("verify_tls")), "settings": {}}


PUSH_KINDS = ("panos", "fortigate", "f5", "pfsense", "cisco-iosxe", "ssh-files", "nginx", "apache", "simulated")


def _blocked(u, a, cid, chg, kind, level, why, code):
    rid = _run(u, a, kind, a["ip"], None, level, "BLOCK", {"blocked": why}, "push-blocked", cid, chg)
    audit(u, f"certauto push BLOCKED cert #{cid} asset {a['id']} change #{chg or '-'} run #{rid}: {why[:200]}")
    raise HTTPException(code, why)


@router.post("/certauto/certs/{cid}/push")
def push_cert(cid: int, u=Depends(user), object_name: str = Form("")):
    require(u, *EDIT)
    c, a = _cert(u, cid)
    r = _stage_run(cid) or {}
    kind, level, chg = r.get("kind") or _kind_for(a), r.get("level") or "", r.get("change_id")
    s = q("SELECT * FROM certauto_signed WHERE cert_id=?", (cid,), one=True)
    if not s or not c.get("pem"): _blocked(u, a, cid, chg, kind, level, "This certificate is not signed yet. Sign it (or upload the signed certificate) first.", 400)
    ch = q("SELECT id, status FROM changes WHERE id=?", (chg,), one=True) if chg else None
    if not ch: _blocked(u, a, cid, chg, kind, level, "Push refused: this certificate has no linked change request. Open one and get it approved first.", 403)
    if ch["status"] not in PUSH_OK_STATES:
        _blocked(u, a, cid, chg, kind, level, f"Push refused: change #{chg} is '{ch['status']}'. It must be Approved (or Scheduled / In Progress) before MMIT touches the device.", 403)
    f = _facts(a["id"])
    g = engine.check(kind, level or "ec384", f.get("version", ""), f.get("fips_cc", False))
    if g["verdict"] == "BLOCK": _blocked(u, a, cid, chg, kind, level, f"Push refused by the encryption-level gate: {g['label']} on {a['name']}. {g['reason']}", 400)
    if kind not in PUSH_KINDS: _blocked(u, a, cid, chg, kind, level, f"Live push/rotation is enabled for {', '.join(PUSH_KINDS)} ({kind or 'unknown device type'} is not enabled).", 400)
    name = (object_name or _default_name(c["name"], c["key_type"], c["key_size"])).strip().lower()
    from ..certauto import push as P
    if not P.NAME_RE.match(name): raise HTTPException(400, "Device object name must start with mmit- and use only a-z, 0-9 and dashes (60 max).")
    if q("SELECT 1 FROM certauto_pushes WHERE asset_id=? AND object_name=? AND status IN ('pushed','pushing')", (a["id"], name), one=True):
        raise HTTPException(409, f"{name} is already pushed to {a['name']}; roll it back first.")
    cn = _conn(a, kind, write=True)
    if not cn: _blocked(u, a, cid, chg, kind, level, f"{a['name']}: no authorized saved API/SSH connection (Config backups).", 400)
    key_pem = open(c["key_pem"], "rb").read() if c.get("key_pem") and _os.path.exists(c["key_pem"]) else None
    if not key_pem: raise HTTPException(400, "The staged private key is missing from MMIT's key store.")
    b = P.bundle(name, c["pem"].encode(), (s.get("chain_pem") or "").encode(), key_pem)
    logs = []
    ad = P.make(kind, cn["host"], cn["port"], cn["creds"], cn["settings"], cn["verify"], log=lambda m, *x, **k: logs.append(str(m)[:300]))
    # live re-check with the device's own identity before any change
    pid = ex("INSERT INTO certauto_pushes(org_id,asset_id,cert_id,change_id,kind,object_name,sha256,status,who,ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (a.get("org_id"), a["id"], cid, chg, kind, name, b.sha256, "pushing", u["username"], now()))
    try:
        if kind == "panos":
            ident = ad.preflight()
            g2 = engine.check(kind, level or "ec384", ident.get("version", ""), bool(ident.get("fips_cc")) or f.get("fips_cc", False))
            if g2["verdict"] == "BLOCK":
                ex("UPDATE certauto_pushes SET status='blocked', result=? WHERE id=?", (json.dumps({"gate": g2}), pid))
                _blocked(u, a, cid, chg, kind, level, f"Push refused by the live encryption-level gate ({ident.get('version')}): {g2['reason']}", 400)
            if bad := ad.fips_problems(b) if ident.get("fips_cc") else []:
                ex("UPDATE certauto_pushes SET status='blocked', result=? WHERE id=?", (json.dumps({"fips": bad}), pid))
                _blocked(u, a, cid, chg, kind, level, "Push refused: FIPS-CC would reject this certificate: " + "; ".join(bad), 400)
            if cn["creds"].get("username"): ad.settings["admin"] = cn["creds"]["username"]   # else learned from the key's own pending change
        res = P.push(ad, kind, b, f"MMIT certificate push {name} (change #{chg})")
    except HTTPException:
        raise
    except Exception as e:
        ex("UPDATE certauto_pushes SET status='failed', result=? WHERE id=?", (json.dumps({"error": f"{type(e).__name__}: {str(e)[:300]}", "log": logs[-20:]}), pid))
        _run(u, a, kind, a["ip"], None, level, "ERROR", {"error": f"{type(e).__name__}: {str(e)[:300]}", "push_id": pid}, "push-failed", cid, chg)
        audit(u, f"certauto push FAILED cert #{cid} asset {a['id']} push #{pid}: {type(e).__name__}")
        return go("/certauto", f"Push of {name} to {a['name']} failed ({type(e).__name__}: {str(e)[:200]}).")
    res["log"] = logs[-30:]
    st = "pushed" if res["verified"] else ("rolled-back" if (res.get("auto_rollback") or {}).get("verified_gone") else "failed")
    ex("UPDATE certauto_pushes SET status=?, previous=?, result=? WHERE id=?", (st, json.dumps(res["previous"]), json.dumps(res, default=str)[:20000], pid))
    rid = _run(u, a, kind, a["ip"], None, level, "PUSHED" if res["verified"] else "MISMATCH", {"push_id": pid, "object": name, "sha256": b.sha256, "readback": res["readback"]}, "pushed" if res["verified"] else "push-failed", cid, chg)
    audit(u, f"certauto push cert #{cid} as {name} to asset {a['id']} change #{chg} push #{pid} run #{rid}: read-back {'MATCH' if res['verified'] else 'MISMATCH'} sha256 {b.sha256[:16]}")
    if res["verified"]:
        ex("UPDATE certs SET status=? WHERE id=?", (f"Pushed to {a['name']} as {name} (not bound)", cid))
        return go("/certauto", f"Pushed {name} to {a['name']}; read-back matched (SHA-256 {b.sha256[:16]}...). Not bound to any service. Rollback is available.")
    return go("/certauto", f"Read-back did not match on {a['name']}; MMIT rolled the import back ({st}).")




ROTATE_BINDING_TYPES = {
    "client-ssl", "server-ssl", "httpd", "management",
    "ssl-tls-profile", "gp-portal", "gp-gateway", "ike-gateway", "certificate-profile",
    "admin-gui", "sslvpn", "ipsec", "webgui", "https-server",
}


def _build_binding(binding_type: str, binding_target: str) -> dict | None:
    bt = (binding_type or "").strip().lower()
    if not bt:
        return None
    if bt not in ROTATE_BINDING_TYPES:
        raise HTTPException(400, f"Unsupported rotation binding type: {bt}")
    b = {"type": bt}
    tgt = (binding_target or "").strip()
    if tgt:
        b["name"] = tgt
        if bt == "gp-portal":
            b["portal"] = tgt
        elif bt in ("gp-gateway", "ike-gateway"):
            b["gateway"] = tgt
    return b


@router.post("/certauto/certs/{cid}/rotate")
def rotate_cert(
    cid: int,
    u=Depends(user),
    object_name: str = Form(""),
    binding_type: str = Form(""),
    binding_target: str = Form(""),
    verify_host: str = Form(""),
    verify_port: str = Form(""),
    verify_sni: str = Form(""),
):
    """1-click full certificate rotation: CR-gated, encryption-level/FIPS-gated install + bind + commit + live TLS verify + auto-rollback."""
    require(u, *EDIT)
    c, a = _cert(u, cid)
    r = _stage_run(cid) or {}
    kind, level, chg = r.get("kind") or _kind_for(a), r.get("level") or "", r.get("change_id")
    s = q("SELECT * FROM certauto_signed WHERE cert_id=?", (cid,), one=True)
    if not s or not c.get("pem"):
        _blocked(u, a, cid, chg, kind, level, "This certificate is not signed yet. Sign it (or upload the signed certificate) first.", 400)
    ch = q("SELECT id, status FROM changes WHERE id=?", (chg,), one=True) if chg else None
    if not ch:
        _blocked(u, a, cid, chg, kind, level, "Rotation refused: this certificate has no linked change request. Open one and get it approved first.", 403)
    if ch["status"] not in PUSH_OK_STATES:
        _blocked(u, a, cid, chg, kind, level, f"Rotation refused: change #{chg} is '{ch['status']}'. It must be Approved (or Scheduled / In Progress) before MMIT touches the device.", 403)
    f = _facts(a["id"])
    g = engine.check(kind, level or "ec384", f.get("version", ""), f.get("fips_cc", False))
    if g["verdict"] == "BLOCK":
        _blocked(u, a, cid, chg, kind, level, f"Rotation refused by the encryption-level gate: {g['label']} on {a['name']}. {g['reason']}", 400)
    if kind not in PUSH_KINDS:
        _blocked(u, a, cid, chg, kind, level, f"Live rotation is enabled for {', '.join(PUSH_KINDS)} ({kind or 'unknown device type'} is not enabled).", 400)
    binding = _build_binding(binding_type, binding_target)
    name = (object_name or _default_name(c["name"], c["key_type"], c["key_size"])).strip().lower()
    from ..certauto import push as P
    if not P.NAME_RE.match(name):
        raise HTTPException(400, "Device object name must start with mmit- and use only a-z, 0-9 and dashes (60 max).")
    if q("SELECT 1 FROM certauto_pushes WHERE asset_id=? AND object_name=? AND status IN ('pushed','pushing')", (a["id"], name), one=True):
        raise HTTPException(409, f"{name} is already pushed to {a['name']}; roll it back first.")
    cn = _conn(a, kind, write=True)
    if not cn:
        _blocked(u, a, cid, chg, kind, level, f"{a['name']}: no authorized saved API/SSH connection (Config backups).", 400)
    key_pem = open(c["key_pem"], "rb").read() if c.get("key_pem") and _os.path.exists(c["key_pem"]) else None
    if not key_pem:
        raise HTTPException(400, "The staged private key is missing from MMIT's key store.")
    b = P.bundle(name, c["pem"].encode(), (s.get("chain_pem") or "").encode(), key_pem)
    logs = []
    ad = P.make(kind, cn["host"], cn["port"], cn["creds"], cn["settings"], cn["verify"], log=lambda m, *x, **k: logs.append(str(m)[:300]))
    pid = ex("INSERT INTO certauto_pushes(org_id,asset_id,cert_id,change_id,kind,object_name,sha256,status,who,ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (a.get("org_id"), a["id"], cid, chg, kind, name, b.sha256, "pushing", u["username"], now()))
    v_host = (verify_host or "").strip() or None
    v_port = int(verify_port) if (verify_port or "").strip().isdigit() else None
    v_sni = (verify_sni or "").strip() or None
    try:
        if kind == "panos":
            ident = ad.preflight()
            g2 = engine.check(kind, level or "ec384", ident.get("version", ""), bool(ident.get("fips_cc")) or f.get("fips_cc", False))
            if g2["verdict"] == "BLOCK":
                ex("UPDATE certauto_pushes SET status='blocked', result=? WHERE id=?", (json.dumps({"gate": g2}), pid))
                _blocked(u, a, cid, chg, kind, level, f"Rotation refused by the live encryption-level gate ({ident.get('version')}): {g2['reason']}", 400)
            if bad := ad.fips_problems(b) if ident.get("fips_cc") else []:
                ex("UPDATE certauto_pushes SET status='blocked', result=? WHERE id=?", (json.dumps({"fips": bad}), pid))
                _blocked(u, a, cid, chg, kind, level, "Rotation refused: FIPS-CC would reject this certificate: " + "; ".join(bad), 400)
            if cn["creds"].get("username"):
                ad.settings["admin"] = cn["creds"]["username"]
        res = P.rotate(ad, kind, b, binding, f"MMIT 1-click rotation {name} (change #{chg})", verify_host=v_host, verify_port=v_port, verify_sni=v_sni)
    except HTTPException:
        raise
    except Exception as e:
        ex("UPDATE certauto_pushes SET status='failed', result=? WHERE id=?", (json.dumps({"error": f"{type(e).__name__}: {str(e)[:300]}", "log": logs[-20:]}), pid))
        _run(u, a, kind, a["ip"], None, level, "ERROR", {"error": f"{type(e).__name__}: {str(e)[:300]}", "push_id": pid, "binding": binding}, "rotate-failed", cid, chg)
        audit(u, f"certauto rotate FAILED cert #{cid} asset {a['id']} push #{pid}: {type(e).__name__}")
        return go("/certauto", f"1-click rotation of {name} on {a['name']} failed ({type(e).__name__}: {str(e)[:200]}).")
    res["log"] = logs[-30:]
    st = "pushed" if res["verified"] else ("rolled-back" if (res.get("auto_rollback") or {}).get("verified_gone") else "failed")
    ex("UPDATE certauto_pushes SET status=?, previous=?, result=? WHERE id=?", (st, json.dumps(res["previous"]), json.dumps(res, default=str)[:20000], pid))
    rid = _run(u, a, kind, a["ip"], v_port, level, "ROTATED" if res["verified"] else "MISMATCH", {"push_id": pid, "object": name, "binding": binding, "sha256": b.sha256, "readback": res["readback"], "tls_verify": res.get("tls_verify")}, "rotated" if res["verified"] else "rotate-failed", cid, chg)
    audit(u, f"certauto rotate cert #{cid} as {name} binding={binding} asset {a['id']} change #{chg} push #{pid} run #{rid}: verified={res['verified']} sha256 {b.sha256[:16]}")
    if res["verified"]:
        bdesc = f" and bound to {binding['type']}" + (f" ({binding['name']})" if binding.get("name") else "") if binding else " (not bound)"
        ex("UPDATE certs SET status=? WHERE id=?", (f"Rotated on {a['name']} as {name}{bdesc}", cid))
        return go("/certauto", f"1-click rotation succeeded on {a['name']}: {name}{bdesc} verified (SHA-256 {b.sha256[:16]}...). Rollback is available.")
    return go("/certauto", f"Post-rotation verification failed on {a['name']}; MMIT automatically restored the previous binding and rolled back ({st}).")


@router.post("/certauto/pushes/{pid}/rollback")
def rollback(pid: int, u=Depends(user)):
    require(u, *EDIT)
    p = q("SELECT * FROM certauto_pushes WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404, "Not found")
    a = _asset(u, p["asset_id"], write=True)
    if p["status"] != "pushed": raise HTTPException(400, f"Push #{pid} is '{p['status']}'; only a pushed certificate can be rolled back.")
    from ..certauto import push as P
    cn = _conn(a, p["kind"], write=True)
    if not cn: raise HTTPException(400, f"{a['name']}: no authorized saved connection.")
    logs = []
    ad = P.make(p["kind"], cn["host"], cn["port"], cn["creds"], cn["settings"], cn["verify"], log=lambda m, *x, **k: logs.append(str(m)[:300]))
    if p["kind"] == "panos" and cn["creds"].get("username"): ad.settings["admin"] = cn["creds"]["username"]
    try:
        res = P.rollback(ad, p["kind"], p["object_name"], json.loads(p["previous"] or "{}"), f"MMIT rollback {p['object_name']} (change #{p['change_id']})")
    except Exception as e:
        audit(u, f"certauto rollback FAILED push #{pid}: {type(e).__name__}")
        ex("UPDATE certauto_pushes SET rollback_result=? WHERE id=?", (json.dumps({"error": f"{type(e).__name__}: {str(e)[:300]}", "log": logs[-20:]}), pid))
        return go("/certauto", f"Rollback of {p['object_name']} failed ({type(e).__name__}: {str(e)[:200]}).")
    res["log"] = logs[-30:]
    st = "rolled-back" if res["verified_gone"] else "rollback-unverified"
    ex("UPDATE certauto_pushes SET status=?, rolled_back_by=?, rolled_back_ts=?, rollback_result=? WHERE id=?", (st, u["username"], now(), json.dumps(res, default=str)[:20000], pid))
    _run(u, a, p["kind"], a["ip"], None, "", "ROLLED BACK" if res["verified_gone"] else "LEFTOVER", {"push_id": pid, **{k: res[k] for k in ("removed", "removed_cas", "leftover_cas", "verified_gone")}}, st, p["cert_id"], p["change_id"])
    audit(u, f"certauto rollback push #{pid} {p['object_name']} asset {a['id']}: read-back {'GONE' if res['verified_gone'] else 'STILL PRESENT'}; removed CAs {res['removed_cas']}")
    ex("UPDATE certs SET status=? WHERE id=?", (f"Rolled back from {a['name']}", p["cert_id"]))
    return go("/certauto", f"Rolled back {p['object_name']} on {a['name']}: read-back confirms it is gone." if res["verified_gone"] else f"Rollback ran but read-back still sees {p['object_name']} or its CA on {a['name']}; check the device.")


# ── Pillar 92: Automated Certificate Lifecycle & Push Hygiene Auditor ─────────

def audit_cert_auto_lifecycle(*, top_n: int = 25) -> dict:
    """Audit certauto_runs, certauto_pushes, and certauto_signed for failed runs, failed/rolled-back pushes, and missing SHA-256."""
    from datetime import datetime, timezone
    now_dt = datetime.now(timezone.utc)
    try:
        runs = [dict(r) for r in q("SELECT id, host, kind, verdict, status, ts FROM certauto_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    try:
        pushes = [dict(r) for r in q("SELECT id, asset_id, kind, object_name, sha256, status, rolled_back_by, ts FROM certauto_pushes ORDER BY id DESC LIMIT 500")]
    except Exception:
        pushes = []
    try:
        signed = [dict(r) for r in q("SELECT cert_id, method, sha256, ts FROM certauto_signed ORDER BY cert_id DESC LIMIT 500")]
    except Exception:
        signed = []
    failed_runs = [r for r in runs if (r.get("status") or "").lower() in ("failed", "error") or (r.get("verdict") or "").upper() in ("FAIL", "ERROR")]
    failed_pushes = [x for x in pushes if (x.get("status") or "").lower() in ("failed", "error", "leftover", "rolled_back") or bool((x.get("rolled_back_by") or "").strip())]
    unsigned_sha = [x for x in signed if not (x.get("sha256") or "").strip()]
    findings = []
    for x in failed_pushes[:top_n]:
        findings.append({
            "severity": "high",
            "category": "failed_or_rolled_back_cert_push",
            "push_id": x.get("id"),
            "detail": f"Cert push #{x.get('id')} ({x.get('object_name') or x.get('kind')}) ended in status '{x.get('status') or 'rolled_back'}'.",
        })
    for r in failed_runs[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "failed_certauto_run",
            "run_id": r.get("id"),
            "detail": f"Cert automation run #{r.get('id')} on {r.get('host') or 'host'} failed (status={r.get('status')}, verdict={r.get('verdict')}).",
        })
    for x in unsigned_sha[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "missing_signed_cert_sha256",
            "cert_id": x.get("cert_id"),
            "detail": f"Signed cert bundle #{x.get('cert_id')} ({x.get('method') or 'ca'}) has no SHA-256 digest recorded.",
        })
    score = 100
    score -= min(40, len(failed_pushes) * 15)
    score -= min(30, len(failed_runs) * 10)
    score -= min(30, len(unsigned_sha) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.cert_auto_lifecycle.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "total_runs": len(runs),
            "failed_runs": len(failed_runs),
            "total_pushes": len(pushes),
            "failed_or_rolled_back_pushes": len(failed_pushes),
            "signed_bundles": len(signed),
            "missing_sha256_bundles": len(unsigned_sha),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/cert-auto-lifecycle-audit")
def api_cert_auto_lifecycle_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_cert_auto_lifecycle(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Automated Certificate Lifecycle & Push Hygiene ({data['grade']} / {data['score']})",
            f"- Runs: {sm['total_runs']} (failed {sm['failed_runs']}) | Pushes: {sm['total_pushes']} (failed/rolled back {sm['failed_or_rolled_back_pushes']}) | Missing SHA-256: {sm['missing_sha256_bundles']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
