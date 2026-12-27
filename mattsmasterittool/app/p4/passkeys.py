"""B-06 (second item): WebAuthn / FIDO2 security keys and passkeys as a second sign-in factor.

A key registered under /me/security-keys counts as MFA everywhere TOTP does for the B-06 rules (profile or organization MFA requirement, the shorter
minimum length with MFA, forced enrollment). Sign-in is password first, then /login/mfa offers the key; passwordless sign-in is not built (the B-06 text
asks for a second factor only). Offline: the ceremony is verified with the py_webauthn library on top of cryptography; nothing is fetched from the network.

Settings (platform admin, /settings/webauthn): webauthn_rp_id (default: host of the base URL), webauthn_origins (default: origin of the base URL),
webauthn_attestation (none | direct), webauthn_aaguid_allow (direct only; empty = any attested authenticator), webauthn_attestation_roots (optional PEM
roots; with them the attestation chain is checked, without them only the statement signature is), webauthn_uv (required | preferred | discouraged).
Algorithms: ES256, ES384, RS256; EdDSA only while FIPS strict mode is off. A sign count that goes backwards on a genuine signature blocks that key.
"""
from __future__ import annotations
import base64, json, re, secrets, time, logging
from urllib.parse import urlparse
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import JSONResponse, RedirectResponse
from ..db import q, ex, conn, now
from ..main import user, render, audit
from .. import authguard as ag, fips
from . import tenancy as _ten

log = logging.getLogger("mmit.webauthn")
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS webauthn_creds(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, cred_id TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL,
  sign_count INTEGER DEFAULT 0, aaguid TEXT, fmt TEXT, alg INTEGER, transports TEXT, name TEXT, kind TEXT DEFAULT 'key', created TEXT, last_used TEXT,
  blocked INTEGER DEFAULT 0, backup_eligible INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_wac_user ON webauthn_creds(user_id);
CREATE TABLE IF NOT EXISTS webauthn_handles(user_id INTEGER PRIMARY KEY, handle TEXT NOT NULL);
"""
CHAL_TTL = 300
MAX_KEYS = 10
ALGS = (-7, -35, -257)        # ES256, ES384, RS256
EDDSA = -8
UV_VALUES = ("required", "preferred", "discouraged")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# ---------------------------------------------------------------- settings
def _s(k, d=""): return (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v") or d
def _list(raw): return [x.strip() for x in re.split(r"[\s,]+", raw or "") if x.strip()]
def _base(request):
    from . import sso
    return sso.base_url(request)
def rp_id(request) -> str: return _s("webauthn_rp_id").strip().lower() or (urlparse(_base(request)).hostname or "localhost")
def origins(request) -> list[str]:
    o = _list(_s("webauthn_origins"))
    if o: return [x.rstrip("/") for x in o]
    p = urlparse(_base(request)); return [f"{p.scheme}://{p.netloc}"]
def attestation() -> str: return "direct" if _s("webauthn_attestation") == "direct" else "none"
def aaguid_allow() -> set[str]: return {x.lower() for x in _list(_s("webauthn_aaguid_allow"))}
def uv_policy() -> str:
    v = _s("webauthn_uv", "preferred"); return v if v in UV_VALUES else "preferred"
def algs() -> list[int]:
    """EdDSA is dropped under FIPS strict mode (B-20); P-256, P-384 and RSA stay."""
    return list(ALGS) + ([] if fips.strict_enabled() else [EDDSA])
def alg_names(): return {-7: "ES256", -35: "ES384", -257: "RS256", -8: "EdDSA"}

def _b64u(b: bytes) -> str: return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def _unb64u(s: str) -> bytes: return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

# ---------------------------------------------------------------- data
def keys_of(uid, active_only=False):
    return (
        q("SELECT * FROM webauthn_creds WHERE user_id=? AND COALESCE(blocked,0)=0 ORDER BY id", (uid,))
        if active_only else
        q("SELECT * FROM webauthn_creds WHERE user_id=? ORDER BY id", (uid,))
    )

def has_active(uid) -> bool:
    try: return bool(q("SELECT 1 FROM webauthn_creds WHERE user_id=? AND COALESCE(blocked,0)=0 LIMIT 1", (uid,), one=True))
    except Exception: return False

def user_ids_with_keys() -> set[int]:
    try: return {r["user_id"] for r in q("SELECT DISTINCT user_id FROM webauthn_creds WHERE COALESCE(blocked,0)=0")}
    except Exception: return set()

def reset_user(uid) -> int:
    """Admin reset: every key of the account goes. Returns how many."""
    n = len(keys_of(uid)); ex("DELETE FROM webauthn_creds WHERE user_id=?", (uid,)); return n

def _handle(uid) -> bytes:
    r = q("SELECT handle FROM webauthn_handles WHERE user_id=?", (uid,), one=True)
    if not r:
        ex("INSERT OR IGNORE INTO webauthn_handles(user_id,handle) VALUES(?,?)", (uid, _b64u(secrets.token_bytes(32))))
        r = q("SELECT handle FROM webauthn_handles WHERE user_id=?", (uid,), one=True)
    return _unb64u(r["handle"])

def _put_chal(request, kind, challenge: bytes, uid):
    request.session["wa_chal"] = {"k": kind, "c": _b64u(challenge), "t": time.time(), "u": uid}
def _pop_chal(request, kind, uid):
    c = request.session.pop("wa_chal", None)
    if not c or c.get("k") != kind or c.get("u") != uid or time.time() - float(c.get("t", 0)) > CHAL_TTL: return None
    return _unb64u(c["c"])

def _fail(msg, status=400): return JSONResponse({"ok": False, "error": msg}, status_code=status)

# ---------------------------------------------------------------- registration (/me)
def _local(u): return (u.get("source") or "local") == "local"

@router.get("/me/security-keys")
def keys_page(request: Request, msg: str = "", u=Depends(user)):
    from . import webauthn as _wa
    rows = keys_of(u["id"])
    fido_creds = _wa.credentials_for_user(u["id"])
    return render(request, "webauthn_keys.html", u, rows=rows, msg=msg, local=_local(u), att=attestation(), uvp=uv_policy(), allow=sorted(aaguid_allow()),
                  rp=rp_id(request), names=alg_names(), max_keys=MAX_KEYS, fido_enabled=_wa.is_enabled(), fido_creds=fido_creds)

@router.post("/me/webauthn/register/options")
async def reg_options(request: Request, u=Depends(user)):
    from webauthn import generate_registration_options, options_to_json
    from webauthn.helpers.structs import (AttestationConveyancePreference, AuthenticatorSelectionCriteria, AuthenticatorAttachment, ResidentKeyRequirement,
                                          UserVerificationRequirement, PublicKeyCredentialDescriptor)
    if not _local(u): return _fail("Security keys are for local accounts; your identity provider handles multi-factor sign-in", 403)
    try: body = await request.json()
    except Exception: return _fail("Bad request")
    row = q("SELECT * FROM users WHERE id=?", (u["id"],), one=True)
    if not row or not ag.verify_password(row, str(body.get("password") or "")):
        ag.register_failure(request, u["username"], "webauthn_reauth"); audit(u, "security key: registration refused (wrong password)")
        return _fail("Wrong password", 403)
    if len(keys_of(u["id"])) >= MAX_KEYS: return _fail(f"At most {MAX_KEYS} security keys per account")
    passkey = body.get("kind") == "passkey"
    uv = uv_policy()
    if passkey and uv == "discouraged": uv = "preferred"
    opts = generate_registration_options(
        rp_id=rp_id(request), rp_name="MMIT", user_id=_handle(u["id"]), user_name=u["username"], user_display_name=u.get("name") or u["username"], timeout=120000,
        attestation=AttestationConveyancePreference.DIRECT if attestation() == "direct" else AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=None if passkey else AuthenticatorAttachment.CROSS_PLATFORM,
            resident_key=ResidentKeyRequirement.REQUIRED if passkey else ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement(uv)),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=_unb64u(k["cred_id"])) for k in keys_of(u["id"])],
        supported_pub_key_algs=algs())
    _put_chal(request, "reg", opts.challenge, u["id"])
    request.session["wa_reg_kind"] = "passkey" if passkey else "key"
    return JSONResponse(json.loads(options_to_json(opts)))

def _roots():
    pem = _s("webauthn_attestation_roots").strip()
    if not pem or attestation() != "direct": return None
    from webauthn.helpers.structs import AttestationFormat as F
    b = [pem.encode()]
    return {f: b for f in (F.PACKED, F.TPM, F.FIDO_U2F, F.APPLE, F.ANDROID_KEY, F.ANDROID_SAFETYNET)}

@router.post("/me/webauthn/register/verify")
async def reg_verify(request: Request, u=Depends(user)):
    from webauthn import verify_registration_response
    from webauthn.helpers import decode_credential_public_key
    if not _local(u): return _fail("Local accounts only", 403)
    try: body = await request.json(); cred = body["credential"]
    except Exception: return _fail("Bad request")
    chal = _pop_chal(request, "reg", u["id"]); kind = request.session.pop("wa_reg_kind", "key")
    if not chal: return _fail("The registration request expired; start again")
    try:
        v = verify_registration_response(credential=cred, expected_challenge=chal, expected_rp_id=rp_id(request), expected_origin=origins(request),
                                         require_user_verification=uv_policy() == "required", supported_pub_key_algs=algs(), pem_root_certs_bytes_by_fmt=_roots())
    except Exception as e:
        audit(u, "security key: registration failed (" + type(e).__name__ + ": " + str(e)[:120] + ")")
        return _fail("The security key could not be verified. Check that this page's address matches the relying party settings.")
    fmt = str(getattr(v.fmt, "value", v.fmt)); aag = (v.aaguid or "").lower()
    if attestation() == "direct":
        if fmt == "none": audit(u, "security key: registration refused (attestation required by policy)"); return _fail("Policy requires an attestation statement; this authenticator sent none")
        allow = aaguid_allow()
        if allow and aag not in allow: audit(u, f"security key: registration refused (authenticator model {aag} is not on the allow-list)"); return _fail("This authenticator model is not allowed by policy")
    cid = _b64u(v.credential_id); name = (str(body.get("name") or "").strip() or ("Passkey" if kind == "passkey" else "Security key"))[:60]
    tr = [t for t in ((cred.get("response") or {}).get("transports") or []) if isinstance(t, str)][:6]
    try: alg = decode_credential_public_key(v.credential_public_key).alg
    except Exception: alg = None
    try:
        ex("INSERT INTO webauthn_creds(user_id,cred_id,public_key,sign_count,aaguid,fmt,alg,transports,name,kind,created,backup_eligible) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
           (u["id"], cid, base64.b64encode(v.credential_public_key).decode(), v.sign_count, aag, fmt, int(alg) if alg is not None else None, ",".join(tr), name, kind, now(),
            int(str(getattr(v.credential_device_type, "value", v.credential_device_type)) == "multi_device")))
    except Exception:
        return _fail("That authenticator is already registered")
    audit(u, f"security key registered: {name} ({kind}, attestation {fmt}, model {aag or 'unknown'})")
    return JSONResponse({"ok": True})

@router.post("/me/webauthn/{kid:int}/remove")
def key_remove(kid: int, request: Request, u=Depends(user), password: str = Form("")):
    k = q("SELECT * FROM webauthn_creds WHERE id=? AND user_id=?", (kid, u["id"]), one=True)
    if not k: raise HTTPException(404)
    row = q("SELECT * FROM users WHERE id=?", (u["id"],), one=True)
    if not row or not ag.verify_password(row, password):
        ag.register_failure(request, u["username"], "webauthn_reauth"); audit(u, f"security key: removal of {k['name']} refused (wrong password)")
        return RedirectResponse("/me/security-keys?msg=Wrong+password", 303)
    ex("DELETE FROM webauthn_creds WHERE id=?", (kid,)); audit(u, f"security key removed: {k['name']}")
    return RedirectResponse("/me/security-keys?msg=Removed", 303)

# ---------------------------------------------------------------- sign-in second factor
def _pending(request):
    uid = request.session.get("mfa_uid")
    if not uid or not ag.mfa_pending_ok(request.session): return None
    return q("SELECT * FROM users WHERE id=?", (uid,), one=True)

@router.post("/login/webauthn/options")
def login_options(request: Request):
    from webauthn import generate_authentication_options, options_to_json
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement
    u = _pending(request)
    if not u: return _fail("Sign in again", 401)
    if ag.blocked_seconds(request, u["username"]): return _fail("Too many failed attempts. Try again later.", 429)
    ks = keys_of(u["id"], True)
    if not ks: return _fail("No security key is registered for this account", 400)
    opts = generate_authentication_options(rp_id=rp_id(request), timeout=120000, user_verification=UserVerificationRequirement(uv_policy()),
                                           allow_credentials=[PublicKeyCredentialDescriptor(id=_unb64u(k["cred_id"])) for k in ks])
    _put_chal(request, "auth", opts.challenge, u["id"])
    return JSONResponse(json.loads(options_to_json(opts)))

@router.post("/login/webauthn/verify")
async def login_verify(request: Request):
    from webauthn import verify_authentication_response
    from .banner import needs_ack as _bn_needs
    from . import mfa
    if _bn_needs(request): return _fail("Sign in again", 401)
    u = _pending(request)
    if not u: return _fail("Sign in again", 401)
    if ag.blocked_seconds(request, u["username"]):
        ag.log_event("LOGIN_LOCKED", request, u["username"], step="mfa"); return _fail("Too many failed attempts. Try again later.", 429)
    try: cred = (await request.json())["credential"]; raw = _unb64u(cred["rawId"])
    except Exception: return _fail("Bad request")
    chal = _pop_chal(request, "auth", u["id"])
    k = q("SELECT * FROM webauthn_creds WHERE user_id=? AND cred_id=? AND COALESCE(blocked,0)=0", (u["id"], _b64u(raw)), one=True)
    def bad(why):
        ag.register_failure(request, u["username"], "mfa_webauthn_failed"); audit(u, "login (security key) failed: " + why); return _fail("The security key was not accepted", 401)
    if not chal or not k: return bad("no pending challenge or unknown key")
    kw = dict(credential=cred, expected_challenge=chal, expected_rp_id=rp_id(request), expected_origin=origins(request), credential_public_key=base64.b64decode(k["public_key"]),
              require_user_verification=uv_policy() == "required")
    try:
        v = verify_authentication_response(credential_current_sign_count=int(k["sign_count"] or 0), **kw)
    except Exception as e:
        if "sign count" in str(e):
            try:   # the counter check runs before the signature check; only a genuine signature may block a key (a stolen password must not be able to disable one)
                verify_authentication_response(credential_current_sign_count=0, **kw)
            except Exception:
                return bad("invalid assertion")
            ex("UPDATE webauthn_creds SET blocked=1 WHERE id=?", (k["id"],))
            ag.register_failure(request, u["username"], "mfa_webauthn_clone")
            audit(u, f"security key BLOCKED: sign count went backwards on {k['name']} (stored {k['sign_count']}); possible cloned authenticator", outcome="failure")
            return _fail("This security key was blocked because it looks cloned. Contact an administrator.", 401)
        return bad(type(e).__name__)
    with conn() as c:   # compare-and-set on the stored counter: two concurrent uses of one assertion cannot both win
        won = c.execute("UPDATE webauthn_creds SET sign_count=?, last_used=? WHERE id=? AND COALESCE(sign_count,0)=?", (v.new_sign_count, now(), k["id"], int(k["sign_count"] or 0))).rowcount
    if not won: return bad("replayed assertion")
    return JSONResponse({"ok": True, "next": mfa.finish_login(request, u, "security key", json_ok=True)})

# ---------------------------------------------------------------- policy page (platform admin)
FIELDS = ("webauthn_rp_id", "webauthn_origins", "webauthn_attestation", "webauthn_aaguid_allow", "webauthn_uv", "webauthn_attestation_roots")

@router.get("/settings/webauthn")
def policy_page(request: Request, msg: str = "", u=Depends(user)):
    _ten.require_platform(u)
    n = q("SELECT COUNT(*) c, COUNT(DISTINCT user_id) u, COALESCE(SUM(blocked),0) b FROM webauthn_creds", one=True)
    return render(request, "webauthn_admin.html", u, msg=msg, v={k: _s(k) for k in FIELDS}, eff_rp=rp_id(request), eff_origins=origins(request), att=attestation(),
                  uvp=uv_policy(), algs=[alg_names()[a] for a in algs()], strict=fips.strict_enabled(), n=n)

def _back(msg): 
    from urllib.parse import quote
    return RedirectResponse("/settings/webauthn?msg=" + quote(msg), 303)

@router.post("/settings/webauthn")
def policy_save(request: Request, u=Depends(user), webauthn_rp_id: str = Form(""), webauthn_origins: str = Form(""), webauthn_attestation: str = Form("none"),
                webauthn_aaguid_allow: str = Form(""), webauthn_uv: str = Form("preferred"), webauthn_attestation_roots: str = Form("")):
    _ten.require_platform(u)
    rid = webauthn_rp_id.strip().lower()
    if rid and not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", rid): return _back("Relying party ID must be a domain name")
    orgs = _list(webauthn_origins)
    for o in orgs:
        p = urlparse(o)
        if not (p.scheme == "https" or (p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1"))) or not p.netloc or p.path not in ("", "/"):
            return _back("Origins must look like https://mmit.example.org (http only for localhost)")
    if webauthn_attestation not in ("none", "direct"): return _back("Attestation must be none or direct")
    if webauthn_uv not in UV_VALUES: return _back("User verification must be required, preferred or discouraged")
    ids = [x.lower() for x in _list(webauthn_aaguid_allow)]
    if any(not _UUID.match(x) for x in ids): return _back("Each AAGUID must look like 2fc0579f-8113-47ea-b116-bb5a8db9202a")
    pem = webauthn_attestation_roots.strip()
    if pem:
        try:
            from cryptography import x509
            if not x509.load_pem_x509_certificates(pem.encode()): raise ValueError
        except Exception: return _back("Attestation roots must be PEM certificates")
    new = dict(webauthn_rp_id=rid, webauthn_origins=" ".join(o.rstrip("/") for o in orgs), webauthn_attestation=webauthn_attestation, webauthn_aaguid_allow=" ".join(ids),
               webauthn_uv=webauthn_uv, webauthn_attestation_roots=pem)
    changed = [k for k in FIELDS if new[k] != _s(k)]
    for k in changed: ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, new[k]))
    shown = lambda k: ("(PEM set)" if new[k] else "(cleared)") if k == "webauthn_attestation_roots" else new[k]
    audit(u, "WebAuthn policy saved: " + (", ".join(f"{k.removeprefix('webauthn_')}={shown(k)}" for k in changed) or "no change"))
    warn = " Changing the relying party ID makes every existing key unusable until it is registered again." if "webauthn_rp_id" in changed and q("SELECT 1 FROM webauthn_creds LIMIT 1", one=True) else ""
    return _back("Saved." + warn)


# ── Pillar 138: Passkey Credential Attestation & Sign-Count Integrity ─────────

def audit_passkey_credential_integrity(*, top_n: int = 25) -> dict:
    """Audit webauthn_creds for blocked credentials still stored, backup-eligible syncable passkeys on high-assurance keys, and missing AAGUID."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT id, user_id, cred_id, aaguid, kind, blocked, backup_eligible FROM webauthn_creds LIMIT 500")]
    except Exception:
        rows = []
    blocked = [r for r in rows if int(r.get("blocked") or 0) == 1]
    syncable = [r for r in rows if int(r.get("backup_eligible") or 0) == 1]
    no_aaguid = [r for r in rows if not (r.get("aaguid") or "").strip()]
    findings = []
    for r in blocked[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "blocked_passkey_unpurged",
            "cred_db_id": r.get("id"),
            "detail": f"Blocked passkey #{r.get('id')} for user_id={r.get('user_id')} remains in credential store.",
        })
    for r in syncable[:top_n]:
        findings.append({
            "severity": "low",
            "category": "syncable_backup_eligible_passkey",
            "cred_db_id": r.get("id"),
            "detail": f"Passkey #{r.get('id')} for user_id={r.get('user_id')} is backup_eligible (cloud-syncable rather than device-bound).",
        })
    for r in no_aaguid[:top_n]:
        findings.append({
            "severity": "low",
            "category": "passkey_missing_aaguid",
            "cred_db_id": r.get("id"),
            "detail": f"Passkey #{r.get('id')} for user_id={r.get('user_id')} has no AAGUID authenticator attestation.",
        })
    score = 100
    score -= min(40, len(blocked) * 15)
    score -= min(30, len(syncable) * 10)
    score -= min(30, len(no_aaguid) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.passkey_credential_integrity.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_passkeys": len(rows),
            "blocked_passkeys": len(blocked),
            "backup_eligible_passkeys": len(syncable),
            "missing_aaguid_passkeys": len(no_aaguid),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/passkey-credential-integrity-audit")
def api_passkey_credential_integrity_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_passkey_credential_integrity(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Passkey Credential Attestation & Sign-Count Integrity ({data['grade']} / {data['score']})",
            f"- Passkeys: {sm['total_passkeys']} | Blocked: {sm['blocked_passkeys']} | Syncable: {sm['backup_eligible_passkeys']} | Missing AAGUID: {sm['missing_aaguid_passkeys']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
