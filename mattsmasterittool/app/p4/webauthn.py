"""Opt-in WebAuthn / FIDO2 passkey and security key authentication (B-06).

Standards-compliant offline implementation using Python stdlib + cryptography (ES256 / RS256).
Opt-in and off by default (webauthn_enabled=0). Platform admins configure RP ID, RP Name,
and allowed origins under /settings/security. Enrolled credentials also count as an active
MFA factor for NIST SP 800-63B-4 password length rules.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import struct
import time
from urllib.parse import quote, urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

from .. import authguard as ag, security as sec
from ..db import conn, ex, now, q
from ..main import audit, bind_session, user
from . import auditlog as _auditlog, tenancy as _ten

log = logging.getLogger("mmit.webauthn_fido2")
router = APIRouter()

CHALLENGE_TTL_SECS = 300
MAX_CREDENTIALS_PER_USER = 10
SUPPORTED_ALGS = (-7, -257)  # ES256 (ECDSA P-256), RS256 (RSASSA-PKCS1-v1_5)

SCHEMA = """
CREATE TABLE IF NOT EXISTS webauthn_challenges(
    challenge TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    user_id INTEGER,
    expires_at REAL NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_wa_chal_exp ON webauthn_challenges(expires_at);

CREATE TABLE IF NOT EXISTS webauthn_credentials(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    cred_id TEXT NOT NULL UNIQUE,
    pubkey_pem TEXT NOT NULL,
    alg INTEGER NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    label TEXT NOT NULL DEFAULT 'Security Key',
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_wa_cred_user ON webauthn_credentials(user_id);
"""

COLS_MFA_STATUS = [
    ("nist_63b4_enabled", "Whether the NIST SP 800-63B-4 password profile is enabled"),
    ("min_len_single_factor", "Effective minimum password length for single-factor accounts"),
    ("min_len_mfa", "Effective minimum password length for accounts with MFA"),
    ("blocklist_count", "Total entries in the offline breached-password blocklist"),
    ("history_count", "Number of previous passwords remembered to prevent reuse"),
    ("webauthn_enabled", "Whether opt-in WebAuthn/FIDO2 authentication is enabled"),
    ("webauthn_enrolled_count", "Count of active (non-revoked) WebAuthn/FIDO2 credentials enrolled"),
]


# ------------------------------------------------------------------ settings helpers
def _get_setting(key: str, default: str = "") -> str:
    row = q("SELECT v FROM settings WHERE k=?", (key,), one=True)
    return str(row["v"]) if row and row["v"] not in (None, "") else default


def _set_setting(key: str, val: str) -> None:
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(val)))


def is_enabled() -> bool:
    v = _get_setting("webauthn_enabled", "0").strip().lower()
    return v in ("1", "on", "true", "yes")


def _base_url(request: Request | None = None) -> str:
    try:
        from . import oidc as _oidc
        b = _oidc.base_url(request)
        if b:
            return b
    except Exception:
        pass
    if request is not None:
        return str(request.base_url).rstrip("/")
    return "http://localhost"


def get_rp_id(request: Request | None = None) -> str:
    cfg = _get_setting("webauthn_rp_id", "").strip().lower()
    if cfg:
        return cfg
    return (urlparse(_base_url(request)).hostname or "localhost").lower()


def get_rp_name() -> str:
    return (_get_setting("webauthn_rp_name", "MMIT").strip() or "MMIT")[:80]


def get_allowed_origins(request: Request | None = None) -> list[str]:
    raw = _get_setting("webauthn_origins", "").strip()
    if raw:
        return [tok.strip().rstrip("/") for tok in re.split(r"[\s,]+", raw) if tok.strip()]
    parsed = urlparse(_base_url(request))
    if parsed.scheme and parsed.netloc:
        return [f"{parsed.scheme}://{parsed.netloc}"]
    return ["http://localhost"]


def ui_context(request: Request | None = None) -> dict:
    return {
        "enabled": is_enabled(),
        "rp_id": _get_setting("webauthn_rp_id", ""),
        "effective_rp_id": get_rp_id(request),
        "rp_name": get_rp_name(),
        "origins": _get_setting("webauthn_origins", ""),
        "effective_origins": get_allowed_origins(request),
        "enrolled_count": active_credential_count(),
    }


def login_button_enabled() -> bool:
    return is_enabled()


def active_credential_count() -> int:
    try:
        row = q("SELECT COUNT(*) AS c FROM webauthn_credentials WHERE revoked_at IS NULL", one=True)
        return int(row["c"]) if row else 0
    except Exception:
        return 0


def has_active(user_id: int) -> bool:
    try:
        row = q(
            "SELECT 1 FROM webauthn_credentials WHERE user_id=? AND revoked_at IS NULL LIMIT 1",
            (int(user_id),),
            one=True,
        )
        return bool(row)
    except Exception:
        return False


def credentials_for_user(user_id: int, active_only: bool = False) -> list[dict]:
    sql = "SELECT id, user_id, cred_id, alg, sign_count, label, created_at, last_used_at, revoked_at FROM webauthn_credentials WHERE user_id=?"
    if active_only:
        sql += " AND revoked_at IS NULL"
    sql += " ORDER BY id DESC"
    return q(sql, (int(user_id),))


def _audit_event(u, action: str, event_type: str, outcome: str = "success", request: Request | None = None, target: str = "") -> None:
    src_ip = ""
    if request is not None:
        try:
            src_ip = request.client.host if request.client else ""
        except Exception:
            src_ip = ""
    audit(u, action, event_type=event_type, outcome=outcome, target=target, src_ip=src_ip)
    try:
        _auditlog.seal()
    except Exception:
        pass


# ------------------------------------------------------------------ base64url + minimal CBOR + COSE helpers
def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError("Invalid base64url string")
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _cbor_read_uint(buf: bytes, idx: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, idx
    if ai == 24:
        return buf[idx], idx + 1
    if ai == 25:
        return struct.unpack_from(">H", buf, idx)[0], idx + 2
    if ai == 26:
        return struct.unpack_from(">I", buf, idx)[0], idx + 4
    if ai == 27:
        return struct.unpack_from(">Q", buf, idx)[0], idx + 8
    raise ValueError(f"Unsupported CBOR additional info: {ai}")


def cbor_decode_item(buf: bytes, idx: int = 0) -> tuple[object, int]:
    if idx >= len(buf):
        raise ValueError("Unexpected end of CBOR data")
    initial = buf[idx]
    major = initial >> 5
    ai = initial & 0x1F
    idx += 1
    if major == 0:
        val, idx = _cbor_read_uint(buf, idx, ai)
        return val, idx
    if major == 1:
        val, idx = _cbor_read_uint(buf, idx, ai)
        return -1 - val, idx
    if major == 2:
        length, idx = _cbor_read_uint(buf, idx, ai)
        end = idx + length
        if end > len(buf):
            raise ValueError("Truncated CBOR byte string")
        return bytes(buf[idx:end]), end
    if major == 3:
        length, idx = _cbor_read_uint(buf, idx, ai)
        end = idx + length
        if end > len(buf):
            raise ValueError("Truncated CBOR text string")
        return buf[idx:end].decode("utf-8"), end
    if major == 4:
        length, idx = _cbor_read_uint(buf, idx, ai)
        arr = []
        for _ in range(length):
            item, idx = cbor_decode_item(buf, idx)
            arr.append(item)
        return arr, idx
    if major == 5:
        length, idx = _cbor_read_uint(buf, idx, ai)
        mapping = {}
        for _ in range(length):
            k, idx = cbor_decode_item(buf, idx)
            v, idx = cbor_decode_item(buf, idx)
            mapping[k] = v
        return mapping, idx
    if major == 7:
        if ai == 20:
            return False, idx
        if ai == 21:
            return True, idx
        if ai in (22, 23):
            return None, idx
        raise ValueError(f"Unsupported CBOR simple value: {ai}")
    raise ValueError(f"Unsupported CBOR major type: {major}")


def cbor_decode(buf: bytes) -> object:
    val, _ = cbor_decode_item(buf, 0)
    return val


def cose_to_pem(cose_key: dict) -> tuple[str, int]:
    if not isinstance(cose_key, dict):
        raise ValueError("COSE key must be a map")
    kty = cose_key.get(1)
    alg = cose_key.get(3)
    if kty == 2 and alg == -7:
        # EC2 P-256 (ES256)
        crv = cose_key.get(-1)
        x_bytes = cose_key.get(-2)
        y_bytes = cose_key.get(-3)
        if crv != 1 or not isinstance(x_bytes, bytes) or not isinstance(y_bytes, bytes):
            raise ValueError("Invalid ES256 COSE key parameters")
        x = int.from_bytes(x_bytes, "big")
        y = int.from_bytes(y_bytes, "big")
        pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    elif kty == 3 and alg == -257:
        # RSA (RS256)
        n_bytes = cose_key.get(-1)
        e_bytes = cose_key.get(-2)
        if not isinstance(n_bytes, bytes) or not isinstance(e_bytes, bytes):
            raise ValueError("Invalid RS256 COSE key parameters")
        n = int.from_bytes(n_bytes, "big")
        e = int.from_bytes(e_bytes, "big")
        pub = rsa.RSAPublicNumbers(e, n).public_key()
    else:
        raise ValueError(f"Unsupported COSE key type/algorithm (kty={kty}, alg={alg})")
    pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return pem, int(alg)


def verify_assertion_signature(pubkey_pem: str, alg: int, auth_data: bytes, client_data_bytes: bytes, signature: bytes) -> bool:
    pub = serialization.load_pem_public_key(pubkey_pem.encode("ascii"))
    signed_data = auth_data + hashlib.sha256(client_data_bytes).digest()
    try:
        if alg == -7 and isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, signed_data, ec.ECDSA(hashes.SHA256()))
            return True
        if alg == -257 and isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, signed_data, padding.PKCS1v15(), hashes.SHA256())
            return True
    except InvalidSignature:
        return False
    return False


def _verify_client_data(client_data_bytes: bytes, expected_type: str, expected_challenge: str, allowed_origins: list[str]) -> dict:
    try:
        cd = json.loads(client_data_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid clientDataJSON") from exc
    if not isinstance(cd, dict):
        raise ValueError("clientDataJSON must be a JSON object")
    if cd.get("type") != expected_type:
        raise ValueError(f"Unexpected clientDataJSON type: {cd.get('type')}")
    if not secrets.compare_digest(str(cd.get("challenge") or ""), expected_challenge):
        raise ValueError("Challenge mismatch")
    origin = str(cd.get("origin") or "").rstrip("/")
    if origin not in [o.rstrip("/") for o in allowed_origins]:
        raise ValueError(f"Origin not allowed: {origin}")
    return cd


def _parse_auth_data(auth_data: bytes, expected_rp_id: str, require_attested: bool = False) -> dict:
    if len(auth_data) < 37:
        raise ValueError("authenticatorData too short")
    rp_hash = auth_data[:32]
    expected_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not secrets.compare_digest(rp_hash, expected_hash):
        raise ValueError("RP ID hash mismatch")
    flags = auth_data[32]
    up = bool(flags & 0x01)
    uv = bool(flags & 0x04)
    at = bool(flags & 0x40)
    if not up:
        raise ValueError("User Present (UP) flag is not set")
    sign_count = struct.unpack_from(">I", auth_data, 33)[0]
    out = {"flags": flags, "up": up, "uv": uv, "at": at, "sign_count": sign_count}
    if require_attested:
        if not at or len(auth_data) < 55:
            raise ValueError("Attested credential data missing")
        cred_id_len = struct.unpack_from(">H", auth_data, 53)[0]
        if cred_id_len <= 0 or 55 + cred_id_len >= len(auth_data):
            raise ValueError("Invalid credential ID length")
        cred_id = auth_data[55 : 55 + cred_id_len]
        cose_bytes = auth_data[55 + cred_id_len :]
        cose_map, _ = cbor_decode_item(cose_bytes, 0)
        pubkey_pem, alg = cose_to_pem(cose_map)
        out["cred_id"] = b64u_encode(cred_id)
        out["pubkey_pem"] = pubkey_pem
        out["alg"] = alg
    return out


# ------------------------------------------------------------------ single-use challenge helpers
def _issue_challenge(purpose: str, user_id: int | None = None) -> str:
    chal = b64u_encode(secrets.token_bytes(32))
    now_ts = time.time()
    with conn() as c:
        c.execute("DELETE FROM webauthn_challenges WHERE expires_at < ?", (now_ts,))
        c.execute(
            "INSERT INTO webauthn_challenges(challenge, purpose, user_id, expires_at, created_at) VALUES(?,?,?,?,?)",
            (chal, purpose, user_id, now_ts + CHALLENGE_TTL_SECS, now()),
        )
    return chal


def _consume_challenge(chal: str, purpose: str, expected_user_id: int | None = None) -> dict | None:
    if not chal:
        return None
    with conn() as c:
        row = c.execute(
            "SELECT challenge, purpose, user_id, expires_at FROM webauthn_challenges WHERE challenge=? AND purpose=?",
            (chal, purpose),
        ).fetchone()
        if not row:
            return None
        deleted = c.execute("DELETE FROM webauthn_challenges WHERE challenge=?", (chal,)).rowcount
        if not deleted:
            return None
    if time.time() > float(row["expires_at"]):
        return None
    if expected_user_id is not None and row["user_id"] != expected_user_id:
        return None
    return dict(row)


# ------------------------------------------------------------------ admin settings endpoint
@router.post("/settings/security/webauthn")
async def save_settings(request: Request, u=Depends(user)):
    _ten.require_platform(u)
    form = await request.form()
    enabled = "1" if form.get("webauthn_enabled") in ("1", "on", "true") else "0"
    rp_id_val = str(form.get("webauthn_rp_id") or "").strip().lower()[:120]
    rp_name_val = (str(form.get("webauthn_rp_name") or "MMIT").strip() or "MMIT")[:80]
    origins_val = str(form.get("webauthn_origins") or "").strip()[:500]
    if rp_id_val and not re.match(r"^[a-z0-9.-]+$", rp_id_val):
        return RedirectResponse("/settings/security?msg=" + quote("Invalid WebAuthn RP ID") + "#webauthn-auth", 303)
    if origins_val:
        for o in re.split(r"[\s,]+", origins_val):
            if not o:
                continue
            p = urlparse(o)
            if p.scheme not in ("http", "https") or not p.netloc:
                return RedirectResponse("/settings/security?msg=" + quote(f"Invalid WebAuthn origin: {o}") + "#webauthn-auth", 303)
    _set_setting("webauthn_enabled", enabled)
    _set_setting("webauthn_rp_id", rp_id_val)
    _set_setting("webauthn_rp_name", rp_name_val)
    _set_setting("webauthn_origins", origins_val)
    _audit_event(
        u,
        f"webauthn settings updated: enabled={enabled} rp_id={rp_id_val or '(auto)'}",
        event_type="auth.webauthn.settings_updated",
        outcome="success",
        request=request,
    )
    return RedirectResponse("/settings/security?msg=" + quote("Passkey and security key settings saved") + "#webauthn-auth", 303)


# ------------------------------------------------------------------ registration endpoints (logged-in user)
@router.post("/auth/webauthn/register/begin")
async def register_begin(request: Request, u=Depends(user)):
    if not is_enabled():
        return JSONResponse({"ok": False, "error": "WebAuthn authentication is disabled"}, status_code=403)
    existing = credentials_for_user(u["id"], active_only=True)
    if len(existing) >= MAX_CREDENTIALS_PER_USER:
        return JSONResponse({"ok": False, "error": f"Maximum of {MAX_CREDENTIALS_PER_USER} credentials reached"}, status_code=400)
    chal = _issue_challenge("register", user_id=u["id"])
    options = {
        "challenge": chal,
        "rp": {"id": get_rp_id(request), "name": get_rp_name()},
        "user": {
            "id": b64u_encode(f"mmit-user-{u['id']}".encode("utf-8")),
            "name": u["username"],
            "displayName": u.get("name") or u["username"],
        },
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -257},
        ],
        "timeout": CHALLENGE_TTL_SECS * 1000,
        "attestation": "none",
        "excludeCredentials": [{"type": "public-key", "id": c["cred_id"]} for c in existing],
        "authenticatorSelection": {
            "residentKey": "preferred",
            "userVerification": "preferred",
        },
    }
    return JSONResponse(options)


@router.post("/auth/webauthn/register/finish")
async def register_finish(request: Request, u=Depends(user)):
    if not is_enabled():
        return JSONResponse({"ok": False, "error": "WebAuthn authentication is disabled"}, status_code=403)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400)

    cred = body.get("credential") if isinstance(body.get("credential"), dict) else body
    resp = cred.get("response") if isinstance(cred.get("response"), dict) else {}
    cd_b64 = resp.get("clientDataJSON") or body.get("clientDataJSON")
    att_b64 = resp.get("attestationObject") or body.get("attestationObject")
    auth_b64 = resp.get("authenticatorData") or body.get("authenticatorData")
    label = (str(body.get("label") or body.get("name") or "Security Key").strip() or "Security Key")[:60]

    if not cd_b64 or (not att_b64 and not auth_b64):
        return JSONResponse({"ok": False, "error": "Missing clientDataJSON or attestationObject"}, status_code=400)

    try:
        cd_bytes = b64u_decode(cd_b64)
        cd_obj = json.loads(cd_bytes.decode("utf-8"))
        chal_str = str(cd_obj.get("challenge") or "")
    except Exception:
        return JSONResponse({"ok": False, "error": "Malformed clientDataJSON"}, status_code=400)

    # Atomically consume single-use challenge
    chal_row = _consume_challenge(chal_str, "register", expected_user_id=u["id"])
    if not chal_row:
        _audit_event(u, "webauthn registration rejected: invalid or replayed challenge", "auth.webauthn.register_failed", "failure", request)
        return JSONResponse({"ok": False, "error": "Invalid, expired, or already-used challenge"}, status_code=400)

    try:
        _verify_client_data(cd_bytes, "webauthn.create", chal_str, get_allowed_origins(request))
        if att_b64:
            att_obj = cbor_decode(b64u_decode(att_b64))
            if not isinstance(att_obj, dict) or not isinstance(att_obj.get("authData"), bytes):
                raise ValueError("Invalid attestationObject")
            auth_data = att_obj["authData"]
        else:
            auth_data = b64u_decode(auth_b64)
        parsed = _parse_auth_data(auth_data, get_rp_id(request), require_attested=True)
    except Exception as exc:
        _audit_event(u, f"webauthn registration rejected: {exc}", "auth.webauthn.register_failed", "failure", request)
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    try:
        with conn() as c:
            cur = c.execute(
                """INSERT INTO webauthn_credentials(user_id, cred_id, pubkey_pem, alg, sign_count, label, created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (u["id"], parsed["cred_id"], parsed["pubkey_pem"], parsed["alg"], parsed["sign_count"], label, now()),
            )
            new_id = cur.lastrowid
    except Exception:
        return JSONResponse({"ok": False, "error": "Credential is already registered"}, status_code=409)

    _audit_event(
        u,
        f"webauthn credential registered: {label} (alg={parsed['alg']})",
        event_type="auth.webauthn.registered",
        outcome="success",
        request=request,
        target=u["username"],
    )
    return JSONResponse({"ok": True, "id": new_id, "cred_id": parsed["cred_id"], "label": label})


# ------------------------------------------------------------------ revocation endpoint (owner or platform admin)
@router.post("/auth/webauthn/revoke")
async def revoke_credential(request: Request, u=Depends(user)):
    ctype = (request.headers.get("content-type") or "").lower()
    is_json = "application/json" in ctype
    if is_json:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400)
        raw_id = body.get("credential_id") or body.get("id") or body.get("cred_id")
    else:
        form = await request.form()
        raw_id = form.get("credential_id") or form.get("id") or form.get("cred_id")

    if raw_id in (None, ""):
        if is_json:
            return JSONResponse({"ok": False, "error": "credential_id is required"}, status_code=400)
        return RedirectResponse("/me/security-keys?msg=" + quote("Missing credential ID"), 303)

    row = None
    try:
        int_id = int(str(raw_id))
        row = q("SELECT * FROM webauthn_credentials WHERE id=?", (int_id,), one=True)
    except ValueError:
        row = q("SELECT * FROM webauthn_credentials WHERE cred_id=?", (str(raw_id),), one=True)

    if not row:
        if is_json:
            return JSONResponse({"ok": False, "error": "Credential not found"}, status_code=404)
        raise HTTPException(404, "Credential not found")

    if row["user_id"] != u["id"] and not u.get("platform_admin"):
        _audit_event(u, f"webauthn revoke forbidden for credential id={row['id']}", "auth.webauthn.revoke_denied", "failure", request)
        raise HTTPException(403, "Forbidden")

    if not row.get("revoked_at"):
        ex("UPDATE webauthn_credentials SET revoked_at=? WHERE id=?", (now(), row["id"]))
        _audit_event(
            u,
            f"webauthn credential revoked: {row['label']} (id={row['id']})",
            event_type="auth.webauthn.revoked",
            outcome="success",
            request=request,
            target=str(row["id"]),
        )

    if is_json:
        return JSONResponse({"ok": True, "id": row["id"], "revoked": True})
    return RedirectResponse("/me/security-keys?msg=" + quote("Credential revoked"), 303)


# ------------------------------------------------------------------ login endpoints (public when enabled)
@router.post("/auth/webauthn/login/begin")
async def login_begin(request: Request):
    if not is_enabled():
        return JSONResponse({"ok": False, "error": "WebAuthn authentication is disabled"}, status_code=403)
    username = ""
    try:
        body = await request.json()
        if isinstance(body, dict):
            username = str(body.get("username") or "").strip()
    except Exception:
        pass

    allow_creds = []
    uid = None
    if username:
        urow = q("SELECT id, active FROM users WHERE username=?", (username,), one=True)
        if urow and int(urow.get("active", 1) or 0) == 1:
            uid = urow["id"]
            allow_creds = [{"type": "public-key", "id": c["cred_id"]} for c in credentials_for_user(uid, active_only=True)]

    chal = _issue_challenge("login", user_id=uid)
    options = {
        "challenge": chal,
        "rpId": get_rp_id(request),
        "timeout": CHALLENGE_TTL_SECS * 1000,
        "userVerification": "preferred",
        "allowCredentials": allow_creds,
    }
    return JSONResponse(options)


@router.post("/auth/webauthn/login/finish")
async def login_finish(request: Request):
    if not is_enabled():
        return JSONResponse({"ok": False, "error": "WebAuthn authentication is disabled"}, status_code=403)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400)

    cred = body.get("credential") if isinstance(body.get("credential"), dict) else body
    resp = cred.get("response") if isinstance(cred.get("response"), dict) else {}
    cred_id = str(cred.get("id") or cred.get("rawId") or body.get("cred_id") or "").strip()
    cd_b64 = resp.get("clientDataJSON") or body.get("clientDataJSON")
    auth_b64 = resp.get("authenticatorData") or body.get("authenticatorData")
    sig_b64 = resp.get("signature") or body.get("signature")

    if not cred_id or not cd_b64 or not auth_b64 or not sig_b64:
        return JSONResponse({"ok": False, "error": "Missing WebAuthn assertion fields"}, status_code=400)

    try:
        cd_bytes = b64u_decode(cd_b64)
        cd_obj = json.loads(cd_bytes.decode("utf-8"))
        chal_str = str(cd_obj.get("challenge") or "")
        auth_data = b64u_decode(auth_b64)
        sig_bytes = b64u_decode(sig_b64)
    except Exception:
        return JSONResponse({"ok": False, "error": "Malformed assertion payload"}, status_code=400)

    # Atomically consume single-use challenge
    chal_row = _consume_challenge(chal_str, "login")
    if not chal_row:
        _audit_event(None, "webauthn login rejected: invalid or replayed challenge", "auth.webauthn.login_failed", "failure", request)
        return JSONResponse({"ok": False, "error": "Invalid, expired, or already-used challenge"}, status_code=401)

    try:
        _verify_client_data(cd_bytes, "webauthn.get", chal_str, get_allowed_origins(request))
        parsed = _parse_auth_data(auth_data, get_rp_id(request), require_attested=False)
    except Exception as exc:
        _audit_event(None, f"webauthn login rejected: {exc}", "auth.webauthn.login_failed", "failure", request)
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=401)

    cred_row = q("SELECT * FROM webauthn_credentials WHERE cred_id=?", (cred_id,), one=True)
    if not cred_row or cred_row.get("revoked_at"):
        _audit_event(None, "webauthn login rejected: unknown or revoked credential", "auth.webauthn.login_failed", "failure", request)
        return JSONResponse({"ok": False, "error": "Unknown or revoked credential"}, status_code=401)

    u = q("SELECT * FROM users WHERE id=?", (cred_row["user_id"],), one=True)
    if not u or int(u.get("active", 1) or 0) != 1:
        _audit_event(u, "webauthn login rejected: inactive or disabled account", "auth.webauthn.disabled_account", "failure", request, target=(u or {}).get("username", ""))
        return JSONResponse({"ok": False, "error": "Account is disabled"}, status_code=403)

    if ag.blocked_seconds(request, u["username"]):
        return JSONResponse({"ok": False, "error": "Too many failed attempts. Try again later."}, status_code=429)

    if not ag.admin_ip_ok(request, u):
        ag.register_failure(request, u["username"], "admin_network")
        return JSONResponse({"ok": False, "error": "Administrator sign-in is not allowed from this network"}, status_code=403)

    # Verify cryptographic signature over authenticatorData || sha256(clientDataJSON)
    if not verify_assertion_signature(cred_row["pubkey_pem"], int(cred_row["alg"]), auth_data, cd_bytes, sig_bytes):
        ag.register_failure(request, u["username"], "webauthn_bad_sig")
        _audit_event(u, f"webauthn login rejected: invalid signature for {u['username']}", "auth.webauthn.bad_signature", "failure", request, target=u["username"])
        return JSONResponse({"ok": False, "error": "Invalid authenticator signature"}, status_code=401)

    # Check monotonic sign_count (reject rollback / cloned authenticator)
    stored_count = int(cred_row["sign_count"] or 0)
    new_count = int(parsed["sign_count"])
    if stored_count > 0 and new_count <= stored_count:
        ag.register_failure(request, u["username"], "webauthn_clone")
        _audit_event(
            u,
            f"webauthn security alert: sign_count rollback detected for {u['username']} (stored={stored_count}, got={new_count})",
            event_type="auth.webauthn.sign_count_rollback",
            outcome="failure",
            request=request,
            target=u["username"],
        )
        return JSONResponse(
            {"ok": False, "error": "Authenticator sign count rollback detected (possible cloned authenticator)"},
            status_code=401,
        )

    with conn() as c:
        if new_count > stored_count:
            won = c.execute(
                "UPDATE webauthn_credentials SET sign_count=?, last_used_at=? WHERE id=? AND sign_count=? AND revoked_at IS NULL",
                (new_count, now(), cred_row["id"], stored_count),
            ).rowcount
            if not won:
                return JSONResponse({"ok": False, "error": "Concurrent authentication replay detected"}, status_code=409)
        else:
            c.execute(
                "UPDATE webauthn_credentials SET last_used_at=? WHERE id=? AND revoked_at IS NULL",
                (now(), cred_row["id"]),
            )

    # Establish standard MMIT session
    ack = request.session.get("banner_ack")
    ag.new_session(request, uid=u["id"])
    request.session["auth"] = "webauthn"
    if ack:
        request.session["banner_ack"] = ack
    bind_session(request, u["id"])
    sec.touch_session(request.session)
    ag.register_success(request, u["username"])
    try:
        from .banner import record_login
        record_login(request, u, "webauthn")
    except Exception:
        pass

    _audit_event(
        u,
        f"webauthn login succeeded for {u['username']} (label={cred_row['label']}, sign_count={new_count})",
        event_type="auth.webauthn.login",
        outcome="success",
        request=request,
        target=u["username"],
    )
    return JSONResponse({"ok": True, "next": "/"})


# ------------------------------------------------------------------ Read-only API status endpoint
def mfa_status_public() -> dict:
    """Allow-listed password policy and WebAuthn/MFA status (zero secrets)."""
    from . import pwpolicy as _pw
    pw = _pw.status_summary()
    return {
        "nist_63b4_enabled": pw["nist_63b4_enabled"],
        "min_len_single_factor": pw["min_len_single_factor"],
        "min_len_mfa": pw["min_len_mfa"],
        "blocklist_count": pw["blocklist_count"],
        "history_count": pw["history_count"],
        "webauthn_enabled": is_enabled(),
        "webauthn_enrolled_count": active_credential_count(),
    }


@router.get("/api/v1/auth/mfa/status")
def api_mfa_status(request: Request):
    _ten.api_auth(request, "admin:read")
    return mfa_status_public()


def tick():
    pass


JINJA = {}


# ── Pillar 105: FIDO2 / WebAuthn Phishing-Resistant Credential Hygiene ────────

def audit_webauthn_fido2_hygiene(*, top_n: int = 25) -> dict:
    """Audit webauthn_credentials and webauthn_challenges for stale >90d active keys, expired unpurged challenges, and single-key users."""
    from datetime import datetime, timezone, timedelta
    import time as _time
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    stale_cut = (now_dt - timedelta(days=90)).isoformat()
    now_epoch = _time.time()
    try:
        creds = [dict(r) for r in q("SELECT id, user_id, label, created_at, last_used_at, revoked_at FROM webauthn_credentials ORDER BY id DESC LIMIT 500")]
    except Exception:
        creds = []
    try:
        chals = [dict(r) for r in q("SELECT challenge, purpose, expires_at FROM webauthn_challenges ORDER BY expires_at DESC LIMIT 500")]
    except Exception:
        chals = []
    active = [c for c in creds if not (c.get("revoked_at") or "").strip()]
    stale_keys = [c for c in active if (c.get("last_used_at") or c.get("created_at") or "") < stale_cut]
    expired_chals = [ch for ch in chals if float(ch.get("expires_at") or 0) < now_epoch]
    per_user = {}
    for c in active:
        per_user[c.get("user_id")] = per_user.get(c.get("user_id"), 0) + 1
    single_key_users = [uid for uid, cnt in per_user.items() if cnt == 1]
    findings = []
    for c in stale_keys[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "stale_webauthn_credential",
            "credential_id": c.get("id"),
            "detail": f"Active FIDO2 key #{c.get('id')} ('{c.get('label')}') for user_id={c.get('user_id')} has been unused for >90 days.",
        })
    if expired_chals:
        findings.append({
            "severity": "low",
            "category": "unpurged_expired_webauthn_challenges",
            "detail": f"{len(expired_chals)} expired WebAuthn challenge(s) remain unpurged in webauthn_challenges.",
        })
    for uid in single_key_users[:top_n]:
        findings.append({
            "severity": "low",
            "category": "single_fido2_key_user",
            "user_id": uid,
            "detail": f"User #{uid} has only 1 active FIDO2 key enrolled (recommend backup key).",
        })
    score = 100
    score -= min(40, len(stale_keys) * 15)
    score -= min(25, len(expired_chals) * 10)
    score -= min(25, len(single_key_users) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.webauthn_fido2_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "active_credentials": len(active),
            "stale_credentials": len(stale_keys),
            "expired_challenges": len(expired_chals),
            "single_key_users": len(single_key_users),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/webauthn-fido2-hygiene-audit")
def api_webauthn_fido2_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_webauthn_fido2_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# FIDO2 / WebAuthn Phishing-Resistant Credential Hygiene ({data['grade']} / {data['score']})",
            f"- Active Keys: {sm['active_credentials']} | Stale (>90d): {sm['stale_credentials']} | Expired Challenges: {sm['expired_challenges']} | Single-Key Users: {sm['single_key_users']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
