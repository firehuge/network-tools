"""Enterprise authentication: OIDC SSO (Authorization Code + PKCE S256, single-use state/nonce,
JWKS verification, claim-to-role mapping, require-SSO with break-glass platform admin) and
optional fail-closed mTLS / PIV-CAC header authentication gated by MMIT_TRUSTED_PROXY_CIDRS and the proxy key."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import time
import urllib.parse
from urllib.parse import quote, urlparse

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import authguard as ag
from .. import cloud
from .. import security as sec
from ..db import conn, ex, hashpw, now, q
from ..main import audit, bind_session, user
from . import auditlog as _auditlog
from . import tenancy as ten

log = logging.getLogger("mmit.p4.oidc")

ten.SCOPES.update({
    "admin:read": "Authentication and enterprise SSO status (no secrets)",
})

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS oidc_auth_state (
    state TEXT PRIMARY KEY,
    nonce TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS oidc_mtls_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE,
    subject_dn TEXT DEFAULT '',
    san_upn TEXT DEFAULT '',
    updated_at TEXT NOT NULL,
    updated_by TEXT DEFAULT ''
);
"""

ALLOWED_JWT_ALGS = ("RS256", "RS384", "RS512", "ES256", "ES384", "PS256")
STATE_TTL_SECONDS = 600
DISCOVERY_TTL_SECONDS = 3600
JWKS_TTL_SECONDS = 3600

COLS_SSO_STATUS = [
    ("oidc_enabled", "Whether enterprise OIDC SSO is enabled"),
    ("provider_name", "Configured identity provider display name"),
    ("issuer_url", "Configured OIDC issuer URL (empty when disabled or unset)"),
    ("client_id_configured", "Whether an OIDC client ID is configured"),
    ("client_secret_configured", "Whether an encrypted OIDC client secret is stored"),
    ("groups_claim", "Claim name used for group/role mapping"),
    ("require_sso_standard_users", "Whether local password sign-in is disabled for non-platform-admin users"),
    ("mtls_enabled", "Whether mTLS / PIV-CAC header authentication is enabled"),
    ("trusted_proxy_configured", "Whether MMIT_TRUSTED_PROXY_CIDRS has at least one valid CIDR"),
    ("trusted_proxy_cidr_count", "Number of valid CIDRs configured in MMIT_TRUSTED_PROXY_CIDRS"),
]

# Caches (keyed by URL)
_discovery_cache: dict[str, tuple[float, dict]] = {}
_jwks_cache: dict[str, tuple[float, dict]] = {}

# Clean test hooks (production defaults: None / False)
_HTTP_TRANSPORT: httpx.BaseTransport | None = None
_ALLOW_TEST_URLS: bool = False


def migrate():
    cols = {r["name"] for r in q("PRAGMA table_info(users)")}
    for col, spec in [("active", "INTEGER DEFAULT 1"), ("ext_id", "TEXT"), ("cac_id", "TEXT")]:
        if col not in cols:
            ex(f"ALTER TABLE users ADD COLUMN {col} {spec}")


def _setting(k: str, default: str = "") -> str:
    r = q("SELECT v FROM settings WHERE k=?", (k,), one=True)
    return r["v"] if r and r["v"] is not None else default


def _set(k: str, v: str) -> None:
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))


def cfg(k: str, default: str = "") -> str:
    return _setting("ent_oidc_" + k, default)


def cfg_mtls(k: str, default: str = "") -> str:
    return _setting("ent_mtls_" + k, default)


def get_client_secret() -> str:
    enc = _setting("ent_oidc_client_secret_enc", "")
    if not enc:
        return ""
    try:
        return str(cloud.dec(enc).get("v") or "")
    except Exception:
        log.warning("Unable to decrypt stored OIDC client secret")
        return ""


def set_client_secret(raw_secret: str) -> None:
    if raw_secret:
        _set("ent_oidc_client_secret_enc", cloud.enc({"v": raw_secret}))


def clear_caches() -> None:
    _discovery_cache.clear()
    _jwks_cache.clear()


def _audit_event(u, action: str, event_type: str, outcome: str, request: Request | None = None, target: str = "") -> None:
    """Write a hash-chained security audit event."""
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


# ---------------- SSRF / HTTPS URL validation ----------------

def _is_disallowed_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _resolve_host(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list({info[4][0] for info in infos if info and info[4]})


def validate_oidc_url(url: str, *, label: str = "OIDC endpoint") -> str:
    """Validate an OIDC URL: strict HTTPS, no credentials, no private/loopback/link-local targets."""
    u = (url or "").strip()
    if not u:
        raise HTTPException(400, f"{label} URL is required")
    p = urlparse(u)
    if p.scheme.lower() != "https":
        raise HTTPException(400, f"{label} must use https://")
    if not p.hostname:
        raise HTTPException(400, f"{label} is missing a host")
    if p.username or p.password:
        raise HTTPException(400, f"{label} must not embed credentials")
    host = p.hostname.lower().rstrip(".")
    if host in ("localhost",) or host.endswith((".local", ".internal", ".localhost")):
        raise HTTPException(400, f"{label} host is not permitted")

    try:
        ip_lit = ipaddress.ip_address(host)
    except ValueError:
        ip_lit = None

    if ip_lit is not None:
        if _is_disallowed_ip(ip_lit):
            raise HTTPException(400, f"{label} must not point to a private, loopback, or link-local address")
        return u

    if _ALLOW_TEST_URLS:
        return u

    port = p.port or 443
    try:
        ips = _resolve_host(host, port)
    except OSError:
        raise HTTPException(502, f"Unable to resolve {label} host")
    if not ips:
        raise HTTPException(502, f"Unable to resolve {label} host")
    for raw_ip in ips:
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            raise HTTPException(400, f"{label} resolved to an invalid address")
        if _is_disallowed_ip(addr):
            raise HTTPException(400, f"{label} resolved to a disallowed internal address")
    return u


def _http_client(timeout: float = 10.0) -> httpx.Client:
    kwargs: dict = {"timeout": timeout, "follow_redirects": False}
    if _HTTP_TRANSPORT is not None:
        kwargs["transport"] = _HTTP_TRANSPORT
    return httpx.Client(**kwargs)


def _http_get_json(url: str, *, label: str, timeout: float = 10.0) -> dict:
    clean_url = validate_oidc_url(url, label=label)
    with _http_client(timeout=timeout) as client:
        r = client.get(clean_url, headers={"Accept": "application/json"})
    if r.status_code != 200:
        raise HTTPException(502, f"{label} returned HTTP {r.status_code}")
    try:
        data = r.json()
    except Exception:
        raise HTTPException(502, f"{label} did not return valid JSON")
    if not isinstance(data, dict):
        raise HTTPException(502, f"{label} returned an unexpected JSON payload")
    return data


def _http_post_form_json(url: str, data: dict, *, label: str, timeout: float = 15.0) -> dict:
    clean_url = validate_oidc_url(url, label=label)
    with _http_client(timeout=timeout) as client:
        r = client.post(clean_url, data=data, headers={"Accept": "application/json"})
    if r.status_code != 200:
        raise HTTPException(401, f"{label} failed (HTTP {r.status_code})")
    try:
        body = r.json()
    except Exception:
        raise HTTPException(401, f"{label} returned invalid JSON")
    if not isinstance(body, dict):
        raise HTTPException(401, f"{label} returned an unexpected payload")
    return body


# ---------------- Discovery & JWKS ----------------

def discover(issuer_url: str | None = None, *, force_refresh: bool = False) -> dict:
    iss = (issuer_url if issuer_url is not None else cfg("issuer")).strip().rstrip("/")
    validate_oidc_url(iss, label="OIDC issuer")
    now_ts = time.time()
    cached = _discovery_cache.get(iss)
    if cached and not force_refresh and cached[0] > now_ts:
        return cached[1]

    doc = _http_get_json(iss + "/.well-known/openid-configuration", label="OIDC discovery")
    doc_iss = str(doc.get("issuer") or "").rstrip("/")
    if doc_iss != iss:
        raise HTTPException(502, "OIDC discovery issuer mismatch")
    for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not doc.get(field):
            raise HTTPException(502, f"OIDC discovery missing {field}")
        validate_oidc_url(str(doc[field]), label=f"OIDC {field}")

    _discovery_cache[iss] = (now_ts + DISCOVERY_TTL_SECONDS, doc)
    return doc


def fetch_jwks(jwks_uri: str, *, force_refresh: bool = False) -> dict:
    validate_oidc_url(jwks_uri, label="OIDC JWKS")
    now_ts = time.time()
    cached = _jwks_cache.get(jwks_uri)
    if cached and not force_refresh and cached[0] > now_ts:
        return cached[1]
    data = _http_get_json(jwks_uri, label="OIDC JWKS")
    keys = data.get("keys")
    if not isinstance(keys, list) or not keys:
        raise HTTPException(502, "OIDC JWKS response contains no keys")
    _jwks_cache[jwks_uri] = (now_ts + JWKS_TTL_SECONDS, data)
    return data


def _select_jwk(jwks: dict, kid: str | None, alg: str) -> dict | None:
    keys = jwks.get("keys") or []
    sig_keys = [k for k in keys if isinstance(k, dict) and k.get("use", "sig") == "sig"]
    if kid:
        for k in sig_keys:
            if k.get("kid") == kid:
                return k
        return None
    if len(sig_keys) == 1:
        return sig_keys[0]
    for k in sig_keys:
        if k.get("alg") == alg:
            return k
    return sig_keys[0] if sig_keys else None


def verify_id_token(id_token: str, *, jwks_uri: str, client_id: str, issuer: str, expected_nonce: str) -> dict:
    """Cryptographically verify an OIDC ID token against JWKS and validate standard claims + nonce."""
    try:
        hdr = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"Malformed ID token header: {e}")

    alg = str(hdr.get("alg") or "")
    if alg not in ALLOWED_JWT_ALGS:
        raise HTTPException(401, f"Disallowed ID token signing algorithm: {alg or 'none'}")

    kid = hdr.get("kid")
    jwks = fetch_jwks(jwks_uri)
    jwk_dict = _select_jwk(jwks, kid, alg)
    if jwk_dict is None:
        jwks = fetch_jwks(jwks_uri, force_refresh=True)
        jwk_dict = _select_jwk(jwks, kid, alg)
    if jwk_dict is None:
        raise HTTPException(401, "No matching signing key found in JWKS")

    try:
        signing_key = jwt.PyJWK.from_dict(jwk_dict).key
    except Exception as e:
        raise HTTPException(401, f"Unable to parse signing key: {e}")

    try:
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=list(ALLOWED_JWT_ALGS),
            audience=client_id,
            issuer=issuer,
            leeway=60,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"ID token verification failed: {e}")

    token_nonce = str(claims.get("nonce") or "")
    if not expected_nonce or not secrets.compare_digest(token_nonce, expected_nonce):
        raise HTTPException(401, "ID token nonce mismatch")

    return claims


# ---------------- Claim-to-role mapping ----------------

def parse_role_map(raw: str) -> dict[str, str]:
    """Parse JSON dict or newline-separated 'idp-group=MMIT Role' mappings."""
    text = (raw or "").strip()
    if not text:
        return {}
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("Role map JSON must be an object")
        return {str(k).strip(): str(v).strip() for k, v in parsed.items() if str(k).strip() and str(v).strip()}
    out: dict[str, str] = {}
    for line in text.splitlines():
        ln = line.strip()
        if not ln or ln.startswith("#"):
            continue
        if "=" not in ln:
            raise ValueError(f"Invalid role map line (expected group=Role): {ln[:60]}")
        k, v = ln.split("=", 1)
        k, v = k.strip(), v.strip()
        if k and v:
            out[k] = v
    return out


def _extract_claim(claims: dict, path: str):
    cur = claims
    for part in (path or "").split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def map_claims_to_roles(claims: dict) -> list[str]:
    claim_name = cfg("groups_claim", "groups") or "groups"
    raw_val = _extract_claim(claims, claim_name)
    if raw_val is None:
        raw_groups: list[str] = []
    elif isinstance(raw_val, str):
        raw_groups = [raw_val]
    elif isinstance(raw_val, list):
        raw_groups = [str(x).strip() for x in raw_val if str(x).strip()]
    else:
        raw_groups = []

    try:
        rmap = parse_role_map(cfg("role_map", ""))
    except Exception:
        rmap = {}

    allow_admin = cfg("allow_admin", "off") == "on"
    mapped: set[str] = set()
    low_map = {k.lower(): v for k, v in rmap.items()}
    for g in raw_groups:
        role = rmap.get(g) or low_map.get(g.lower())
        if role:
            if role == "Admin" and not allow_admin:
                continue
            mapped.add(role)

    if not mapped:
        if cfg("unmapped_policy", "deny") == "customer":
            return ["Customer"]
        raise HTTPException(403, "Your identity provider groups do not map to an authorized MMIT role")

    return sorted(mapped)


# ---------------- PKCE & State helpers ----------------

def build_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def base_url(request: Request | None = None) -> str:
    override = cfg("base_url", "").strip().rstrip("/")
    if override:
        return override
    if request is not None:
        return str(request.base_url).rstrip("/")
    return ""


def build_authorize_url(
    *,
    issuer_url: str | None = None,
    client_id: str | None = None,
    redirect_uri: str,
    scopes: str | None = None,
) -> tuple[str, dict]:
    """Discover OIDC endpoints, generate PKCE S256 + state + nonce, and build the authorize URL."""
    doc = discover(issuer_url)
    cid = (client_id if client_id is not None else cfg("client_id")).strip()
    if not cid:
        raise HTTPException(400, "OIDC client ID is not configured")
    sc = (scopes if scopes is not None else cfg("scopes", "openid profile email")).strip() or "openid profile email"
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier, challenge = build_pkce_pair()
    params = {
        "response_type": "code",
        "client_id": cid,
        "redirect_uri": redirect_uri,
        "scope": sc,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    url = doc["authorization_endpoint"] + "?" + urllib.parse.urlencode(params)
    meta = {
        "state": state,
        "nonce": nonce,
        "code_verifier": verifier,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "redirect_uri": redirect_uri,
        "issuer": doc["issuer"],
    }
    return url, meta


def _store_auth_state(meta: dict) -> None:
    now_ts = time.time()
    with conn() as c:
        c.execute("DELETE FROM oidc_auth_state WHERE expires_at < ?", (now_ts - 60,))
        c.execute(
            "INSERT INTO oidc_auth_state(state, nonce, code_verifier, redirect_uri, created_at, expires_at, used) VALUES(?,?,?,?,?,?,0)",
            (meta["state"], meta["nonce"], meta["code_verifier"], meta["redirect_uri"], now_ts, now_ts + STATE_TTL_SECONDS),
        )


def _consume_auth_state(state: str) -> dict | None:
    if not state:
        return None
    now_ts = time.time()
    with conn() as c:
        row = c.execute("SELECT * FROM oidc_auth_state WHERE state=?", (state,)).fetchone()
        if not row:
            return None
        if row["used"] or row["expires_at"] < now_ts:
            return None
        cur = c.execute("UPDATE oidc_auth_state SET used=1 WHERE state=? AND used=0", (state,))
        if cur.rowcount != 1:
            return None
        return dict(row)


# ---------------- User provisioning & session start ----------------

def _provision_oidc_user(claims: dict, roles: list[str]) -> dict:
    uclaim = cfg("username_claim", "preferred_username") or "preferred_username"
    raw_un = claims.get(uclaim) or claims.get("email") or claims.get("sub") or ""
    username = str(raw_un).strip().lower()[:120]
    if not username or not re.match(r"^[\w.@+-]+$", username):
        raise HTTPException(400, "Identity provider returned an invalid username")

    name = str(claims.get("name") or username)[:120]
    email = str(claims.get("email") or "")[:160]
    ext_id = f"{claims.get('iss', '')}|{claims.get('sub', '')}"
    groups_str = ",".join(roles)

    u = q("SELECT * FROM users WHERE username=?", (username,), one=True)
    if u:
        if (u.get("source") or "local") == "local":
            raise HTTPException(403, "A local account with this username exists; SSO cannot sign in to a local account")
        if u.get("active", 1) == 0:
            raise HTTPException(403, "Account disabled")
        ex(
            "UPDATE users SET name=?, email=?, groups=?, source='oidc', ext_id=COALESCE(?, ext_id) WHERE id=?",
            (name or u["name"], email or u["email"], groups_str, ext_id, u["id"]),
        )
        return q("SELECT * FROM users WHERE id=?", (u["id"],), one=True)

    if cfg("auto_create", "on") != "on":
        raise HTTPException(403, "No MMIT account exists for this user and auto-create is disabled")

    ex(
        "INSERT INTO users(username, pw_hash, name, email, groups, source, ext_id, active) VALUES(?,?,?,?,?,'oidc',?,1)",
        (username, hashpw(secrets.token_hex(24)), name, email, groups_str, ext_id),
    )
    return q("SELECT * FROM users WHERE username=?", (username,), one=True)


def _start_session(request: Request, u: dict, method: str) -> RedirectResponse:
    ack = request.session.get("banner_ack")
    ag.new_session(request, uid=u["id"])
    request.session["auth"] = method
    if ack:
        request.session["banner_ack"] = ack
    bind_session(request, u["id"])
    sec.touch_session(request.session)
    try:
        from .banner import record_login
        record_login(request, u, method)
    except Exception:
        pass
    _audit_event(
        u,
        f"login via {method}",
        event_type=f"auth.{method}.login",
        outcome="success",
        request=request,
        target=u["username"],
    )
    from .. import nav as _nav
    dest = "/catalog" if _nav.is_customer_only(u) and not _nav.has_no_role(u) else "/"
    return RedirectResponse(dest, 303)


# ---------------- Require-SSO & Break-Glass Platform Admin ----------------

def local_password_allowed(u: dict | None) -> bool:
    """Enforce optional require-SSO for standard users while ALWAYS preserving break-glass platform admin login."""
    if cfg("enabled", "off") != "on" or cfg("require_sso_standard", "off") != "on":
        return True
    if not u:
        return True
    if u.get("platform_admin") or ten.is_platform_admin_user(u.get("username", "")):
        return True
    return False


def audit_sso_required_block(request: Request, u: dict) -> None:
    _audit_event(
        u,
        f"local password login blocked (SSO required for standard user {u['username']})",
        event_type="auth.local.blocked_sso_required",
        outcome="failure",
        request=request,
        target=u["username"],
    )


# ---------------- OIDC Routes ----------------

@router.get("/auth/oidc/login")
def oidc_login(request: Request):
    from .banner import gate as _bn_gate
    g = _bn_gate(request, "/auth/oidc/login")
    if g:
        return g
    if cfg("enabled", "off") != "on":
        raise HTTPException(404, "Enterprise OIDC SSO is not enabled")
    redirect_uri = base_url(request) + "/auth/oidc/callback"
    auth_url, meta = build_authorize_url(redirect_uri=redirect_uri)
    _store_auth_state(meta)
    request.session["ent_oidc_state"] = meta["state"]
    return RedirectResponse(auth_url, 303)


@router.get("/auth/oidc/callback")
def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if cfg("enabled", "off") != "on":
        raise HTTPException(404, "Enterprise OIDC SSO is not enabled")
    if error:
        _audit_event(None, f"oidc login rejected by provider: {error[:80]}", event_type="auth.oidc.failed", outcome="failure", request=request)
        raise HTTPException(401, "Identity provider returned an authentication error")
    if not code or not state:
        _audit_event(None, "oidc callback missing code or state", event_type="auth.oidc.failed", outcome="failure", request=request)
        raise HTTPException(400, "Missing OIDC authorization code or state")

    sess_state = request.session.pop("ent_oidc_state", None)
    if sess_state is not None and not secrets.compare_digest(str(sess_state), state):
        _audit_event(None, "oidc callback session state mismatch", event_type="auth.oidc.failed", outcome="failure", request=request)
        raise HTTPException(400, "Invalid OIDC state")

    st_row = _consume_auth_state(state)
    if not st_row:
        _audit_event(None, "oidc callback invalid, expired, or replayed state", event_type="auth.oidc.failed", outcome="failure", request=request)
        raise HTTPException(400, "Invalid, expired, or already-used OIDC state")

    doc = discover()
    client_id = cfg("client_id").strip()
    token_payload = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": st_row["redirect_uri"],
        "client_id": client_id,
        "code_verifier": st_row["code_verifier"],
    }
    csec = get_client_secret()
    if csec:
        token_payload["client_secret"] = csec

    try:
        tok_resp = _http_post_form_json(doc["token_endpoint"], token_payload, label="OIDC token exchange")
    except HTTPException as exc:
        _audit_event(None, f"oidc token exchange failed (HTTP {exc.status_code})", event_type="auth.oidc.failed", outcome="failure", request=request)
        raise

    id_token = tok_resp.get("id_token")
    if not id_token or not isinstance(id_token, str):
        _audit_event(None, "oidc token response missing id_token", event_type="auth.oidc.failed", outcome="failure", request=request)
        raise HTTPException(401, "Identity provider did not return an ID token")

    try:
        claims = verify_id_token(
            id_token,
            jwks_uri=doc["jwks_uri"],
            client_id=client_id,
            issuer=doc["issuer"],
            expected_nonce=st_row["nonce"],
        )
        roles = map_claims_to_roles(claims)
        u = _provision_oidc_user(claims, roles)
    except HTTPException as exc:
        _audit_event(
            None,
            f"oidc login rejected: {exc.detail}",
            event_type="auth.oidc.failed",
            outcome="failure",
            request=request,
        )
        raise

    return _start_session(request, u, "oidc")


# ---------------- mTLS / PIV-CAC Header Authentication (Hard Fail-Closed) ----------------

def trusted_proxy_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = os.environ.get("MMIT_TRUSTED_PROXY_CIDRS", "").strip()
    if not raw:
        return []
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for tok in raw.split(","):
        t = tok.strip()
        if not t:
            continue
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            log.warning("Ignoring invalid CIDR in MMIT_TRUSTED_PROXY_CIDRS: %s", t)
    return nets


def peer_is_trusted_proxy(request: Request) -> tuple[bool, str]:
    """Check the actual peer socket IP against MMIT_TRUSTED_PROXY_CIDRS (fail-closed)."""
    if "mmit.original_client" in request.scope:
        original = request.scope["mmit.original_client"]
    else:
        original = request.scope.get("client")
    peer = (str(original[0]) if original else "").strip()
    nets = trusted_proxy_networks()
    if not nets or not peer:
        return False, peer
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False, peer
    return any(addr in net for net in nets), peer


def _extract_cn(dn: str) -> str:
    m = re.search(r"(?:^|[,/])\s*CN\s*=\s*([^,/]+)", dn or "", re.IGNORECASE)
    return m.group(1).strip() if m else ""


def _extract_edipi(dn: str, upn: str) -> str:
    cn = _extract_cn(dn)
    m = re.search(r"\.(\d{10})$", cn)
    if m:
        return m.group(1)
    m2 = re.search(r"^(\d{10})@", (upn or "").strip())
    if m2:
        return m2.group(1)
    return ""


def resolve_mtls_user(subject_dn: str, san_upn: str) -> dict | None:
    dn = (subject_dn or "").strip()
    upn = (san_upn or "").strip()

    if upn:
        row = q(
            "SELECT u.* FROM oidc_mtls_links l JOIN users u ON u.id=l.user_id WHERE lower(l.san_upn)=lower(?) AND l.san_upn != ''",
            (upn,),
            one=True,
        )
        if row:
            return row
    if dn:
        row = q(
            "SELECT u.* FROM oidc_mtls_links l JOIN users u ON u.id=l.user_id WHERE l.subject_dn=? AND l.subject_dn != ''",
            (dn,),
            one=True,
        )
        if row:
            return row

    edipi = _extract_edipi(dn, upn)
    if edipi:
        row = q("SELECT * FROM users WHERE cac_id=?", (edipi,), one=True)
        if row:
            return row

    if cfg_mtls("auto_match_email", "on") == "on":
        if upn:
            row = q("SELECT * FROM users WHERE lower(email)=lower(?) OR lower(username)=lower(?)", (upn, upn), one=True)
            if row:
                return row
        cn = _extract_cn(dn)
        if cn:
            row = q("SELECT * FROM users WHERE lower(username)=lower(?)", (cn,), one=True)
            if row:
                return row

    return None


def _upn_from_proxy_certificate(value: str) -> str:
    """Read the UPN from a verified certificate forwarded by the proxy."""
    if not value:
        return ""
    import urllib.parse
    from cryptography import x509
    try:
        decoded = urllib.parse.unquote(value)
        if "BEGIN CERTIFICATE" in decoded:
            cert = x509.load_pem_x509_certificate(decoded.encode())
        else:
            cert = x509.load_der_x509_certificate(base64.b64decode(value, validate=True))
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for other in san.get_values_for_type(x509.OtherName):
            if other.type_id.dotted_string == "1.3.6.1.4.1.311.20.2.3":
                raw = other.value
                # DER UTF8String, as defined for the Microsoft UPN otherName.
                if len(raw) >= 2 and raw[0] == 0x0C:
                    offset, length = 2, raw[1]
                    if length & 0x80:
                        count = length & 0x7F
                        if not count or count > 2 or len(raw) < 2 + count:
                            continue
                        length = int.from_bytes(raw[2:2 + count], "big")
                        offset += count
                    if len(raw) == offset + length:
                        return raw[offset:].decode("utf-8").strip()
    except Exception:
        return ""
    return ""


@router.get("/auth/mtls/login")
def mtls_login(request: Request):
    from .banner import gate as _bn_gate
    g = _bn_gate(request, "/auth/mtls/login")
    if g:
        return g
    if cfg_mtls("enabled", "off") != "on":
        raise HTTPException(404, "Client certificate authentication is not enabled")

    trusted, peer = peer_is_trusted_proxy(request)
    if not trusted:
        _audit_event(
            None,
            f"mtls header authentication rejected from untrusted peer {peer or 'unknown'}",
            event_type="auth.mtls.untrusted_peer",
            outcome="failure",
            request=request,
        )
        raise HTTPException(403, "Client certificate authentication is only accepted from a trusted proxy")

    supplied = request.headers.getlist("x-mmit-proxy-key")
    try:
        from .sso import cac_key
        expected = cac_key()
    except OSError:
        expected = ""
    candidate = supplied[0] if len(supplied) == 1 else ""
    if not expected or not candidate or not secrets.compare_digest(candidate.encode("utf-8", "surrogateescape"), expected.encode("utf-8", "surrogateescape")):
        _audit_event(
            None,
            f"mtls header authentication rejected: missing or invalid proxy key from {peer or 'unknown'}",
            event_type="auth.mtls.invalid_proxy_key",
            outcome="failure",
            request=request,
        )
        raise HTTPException(403, "Client certificate authentication is only accepted from a trusted proxy")

    verify = (request.headers.get("x-ssl-client-verify") or "").strip()
    if verify != "SUCCESS":
        _audit_event(
            None,
            f"mtls login rejected: verification status {verify or 'NONE'}",
            event_type="auth.mtls.verify_failed",
            outcome="failure",
            request=request,
        )
        raise HTTPException(401, "A verified client certificate is required")

    dn = (request.headers.get("x-ssl-client-s-dn") or "").strip()
    upn = (request.headers.get("x-ssl-client-san-upn") or "").strip()
    if not upn:
        upn = _upn_from_proxy_certificate((request.headers.get("x-ssl-client-cert") or "").strip())
    if not dn and not upn:
        _audit_event(
            None,
            "mtls login rejected: missing Subject DN and SAN UPN headers",
            event_type="auth.mtls.missing_identity",
            outcome="failure",
            request=request,
        )
        raise HTTPException(401, "Client certificate identity headers are missing")

    u = resolve_mtls_user(dn, upn)
    if not u:
        _audit_event(
            None,
            f"mtls login rejected: unmapped certificate (UPN={upn[:64] or 'none'})",
            event_type="auth.mtls.unmapped",
            outcome="failure",
            request=request,
        )
        raise HTTPException(403, "Client certificate is not mapped to an MMIT account")

    if u.get("active", 1) == 0:
        _audit_event(
            u,
            f"mtls login rejected: disabled account {u['username']}",
            event_type="auth.mtls.disabled_account",
            outcome="failure",
            request=request,
            target=u["username"],
        )
        raise HTTPException(403, "Account disabled")

    return _start_session(request, u, "mtls")


# ---------------- Status, UI context, and Admin Settings ----------------

def login_buttons() -> dict:
    return {
        "oidc_enabled": cfg("enabled", "off") == "on",
        "provider_name": cfg("provider_name", "Enterprise SSO") or "Enterprise SSO",
        "mtls_enabled": cfg_mtls("enabled", "off") == "on",
    }


def sso_status_public() -> dict:
    nets = trusted_proxy_networks()
    return {
        "oidc_enabled": cfg("enabled", "off") == "on",
        "provider_name": cfg("provider_name", "Enterprise SSO") or "Enterprise SSO",
        "issuer_url": cfg("issuer", ""),
        "client_id_configured": bool(cfg("client_id", "").strip()),
        "client_secret_configured": bool(_setting("ent_oidc_client_secret_enc", "")),
        "groups_claim": cfg("groups_claim", "groups") or "groups",
        "require_sso_standard_users": cfg("require_sso_standard", "off") == "on",
        "mtls_enabled": cfg_mtls("enabled", "off") == "on",
        "trusted_proxy_configured": bool(nets),
        "trusted_proxy_cidr_count": len(nets),
    }


def ui_context(request: Request) -> dict:
    nets = trusted_proxy_networks()
    return {
        "enabled": cfg("enabled", "off") == "on",
        "provider_name": cfg("provider_name", "Enterprise SSO"),
        "issuer": cfg("issuer", ""),
        "client_id": cfg("client_id", ""),
        "has_secret": bool(_setting("ent_oidc_client_secret_enc", "")),
        "scopes": cfg("scopes", "openid profile email") or "openid profile email",
        "username_claim": cfg("username_claim", "preferred_username") or "preferred_username",
        "groups_claim": cfg("groups_claim", "groups") or "groups",
        "role_map": cfg("role_map", ""),
        "unmapped_policy": cfg("unmapped_policy", "deny") or "deny",
        "allow_admin": cfg("allow_admin", "off") == "on",
        "auto_create": cfg("auto_create", "on") != "off",
        "require_sso_standard": cfg("require_sso_standard", "off") == "on",
        "base_url": cfg("base_url", ""),
        "redirect_uri": base_url(request) + "/auth/oidc/callback",
        "mtls_enabled": cfg_mtls("enabled", "off") == "on",
        "mtls_auto_match_email": cfg_mtls("auto_match_email", "on") != "off",
        "trusted_proxy_configured": bool(nets),
        "trusted_proxy_cidr_count": len(nets),
    }


def list_mtls_users() -> list[dict]:
    return q(
        """SELECT u.id, u.username, COALESCE(u.email,'') email, COALESCE(u.active,1) active,
                  COALESCE(l.subject_dn,'') subject_dn, COALESCE(l.san_upn,'') san_upn
             FROM users u
             LEFT JOIN oidc_mtls_links l ON l.user_id = u.id
            ORDER BY u.username"""
    )


@router.post("/settings/security/oidc")
async def save_oidc_settings(request: Request, u=Depends(user)):
    ten.require_platform(u)
    f = await request.form()

    enabled = "on" if f.get("ent_oidc_enabled") else "off"
    provider_name = str(f.get("ent_oidc_provider_name") or "Enterprise SSO").strip()[:80]
    issuer = str(f.get("ent_oidc_issuer") or "").strip().rstrip("/")
    client_id = str(f.get("ent_oidc_client_id") or "").strip()[:200]
    client_secret = str(f.get("ent_oidc_client_secret") or "").strip()
    scopes = str(f.get("ent_oidc_scopes") or "openid profile email").strip()[:200]
    username_claim = str(f.get("ent_oidc_username_claim") or "preferred_username").strip()[:80]
    groups_claim = str(f.get("ent_oidc_groups_claim") or "groups").strip()[:80]
    role_map = str(f.get("ent_oidc_role_map") or "").strip()
    unmapped_policy = str(f.get("ent_oidc_unmapped_policy") or "deny").strip()
    if unmapped_policy not in ("deny", "customer"):
        unmapped_policy = "deny"
    allow_admin = "on" if f.get("ent_oidc_allow_admin") else "off"
    auto_create = "on" if f.get("ent_oidc_auto_create") else "off"
    require_sso_standard = "on" if f.get("ent_oidc_require_sso_standard") else "off"
    pub_base = str(f.get("ent_oidc_base_url") or "").strip().rstrip("/")

    mtls_enabled = "on" if f.get("ent_mtls_enabled") else "off"
    mtls_auto_match = "on" if f.get("ent_mtls_auto_match_email") else "off"

    if issuer:
        try:
            validate_oidc_url(issuer, label="OIDC issuer")
        except HTTPException as exc:
            return RedirectResponse("/settings/security?msg=" + quote(str(exc.detail)) + "#enterprise-sso", 303)

    if role_map:
        try:
            parse_role_map(role_map)
        except Exception as exc:
            return RedirectResponse("/settings/security?msg=" + quote(f"Invalid role map: {exc}") + "#enterprise-sso", 303)

    _set("ent_oidc_enabled", enabled)
    _set("ent_oidc_provider_name", provider_name or "Enterprise SSO")
    _set("ent_oidc_issuer", issuer)
    _set("ent_oidc_client_id", client_id)
    _set("ent_oidc_scopes", scopes or "openid profile email")
    _set("ent_oidc_username_claim", username_claim or "preferred_username")
    _set("ent_oidc_groups_claim", groups_claim or "groups")
    _set("ent_oidc_role_map", role_map)
    _set("ent_oidc_unmapped_policy", unmapped_policy)
    _set("ent_oidc_allow_admin", allow_admin)
    _set("ent_oidc_auto_create", auto_create)
    _set("ent_oidc_require_sso_standard", require_sso_standard)
    _set("ent_oidc_base_url", pub_base)
    if client_secret:
        set_client_secret(client_secret)

    _set("ent_mtls_enabled", mtls_enabled)
    _set("ent_mtls_auto_match_email", mtls_auto_match)

    clear_caches()
    _audit_event(
        u,
        f"enterprise auth settings updated: oidc={enabled} require_sso_standard={require_sso_standard} mtls={mtls_enabled} secret_updated={bool(client_secret)}",
        event_type="auth.sso.config_updated",
        outcome="success",
        request=request,
    )
    return RedirectResponse("/settings/security?msg=" + quote("Enterprise SSO and certificate settings saved") + "#enterprise-sso", 303)


@router.post("/settings/security/mtls-link")
async def save_mtls_link(request: Request, u=Depends(user)):
    ten.require_platform(u)
    f = await request.form()
    try:
        uid = int(str(f.get("user_id") or "0"))
    except ValueError:
        raise HTTPException(400, "Invalid user ID")
    target = q("SELECT id, username FROM users WHERE id=?", (uid,), one=True)
    if not target:
        raise HTTPException(404, "User not found")
    subject_dn = str(f.get("subject_dn") or "").strip()[:300]
    san_upn = str(f.get("san_upn") or "").strip()[:200]
    if not subject_dn and not san_upn:
        ex("DELETE FROM oidc_mtls_links WHERE user_id=?", (uid,))
    else:
        ex(
            """INSERT INTO oidc_mtls_links(user_id, subject_dn, san_upn, updated_at, updated_by)
               VALUES(?,?,?,?,?)
               ON CONFLICT(user_id) DO UPDATE SET subject_dn=excluded.subject_dn, san_upn=excluded.san_upn,
                                                  updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
            (uid, subject_dn, san_upn, now(), u["username"]),
        )
    _audit_event(
        u,
        f"mtls certificate link updated for user {target['username']}",
        event_type="auth.mtls.link_updated",
        outcome="success",
        request=request,
        target=target["username"],
    )
    return RedirectResponse("/settings/security?msg=" + quote(f"Certificate mapping saved for {target['username']}") + "#enterprise-sso", 303)


@router.get("/api/v1/auth/sso/status")
def api_sso_status(request: Request):
    ten.api_auth(request, "admin:read")
    return sso_status_public()


def tick():
    pass


JINJA = {}


# ── Pillar 108: OIDC Federation State & mTLS Client-Cert Binding Hygiene ──────

def audit_oidc_mtls_binding_hygiene(*, top_n: int = 25) -> dict:
    """Audit oidc_auth_state and oidc_mtls_links for expired unpurged OIDC states, insecure HTTP redirect URIs, and incomplete mTLS bindings."""
    from datetime import datetime, timezone
    import time as _time
    now_iso = datetime.now(timezone.utc).isoformat()
    now_ep = _time.time()
    try:
        states = [dict(r) for r in q("SELECT state, redirect_uri, expires_at, used FROM oidc_auth_state ORDER BY created_at DESC LIMIT 500")]
    except Exception:
        states = []
    try:
        links = [dict(r) for r in q("SELECT id, user_id, subject_dn, san_upn, updated_by FROM oidc_mtls_links ORDER BY id DESC LIMIT 500")]
    except Exception:
        links = []
    expired_states = [x for x in states if int(x.get("used") or 0) == 0 and float(x.get("expires_at") or 0) < now_ep]
    insecure_redir = [x for x in states if (x.get("redirect_uri") or "").lower().startswith("http://") and "localhost" not in (x.get("redirect_uri") or "").lower() and "127.0.0.1" not in (x.get("redirect_uri") or "")]
    incomplete_mtls = [l for l in links if not (l.get("subject_dn") or "").strip() and not (l.get("san_upn") or "").strip()]
    findings = []
    for x in insecure_redir[:top_n]:
        findings.append({
            "severity": "critical",
            "category": "insecure_oidc_redirect_uri",
            "detail": f"OIDC auth state uses cleartext HTTP redirect URI: {x.get('redirect_uri')}.",
        })
    for l in incomplete_mtls[:top_n]:
        findings.append({
            "severity": "high",
            "category": "incomplete_mtls_cert_binding",
            "user_id": l.get("user_id"),
            "detail": f"mTLS link #{l.get('id')} for user_id={l.get('user_id')} has neither subject_dn nor san_upn bound.",
        })
    if expired_states:
        findings.append({
            "severity": "low",
            "category": "unpurged_expired_oidc_states",
            "detail": f"{len(expired_states)} expired unused OIDC auth state row(s) remain unpurged.",
        })
    score = 100
    score -= min(45, len(insecure_redir) * 30)
    score -= min(35, len(incomplete_mtls) * 15)
    score -= min(20, len(expired_states) * 5)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.oidc_mtls_binding_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_states": len(states),
            "expired_unused_states": len(expired_states),
            "insecure_redirect_uris": len(insecure_redir),
            "mtls_links": len(links),
            "incomplete_mtls_links": len(incomplete_mtls),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/oidc-mtls-binding-audit")
def api_oidc_mtls_binding_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_oidc_mtls_binding_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# OIDC Federation State & mTLS Client-Cert Binding Hygiene ({data['grade']} / {data['score']})",
            f"- States: {sm['total_states']} (expired {sm['expired_unused_states']}, HTTP redirects {sm['insecure_redirect_uris']}) | mTLS Links: {sm['mtls_links']} (incomplete {sm['incomplete_mtls_links']})",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
