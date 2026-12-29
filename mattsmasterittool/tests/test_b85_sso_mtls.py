"""B-85 Enterprise Auth tests: OIDC SSO (PKCE S256, single-use state/nonce, JWKS RS256,
claim-to-role mapping, require-SSO with break-glass platform admin, keyring secret encryption)
and fail-closed mTLS / PIV-CAC header authentication gated by MMIT_TRUSTED_PROXY_CIDRS.

Offline, isolated temp DB, RFC 5737 documentation IPs only (198.51.100.x, 203.0.113.x)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
import urllib.parse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

_TMP = tempfile.mkdtemp(prefix="mmit-b85-")
os.environ["ITOPS_DB"] = os.path.join(_TMP, "t.db")
os.environ["DATA_DIR"] = _TMP
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

from app import db  # noqa: E402
from app.db import ex, hashpw, q  # noqa: E402
from app.main import app  # noqa: E402
from app.p4 import auditlog, init13, mfa as _mfa, oidc, tenancy as ten  # noqa: E402

_mfa.user_needs_mfa_enroll = lambda u: False

ISSUER = "https://idp.example.com/oauth2/default"
CLIENT_ID = "mmit-enterprise-client"
CLIENT_SECRET = "super-secret-oidc-value-998877"
ADMIN_PW = "AdminBreakGlass!2026"
STD_PW = "StandardUser!2026"


def _gen_rsa_keypair(kid: str = "rsa-key-1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = kid
    pub_jwk["use"] = "sig"
    pub_jwk["alg"] = "RS256"
    return priv, pub_jwk


class MockOIDCIdP:
    """In-memory OIDC IdP backed by a real RSA-2048 keypair and httpx.MockTransport."""

    def __init__(self):
        self.priv, self.jwk = _gen_rsa_keypair("k1")
        self.wrong_priv, _ = _gen_rsa_keypair("k-wrong")
        self.last_token_form: dict[str, str] = {}
        self.expected_challenge: str = ""
        self.next_claims: dict = {}
        self.next_alg: str = "RS256"
        self.sign_with_wrong_key: bool = False
        self.omit_id_token: bool = False
        self.transport = httpx.MockTransport(self._handle)

    def _build_id_token(self) -> str:
        claims = dict(self.next_claims)
        if self.next_alg == "none":
            hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
            pl = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
            return f"{hdr}.{pl}."
        key = self.wrong_priv if self.sign_with_wrong_key else self.priv
        return jwt.encode(claims, key, algorithm=self.next_alg, headers={"kid": self.jwk["kid"]})

    def _handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == f"{ISSUER}/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/v1/authorize",
                    "token_endpoint": f"{ISSUER}/v1/token",
                    "jwks_uri": f"{ISSUER}/v1/keys",
                },
            )
        if url == f"{ISSUER}/v1/keys":
            return httpx.Response(200, json={"keys": [self.jwk]})
        if url == f"{ISSUER}/v1/token" and request.method == "POST":
            form = dict(urllib.parse.parse_qsl(request.content.decode("utf-8")))
            self.last_token_form = form
            if self.expected_challenge:
                ver = form.get("code_verifier", "")
                calc = base64.urlsafe_b64encode(hashlib.sha256(ver.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
                if calc != self.expected_challenge:
                    return httpx.Response(400, json={"error": "invalid_grant", "error_description": "PKCE mismatch"})
            if self.omit_id_token:
                return httpx.Response(200, json={"access_token": "tok-only"})
            return httpx.Response(200, json={"access_token": "at-123", "id_token": self._build_id_token()})
        return httpx.Response(404, json={"error": "not_found"})


@pytest.fixture(scope="module", autouse=True)
def _setup_db():
    db.init()
    init13()
    if not q("SELECT id FROM users WHERE username='platadmin'"):
        ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin,active,source) VALUES(?,?,?,?,?,1,1,'local')",
            ("platadmin", hashpw(ADMIN_PW), "Platform Admin", "platadmin@example.com", "Admin"),
        )
    if not q("SELECT id FROM users WHERE username='stduser'"):
        ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin,active,source) VALUES(?,?,?,?,?,0,1,'local')",
            ("stduser", hashpw(STD_PW), "Standard User", "stduser@example.com", "Network"),
        )
    if not q("SELECT id FROM users WHERE username='pivuser'"):
        ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin,active,source,cac_id) VALUES(?,?,?,?,?,0,1,'local','1234567890')",
            ("pivuser", hashpw(STD_PW), "PIV User", "pivuser@example.com", "ISSO"),
        )
    if not q("SELECT id FROM users WHERE username='disabled_piv'"):
        ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin,active,source) VALUES(?,?,?,?,?,0,0,'local')",
            ("disabled_piv", hashpw(STD_PW), "Disabled PIV", "disabled@example.com", "Network"),
        )
    yield
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture
def mock_idp():
    idp = MockOIDCIdP()
    old_t = oidc._HTTP_TRANSPORT
    old_a = oidc._ALLOW_TEST_URLS
    oidc._HTTP_TRANSPORT = idp.transport
    oidc._ALLOW_TEST_URLS = True
    oidc.clear_caches()
    # Configure OIDC enabled in DB
    oidc._set("ent_oidc_enabled", "on")
    oidc._set("ent_oidc_provider_name", "MockIdP")
    oidc._set("ent_oidc_issuer", ISSUER)
    oidc._set("ent_oidc_client_id", CLIENT_ID)
    oidc.set_client_secret(CLIENT_SECRET)
    oidc._set("ent_oidc_groups_claim", "groups")
    oidc._set("ent_oidc_role_map", json.dumps({"mmit-net": "Network", "mmit-isso": "ISSO"}))
    oidc._set("ent_oidc_unmapped_policy", "deny")
    oidc._set("ent_oidc_allow_admin", "off")
    oidc._set("ent_oidc_auto_create", "on")
    oidc._set("ent_oidc_require_sso_standard", "off")
    oidc._set("ent_oidc_base_url", "")
    yield idp
    oidc._HTTP_TRANSPORT = old_t
    oidc._ALLOW_TEST_URLS = old_a
    oidc.clear_caches()
    oidc._set("ent_oidc_require_sso_standard", "off")


def _login_local(client: TestClient, username: str, password: str):
    r = client.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    assert m, "Missing csrf_token on /login"
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": m.group(1)},
        follow_redirects=False,
    )


def _start_oidc(client: TestClient, idp: MockOIDCIdP) -> dict[str, str]:
    r = client.get("/auth/oidc/login", follow_redirects=False)
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    assert loc.startswith(f"{ISSUER}/v1/authorize?"), loc
    params = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query))
    assert params["response_type"] == "code"
    assert params["client_id"] == CLIENT_ID
    assert params["code_challenge_method"] == "S256"
    assert len(params["code_challenge"]) >= 40
    assert len(params["state"]) >= 32
    assert len(params["nonce"]) >= 32
    idp.expected_challenge = params["code_challenge"]
    return params


def _base_claims(nonce: str, **overrides) -> dict:
    now_t = int(time.time())
    c = {
        "iss": ISSUER,
        "sub": "sub-alice-001",
        "aud": CLIENT_ID,
        "iat": now_t - 5,
        "exp": now_t + 300,
        "nonce": nonce,
        "preferred_username": "alice.sso",
        "name": "Alice SSO",
        "email": "alice.sso@example.com",
        "groups": ["mmit-net", "mmit-isso"],
    }
    c.update(overrides)
    return c


# ---------------- OIDC Happy Path & Negative / Tamper Tests ----------------

def test_oidc_happy_path_pkce_jwks_roles_and_audit(mock_idp):
    c = TestClient(app)
    # Login page shows SSO button when enabled
    lp = c.get("/login")
    assert lp.status_code == 200
    assert "/auth/oidc/login" in lp.text
    assert "Sign in with MockIdP" in lp.text

    params = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(params["nonce"])

    cb = c.get("/auth/oidc/callback", params={"code": "auth-code-1", "state": params["state"]}, follow_redirects=False)
    assert cb.status_code == 303, cb.text
    assert cb.headers["location"] == "/"

    # Token exchange sent PKCE code_verifier and decrypted client_secret
    assert mock_idp.last_token_form.get("code_verifier")
    assert mock_idp.last_token_form.get("client_secret") == CLIENT_SECRET

    # User was provisioned with mapped roles
    u = q("SELECT * FROM users WHERE username='alice.sso'", one=True)
    assert u is not None
    assert u["source"] == "oidc"
    assert set(u["groups"].split(",")) == {"ISSO", "Network"}

    # Hash-chained audit log recorded the login and chain verifies cleanly
    aud = q("SELECT * FROM audit WHERE action LIKE '%login via oidc%' ORDER BY id DESC LIMIT 1", one=True)
    assert aud is not None
    v = auditlog.verify()
    assert v["ok"], v


def test_oidc_state_tamper_and_replay_rejected(mock_idp):
    c = TestClient(app)
    params = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(params["nonce"])

    # Wrong state rejected
    r_bad = c.get("/auth/oidc/callback", params={"code": "c1", "state": "forged-state"}, follow_redirects=False)
    assert r_bad.status_code == 400

    # Valid state works once
    params2 = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(params2["nonce"])
    r_ok = c.get("/auth/oidc/callback", params={"code": "c2", "state": params2["state"]}, follow_redirects=False)
    assert r_ok.status_code == 303

    # Replaying the exact same state is rejected (single-use server-side state)
    r_replay = c.get("/auth/oidc/callback", params={"code": "c2", "state": params2["state"]}, follow_redirects=False)
    assert r_replay.status_code == 400


def test_oidc_nonce_aud_iss_exp_sig_alg_none_rejected(mock_idp):
    # 1. Bad nonce
    c = TestClient(app)
    p = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims("wrong-nonce-xyz")
    assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 401

    # 2. Wrong aud
    c = TestClient(app)
    p = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(p["nonce"], aud="other-client-id")
    assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 401

    # 3. Wrong iss
    c = TestClient(app)
    p = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(p["nonce"], iss="https://evil.example.com")
    assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 401

    # 4. Expired exp
    c = TestClient(app)
    p = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(p["nonce"], exp=int(time.time()) - 300)
    assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 401

    # 5. Invalid signature (wrong RSA key)
    c = TestClient(app)
    p = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(p["nonce"])
    mock_idp.sign_with_wrong_key = True
    try:
        assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 401
    finally:
        mock_idp.sign_with_wrong_key = False

    # 6. alg: none rejected
    c = TestClient(app)
    p = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(p["nonce"])
    mock_idp.next_alg = "none"
    try:
        assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 401
    finally:
        mock_idp.next_alg = "RS256"


def test_oidc_unmapped_disabled_and_local_account_protection(mock_idp):
    # Unmapped groups denied by default
    c = TestClient(app)
    p = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(p["nonce"], preferred_username="unmapped.user", groups=["unknown-group"])
    assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 403

    # Cannot hijack a local account (stduser)
    c = TestClient(app)
    p = _start_oidc(c, mock_idp)
    mock_idp.next_claims = _base_claims(p["nonce"], preferred_username="stduser")
    assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 403

    # Disabled OIDC account rejected
    ex("UPDATE users SET active=0 WHERE username='alice.sso'")
    try:
        c = TestClient(app)
        p = _start_oidc(c, mock_idp)
        mock_idp.next_claims = _base_claims(p["nonce"], preferred_username="alice.sso")
        assert c.get("/auth/oidc/callback", params={"code": "c", "state": p["state"]}).status_code == 403
    finally:
        ex("UPDATE users SET active=1 WHERE username='alice.sso'")


def test_ssrf_and_https_url_validation():
    old_a = oidc._ALLOW_TEST_URLS
    oidc._ALLOW_TEST_URLS = False
    try:
        for bad_url in [
            "http://idp.example.com/oauth2/default",
            "https://127.0.0.1/oauth2/default",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/oidc",
            "https://localhost/oidc",
            "https://user:pass@idp.example.com/oidc",
        ]:
            with pytest.raises(Exception):
                oidc.validate_oidc_url(bad_url)
    finally:
        oidc._ALLOW_TEST_URLS = old_a


# ---------------- Require-SSO & Break-Glass Platform Admin ----------------

def test_require_sso_blocks_standard_user_preserves_break_glass_admin(mock_idp):
    oidc._set("ent_oidc_require_sso_standard", "on")
    c_std = TestClient(app)
    r_std = _login_local(c_std, "stduser", STD_PW)
    assert r_std.status_code == 403
    assert "Single sign-on is required" in r_std.text

    # Break-glass platform admin MUST still be able to sign in with local password
    c_adm = TestClient(app)
    r_adm = _login_local(c_adm, "platadmin", ADMIN_PW)
    assert r_adm.status_code == 303
    assert r_adm.headers["location"] == "/" or r_adm.headers["location"].startswith("/legal")


# ---------------- Secret Encryption & Masking ----------------

def test_client_secret_encrypted_and_never_echoed(mock_idp):
    # Raw secret is NOT stored in plaintext in settings
    raw_row = q("SELECT v FROM settings WHERE k='ent_oidc_client_secret_enc'", one=True)
    assert raw_row is not None
    assert CLIENT_SECRET not in raw_row["v"]
    assert oidc.get_client_secret() == CLIENT_SECRET

    # Login as platform admin and inspect /settings/security HTML
    c = TestClient(app)
    assert _login_local(c, "platadmin", ADMIN_PW).status_code == 303
    sec_page = c.get("/settings/security")
    assert sec_page.status_code == 200
    assert CLIENT_SECRET not in sec_page.text
    assert "encrypted secret stored" in sec_page.text

    # Audit log never contains raw secret
    aud_hits = q("SELECT id FROM audit WHERE action LIKE ?", (f"%{CLIENT_SECRET}%",))
    assert not aud_hits


# ---------------- mTLS / PIV-CAC Header Auth (Hard Fail-Closed) ----------------

def test_mtls_fail_closed_and_happy_path(monkeypatch):
    oidc._set("ent_mtls_enabled", "on")
    oidc._set("ent_mtls_auto_match_email", "on")

    # 1. Unset MMIT_TRUSTED_PROXY_CIDRS -> fail-closed 403
    monkeypatch.delenv("MMIT_TRUSTED_PROXY_CIDRS", raising=False)
    c_unset = TestClient(app, client=("198.51.100.10", 54000))
    r_unset = c_unset.get(
        "/auth/mtls/login",
        headers={
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-S-DN": "CN=PIV.USER.1234567890",
            "X-SSL-Client-SAN-UPN": "pivuser@example.com",
        },
        follow_redirects=False,
    )
    assert r_unset.status_code == 403

    # 2. Configure trusted proxy CIDR: 198.51.100.0/24
    monkeypatch.setenv("MMIT_TRUSTED_PROXY_CIDRS", "198.51.100.0/24")

    # 2a. Spoofed headers from untrusted peer 203.0.113.5 (even with spoofed X-Forwarded-For!) -> 403 + audited
    c_spoof = TestClient(app, client=("203.0.113.5", 54001))
    r_spoof = c_spoof.get(
        "/auth/mtls/login",
        headers={
            "X-Forwarded-For": "198.51.100.10",
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-S-DN": "CN=PIV.USER.1234567890",
            "X-SSL-Client-SAN-UPN": "pivuser@example.com",
        },
        follow_redirects=False,
    )
    assert r_spoof.status_code == 403
    spoof_aud = q("SELECT * FROM audit WHERE action LIKE '%untrusted peer 203.0.113.5%' ORDER BY id DESC LIMIT 1", one=True)
    assert spoof_aud is not None

    # 2b. Trusted proxy, but verify FAILED / NONE -> 401
    from app.p4 import sso
    c_tr = TestClient(app, client=("198.51.100.10", 54002), headers={"X-MMIT-Proxy-Key": sso.cac_key()})
    for bad_v in ("FAILED", "NONE", ""):
        rv = c_tr.get(
            "/auth/mtls/login",
            headers={"X-SSL-Client-Verify": bad_v, "X-SSL-Client-SAN-UPN": "pivuser@example.com"},
            follow_redirects=False,
        )
        assert rv.status_code == 401

    # 2c. Trusted proxy, unmapped cert -> 403
    r_unmap = c_tr.get(
        "/auth/mtls/login",
        headers={"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-SAN-UPN": "nobody@example.com"},
        follow_redirects=False,
    )
    assert r_unmap.status_code == 403

    # 2d. Trusted proxy, inactive user -> 403
    r_dis = c_tr.get(
        "/auth/mtls/login",
        headers={"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-SAN-UPN": "disabled@example.com"},
        follow_redirects=False,
    )
    assert r_dis.status_code == 403

    # 2e. Trusted proxy, verified active user -> 303 + session + hash-chained audit
    r_ok = c_tr.get(
        "/auth/mtls/login",
        headers={
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-S-DN": "CN=PIV.USER.1234567890,OU=Security",
            "X-SSL-Client-SAN-UPN": "pivuser@example.com",
        },
        follow_redirects=False,
    )
    assert r_ok.status_code == 303
    assert r_ok.headers["location"] == "/"
    mtls_aud = q("SELECT * FROM audit WHERE action LIKE '%login via mtls%' ORDER BY id DESC LIMIT 1", one=True)
    assert mtls_aud is not None
    assert auditlog.verify()["ok"]


# ---------------- API, RBAC, CSRF, and Login UI Toggle Tests ----------------

def _make_api_token(scopes: str) -> str:
    org = q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
    if not org:
        ex("INSERT INTO orgs(name) VALUES('TestOrg')")
        org = q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
    raw = "mmit_b85_" + hashlib.sha256(f"{scopes}-{time.time()}".encode()).hexdigest()[:32]
    h = hashlib.sha256(raw.encode()).hexdigest()
    ex(
        "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
        (h, "b85-client-" + scopes, org["id"], scopes, time.time() + 3600),
    )
    return raw


def test_api_sso_status_scope_and_no_secrets(mock_idp, monkeypatch):
    monkeypatch.setenv("MMIT_TRUSTED_PROXY_CIDRS", "198.51.100.0/24")
    c = TestClient(app)

    # Unauthenticated -> 401
    assert c.get("/api/v1/auth/sso/status").status_code == 401

    # Wrong scope -> 403
    tok_wrong = _make_api_token("assets:read")
    assert c.get("/api/v1/auth/sso/status", headers={"Authorization": f"Bearer {tok_wrong}"}).status_code == 403

    # admin:read -> 200 with exact allow-listed keys and zero secrets
    tok_ok = _make_api_token("admin:read")
    r = c.get("/api/v1/auth/sso/status", headers={"Authorization": f"Bearer {tok_ok}"})
    assert r.status_code == 200, r.text
    body = r.json()
    expected_keys = {k for k, _ in oidc.COLS_SSO_STATUS}
    assert set(body.keys()) == expected_keys
    assert body["oidc_enabled"] is True
    assert body["provider_name"] == "MockIdP"
    assert body["issuer_url"] == ISSUER
    assert body["client_id_configured"] is True
    assert body["client_secret_configured"] is True
    assert body["trusted_proxy_configured"] is True
    assert body["trusted_proxy_cidr_count"] == 1
    assert CLIENT_SECRET not in r.text


def test_settings_post_enforces_csrf_and_platform_admin_rbac(mock_idp):
    # Standard user cannot POST /settings/security/oidc -> 403
    oidc._set("ent_oidc_require_sso_standard", "off")
    c_std = TestClient(app)
    assert _login_local(c_std, "stduser", STD_PW).status_code == 303
    csrf_std = c_std.cookies.get("csrf_token") or ""
    r_forbid = c_std.post(
        "/settings/security/oidc",
        data={"ent_oidc_enabled": "1", "csrf_token": csrf_std},
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )
    assert r_forbid.status_code == 403

    # Platform admin WITHOUT CSRF -> 403
    c_adm = TestClient(app)
    assert _login_local(c_adm, "platadmin", ADMIN_PW).status_code == 303
    r_nocsrf = c_adm.post(
        "/settings/security/oidc",
        data={"ent_oidc_enabled": "1"},
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )
    assert r_nocsrf.status_code == 403

    # Platform admin WITH CSRF -> 303 and updates config
    pg = c_adm.get("/settings/security")
    m = re.search(r'name="csrf_token" value="([^"]+)"', pg.text)
    assert m
    r_save = c_adm.post(
        "/settings/security/oidc",
        data={
            "csrf_token": m.group(1),
            "ent_oidc_enabled": "",
            "ent_oidc_provider_name": "Keycloak",
            "ent_oidc_issuer": ISSUER,
            "ent_oidc_client_id": CLIENT_ID,
            "ent_oidc_role_map": "mmit-net=Network",
        },
        headers={"Origin": "http://testserver"},
        follow_redirects=False,
    )
    assert r_save.status_code == 303
    # When OIDC disabled, /login hides /auth/oidc/login
    lp = TestClient(app).get("/login")
    assert "/auth/oidc/login" not in lp.text
