"""OIDC sign-in against an Okta-style provider, fully mocked (no network): Okta custom authorization server issuer
(https://<org>.okta.com/oauth2/default), discovery, JWKS with kid, an ID token carrying Okta's extra claims (ver, idp, amr, auth_time, at_hash),
preferred_username = the user's email login, and a "groups" claim. Covers the authorize request (PKCE S256, state, nonce, redirect URI),
group -> role mapping (admin group -> Admin when allowed, viewer group -> MSP Read-only template), unmapped groups denied or portal default,
bad state, nonce mismatch, wrong audience/issuer, missing groups claim, and the discovery issuer check. Live counterpart: tests/okta_live_oidc.py."""
import os, sys, json, time, base64, hashlib, tempfile, pathlib, types, urllib.parse
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import jwt, pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.middleware.sessions import SessionMiddleware
from app.main import app as main_app
from app.db import q, ex

ISS = "https://example-org.okta.example/oauth2/default"; CID = "0oaEXAMPLEclient"; BASE = "http://localhost:8091"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWK = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())); JWK.update(kid="okta-kid-1", use="sig", alg="RS256")
DISC = {"issuer": ISS, "authorization_endpoint": ISS + "/v1/authorize", "token_endpoint": ISS + "/v1/token", "jwks_uri": ISS + "/v1/keys",
        "end_session_endpoint": ISS + "/v1/logout", "scopes_supported": ["openid", "profile", "email", "groups"]}


class Resp:
    def __init__(self, d, code=200): self._d, self.status_code = d, code
    def json(self): return self._d


class Okta:
    """Plays the provider: remembers the authorize request, checks PKCE and the client secret at the token endpoint, signs the ID token."""
    def __init__(self): self.disc = dict(DISC); self.claims = {}; self.auth = None; self.token_posts = []
    def get(self, url, timeout=None):
        assert url == ISS + "/.well-known/openid-configuration"; return Resp(self.disc)
    def post(self, url, timeout=None, data=None):
        self.token_posts.append(data); a = self.auth
        ch = base64.urlsafe_b64encode(hashlib.sha256(data["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        if url != DISC["token_endpoint"] or data["client_secret"] != "okta-secret" or ch != a["code_challenge"] or data["redirect_uri"] != a["redirect_uri"]:
            return Resp({"error": "invalid_grant"}, 400)
        now = int(time.time())
        c = {"sub": "00uEXAMPLEuser", "ver": 1, "iss": ISS, "aud": CID, "iat": now, "exp": now + 3600, "jti": "ID.x", "amr": ["pwd"], "idp": "00oEXAMPLE",
             "nonce": a["nonce"], "auth_time": now, "at_hash": "x", "name": "Test User", "email": "user@example.com", "preferred_username": "user@example.com",
             "groups": ["Everyone", "mmit-viewers"]}
        c.update(self.claims); c = {k: v for k, v in c.items() if v is not None}
        return Resp({"token_type": "Bearer", "expires_in": 3600, "access_token": "at", "scope": "openid profile email",
                     "id_token": jwt.encode(c, KEY, algorithm="RS256", headers={"kid": "okta-kid-1"})})


class FakeJWKClient:
    def __init__(self, uri): assert uri == DISC["jwks_uri"]
    def get_signing_key_from_jwt(self, t):
        assert jwt.get_unverified_header(t)["kid"] == JWK["kid"]; return types.SimpleNamespace(key=KEY.public_key())


@pytest.fixture()
def env(monkeypatch):
    with TestClient(main_app):   # runs migrations on the temp DB
        from app.p4 import sso, rbac
        from app.main_p2 import setset
        sso.migrate(); sso._disc.clear(); idp = Okta()
        monkeypatch.setattr(sso, "httpx", types.SimpleNamespace(get=idp.get, post=idp.post))
        monkeypatch.setattr(sso.jwt, "PyJWKClient", FakeJWKClient)
        for k, v in {"oidc_enabled": "on", "oidc_issuer": ISS, "oidc_client_id": CID, "oidc_scopes": "openid profile email", "oidc_username_claim": "preferred_username",
                     "oidc_groups_claim": "groups", "oidc_group_map": json.dumps({"mmit-admins": "Admin"}), "oidc_allow_admin": "on", "auto_create": "on", "base_url": BASE}.items():
            setset("sso_" + k, v)
        setset("sso_oidc_client_secret_enc", sso.cloud.enc({"v": "okta-secret"}))
        ex("INSERT OR REPLACE INTO rbac_idp_map(idp_group,template_key,ts,by_user,org_id,scope) VALUES('mmit-viewers','msp_readonly','t','t',NULL,'assigned')")
        ex("INSERT OR REPLACE INTO settings(k,v) VALUES('idp_default_access','deny')")
        ex("DELETE FROM users WHERE source='oidc'")
        a = FastAPI(); a.include_router(sso.router); a.add_middleware(SessionMiddleware, secret_key="t" * 32)
        yield types.SimpleNamespace(c=TestClient(a, base_url=BASE), idp=idp, sso=sso)


def start(e, **claims):
    e.idp.claims = claims
    r = e.c.get("/sso/oidc/login", follow_redirects=False); assert r.status_code == 303
    u = urllib.parse.urlsplit(r.headers["location"]); e.idp.auth = dict(urllib.parse.parse_qsl(u.query))
    assert urllib.parse.urlunsplit(u._replace(query="")) == DISC["authorization_endpoint"]
    return e.idp.auth


def finish(e, state=None):
    return e.c.get("/sso/oidc/callback", params={"code": "okta-code", "state": state or e.idp.auth["state"]}, follow_redirects=False)


def user(n): return q("SELECT * FROM users WHERE username=?", (n,), one=True)


def test_authorize_request_is_standard_oidc_with_pkce(env):
    a = start(env)
    assert a["response_type"] == "code" and a["client_id"] == CID and a["scope"] == "openid profile email"
    assert a["redirect_uri"] == BASE + "/sso/oidc/callback" and a["code_challenge_method"] == "S256" and len(a["state"]) > 20 and len(a["nonce"]) > 20


def test_admin_group_maps_to_admin_and_email_username(env):
    start(env, groups=["Everyone", "mmit-admins"], preferred_username="mmit.admin@example.com", email="mmit.admin@example.com")
    r = finish(env); assert r.status_code == 303
    u = user("mmit.admin@example.com")
    assert u["source"] == "oidc" and u["ext_id"] == ISS + "|00uEXAMPLEuser" and u["groups"] == "Admin" and not u["platform_admin"]
    assert env.idp.token_posts[-1]["grant_type"] == "authorization_code" and env.idp.token_posts[-1]["client_secret"] == "okta-secret"


def test_admin_group_ignored_when_allow_admin_off(env):
    from app.main_p2 import setset
    setset("sso_oidc_allow_admin", "off"); start(env, groups=["mmit-admins"], preferred_username="noadmin@example.com")
    assert finish(env).status_code == 403 and (user("noadmin@example.com") is None or "Admin" not in (user("noadmin@example.com")["groups"] or ""))


def test_viewer_group_maps_to_readonly_template(env):
    start(env, preferred_username="mmit.viewer@example.com"); assert finish(env).status_code == 303
    assert "Admin" not in user("mmit.viewer@example.com")["groups"]
    assert q("SELECT template_key FROM rbac_assign WHERE username='mmit.viewer@example.com'", one=True)["template_key"] == "msp_readonly"


def test_unmapped_groups_denied_then_portal_default(env):
    start(env, groups=["Everyone"], preferred_username="nobody@example.com"); r = finish(env)
    assert r.status_code == 403 and "do not map" in r.text
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('idp_default_access','portal')")
    start(env, groups=["Everyone"], preferred_username="nobody@example.com"); assert finish(env).status_code == 303
    assert user("nobody@example.com")["groups"] == "Customer"


def test_missing_groups_claim_is_denied(env):
    start(env, groups=None, preferred_username="nogroups@example.com"); assert finish(env).status_code == 403


def test_groups_claim_as_single_string(env):
    start(env, groups="mmit-viewers", preferred_username="single@example.com"); assert finish(env).status_code == 303


def test_bad_state_rejected_and_state_single_use(env):
    start(env); assert finish(env, state="tampered").status_code == 400
    start(env); st = env.idp.auth["state"]; assert finish(env).status_code == 303
    assert finish(env, state=st).status_code == 400   # replay of the same callback


def test_nonce_mismatch_rejected(env):
    start(env, nonce="attacker-nonce", preferred_username="nonce@example.com"); r = finish(env)
    assert r.status_code == 401 and "Nonce" in r.text and user("nonce@example.com") is None


def test_wrong_audience_and_issuer_rejected(env):
    start(env, aud="0oaOTHERclient"); assert finish(env).status_code == 401
    start(env, iss="https://example-org.okta.example/oauth2/other"); assert finish(env).status_code == 401


def test_pkce_verifier_must_match(env):
    start(env); env.idp.auth["code_challenge"] = "wrong"; assert finish(env).status_code == 401


def test_discovery_issuer_mismatch_refused(env):
    env.idp.disc["issuer"] = "https://example-org.okta.example"   # org authorization server, not the configured custom one
    r = env.c.get("/sso/oidc/login", follow_redirects=False); assert r.status_code == 502


def test_trailing_slash_issuer_setting_matches(env):
    from app.main_p2 import setset
    setset("sso_oidc_issuer", ISS + "/"); env.sso._disc.clear(); start(env, preferred_username="slash@example.com"); assert finish(env).status_code == 303
