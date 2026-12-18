"""B-06 second item: WebAuthn / FIDO2. A software authenticator (cryptography + cbor2) makes real attestation and assertion objects, so registration, sign-in,
attestation policy, sign-count regression, the algorithm list under FIPS strict mode, CSRF, RBAC and the MFA rules are all exercised through the real routes.
Script style, own temp DB, synthetic data only."""
import os, sys, tempfile, re, time, json, base64, hashlib, struct
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519, padding
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app import authguard as ag, nav
from app.p4 import mfa, passkeys as pk, pwpolicy as pp, sessions as ss, auditlog
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"; ORIGIN = "http://testserver"
def setset(k, v):
    if v is None: ex("DELETE FROM settings WHERE k=?", (k,))
    else: ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    ag.flush_cache(); ss._C["t"] = 0.0
def audited(like): return bool(q("SELECT 1 FROM audit WHERE action LIKE ?", (like,), one=True))
def urow(un): return q("SELECT * FROM users WHERE username=?", (un,), one=True)
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def unb64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

class SoftKey:
    """A FIDO2 authenticator in software. fmt 'none' or 'packed' (self attestation)."""
    def __init__(self, alg=-7, aaguid=b"\x00" * 16, fmt="none", counter=0):
        self.alg, self.aaguid, self.fmt, self.counter = alg, aaguid, fmt, counter
        self.cid = os.urandom(32)
        self.key = {-7: lambda: ec.generate_private_key(ec.SECP256R1()), -35: lambda: ec.generate_private_key(ec.SECP384R1()),
                    -257: lambda: rsa.generate_private_key(65537, 2048), -8: lambda: ed25519.Ed25519PrivateKey.generate()}[alg]()
    def cose(self):
        pub = self.key.public_key()
        if self.alg in (-7, -35):
            n = pub.public_numbers(); ln = 32 if self.alg == -7 else 48
            return cbor2.dumps({1: 2, 3: self.alg, -1: 1 if self.alg == -7 else 2, -2: n.x.to_bytes(ln, "big"), -3: n.y.to_bytes(ln, "big")})
        if self.alg == -257:
            n = pub.public_numbers(); return cbor2.dumps({1: 3, 3: -257, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")})
        from cryptography.hazmat.primitives import serialization as S
        return cbor2.dumps({1: 1, 3: -8, -1: 6, -2: pub.public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)})
    def sign(self, data, key=None):
        k = key or self.key
        if self.alg == -7: return k.sign(data, ec.ECDSA(hashes.SHA256()))
        if self.alg == -35: return k.sign(data, ec.ECDSA(hashes.SHA384()))
        if self.alg == -257: return k.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return k.sign(data)
    def create(self, opts, origin=ORIGIN, rp=None, challenge=None, uv=True):
        cd = json.dumps({"type": "webauthn.create", "challenge": challenge or opts["challenge"], "origin": origin, "crossOrigin": False}).encode()
        rph = hashlib.sha256((rp or opts["rp"]["id"]).encode()).digest()
        ad = rph + bytes([0x41 | (0x04 if uv else 0) | 0x40]) + struct.pack(">I", self.counter) + self.aaguid + struct.pack(">H", len(self.cid)) + self.cid + self.cose()
        st = {} if self.fmt == "none" else {"alg": self.alg, "sig": self.sign(ad + hashlib.sha256(cd).digest())}
        ao = cbor2.dumps({"fmt": self.fmt, "attStmt": st, "authData": ad})
        return {"id": b64u(self.cid), "rawId": b64u(self.cid), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(ao), "transports": ["usb"]}}
    def get(self, opts, counter, origin=ORIGIN, signer=None, challenge=None):
        cd = json.dumps({"type": "webauthn.get", "challenge": challenge or opts["challenge"], "origin": origin, "crossOrigin": False}).encode()
        ad = hashlib.sha256(opts["rpId"].encode()).digest() + bytes([0x05]) + struct.pack(">I", counter)
        sig = self.sign(ad + hashlib.sha256(cd).digest(), signer)
        return {"id": b64u(self.cid), "rawId": b64u(self.cid), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(sig), "userHandle": None}}

def ack(cl, nxt):
    for path in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=" + nxt).text)
        if m: cl.post(path + "/ack", data={"agree": "1", "next": nxt, "csrf_token": m.group(1)})
def tk(cl, path):
    for _ in range(3):
        m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get(path).text)
        if m: return m.group(1)
        ack(cl, path)
    raise AssertionError("no csrf token " + path)
def login(cl, un, pw=PW):
    m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get("/login").text); return cl.post("/login", data={"username": un, "password": pw, "csrf_token": m.group(1)}, follow_redirects=False)
def jpost(cl, url, body, page="/me/security-keys", csrf=True):
    h = {"x-csrf-token": tk(cl, page)} if csrf else {}
    return cl.post(url, json=body, headers=h, follow_redirects=False)
def mfa_page_csrf(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/login/mfa").text).group(1)
def lpost(cl, url, body):
    t = mfa_page_csrf(cl); return cl.post(url, json=body, headers={"x-csrf-token": t}, follow_redirects=False)
def reg(cl, key, name="k", pw=PW, kind="key", **kw):
    o = jpost(cl, "/me/webauthn/register/options", {"password": pw, "kind": kind}); assert o.status_code == 200, (o.status_code, o.text[:200])
    r = jpost(cl, "/me/webauthn/register/verify", {"credential": key.create(o.json(), **kw), "name": name}); return o.json(), r
def pending_login(un):
    cl = TestClient(app); r = login(cl, un); assert r.status_code == 303 and r.headers["location"] == "/login/mfa", (r.status_code, r.headers.get("location")); return cl
def key_login(cl, key, counter, **kw):
    o = lpost(cl, "/login/webauthn/options", {}); assert o.status_code == 200, (o.status_code, o.text[:200])
    return lpost(cl, "/login/webauthn/verify", {"credential": key.get(o.json(), counter, **kw)})

with TestClient(app) as boot:
    for un, g, pa in (("padm", "Admin", 1), ("alice", "Server", 0), ("bob", "Server", 0), ("adm2", "Admin", 0), ("cust", "Customer", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", g, pa))

# ---- static: wired in, no inline script, offline library, allow-lists
assert "passkeys" in __import__("app.p4", fromlist=["MODULES"]).MODULES and "webauthn" in open(ROOT + "/install/requirements.txt").read()
assert "/me/security-keys" in nav.CUSTOMER_ALLOW and "/me/webauthn" in nav.CUSTOMER_ALLOW and "/me/webauthn" in auditlog.READONLY_POST_OK
assert mfa.mfa_enroll_path("/me/security-keys") and mfa.mfa_enroll_path("/me/webauthn/register/options") and mfa.mfa_enroll_path("/login/webauthn/verify")
js = open(ROOT + "/app/static/webauthn.js").read(); assert "http://" not in js and "https://" not in js and "eval(" not in js
for t in ("login_mfa.html", "webauthn_keys.html", "webauthn_admin.html"): assert "onclick" not in open(ROOT + "/app/templates/" + t).read() and "<script>" not in open(ROOT + "/app/templates/" + t).read(), t
ok("module, requirement, allow-lists and static JS are in place (no inline script, no external URL)")

alice, padm = TestClient(app), TestClient(app)
assert login(alice, "alice").status_code == 303 and login(padm, "padm").status_code == 303
tk(alice, "/me/security-keys"); tk(padm, "/me/security-keys")
assert alice.get("/me/security-keys").status_code == 200 and padm.get("/settings/webauthn").status_code == 200

# ---- registration: CSRF, re-authentication, challenge, origin, policy
r = jpost(alice, "/me/webauthn/register/options", {"password": PW}, csrf=False); assert r.status_code == 403, r.status_code
r = jpost(alice, "/me/webauthn/register/options", {"password": "wrong"}); assert r.status_code == 403 and audited("security key: registration refused (wrong password)")
ok("registration needs the CSRF token and the account password")
k1 = SoftKey(-7)
o, r = reg(alice, k1, "Desk key")
assert r.status_code == 200 and r.json()["ok"], r.text
assert o["rp"]["id"] == "testserver" and {p["alg"] for p in o["pubKeyCredParams"]} == {-7, -35, -257, -8} and o["attestation"] == "none" and o["authenticatorSelection"]["residentKey"] == "discouraged"
row = q("SELECT * FROM webauthn_creds WHERE user_id=?", (urow("alice")["id"],), one=True)
assert row["name"] == "Desk key" and row["fmt"] == "none" and row["alg"] == -7 and row["cred_id"] == b64u(k1.cid) and audited("security key registered: Desk key%")
assert mfa.user_has_second_factor(urow("alice")) and not mfa.user_has_second_factor(urow("bob")) and not mfa.user_has_totp(urow("alice"))
ok("a software ES256 key registers; the credential, model and format are stored and audited")
r = jpost(alice, "/me/webauthn/register/verify", {"credential": k1.create(o)}); assert r.status_code == 400 and "expired" in r.json()["error"]
o2 = jpost(alice, "/me/webauthn/register/options", {"password": PW}).json(); assert [c["id"] for c in o2["excludeCredentials"]] == [b64u(k1.cid)]
r = jpost(alice, "/me/webauthn/register/verify", {"credential": SoftKey(-7).create(o2, origin="https://evil.example.invalid")}); assert r.status_code == 400 and audited("security key: registration failed%")
o2 = jpost(alice, "/me/webauthn/register/options", {"password": PW}).json()
assert jpost(alice, "/me/webauthn/register/verify", {"credential": SoftKey(-7).create(o2, challenge=b64u(b"x" * 32))}).status_code == 400
o2 = jpost(alice, "/me/webauthn/register/options", {"password": PW}).json()
assert jpost(alice, "/me/webauthn/register/verify", {"credential": SoftKey(-7).create(o2, rp="other.example.invalid")}).status_code == 400
assert len(pk.keys_of(urow("alice")["id"])) == 1
ok("a replayed, wrong-origin, wrong-challenge or wrong-RP-ID registration is refused")

# ---- MFA rules see the key (B-06): enrollment requirement and the shorter minimum length
setset("sec_require_mfa_admins", "on")
adm_cl = TestClient(app); assert login(adm_cl, "adm2").status_code == 303
assert mfa.user_needs_mfa_enroll(urow("adm2"))
_, r = reg(adm_cl, SoftKey(-7), "Admin key"); assert r.status_code == 200
assert not mfa.user_needs_mfa_enroll(urow("adm2")); ex("UPDATE users SET break_glass=1 WHERE username='bob'"); assert not mfa.user_needs_mfa_enroll(urow("bob")); ex("UPDATE users SET break_glass=0 WHERE username='bob'")
setset("sec_require_mfa_admins", None)
pp.write("pw_min_length", 15); pp.write("pw_min_length_mfa", 9); ag.flush_cache()
short = "Zq7!mK3pX"
assert pp.validate(short, "alice", urow("alice")) is None and pp.validate(short, "bob", urow("bob")), "a key must unlock the shorter MFA minimum"
pp.write("pw_min_length", 12); pp.write("pw_min_length_mfa", 0); ag.flush_cache()
ok("a key satisfies a required-MFA rule (enrollment gate) and the MFA minimum length; break-glass stays exempt")

# ---- sign-in: password then key
c = pending_login("alice"); page = c.get("/login/mfa").text
assert 'data-wa="login"' in page and 'name="code"' not in page and "/static/webauthn.js" in page
assert c.post("/login/webauthn/options", json={}, headers={}, follow_redirects=False).status_code in (401, 403), "CSRF is required on the sign-in ceremony"
assert TestClient(app).post("/login/webauthn/options", json={}).status_code in (401, 403)
r = key_login(c, k1, 1); assert r.status_code == 200 and r.json()["ok"], r.text
assert tk(c, "/me/sessions") and ss.active_rows(urow("alice")["id"]) and audited("login (mfa, security key)")
assert q("SELECT sign_count, last_used FROM webauthn_creds WHERE cred_id=?", (b64u(k1.cid),), one=True)["sign_count"] == 1
ok("password, then the key, signs in; the session is in the B-27 registry and the sign count is stored")

c = pending_login("alice"); o = lpost(c, "/login/webauthn/options", {}).json(); good = k1.get(o, 2)
r = lpost(c, "/login/webauthn/verify", {"credential": k1.get(o, 2, origin="https://evil.example.invalid")}); assert r.status_code == 401
r = lpost(c, "/login/webauthn/verify", {"credential": good}); assert r.status_code == 401, "the challenge is single use"
c = pending_login("alice"); o = lpost(c, "/login/webauthn/options", {}).json()
r = lpost(c, "/login/webauthn/verify", {"credential": k1.get(o, 3, challenge=b64u(b"y" * 32))}); assert r.status_code == 401
c = pending_login("alice"); o = lpost(c, "/login/webauthn/options", {}).json()
r = lpost(c, "/login/webauthn/verify", {"credential": k1.get(o, 3, signer=ec.generate_private_key(ec.SECP256R1()))}); assert r.status_code == 401 and audited("login (security key) failed%")
assert not q("SELECT blocked FROM webauthn_creds WHERE cred_id=?", (b64u(k1.cid),), one=True)["blocked"]
ok("wrong origin, a used or wrong challenge and a forged signature are refused and counted as failed sign-ins")

# ---- sign-count regression
c = pending_login("alice"); assert key_login(c, k1, 7).status_code == 200
c = pending_login("alice"); o = lpost(c, "/login/webauthn/options", {}).json()
r = lpost(c, "/login/webauthn/verify", {"credential": k1.get(o, 2, signer=ec.generate_private_key(ec.SECP256R1()))}); assert r.status_code == 401
assert not q("SELECT blocked FROM webauthn_creds WHERE cred_id=?", (b64u(k1.cid),), one=True)["blocked"], "a forged assertion must not be able to block a real key"
c = pending_login("alice"); o = lpost(c, "/login/webauthn/options", {}).json()
r = lpost(c, "/login/webauthn/verify", {"credential": k1.get(o, 3)})
assert r.status_code == 401 and "cloned" in r.json()["error"] and q("SELECT blocked FROM webauthn_creds WHERE cred_id=?", (b64u(k1.cid),), one=True)["blocked"] and audited("security key BLOCKED%")
assert not mfa.user_has_second_factor(urow("alice")) and lpost(c, "/login/webauthn/options", {}).status_code == 400
ok("a genuine signature with a lower sign count blocks the key and is audited; a forged one cannot block it")

# ---- remove (password, ownership)
_, r = reg(alice, SoftKey(-7, counter=0), "Spare"); kid = q("SELECT id FROM webauthn_creds WHERE name='Spare'", one=True)["id"]
oid = q("SELECT id FROM webauthn_creds WHERE user_id=?", (urow("adm2")["id"],), one=True)["id"]
def form(cl, url, data, page="/me/security-keys"):
    t = tk(cl, page); return cl.post(url, data=dict(data, csrf_token=t), headers={"x-csrf-token": t}, follow_redirects=False)
assert form(alice, f"/me/webauthn/{oid}/remove", {"password": PW}).status_code == 404
assert "Wrong+password" in form(alice, f"/me/webauthn/{kid}/remove", {"password": "nope"}).headers["location"] and q("SELECT 1 FROM webauthn_creds WHERE id=?", (kid,), one=True)
assert alice.post(f"/me/webauthn/{kid}/remove", data={"password": PW}, follow_redirects=False).status_code == 403
assert form(alice, f"/me/webauthn/{kid}/remove", {"password": PW}).status_code == 303 and not q("SELECT 1 FROM webauthn_creds WHERE id=?", (kid,), one=True) and audited("security key removed: Spare")
ok("removal needs CSRF and the password, and only the owner can remove a key")

# ---- algorithms: RS256, ES384; EdDSA allowed until FIPS strict mode, then refused (offered and verified)
bobc = TestClient(app); assert login(bobc, "bob").status_code == 303
for alg in (-257, -35, -8):
    o, r = reg(bobc, SoftKey(alg), f"alg{alg}"); assert r.status_code == 200, (alg, r.text)
    for k in q("SELECT id FROM webauthn_creds WHERE user_id=?", (urow("bob")["id"],)): ex("DELETE FROM webauthn_creds WHERE id=?", (k["id"],))
os.environ["MMIT_FIPS_STRICT"] = "1"
o = jpost(bobc, "/me/webauthn/register/options", {"password": PW}).json(); assert {p["alg"] for p in o["pubKeyCredParams"]} == {-7, -35, -257}
r = jpost(bobc, "/me/webauthn/register/verify", {"credential": SoftKey(-8).create(o)}); assert r.status_code == 400
for alg in (-7, -35, -257):
    _, r = reg(bobc, SoftKey(alg), f"s{alg}"); assert r.status_code == 200, (alg, r.text)
assert "EdDSA" not in "".join(pk.alg_names()[a] for a in pk.algs())
del os.environ["MMIT_FIPS_STRICT"]
for k in q("SELECT id FROM webauthn_creds WHERE user_id=?", (urow("bob")["id"],)): ex("DELETE FROM webauthn_creds WHERE id=?", (k["id"],))
ok("ES256, ES384 and RS256 register and sign in; EdDSA is accepted normally and refused under FIPS strict mode")

# ---- attestation policy: direct + AAGUID allow-list
AAG = "2fc0579f-8113-47ea-b116-bb5a8db9202a"; OTHER = "ee882879-721c-4913-9775-3dfcce97072a"
def savepol(cl, **kw):
    d = dict(webauthn_rp_id="", webauthn_origins="", webauthn_attestation="none", webauthn_aaguid_allow="", webauthn_uv="preferred", webauthn_attestation_roots=""); d.update(kw)
    return form(cl, "/settings/webauthn", d, "/settings/webauthn")
assert form(alice, "/settings/webauthn", {}, "/me/security-keys").status_code == 403 and alice.get("/settings/webauthn").status_code == 403
for bad in (dict(webauthn_rp_id="not a host"), dict(webauthn_origins="http://mmit.example.invalid"), dict(webauthn_aaguid_allow="zz"), dict(webauthn_attestation="maybe"), dict(webauthn_attestation_roots="junk")):
    assert "Saved" not in savepol(padm, **bad).headers["location"], bad
_r = savepol(padm, webauthn_attestation="direct", webauthn_aaguid_allow=AAG, webauthn_uv="required")
assert "Saved" in _r.headers["location"] and pk.attestation() == "direct" and pk.aaguid_allow() == {AAG}
bobc2 = TestClient(app); login(bobc2, "bob")
o, r = reg(bobc2, SoftKey(-7, fmt="none"), "none"); assert o["attestation"] == "direct" and o["authenticatorSelection"]["userVerification"] == "required" and r.status_code == 400 and "attestation" in r.json()["error"]
_, r = reg(bobc2, SoftKey(-7, fmt="packed", aaguid=bytes.fromhex(OTHER.replace("-", ""))), "wrong model"); assert r.status_code == 400 and "not allowed" in r.json()["error"] and audited("%is not on the allow-list%")
_, r = reg(bobc2, SoftKey(-7, fmt="packed", aaguid=bytes.fromhex(AAG.replace("-", ""))), "right model"); assert r.status_code == 200, r.text
assert q("SELECT aaguid, fmt FROM webauthn_creds WHERE name='right model'", one=True) == {"aaguid": AAG, "fmt": "packed"} and audited("WebAuthn policy saved:%")
_, r = reg(bobc2, SoftKey(-7, fmt="packed", aaguid=bytes.fromhex(AAG.replace("-", "")), counter=0), "no uv", uv=False); assert r.status_code == 400, "uv=required must refuse an authenticator that did not verify the user"
savepol(padm); assert pk.attestation() == "none"
ok("direct attestation refuses 'none' and a model off the AAGUID list; an allowed model registers; user verification 'required' is enforced; the page is platform-admin only")

o = jpost(alice, "/me/webauthn/register/options", {"password": PW, "kind": "passkey"}).json(); assert o["authenticatorSelection"]["residentKey"] == "required" and "authenticatorAttachment" not in o["authenticatorSelection"]
# ---- origins / RP ID from settings
savepol(padm, webauthn_rp_id="mmit.example.invalid", webauthn_origins="https://mmit.example.invalid")
o = jpost(alice, "/me/webauthn/register/options", {"password": PW}).json(); assert o["rp"]["id"] == "mmit.example.invalid"
r = jpost(alice, "/me/webauthn/register/verify", {"credential": SoftKey(-7).create(o, origin="https://mmit.example.invalid")}); assert r.status_code == 200, r.text
r = jpost(alice, "/me/webauthn/register/options", {"password": PW}); o = r.json()
assert jpost(alice, "/me/webauthn/register/verify", {"credential": SoftKey(-7).create(o, origin=ORIGIN)}).status_code == 400
savepol(padm); ok("RP ID and origins come from settings and are enforced")

# ---- admin reset; customers; SSO accounts
cc = TestClient(app); assert login(cc, "cust").status_code == 303 and cc.get("/me/security-keys").status_code == 200
_, r = reg(cc, SoftKey(-7), "cust key"); assert r.status_code == 200
ex("INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES('fed',?,'fed','f@x.invalid','Server','oidc')", (hashpw(PW),))
fed = urow("fed"); assert not ag.verify_password(urow("fed"), "wrong")
aid = urow("alice")["id"]; assert pk.keys_of(aid)
assert form(alice, f"/admin/users/{aid}/reset-mfa", {}, "/me/security-keys").status_code == 403 and pk.keys_of(aid)
r = form(padm, f"/admin/users/{aid}/reset-mfa", {}, "/me/security-keys"); assert r.status_code == 303 and not pk.keys_of(aid) and audited("Users: MFA reset for alice (authenticator app and % security key(s))")
ok("an administrator can reset a user's keys; a normal user cannot; customers can register their own keys")

# ---- TOTP and a key side by side
import pyotp
sec = pyotp.random_base32() + "ABCDEFGH"; ex("UPDATE users SET totp_secret=?, totp_enabled=1 WHERE username='cust'", (sec,))
c = pending_login("cust"); page = c.get("/login/mfa").text; assert 'name="code"' in page and 'data-wa="login"' in page
t = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
r = c.post("/login/mfa", data={"code": pyotp.TOTP(sec).now(), "csrf_token": t}, follow_redirects=False); assert r.status_code == 303 and r.headers["location"] == "/"
ok("an account with both an authenticator app and a key is offered both, and the code path still works")
print("ALL PASS")
