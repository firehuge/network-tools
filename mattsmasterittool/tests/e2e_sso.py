"""SSO e2e with a mock OIDC IdP (discovery, JWKS, PKCE token endpoint) and locally signed SAML responses: happy paths, group mapping,
Admin mapping refused by default, state/nonce/PKCE/audience/signature/XSW/replay/expiry/InResponseTo failures, local accounts can't be
taken over, CAC header trust, SCIM create/filter/patch/deactivate/groups, last-Admin and local-login protections. Usage: BASE."""
import os, re, sys, json, time, base64, hashlib, sqlite3, threading, urllib.parse, datetime as dt, httpx, jwt
from http.server import BaseHTTPRequestHandler, HTTPServer
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
def C(): return httpx.Client(base_url=B, follow_redirects=False, timeout=30)
adm = C(); adm.post("/login", data={"username": "admin", "password": pw})
db.execute("DELETE FROM users WHERE source IN ('oidc','saml','scim') OR username LIKE 'sso_%'"); db.execute("DELETE FROM sso_replay"); db.commit()
key = rsa.generate_private_key(public_exponent=65537, key_size=2048); IDP = "http://127.0.0.1:8898"
jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())); jwk.update(kid="k1", use="sig", alg="RS256")
codes = {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _j(self, d, code=200): b = json.dumps(d).encode(); self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path.startswith("/.well-known"): self._j({"issuer": IDP, "authorization_endpoint": IDP + "/auth", "token_endpoint": IDP + "/token", "jwks_uri": IDP + "/jwks"})
        elif self.path == "/jwks": self._j({"keys": [jwk]})
    def do_POST(self):
        f = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()); c = codes.pop(f["code"][0], None)
        if not c or f.get("client_secret") != ["sek"] or base64.urlsafe_b64encode(hashlib.sha256(f["code_verifier"][0].encode()).digest()).rstrip(b"=").decode() != c["ch"]: return self._j({"error": "invalid_grant"}, 400)
        self._j({"id_token": jwt.encode(c["claims"], key, algorithm="RS256", headers={"kid": "k1"}), "token_type": "Bearer"})
srv = HTTPServer(("127.0.0.1", 8898), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp")])).issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp")]))
        .public_key(key.public_key()).serial_number(1).not_valid_before(dt.datetime(2020, 1, 1)).not_valid_after(dt.datetime(2035, 1, 1)).sign(key, hashes.SHA256()))
cpem = cert.public_bytes(serialization.Encoding.PEM).decode(); kpem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
r = adm.post("/settings/sso", data={"base_url": B, "auto_create": "on", "oidc_enabled": "on", "oidc_issuer": IDP, "oidc_client_id": "mmit", "oidc_client_secret": "sek",
     "oidc_group_map": json.dumps({"net": "Network", "boss": "Admin"}), "saml_enabled": "on", "saml_idp_entity": "urn:idp", "saml_idp_sso_url": IDP + "/saml", "saml_idp_cert": cpem,
     "saml_groups_attr": "groups", "saml_group_map": json.dumps({"isso": "ISSO"}), "cac_enabled": "on", "scim_enabled": "on", "scim_default_groups": "Auditor"})
assert "sek" not in db.execute("SELECT v FROM settings WHERE k='sso_oidc_client_secret_enc'").fetchone()[0]; ok("OIDC client secret stored encrypted")
t = C().get("/login").text; assert 'name="password"' in t and "/sso/oidc/login" in t and "/sso/saml/login" in t and "/sso/cac" in t; ok("login page: local form + SSO buttons")
def oidc(claims_over=None, tamper=None):
    c = C(); loc = c.get("/sso/oidc/login").headers["location"]; p = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query))
    cl = {"iss": IDP, "aud": "mmit", "sub": "s1", "iat": int(time.time()), "exp": int(time.time()) + 300, "nonce": p["nonce"], "preferred_username": "sso_alice", "email": "a@x", "name": "Alice", "groups": ["net", "boss"]}
    cl.update(claims_over or {}); codes["c1"] = {"ch": p["code_challenge"], "claims": cl}
    st = p["state"] if tamper != "state" else "bad"
    return c, c.get(f"/sso/oidc/callback?code=c1&state={st}")
c, r = oidc(); assert r.status_code == 303; u = db.execute("SELECT * FROM users WHERE username='sso_alice'").fetchone()
assert u["source"] == "oidc" and u["groups"] == "Network" and "Sign out" in c.get("/", follow_redirects=True).text; ok("OIDC login, user auto-created, Admin mapping refused by default")
assert oidc(tamper="state")[1].status_code == 400; ok("OIDC bad state rejected")
assert oidc({"nonce": "x"})[1].status_code == 401; ok("OIDC nonce mismatch rejected")
assert oidc({"aud": "other"})[1].status_code == 401; ok("OIDC wrong audience rejected")
assert oidc({"exp": int(time.time()) - 600})[1].status_code == 401; ok("OIDC expired token rejected")
assert oidc({"preferred_username": "admin"})[1].status_code == 403; ok("SSO can't take over local admin account")
# SAML
from signxml import XMLSigner
from lxml import etree
def saml(rid, aud=None, nooa=300, sign=True, aid=None, xsw=False, user="sso_bob"):
    n = dt.datetime.now(dt.timezone.utc); f = lambda s: (n + dt.timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%SZ"); aid = aid or "_a" + os.urandom(8).hex()
    a = f'''<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" IssueInstant="{f(0)}"><saml:Issuer>urn:idp</saml:Issuer><saml:Subject><saml:NameID>{user}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{rid}" Recipient="{B}/sso/saml/acs" NotOnOrAfter="{f(nooa)}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{f(-60)}" NotOnOrAfter="{f(nooa)}"><saml:AudienceRestriction><saml:Audience>{aud or B + "/sso/saml/metadata"}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>isso</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>'''
    el = etree.fromstring(a)
    if sign: el = XMLSigner(c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#").sign(el, key=kpem, cert=cpem)
    s = etree.tostring(el).decode()
    if xsw: s = s.replace(">sso_bob<", ">admin2<", 1)
    resp = f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r{os.urandom(6).hex()}" Version="2.0" IssueInstant="{f(0)}" Destination="{B}/sso/saml/acs" InResponseTo="{rid}"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{s}</samlp:Response>'
    return base64.b64encode(resp.encode()).decode()
def start():
    c = C(); loc = c.get("/sso/saml/login").headers["location"]; req = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query))["SAMLRequest"]
    x = __import__("zlib").decompress(base64.b64decode(req), -15).decode(); return c, re.search(r'ID="([^"]+)"', x).group(1)
c, rid = start(); body = saml(rid); r = c.post("/sso/saml/acs", data={"SAMLResponse": body})
u = db.execute("SELECT * FROM users WHERE username='sso_bob'").fetchone(); assert r.status_code == 303 and u["source"] == "saml" and u["groups"] == "ISSO"; ok("SAML login + group mapping")
c2, rid2 = start(); assert c2.post("/sso/saml/acs", data={"SAMLResponse": body}).status_code == 401; ok("SAML replay / InResponseTo reuse rejected")
c, rid = start(); assert c.post("/sso/saml/acs", data={"SAMLResponse": saml(rid, sign=False)}).status_code == 401; ok("unsigned SAML rejected")
c, rid = start(); assert c.post("/sso/saml/acs", data={"SAMLResponse": saml(rid, xsw=True)}).status_code == 401; ok("tampered (XSW-style) assertion rejected")
c, rid = start(); assert c.post("/sso/saml/acs", data={"SAMLResponse": saml(rid, aud="urn:other")}).status_code == 401; ok("wrong audience rejected")
c, rid = start(); assert c.post("/sso/saml/acs", data={"SAMLResponse": saml(rid, nooa=-300)}).status_code == 401; ok("expired assertion rejected")
c, rid = start(); assert c.post("/sso/saml/acs", data={"SAMLResponse": saml("_other")}).status_code == 401; ok("InResponseTo mismatch rejected")
assert C().post("/sso/saml/acs", data={"SAMLResponse": saml("_x")}).status_code == 400; ok("IdP-initiated (no pending request) rejected")
assert "EntityDescriptor" in C().get("/sso/saml/metadata").text; ok("SP metadata")
# CAC
C().get("/sso/cac", headers={"X-MMIT-Proxy-Key": "x"})
k = open(os.path.join(os.path.dirname(DB), "cac_proxy_key")).read().strip(); bob = db.execute("SELECT id FROM users WHERE username='sso_bob'").fetchone()[0]
adm.post(f"/users/{bob}/cac", data={"edipi": "1234567890"})
Hd = lambda key=k, v="SUCCESS", dn="CN=DOE.JOHN.Q.1234567890,OU=DoD": {"X-MMIT-Proxy-Key": key, "X-SSL-Client-Verify": v, "X-SSL-Client-S-DN": dn}
assert C().get("/sso/cac", headers=Hd(key="forged")).status_code == 403; ok("CAC headers without nginx proxy key rejected")
assert C().get("/sso/cac", headers=Hd(v="FAILED:x")).status_code == 401; ok("unverified client cert rejected")
assert C().get("/sso/cac", headers=Hd(dn="CN=DOE.JANE.1111111111")).status_code == 403; ok("unlinked EDIPI rejected")
cc = C(); assert cc.get("/sso/cac", headers=Hd()).status_code == 303 and "Sign out" in cc.get("/", follow_redirects=True).text; ok("CAC login with linked EDIPI")
# SCIM
r = adm.post("/settings/sso/scim-token", follow_redirects=True); tok = re.search(r'<code id="scimtok">([^<]+)', r.text).group(1)
S = httpx.Client(base_url=B + "/scim/v2", timeout=30, headers={"Authorization": "Bearer " + tok})
assert httpx.get(B + "/scim/v2/Users", headers={"Authorization": "Bearer nope"}).status_code == 401; ok("SCIM bad token 401")
r = S.post("/Users", json={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "sso_carol", "name": {"givenName": "Carol", "familyName": "C"}, "emails": [{"value": "c@x", "primary": True}], "externalId": "e-1"})
assert r.status_code == 201; sid = r.json()["id"]; assert db.execute("SELECT groups FROM users WHERE username='sso_carol'").fetchone()[0] == "Auditor"; ok("SCIM create with default groups")
assert S.post("/Users", json={"userName": "admin"}).status_code == 409; ok("SCIM can't create over a local account")
assert S.get('/Users?filter=userName eq "sso_carol"').json()["totalResults"] == 1; ok("SCIM filter")
assert "sso_alice" not in S.get("/Users").text; ok("SCIM lists only SCIM-managed users")
S.patch(f"/Groups/Network", json={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "add", "path": "members", "value": [{"value": sid}]}]})
assert "Network" in db.execute("SELECT groups FROM users WHERE username='sso_carol'").fetchone()[0]; ok("SCIM group membership")
assert S.patch("/Groups/Admin", json={"Operations": [{"op": "add", "value": [{"value": sid}]}]}).status_code == 404; ok("SCIM can't grant Admin by default")
carol = httpx.Client(base_url=B, follow_redirects=True); db.execute("UPDATE users SET pw_hash=(SELECT pw_hash FROM users WHERE username='admin') WHERE username='sso_carol'"); db.commit()
assert "Sign out" in carol.post("/login", data={"username": "sso_carol", "password": pw}).text
S.patch(f"/Users/{sid}", json={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "value": {"active": False}}]})
assert "Sign out" not in carol.get("/").text and "Sign out" not in httpx.Client(base_url=B, follow_redirects=True).post("/login", data={"username": "sso_carol", "password": pw}).text; ok("SCIM deactivate ends sessions and blocks login")
db.execute("UPDATE users SET groups='Admin', active=1 WHERE username='sso_carol'")
others = [r[0] for r in db.execute("SELECT id FROM users WHERE (','||groups||',') LIKE '%,Admin,%' AND COALESCE(active,1)=1 AND username!='sso_carol'")]
db.executemany("UPDATE users SET active=0 WHERE id=?", [(i,) for i in others]); db.commit()
assert S.delete(f"/Users/{sid}").status_code == 400; ok("SCIM refuses to remove the last active Admin")
db.executemany("UPDATE users SET active=1 WHERE id=?", [(i,) for i in others]); db.commit()
assert S.delete(f"/Users/{sid}").status_code == 204 and db.execute("SELECT active FROM users WHERE username='sso_carol'").fetchone()[0] == 0; ok("SCIM delete deactivates (history kept)")
assert "Sign out" in httpx.Client(base_url=B, follow_redirects=True).post("/login", data={"username": "admin", "password": pw}).text; ok("local admin password login still works with all SSO on")
assert S.get("/ServiceProviderConfig").json()["patch"]["supported"]; ok("SCIM ServiceProviderConfig")
adm.post("/settings/sso", data={"base_url": "", "auto_create": "on"}); srv.shutdown()
db.execute("DELETE FROM users WHERE source IN ('oidc','saml','scim')"); db.commit()
print("ALL SSO PASS")
