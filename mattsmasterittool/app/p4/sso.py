"""Optional SSO: OIDC (auth code + PKCE), SAML 2.0 (SP-initiated, HTTP-Redirect AuthnRequest, signed POST response), CAC/PIV client
certificates forwarded by nginx, and SCIM 2.0 user/group provisioning. Local username/password login is never turned off, and SSO/SCIM
can never touch local accounts or remove the last active Admin, so an Admin can't be locked out."""
import os, re, json, time, zlib, base64, hashlib, secrets, urllib.parse, datetime as dt
import httpx, jwt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse, Response
from ..db import q, ex, now, hashpw, DATA_DIR
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
from .. import cloud
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS sso_replay(id TEXT PRIMARY KEY, exp REAL);
"""
def migrate():
    cols = {r["name"] for r in q("PRAGMA table_info(users)")}
    for c, d in [("active", "INTEGER DEFAULT 1"), ("ext_id", "TEXT"), ("cac_id", "TEXT"), ("scim_id", "TEXT")]:
        if c not in cols: ex(f"ALTER TABLE users ADD COLUMN {c} {d}")

def cfg(k, d=""): return setting("sso_" + k, d)
def secret(k):
    v = setting("sso_" + k + "_enc"); return cloud.dec(v).get("v", "") if v else ""
def gmap(raw_groups, which):
    try: m = json.loads(cfg(which + "_group_map", "{}") or "{}")
    except Exception: m = {}
    out = set()
    for g in raw_groups:
        t = m.get(g)
        if t and (t != "Admin" or cfg(which + "_allow_admin") == "on"): out.add(t)
    return ",".join(sorted(out))

def provision(username, name, email, groups, source, ext_id=None, raw_groups=None):
    """Find or create an SSO user. Local accounts are never taken over by SSO (prevents IdP-side account hijack of 'admin')."""
    username = (username or "").strip().lower()[:120]
    if not re.match(r"^[\w.@+-]+$", username): raise HTTPException(400, "IdP sent an unusable username")
    u = q("SELECT * FROM users WHERE username=?", (username,), one=True)
    if u and (u["source"] or "local") == "local": raise HTTPException(403, "A local account with this username exists; SSO can't sign in as it. Ask an admin to link it.")
    from . import rbac as _rbac
    plan = None
    if raw_groups is not None:   # OIDC / SAML: decide from the groups claim (no mapped group -> denied unless the portal default is on)
        try: plan = _rbac.idp_plan(raw_groups, groups)
        except HTTPException:
            if u: _rbac.revoke_idp_access(username)
            raise
        groups = ",".join(sorted(plan["groups"]))
    if u:
        if not u.get("active", 1): raise HTTPException(403, "Account disabled")
        ex("UPDATE users SET name=?, email=?, groups=?, source=?, ext_id=COALESCE(?, ext_id) WHERE id=?", (name or u["name"], email or u["email"], groups, source, ext_id, u["id"]))
        if plan: _rbac.idp_apply(username, plan, source)
        return q("SELECT * FROM users WHERE id=?", (u["id"],), one=True)
    if cfg("auto_create", "on") != "on": raise HTTPException(403, "No MMIT account for this user (auto-create is off)")
    ex("INSERT INTO users(username, pw_hash, name, email, groups, source, ext_id, active) VALUES(?,?,?,?,?,?,?,1)", (username, hashpw(secrets.token_hex(24)), name, email, groups, source, ext_id))
    if plan: _rbac.idp_apply(username, plan, source)
    return q("SELECT * FROM users WHERE username=?", (username,), one=True)

def start_session(request, u, how):
    _ack = request.session.get("banner_ack")
    request.session.clear(); request.session["uid"] = u["id"]; request.session["auth"] = how
    if _ack: request.session["banner_ack"] = _ack
    from .banner import record_login; record_login(request, u, how)
    from ..main import bind_session; bind_session(request, u["id"]); audit(u, f"login via {how}")
    from .. import nav as _nav
    return RedirectResponse("/catalog" if _nav.is_customer_only(u) and not _nav.has_no_role(u) else "/", 303)

def enabled():
    return {"oidc": cfg("oidc_enabled") == "on", "saml": cfg("saml_enabled") == "on", "cac": cfg("cac_enabled") == "on",
            "oidc_label": cfg("oidc_label", "Single sign-on (OIDC)"), "saml_label": cfg("saml_label", "Single sign-on (SAML)")}

def base_url(request): return (cfg("base_url") or str(request.base_url)).rstrip("/")

# ---------------- OIDC ----------------
_disc = {}
def discovery():
    iss = cfg("oidc_issuer").rstrip("/")
    if iss not in _disc or _disc[iss][0] < time.time():
        _disc[iss] = (time.time() + 3600, httpx.get(iss + "/.well-known/openid-configuration", timeout=10).json())
    d = _disc[iss][1]
    if d.get("issuer", "").rstrip("/") != iss: raise HTTPException(502, "OIDC discovery issuer mismatch")
    return d

@router.get("/sso/oidc/login")
def oidc_login(request: Request):
    from .banner import gate as _bn_gate
    _g = _bn_gate(request, "/sso/oidc/login")
    if _g: return _g
    if cfg("oidc_enabled") != "on": raise HTTPException(404)
    d = discovery(); st, nonce, ver = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    request.session["oidc"] = {"state": st, "nonce": nonce, "ver": ver, "ts": time.time()}
    ch = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
    p = {"response_type": "code", "client_id": cfg("oidc_client_id"), "redirect_uri": base_url(request) + "/sso/oidc/callback", "scope": cfg("oidc_scopes", "openid profile email"),
         "state": st, "nonce": nonce, "code_challenge": ch, "code_challenge_method": "S256"}
    return RedirectResponse(d["authorization_endpoint"] + "?" + urllib.parse.urlencode(p), 303)

@router.get("/sso/oidc/callback")
def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    s = request.session.pop("oidc", None)
    if error: raise HTTPException(401, f"IdP error: {error}")
    if not s or not secrets.compare_digest(s["state"], state) or time.time() - s["ts"] > 600: raise HTTPException(400, "Bad or expired OIDC state")
    d = discovery()
    r = httpx.post(d["token_endpoint"], timeout=15, data={"grant_type": "authorization_code", "code": code, "redirect_uri": base_url(request) + "/sso/oidc/callback",
                   "client_id": cfg("oidc_client_id"), "client_secret": secret("oidc_client_secret"), "code_verifier": s["ver"]})
    if r.status_code != 200 or "id_token" not in r.json(): raise HTTPException(401, "Token exchange failed")
    idt = r.json()["id_token"]
    key = jwt.PyJWKClient(d["jwks_uri"]).get_signing_key_from_jwt(idt).key
    try: c = jwt.decode(idt, key, algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"], audience=cfg("oidc_client_id"), issuer=d["issuer"], leeway=60,
                        options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    except jwt.PyJWTError as e: raise HTTPException(401, f"Invalid ID token: {e}")
    if not secrets.compare_digest(c.get("nonce", ""), s["nonce"]): raise HTTPException(401, "Nonce mismatch")
    claim = cfg("oidc_username_claim", "preferred_username")
    gs = c.get(cfg("oidc_groups_claim", "groups"), []) or []; gs = [gs] if isinstance(gs, str) else gs
    u = provision(c.get(claim) or c.get("email"), c.get("name", ""), c.get("email", ""), gmap(gs, "oidc"), "oidc", c["iss"] + "|" + c["sub"], raw_groups=gs)
    return start_session(request, u, "oidc")

# ---------------- SAML ----------------
NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion"}
def sp_entity(request): return cfg("saml_sp_entity") or base_url(request) + "/sso/saml/metadata"

@router.get("/sso/saml/metadata")
def saml_meta(request: Request):
    b = base_url(request)
    x = f"""<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{sp_entity(request)}"><md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{b}/sso/saml/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>"""
    return Response(x, media_type="application/samlmetadata+xml")

@router.get("/sso/saml/login")
def saml_login(request: Request):
    from .banner import gate as _bn_gate
    _g = _bn_gate(request, "/sso/saml/login")
    if _g: return _g
    if cfg("saml_enabled") != "on": raise HTTPException(404)
    rid = "_" + secrets.token_hex(16); request.session["saml"] = {"id": rid, "ts": time.time()}
    x = (f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{rid}" Version="2.0" IssueInstant="{dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}" '
         f'Destination="{cfg("saml_idp_sso_url")}" AssertionConsumerServiceURL="{base_url(request)}/sso/saml/acs" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
         f'<saml:Issuer>{sp_entity(request)}</saml:Issuer></samlp:AuthnRequest>')
    co = zlib.compressobj(9, zlib.DEFLATED, -15); enc = base64.b64encode(co.compress(x.encode()) + co.flush()).decode()
    sep = "&" if "?" in cfg("saml_idp_sso_url") else "?"
    return RedirectResponse(cfg("saml_idp_sso_url") + sep + urllib.parse.urlencode({"SAMLRequest": enc, "RelayState": "/"}), 303)

def _t(s): return dt.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()

def saml_attrs(assertion):
    """Attribute name -> all values. An IdP may repeat the same Attribute once per value (Keycloak with 'Single Group Attribute' off,
    some ADFS rules): the values are merged, never overwritten, or a user's other groups would silently disappear."""
    attrs = {}
    for at in assertion.findall("saml:AttributeStatement/saml:Attribute", NS):
        attrs.setdefault(at.get("Name"), []).extend(v.text or "" for v in at.findall("saml:AttributeValue", NS))
    return attrs

def saml_verify(b64, expect_id, acs, sp):
    """Returns (nameid, attrs). Only reads data from the XML that the signature covers (XSW-safe)."""
    from signxml import XMLVerifier
    from lxml import etree
    raw = base64.b64decode(b64)
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw: raise HTTPException(400, "DTDs not allowed")
    root = etree.fromstring(raw, parser=etree.XMLParser(resolve_entities=False, no_network=True))
    st = root.find("samlp:Status/samlp:StatusCode", NS)
    if st is None or not st.get("Value", "").endswith(":Success"): raise HTTPException(401, "IdP did not return Success")
    cert = cfg("saml_idp_cert")
    if not cert: raise HTTPException(500, "IdP certificate not configured")
    try: res = XMLVerifier().verify(raw, x509_cert=cert, expect_references=1)
    except Exception as e: raise HTTPException(401, f"SAML signature invalid: {type(e).__name__}")
    signed = res.signed_xml
    a = signed if etree.QName(signed).localname == "Assertion" else signed.find("saml:Assertion", NS)
    if a is None: raise HTTPException(401, "No signed assertion")
    if etree.QName(signed).localname == "Response":
        if signed.get("Destination") and signed.get("Destination") != acs: raise HTTPException(401, "Wrong Destination")
    iss = a.findtext("saml:Issuer", namespaces=NS)
    if iss != cfg("saml_idp_entity"): raise HTTPException(401, "Wrong Issuer")
    nowt = time.time(); sk = 120
    cnd = a.find("saml:Conditions", NS)
    if cnd is None: raise HTTPException(401, "No Conditions")
    if cnd.get("NotBefore") and nowt + sk < _t(cnd.get("NotBefore")): raise HTTPException(401, "Assertion not yet valid")
    if not cnd.get("NotOnOrAfter") or nowt - sk >= _t(cnd.get("NotOnOrAfter")): raise HTTPException(401, "Assertion expired")
    if sp not in [x.text for x in cnd.findall("saml:AudienceRestriction/saml:Audience", NS)]: raise HTTPException(401, "Wrong Audience")
    scd = a.find("saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData", NS)
    if scd is None or scd.get("Recipient") != acs or not scd.get("NotOnOrAfter") or nowt - sk >= _t(scd.get("NotOnOrAfter")): raise HTTPException(401, "Bad SubjectConfirmation")
    if not expect_id or scd.get("InResponseTo") != expect_id: raise HTTPException(401, "InResponseTo mismatch (IdP-initiated SSO is not accepted)")
    aid = a.get("ID")
    ex("DELETE FROM sso_replay WHERE exp<?", (nowt,))
    if q("SELECT 1 FROM sso_replay WHERE id=?", (aid,), one=True): raise HTTPException(401, "Assertion replay")
    ex("INSERT INTO sso_replay(id, exp) VALUES(?,?)", (aid, _t(cnd.get("NotOnOrAfter")) + sk))
    return a.findtext("saml:Subject/saml:NameID", namespaces=NS), saml_attrs(a)

@router.post("/sso/saml/acs")
def saml_acs(request: Request, SAMLResponse: str = Form(...), RelayState: str = Form("")):
    if cfg("saml_enabled") != "on": raise HTTPException(404)
    s = request.session.pop("saml", None)
    if not s or time.time() - s["ts"] > 600: raise HTTPException(400, "No pending SAML login (start from the MMIT login page)")
    nid, at = saml_verify(SAMLResponse, s["id"], base_url(request) + "/sso/saml/acs", sp_entity(request))
    f = lambda k, d="": (at.get(cfg(k), [d]) or [d])[0]
    un = f("saml_username_attr") if cfg("saml_username_attr") else nid
    u = provision(un, f("saml_name_attr", ""), f("saml_email_attr", ""), gmap(at.get(cfg("saml_groups_attr", "groups"), []), "saml"), "saml", nid, raw_groups=at.get(cfg("saml_groups_attr", "groups"), []))
    return start_session(request, u, "saml")

# ---------------- CAC / PIV ----------------
def cac_key():
    p = os.path.join(DATA_DIR, "cac_proxy_key")
    if not os.path.exists(p):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, secrets.token_hex(32).encode()); os.close(fd)
    return open(p).read().strip()

def cac_identity(dn, cert_pem=""):
    """EDIPI from the CN (LAST.FIRST.MI.1234567890) or the UPN (1234567890@mil) in the SAN."""
    m = re.search(r"CN=([^,/]+)", dn or "")
    cn = m.group(1) if m else ""
    m = re.search(r"\.(\d{10})$", cn)
    if m: return m.group(1), cn
    if cert_pem:
        from cryptography import x509
        try:
            c = x509.load_pem_x509_certificate(urllib.parse.unquote(cert_pem).encode())
            for o in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.OtherName):
                if o.type_id.dotted_string == "1.3.6.1.4.1.311.20.2.3":
                    v = o.value.decode("utf-8", "ignore"); mm = re.search(r"(\d{10})@", v)
                    if mm: return mm.group(1), cn
        except Exception: pass
    return None, cn

@router.get("/sso/cac")
def cac_login(request: Request):
    from .banner import gate as _bn_gate
    _g = _bn_gate(request, "/sso/cac")
    if _g: return _g
    if cfg("cac_enabled") != "on": raise HTTPException(404)
    h = request.headers
    if not secrets.compare_digest(h.get("x-mmit-proxy-key", ""), cac_key()): raise HTTPException(403, "CAC login must come through the MMIT nginx proxy")
    if h.get("x-ssl-client-verify") != "SUCCESS": raise HTTPException(401, "No verified client certificate (insert your CAC and pick the authentication certificate)")
    edipi, cn = cac_identity(h.get("x-ssl-client-s-dn", ""), h.get("x-ssl-client-cert", ""))
    if not edipi: raise HTTPException(401, f"Could not read an EDIPI from the certificate ({cn})")
    u = q("SELECT * FROM users WHERE cac_id=?", (edipi,), one=True)
    if not u: audit(None, f"CAC login refused: EDIPI {edipi} not linked"); raise HTTPException(403, "This CAC isn't linked to an MMIT account. Ask an admin to link EDIPI " + edipi)
    if not u.get("active", 1): raise HTTPException(403, "Account disabled")
    return start_session(request, u, "cac")

@router.post("/users/{uid}/cac")
def cac_link(uid: int, u=Depends(user), edipi: str = Form("")):
    require(u, "Admin")
    if edipi and not re.match(r"^\d{10}$", edipi): return go("/settings/sso", "EDIPI must be 10 digits")
    ex("UPDATE users SET cac_id=? WHERE id=?", (edipi or None, uid)); audit(u, f"CAC link user {uid} -> {edipi or 'none'}"); return go("/settings/sso", "CAC link saved")

# ---------------- SCIM 2.0 ----------------
SU = "urn:ietf:params:scim:schemas:core:2.0:User"; SG = "urn:ietf:params:scim:schemas:core:2.0:Group"; LR = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERR = "urn:ietf:params:scim:api:messages:2.0:Error"; PO = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
def scim_err(code, detail, st=None): return JSONResponse({"schemas": [ERR], "status": str(code), "detail": detail, **({"scimType": st} if st else {})}, code, media_type="application/scim+json")
def scim_auth(request):
    h = setting("scim_token_hash"); a = request.headers.get("authorization", "")
    if cfg("scim_enabled") != "on" or not h or not a.lower().startswith("bearer ") or not secrets.compare_digest(hashlib.sha256(a[7:].strip().encode()).hexdigest(), h):
        raise HTTPException(401, "SCIM bearer token required")
def J(d, code=200, loc=None): return JSONResponse(d, code, media_type="application/scim+json", headers={"Location": loc} if loc else None)
def scim_user(r, request):
    return {"schemas": [SU], "id": r["scim_id"] or str(r["id"]), "externalId": r["ext_id"], "userName": r["username"], "displayName": r["name"], "active": bool(r.get("active", 1)),
            "name": {"formatted": r["name"]}, "emails": [{"value": r["email"], "primary": True}] if r["email"] else [],
            "groups": [{"value": g, "display": g} for g in (r["groups"] or "").split(",") if g], "meta": {"resourceType": "User", "location": f"{base_url(request)}/scim/v2/Users/{r['scim_id'] or r['id']}"}}
def _find(sid): return q("SELECT * FROM users WHERE scim_id=? AND source='scim'", (sid,), one=True)
def last_admin(r):
    return "Admin" in (r["groups"] or "").split(",") and q("SELECT COUNT(*) n FROM users WHERE (','||groups||',') LIKE '%,Admin,%' AND COALESCE(active,1)=1", one=True)["n"] <= 1

@router.get("/scim/v2/ServiceProviderConfig")
def scim_spc(request: Request):
    return J({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"], "patch": {"supported": True}, "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
              "filter": {"supported": True, "maxResults": 200}, "changePassword": {"supported": False}, "sort": {"supported": False}, "etag": {"supported": False},
              "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token", "description": "Token from Settings > SSO", "primary": True}]})
@router.get("/scim/v2/ResourceTypes")
def scim_rt(request: Request):
    return J({"schemas": [LR], "totalResults": 2, "Resources": [{"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User", "endpoint": "/Users", "schema": SU},
              {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SG}]})

@router.get("/scim/v2/Users")
def scim_list(request: Request, filter: str = "", startIndex: int = 1, count: int = 100):
    scim_auth(request); rows = q("SELECT * FROM users WHERE source='scim' ORDER BY id")
    if filter:
        m = re.match(r'^\s*(userName|externalId)\s+eq\s+"([^"]*)"\s*$', filter, re.I)
        if not m: return scim_err(400, "Only 'userName eq' and 'externalId eq' filters are supported", "invalidFilter")
        k = "username" if m.group(1).lower() == "username" else "ext_id"; rows = [r for r in rows if (r[k] or "").lower() == m.group(2).lower()]
    page = rows[max(startIndex, 1) - 1:max(startIndex, 1) - 1 + max(min(count, 200), 0)]
    return J({"schemas": [LR], "totalResults": len(rows), "startIndex": max(startIndex, 1), "itemsPerPage": len(page), "Resources": [scim_user(r, request) for r in page]})

@router.get("/scim/v2/Users/{sid}")
def scim_get(sid: str, request: Request):
    scim_auth(request); r = _find(sid); return J(scim_user(r, request)) if r else scim_err(404, "User not found")

def _apply(r, body, request, put=False):
    un = (body.get("userName") or r and r["username"] or "").strip().lower()
    em = next((e.get("value") for e in body.get("emails", []) if e.get("primary")), None) or (body.get("emails") or [{}])[0].get("value") if body.get("emails") else (r["email"] if r else "")
    nm = body.get("displayName") or (body.get("name") or {}).get("formatted") or " ".join(x for x in [(body.get("name") or {}).get("givenName"), (body.get("name") or {}).get("familyName")] if x) or (r["name"] if r else un)
    return un, em, nm

@router.post("/scim/v2/Users")
async def scim_create(request: Request):
    scim_auth(request); b = await request.json(); un, em, nm = _apply(None, b, request)
    if not re.match(r"^[\w.@+-]+$", un or ""): return scim_err(400, "Invalid userName", "invalidValue")
    if q("SELECT 1 FROM users WHERE username=?", (un,), one=True): return scim_err(409, "userName already exists", "uniqueness")
    sid = secrets.token_hex(12)
    ex("INSERT INTO users(username, pw_hash, name, email, groups, source, ext_id, scim_id, active) VALUES(?,?,?,?,?,'scim',?,?,?)",
       (un, hashpw(secrets.token_hex(24)), nm, em, cfg("scim_default_groups", ""), b.get("externalId"), sid, 1 if b.get("active", True) else 0))
    audit(None, f"SCIM created user {un}"); r = _find(sid); return J(scim_user(r, request), 201, f"{base_url(request)}/scim/v2/Users/{sid}")

@router.put("/scim/v2/Users/{sid}")
async def scim_put(sid: str, request: Request):
    scim_auth(request); r = _find(sid)
    if not r: return scim_err(404, "User not found")
    b = await request.json(); un, em, nm = _apply(r, b, request); act = 1 if b.get("active", True) else 0
    if not act and last_admin(r): return scim_err(400, "Refusing to deactivate the last active Admin", "mutability")
    ex("UPDATE users SET username=?, email=?, name=?, ext_id=COALESCE(?, ext_id), active=? WHERE id=?", (un, em, nm, b.get("externalId"), act, r["id"]))
    audit(None, f"SCIM replaced user {un} (active={act})"); return J(scim_user(_find(sid), request))

@router.patch("/scim/v2/Users/{sid}")
async def scim_patch(sid: str, request: Request):
    scim_auth(request); r = _find(sid)
    if not r: return scim_err(404, "User not found")
    b = await request.json(); upd = {}
    for op in b.get("Operations", []):
        o, path, val = op.get("op", "").lower(), (op.get("path") or ""), op.get("value")
        if o not in ("replace", "add", "remove"): return scim_err(400, f"Unsupported op {o}", "invalidSyntax")
        items = {path: val} if path else (val or {})
        for k, v in items.items():
            k2 = k.lower()
            if k2 == "active": upd["active"] = 1 if (v if isinstance(v, bool) else str(v).lower() == "true") else 0
            elif k2 == "username": upd["username"] = str(v).lower()
            elif k2 in ("displayname", "name.formatted"): upd["name"] = v
            elif k2.startswith("emails"): upd["email"] = v[0]["value"] if isinstance(v, list) else v
            elif k2 == "externalid": upd["ext_id"] = v
    if upd.get("active") == 0 and last_admin(r): return scim_err(400, "Refusing to deactivate the last active Admin", "mutability")
    if upd:
        ex(
            "UPDATE users SET active=?, username=?, name=?, email=?, ext_id=? WHERE id=?",
            (
                upd.get("active", r.get("active")),
                upd.get("username", r.get("username")),
                upd.get("name", r.get("name")),
                upd.get("email", r.get("email")),
                upd.get("ext_id", r.get("ext_id")),
                r["id"],
            ),
        )
    audit(None, f"SCIM patched user {r['username']}: {sorted(upd)}"); return J(scim_user(_find(sid), request))

@router.delete("/scim/v2/Users/{sid}")
def scim_delete(sid: str, request: Request):
    scim_auth(request); r = _find(sid)
    if not r: return scim_err(404, "User not found")
    if last_admin(r): return scim_err(400, "Refusing to remove the last active Admin", "mutability")
    ex("UPDATE users SET active=0 WHERE id=?", (r["id"],)); audit(None, f"SCIM deprovisioned user {r['username']} (deactivated, history kept)")
    return Response(status_code=204)

def _groups():
    from ..db import GROUPS; return [g for g in GROUPS if g != "Admin" or cfg("scim_allow_admin") == "on"]
def scim_group(g, request):
    mem = [{"value": r["scim_id"], "display": r["username"]} for r in q("SELECT * FROM users WHERE source='scim' AND (','||groups||',') LIKE ?", (f"%,{g},%",))]
    return {"schemas": [SG], "id": g, "displayName": g, "members": mem, "meta": {"resourceType": "Group", "location": f"{base_url(request)}/scim/v2/Groups/{g}"}}
@router.get("/scim/v2/Groups")
def scim_groups(request: Request, filter: str = ""):
    scim_auth(request); gs = _groups()
    m = re.match(r'^\s*displayName\s+eq\s+"([^"]*)"\s*$', filter or "", re.I)
    if m: gs = [g for g in gs if g.lower() == m.group(1).lower()]
    return J({"schemas": [LR], "totalResults": len(gs), "startIndex": 1, "itemsPerPage": len(gs), "Resources": [scim_group(g, request) for g in gs]})
@router.get("/scim/v2/Groups/{gid}")
def scim_group_get(gid: str, request: Request):
    scim_auth(request); return J(scim_group(gid, request)) if gid in _groups() else scim_err(404, "Group not found")
@router.patch("/scim/v2/Groups/{gid}")
async def scim_group_patch(gid: str, request: Request):
    scim_auth(request)
    if gid not in _groups(): return scim_err(404, "Group not found (Admin is not assignable via SCIM unless allowed)")
    b = await request.json()
    for op in b.get("Operations", []):
        o = op.get("op", "").lower(); vals = op.get("value") or []
        ids = [v["value"] for v in (vals if isinstance(vals, list) else [vals]) if isinstance(v, dict) and "value" in v]
        m = re.match(r'members\[value eq "([^"]+)"\]', op.get("path") or "")
        if m: ids.append(m.group(1))
        for sid in ids:
            r = _find(sid)
            if not r: continue
            gl = [g for g in (r["groups"] or "").split(",") if g]
            if o == "add" and gid not in gl: gl.append(gid)
            elif o == "remove" and gid in gl:
                if gid == "Admin" and last_admin(r): continue
                gl.remove(gid)
            ex("UPDATE users SET groups=? WHERE id=?", (",".join(gl), r["id"]))
    audit(None, f"SCIM group {gid} patched"); return J(scim_group(gid, request))

# ---------------- settings UI ----------------
KEYS = ["oidc_enabled", "oidc_label", "oidc_issuer", "oidc_client_id", "oidc_scopes", "oidc_username_claim", "oidc_groups_claim", "oidc_group_map", "oidc_allow_admin",
        "saml_enabled", "saml_label", "saml_idp_entity", "saml_idp_sso_url", "saml_idp_cert", "saml_sp_entity", "saml_username_attr", "saml_name_attr", "saml_email_attr",
        "saml_groups_attr", "saml_group_map", "saml_allow_admin", "cac_enabled", "scim_enabled", "scim_default_groups", "scim_allow_admin", "auto_create", "base_url"]
@router.get("/settings/sso")
def sso_page(request: Request, u=Depends(user)):
    require(u, "Admin")
    return render(request, "sso.html", u, c={k: cfg(k) for k in KEYS}, has_secret=bool(secret("oidc_client_secret")), scim_set=bool(setting("scim_token_hash")),
                  users=q("SELECT id, username, source, cac_id, COALESCE(active,1) active FROM users ORDER BY username"), msg=request.query_params.get("msg", ""),
                  new_token=request.session.pop("scim_token", None), base=base_url(request))
@router.post("/settings/sso")
async def sso_save(request: Request, u=Depends(user)):
    require(u, "Admin"); f = await request.form()
    for k in KEYS:
        v = f.get(k, "")
        if k.endswith(("_enabled", "_allow_admin")) or k == "auto_create": v = "on" if v else "off"
        if k.endswith("_group_map") and v:
            try: json.loads(v)
            except Exception: return go("/settings/sso", f"{k} must be JSON like {{\"idp-group\": \"Network\"}}")
        setset("sso_" + k, v)
    if f.get("oidc_client_secret"): setset("sso_oidc_client_secret_enc", cloud.enc({"v": f.get("oidc_client_secret")}))
    _disc.clear(); audit(u, "SSO settings saved"); return go("/settings/sso", "Saved. Local password login stays on.")
@router.post("/settings/sso/scim-token")
def scim_token(request: Request, u=Depends(user)):
    require(u, "Admin"); t = "scim_" + secrets.token_urlsafe(32); setset("scim_token_hash", hashlib.sha256(t.encode()).hexdigest())
    audit(u, "SCIM token rotated"); request.session["scim_token"] = t; return go("/settings/sso", "New SCIM token: copy it now, it is shown once")

def tick(): pass
JINJA = {}


def audit_sso_federation_security() -> dict:
    """NIST SP 800-53 IA-2 / IA-8 / SC-8, FedRAMP IA-2 & OWASP Auth SSO/OIDC/SAML/SCIM Federation Security Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    now_ts = time.time()

    oidc_on = cfg("oidc_enabled") == "on"
    saml_on = cfg("saml_enabled") == "on"
    scim_on = cfg("scim_enabled") == "on"
    cac_on = cfg("cac_enabled") == "on"

    try:
        r_stale = q("SELECT COUNT(*) AS c FROM sso_replay WHERE exp < ?", (now_ts,), one=True)
        stale_replays = int((r_stale or {}).get("c") or 0)
    except Exception:
        stale_replays = 0

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    if oidc_on:
        iss = (cfg("oidc_issuer") or "").strip()
        if not iss.lower().startswith("https://"):
            _add(
                "critical",
                "NIST SC-8 / IA-8",
                "SSO_INSECURE_ENDPOINT_HTTP",
                "sso:oidc_issuer",
                f"OIDC issuer URL '{iss or '(empty)'}' does not enforce HTTPS.",
                "Configure an https:// OIDC issuer URL with verified TLS certificates.",
            )
        if cfg("oidc_allow_admin") == "on":
            _add(
                "high",
                "NIST AC-6 / IA-2",
                "SSO_IDP_ADMIN_ELEVATION_ENABLED",
                "sso:oidc_allow_admin",
                "OIDC IdP group mapping allows automatic elevation to local Admin.",
                "Disable sso_oidc_allow_admin and require explicit local break-glass/RBAC approval for Admin grants.",
            )
        try:
            gm = json.loads(cfg("oidc_group_map", "{}") or "{}")
        except Exception:
            gm = {}
        if not gm:
            _add(
                "medium",
                "NIST AC-2 / AC-6",
                "SSO_EMPTY_GROUP_MAP",
                "sso:oidc_group_map",
                "OIDC is enabled without any explicit IdP-to-RBAC group mappings.",
                "Define explicit IdP group-to-role mappings in sso_oidc_group_map.",
            )

    if saml_on:
        sso_url = (cfg("saml_idp_sso_url") or "").strip()
        if not sso_url.lower().startswith("https://"):
            _add(
                "critical",
                "NIST SC-8 / IA-8",
                "SSO_INSECURE_ENDPOINT_HTTP",
                "sso:saml_idp_sso_url",
                f"SAML IdP SSO URL '{sso_url or '(empty)'}' does not enforce HTTPS.",
                "Configure an https:// SAML IdP SSO endpoint.",
            )
        if not (cfg("saml_idp_cert") or "").strip():
            _add(
                "critical",
                "NIST IA-8 / SC-12",
                "SSO_SAML_MISSING_IDP_CERT",
                "sso:saml_idp_cert",
                "SAML 2.0 is enabled without a pinned IdP X.509 signing certificate.",
                "Upload and pin the IdP X.509 certificate in sso_saml_idp_cert to verify SAML assertions.",
            )
        if cfg("saml_allow_admin") == "on":
            _add(
                "high",
                "NIST AC-6 / IA-2",
                "SSO_IDP_ADMIN_ELEVATION_ENABLED",
                "sso:saml_allow_admin",
                "SAML IdP group mapping allows automatic elevation to local Admin.",
                "Disable sso_saml_allow_admin to prevent IdP-side compromise from escalating to local Admin.",
            )
        try:
            sgm = json.loads(cfg("saml_group_map", "{}") or "{}")
        except Exception:
            sgm = {}
        if not sgm:
            _add(
                "medium",
                "NIST AC-2 / AC-6",
                "SSO_EMPTY_GROUP_MAP",
                "sso:saml_group_map",
                "SAML 2.0 is enabled without any explicit IdP-to-RBAC group mappings.",
                "Define explicit IdP group-to-role mappings in sso_saml_group_map.",
            )

    if scim_on:
        if not (setting("scim_token_hash") or "").strip():
            _add(
                "critical",
                "NIST IA-3 / AC-2",
                "SSO_SCIM_MISSING_TOKEN",
                "sso:scim_token_hash",
                "SCIM 2.0 provisioning is enabled without a configured bearer token hash.",
                "Generate and store a high-entropy SCIM bearer token hash before enabling provisioning.",
            )
        if cfg("scim_allow_admin") == "on":
            _add(
                "high",
                "NIST AC-6 / IA-2",
                "SSO_IDP_ADMIN_ELEVATION_ENABLED",
                "sso:scim_allow_admin",
                "SCIM 2.0 provisioning allows automatic assignment of the Admin group.",
                "Disable sso_scim_allow_admin to keep privileged Admin membership locally controlled.",
            )

    if stale_replays > 100:
        _add(
            "low",
            "NIST AU-11 / SC-23",
            "SSO_REPLAY_CACHE_STALE",
            "sso_replay",
            f"{stale_replays} expired SAML assertion replay records remain unpurged in sso_replay.",
            "Purge expired rows from sso_replay during periodic housekeeping.",
        )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 IA-2 / IA-8 / AC-6 / SC-8",
            "FedRAMP IA-2 Federation & SCIM Provisioning",
            "OWASP Authentication & SAML/OIDC Security",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "oidc_enabled": oidc_on,
            "saml_enabled": saml_on,
            "scim_enabled": scim_on,
            "cac_enabled": cac_on,
            "stale_replay_entries": stale_replays,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _sso_federation_security_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# SSO, OIDC, SAML 2.0 & SCIM Federation Security Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Providers:** oidc={s['oidc_enabled']}, saml={s['saml_enabled']}, scim={s['scim_enabled']}, cac={s['cac_enabled']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | IA-2 / SC-8 | CLEAN | sso | Zero OIDC, SAML 2.0, SCIM, or replay-cache security findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/sso-federation-security-audit")
def api_sso_federation_security_audit(
    request: Request,
    format: str = "json",
):
    from fastapi.responses import PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_sso_federation_security()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_sso_federation_security_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
