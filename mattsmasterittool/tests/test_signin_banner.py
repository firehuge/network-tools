"""B-03 sign-in consent banner: off / DoD / DoW / custom, shown before authentication, explicit acknowledgement, audited with user, time and source IP,
SSO entry points gated, optional repeat after sign-in, settings global-admin only + CSRF + audited. Script style, own temp DB, no network."""
import os, sys, tempfile, re
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import banner as bn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def csrf_of(cl, path="/login"):
    t = cl.get(path, follow_redirects=False)
    m = re.search(r'name="csrf_token" value="([^"]+)"', t.text) or re.search(r'name="csrf-token" content="([^"]+)"', t.text)
    return m.group(1) if m else (cl.cookies.get("csrf_token") or "")
def setb(mode, custom="", after="off"):
    for k, v in (("signin_banner_mode", mode), ("signin_banner_custom", custom), ("signin_banner_after_login", after)):
        ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
def audit_rows(like): return [dict(r) for r in q("SELECT ts, who, action FROM audit WHERE action LIKE ? ORDER BY id", (like,))]

with TestClient(app) as boot:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)", ("padm", hashpw(PW), "p", "p@x.invalid", "Admin"))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)", ("net1", hashpw(PW), "n", "n@x.invalid", "Network"))

    # off by default
    with TestClient(app) as c:
        r = c.get("/login"); assert r.status_code == 200 and "Username" in r.text and "Acknowledge and continue" not in r.text; ok("banner off by default: login page unchanged")

    # settings: RBAC, CSRF, validation, audit
    with TestClient(app) as adm, TestClient(app) as net, TestClient(app) as anon:
        assert anon.post("/settings/security/banner", data={"signin_banner_mode": "dod"}, follow_redirects=False).status_code in (302, 303, 401, 403) and bn.config()["mode"] == "off"; ok("signed out cannot change the banner")
        t = net.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        net.post("/login", data={"username": "net1", "password": PW, **({"csrf_token": m.group(1)} if m else {})})
        tok = (re.search(r'name="csrf-token" content="([^"]+)"', net.get("/about").text) or [None, ""])[1]
        assert net.post("/settings/security/banner", data={"csrf_token": tok, "signin_banner_mode": "dod"}).status_code == 403 and bn.config()["mode"] == "off"; ok("non-admin cannot change the banner")
        t = adm.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        adm.post("/login", data={"username": "padm", "password": PW, **({"csrf_token": m.group(1)} if m else {})})
        T = (re.search(r'name="csrf-token" content="([^"]+)"', adm.get("/about").text) or [None, ""])[1]
        assert adm.post("/settings/security/banner", data={"signin_banner_mode": "dod"}, follow_redirects=False).status_code in (400, 403) and bn.config()["mode"] == "off"; ok("settings change without CSRF token refused")
        page = adm.get("/settings/security").text; assert "Sign-in consent banner" in page and 'name="signin_banner_mode"' in page; ok("settings card is on the Sign-in security page")
        assert adm.post("/settings/security/banner", data={"csrf_token": T, "signin_banner_mode": "custom", "signin_banner_custom": "  "}).status_code in (200, 303) and bn.config()["mode"] == "off"; ok("custom with empty text is refused")
        r = adm.post("/settings/security/banner", data={"csrf_token": T, "signin_banner_mode": "dod"}, follow_redirects=False); assert r.status_code == 303 and bn.config()["mode"] == "dod"; ok("global admin enables the DoD banner")
        assert any("sign-in banner settings saved: Standard DoD notice" in a["action"] and a["who"] == "padm" for a in audit_rows("sign-in banner settings%")); ok("settings change audited")

    # pre-auth: local login
    with TestClient(app) as c:
        r = c.get("/login", follow_redirects=False); assert r.status_code == 303 and r.headers["location"].startswith("/banner"); ok("GET /login goes to the banner first")
        b = c.get("/banner?next=/login"); assert b.status_code == 200 and "Standard Mandatory DoD Notice and Consent" in b.text and "consent to the following conditions" in b.text and 'name="agree"' in b.text and "cdn" not in b.text.lower(); ok("banner page shows the DoD text with an explicit acknowledgement box, no CDN")
        t = re.search(r'name="csrf_token" value="([^"]+)"', b.text).group(1)
        r = c.post("/login", data={"csrf_token": t, "username": "padm", "password": PW}, follow_redirects=False); assert r.status_code == 403 and not c.cookies.get("session", "").count("uid") ; ok("direct POST /login before acknowledging is refused")
        assert c.post("/banner/ack", data={"next": "/login", "agree": "1"}, follow_redirects=False).status_code in (400, 403); ok("acknowledgement without CSRF token refused")
        r = c.post("/banner/ack", data={"csrf_token": t, "next": "/login"}, follow_redirects=False); assert r.status_code == 200 and "Tick the box" in r.text; ok("acknowledgement without ticking the box is refused")
        assert c.get("/sso/oidc/login", follow_redirects=False).headers.get("location", "").startswith("/banner") and c.get("/sso/saml/login", follow_redirects=False).headers.get("location", "").startswith("/banner") and c.get("/sso/cac", follow_redirects=False).headers.get("location", "").startswith("/banner"); ok("SSO entry points (OIDC, SAML, CAC) are gated by the banner")
        r = c.post("/banner/ack", data={"csrf_token": t, "next": "/login", "agree": "1"}, follow_redirects=False); assert r.status_code == 303 and r.headers["location"] == "/login"; ok("acknowledging returns to the login page")
        pre = audit_rows("sign-in banner acknowledged before authentication%"); assert pre and pre[-1]["who"] == "(not signed in)" and "source testclient" in pre[-1]["action"] and pre[-1]["ts"]; ok("acknowledgement audited with time and source IP")
        r = c.get("/login"); assert r.status_code == 200 and "Username" in r.text; ok("login form shown after acknowledgement")
        r = c.get("/banner?next=//evil.invalid", follow_redirects=False); assert r.status_code == 303 and r.headers["location"] == "/login"; ok("open redirect in next is refused")
        r = c.post("/login", data={"csrf_token": t, "username": "padm", "password": PW}, follow_redirects=False); assert r.status_code == 303, r.status_code
        la = audit_rows("sign-in banner acknowledged before sign-in%"); assert la and la[-1]["who"] == "padm" and "source testclient" in la[-1]["action"] and "via password" in la[-1]["action"]; ok("after sign-in the acknowledgement is audited with the user, time and source IP")
        assert c.get("/", follow_redirects=False).status_code == 200; ok("no repeat after sign-in unless the option is on")
        c.get("/logout")
        r = c.get("/login", follow_redirects=False); assert r.status_code == 303 and "/banner" in r.headers["location"]; ok("after sign-out the banner is required again")

    # text change invalidates an acknowledgement; DoW variant; custom
    with TestClient(app) as c:
        b = c.get("/banner?next=/login"); t = re.search(r'name="csrf_token" value="([^"]+)"', b.text).group(1)
        c.post("/banner/ack", data={"csrf_token": t, "next": "/login", "agree": "1"})
        assert c.get("/login").status_code == 200
        setb("dow"); r = c.get("/login", follow_redirects=False); assert r.status_code == 303; ok("changing the banner text asks again")
        assert "Standard Mandatory DoW Notice and Consent" in c.get("/banner?next=/login").text and "DoD" not in c.get("/banner?next=/login").text; ok("DoW variant uses the DoW title")
        setb("custom", "Site rules <b>apply</b> & more"); txt = c.get("/banner?next=/login").text
        assert "Site rules &lt;b&gt;apply&lt;/b&gt; &amp; more" in txt and "Notice and consent" in txt; ok("custom text is shown and HTML-escaped")
        setb("off"); assert c.get("/login").status_code == 200 and c.get("/banner?next=/login", follow_redirects=False).status_code == 303; ok("turning the banner off restores the plain login page")

    # optional repeat after sign-in
    setb("dod", after="on")
    with TestClient(app) as c:
        b = c.get("/banner?next=/login"); t = re.search(r'name="csrf_token" value="([^"]+)"', b.text).group(1)
        c.post("/banner/ack", data={"csrf_token": t, "next": "/login", "agree": "1"})
        c.post("/login", data={"csrf_token": t, "username": "padm", "password": PW})
        r = c.get("/", follow_redirects=False); assert r.status_code == 303 and r.headers["location"].startswith("/banner/after"), (r.status_code, r.headers.get("location")); ok("option on: banner shown again after sign-in")
        assert c.post("/tickets/new", data={"csrf_token": t}, follow_redirects=False).status_code == 403; ok("mutations are refused until the after-sign-in banner is acknowledged")
        a = c.get("/banner/after?next=/"); assert a.status_code == 200 and "Acknowledge and continue" in a.text
        assert c.post("/banner/after/ack", data={"next": "/", "agree": "1"}, follow_redirects=False).status_code in (400, 403); ok("after-sign-in acknowledgement needs CSRF")
        r = c.post("/banner/after/ack", data={"csrf_token": t, "next": "/", "agree": "1"}, follow_redirects=False); assert r.status_code == 303
        assert c.get("/", follow_redirects=False).status_code == 200; ok("after acknowledging, the app is usable")
        pa = audit_rows("sign-in banner acknowledged after sign-in%"); assert pa and pa[-1]["who"] == "padm" and "source testclient" in pa[-1]["action"]; ok("after-sign-in acknowledgement audited with user, time and source IP")
print("ALL SIGN-IN BANNER TESTS PASS")
