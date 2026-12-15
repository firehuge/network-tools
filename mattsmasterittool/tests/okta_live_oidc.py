"""Opt-in live test: MMIT OIDC sign-in against a real hosted OIDC provider through its own login page, driven by a headless browser.
Written for an Okta Integrator (free) org; MMIT has nothing Okta-specific, so any standard OIDC provider with a groups claim works.

Skips (exit 0) unless these are set: OKTA_ISSUER, OKTA_CLIENT_ID, OKTA_CLIENT_SECRET, OKTA_ADMIN_USER, OKTA_TEST_ADMIN_PW,
OKTA_VIEWER_USER, OKTA_TEST_VIEWER_PW, MMIT_BASE (e.g. http://localhost:8091, must match a redirect URI registered at the IdP),
MMIT_PWFILE (initial_admin_password.txt of a THROWAWAY instance) and MMIT_DB (its itops.db). Optional: OKTA_ADMIN_GROUP (mmit-admins),
OKTA_VIEWER_GROUP (mmit-viewers). Needs: pip install playwright httpx && playwright install chromium.
Never point it at a live instance: it rewrites SSO settings and IdP group mappings. Nothing secret is printed."""
import os, re, sys, sqlite3, urllib.parse
REQ = ["OKTA_ISSUER", "OKTA_CLIENT_ID", "OKTA_CLIENT_SECRET", "OKTA_ADMIN_USER", "OKTA_TEST_ADMIN_PW", "OKTA_VIEWER_USER", "OKTA_TEST_VIEWER_PW", "MMIT_BASE", "MMIT_PWFILE", "MMIT_DB"]
missing = [k for k in REQ if not os.environ.get(k)]
if missing: print("SKIP okta_live_oidc: unset", ", ".join(missing)); sys.exit(0)
try:
    import httpx
    from playwright.sync_api import sync_playwright
except ImportError as e: print("SKIP okta_live_oidc:", e); sys.exit(0)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try: import mmit_sitecustomize   # adds the CSRF token to test-client form posts
except ImportError: pass
E = os.environ; BASE = E["MMIT_BASE"].rstrip("/"); AG = E.get("OKTA_ADMIN_GROUP", "mmit-admins"); VG = E.get("OKTA_VIEWER_GROUP", "mmit-viewers")
ADMIN, VIEWER = E["OKTA_ADMIN_USER"].lower(), E["OKTA_VIEWER_USER"].lower()
db = sqlite3.connect(E["MMIT_DB"], timeout=10); db.row_factory = sqlite3.Row
def Q(s, a=()): return [dict(r) for r in db.execute(s, a).fetchall()]
results = []
def check(name, cond, extra=""):
    results.append((name, bool(cond))); print(("PASS " if cond else "FAIL ") + name + (" :: " + str(extra)[:300] if extra and not cond else ""), flush=True)
def info(m): print("INFO " + m, flush=True)

# ---- local admin configures SSO (the local login always stays on) ----
admin_pw = re.search(r"password: (\S+)", open(E["MMIT_PWFILE"]).read()).group(1)
A = httpx.Client(base_url=BASE, follow_redirects=True, timeout=60)
r = A.post("/login", data={"username": "admin", "password": admin_pw})
if "/legal" in str(r.url): r = A.post("/legal/ack", data={"confirm": "I ACKNOWLEDGE"})
assert "Sign out" in r.text, "local admin login failed"
form = {"oidc_enabled": "1", "oidc_label": "Okta (OIDC)", "oidc_issuer": E["OKTA_ISSUER"], "oidc_client_id": E["OKTA_CLIENT_ID"], "oidc_client_secret": E["OKTA_CLIENT_SECRET"],
        "oidc_scopes": "openid profile email", "oidc_username_claim": "preferred_username", "oidc_groups_claim": "groups",
        "oidc_group_map": '{"%s": "Admin"}' % AG, "oidc_allow_admin": "1", "auto_create": "1", "base_url": BASE}
check("SSO settings saved (Okta issuer, groups claim, admin group -> Admin with allow-admin on)", "Saved" in A.post("/settings/sso", data=form).text)
check("IdP group map: viewer group -> MSP Read-only template", A.post("/settings/access/idp-map", data={"idp_group": VG, "template_key": "msp_readonly", "scope": "assigned"}).status_code == 200)
A.post("/settings/access/idp-default", data={"mode": "deny"})
for un in (ADMIN, VIEWER):
    for t in ("org_members", "rbac_assign"): db.execute(f"DELETE FROM {t} WHERE username=?", (un,))
    db.execute("DELETE FROM users WHERE username=?", (un,))
db.commit()

def row(un): return (Q("SELECT username, groups, source, platform_admin, ext_id FROM users WHERE username=?", (un,)) or [None])[0]
def tpl(un): return (Q("SELECT template_key, scope_mode, source FROM rbac_assign WHERE username=?", (un,)) or [None])[0]

def sso(ctx, user, pw, rewrite_auth=None, rewrite_cb=None):
    """Start at MMIT's SSO button, sign in on the IdP's hosted page when it asks, return (page, callback_status, callback_body).
    rewrite_auth / rewrite_cb tamper with the authorize / callback URL. Playwright's route() does not see redirect-chain navigations
    (the IdP -> callback hop), so tampering and callback capture use the CDP Fetch domain, which pauses every request."""
    p = ctx.new_page(); st = {"cb": None, "cburl": None, "hits": 0}
    cdp = ctx.new_cdp_session(p)
    def paused(ev):
        u = ev["request"]["url"]; rid = ev["requestId"]; mod = None
        try:
            if rewrite_cb and "/sso/oidc/callback?" in u: mod = rewrite_cb(u)
            elif rewrite_auth and "/authorize?" in u: mod = rewrite_auth(u)
            if mod and mod != u: st["hits"] += 1
            else: mod = None
            cdp.send("Fetch.continueRequest", {"requestId": rid, **({"url": mod} if mod else {})})
        except Exception:
            pass
    cdp.on("Fetch.requestPaused", paused)
    cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
    def on_resp(resp):
        if "/sso/oidc/callback" in resp.url: st["cb"] = resp; st["cburl"] = resp.url
    p.on("response", on_resp)
    p.goto(BASE + "/sso/oidc/login")
    if not p.url.startswith(BASE):
        try: p.wait_for_selector('input[name="identifier"], input[name="username"], input[type="email"]', timeout=15000)
        except Exception: pass
    if not p.url.startswith(BASE):
        p.locator('input[name="identifier"], input[name="username"], input[type="email"]').first.fill(user)
        if not p.locator('input[type="password"]').first.is_visible():
            p.locator('input[type="submit"], button[type="submit"]').first.click()
            p.wait_for_selector('input[type="password"]', state="visible", timeout=45000)
        p.locator('input[type="password"]').first.fill(pw)
        p.locator('input[type="submit"], button[type="submit"]').first.click()
        try: p.wait_for_url(re.compile("^" + re.escape(BASE)), timeout=60000)
        except Exception:
            txt = re.sub(r"\s+", " ", p.inner_text("body"))[:600]
            qs = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(p.url).query))
            if E.get("OKTA_LIVE_SHOTS"): p.screenshot(path=os.path.join(E["OKTA_LIVE_SHOTS"], "stuck-" + user.split("@")[0] + ".png"))
            raise RuntimeError("IdP sign-in did not return to MMIT; stuck at " + p.url.split("?")[0] + " error=" + qs.get("error", "") + " " + qs.get("error_description", "") + " :: " + txt)
    p.wait_for_load_state("load")
    if "/legal" in p.url:
        p.fill('input[name="confirm"]', "I ACKNOWLEDGE"); p.locator('form[action*="/legal/ack"] button, form[action*="/legal/ack"] input[type="submit"]').first.click(); p.wait_for_load_state("load")
    if (rewrite_auth or rewrite_cb) and not st["hits"]: raise RuntimeError("tamper rewrite never applied")
    cb = st["cb"]; body = ""
    try: body = p.content()
    except Exception: pass
    LAST["cburl"] = st["cburl"]
    try: cdp.send("Fetch.disable"); cdp.detach()
    except Exception: pass
    return p, (cb.status if cb else None), body

LAST = {}
def status_of(p, path):
    r = p.goto(BASE + path); return r.status if r else None, p.url

with sync_playwright() as pw_:
    br = pw_.chromium.launch(headless=True)
    # 1. admin
    ca = br.new_context(); p, cs, body = sso(ca, ADMIN, E["OKTA_TEST_ADMIN_PW"])
    ra = row(ADMIN)
    check("1a admin: Okta hosted login -> MMIT callback redirects (303)", cs == 303, cs)
    check("1b admin: lands on the dashboard signed in", p.url.rstrip("/") in (BASE, BASE + "/") and "Sign out" in body, p.url)
    check("1c admin: account auto-created from the ID token (source oidc, ext_id issuer|sub, username = preferred_username)", ra and ra["source"] == "oidc" and ra["ext_id"].startswith(E["OKTA_ISSUER"].rstrip("/")), ra)
    check("1d admin: groups claim maps the admin group to the MMIT Admin role", ra and "Admin" in (ra["groups"] or "").split(","), ra)
    check("1e admin: never platform (Super) admin from the IdP", ra and not ra["platform_admin"], ra)
    s, u = status_of(p, "/settings/sso")
    info(f"1f admin-group user opens Settings -> SSO: HTTP {s}. Global administrator (users.platform_admin) is never granted by an IdP; the legacy Admin group gives no global access (docs/ACCESS-MODEL.md)")
    check("1f admin-group user is not a global administrator (platform_admin stays 0)", ra and not ra["platform_admin"], ra)
    # 2. viewer
    cv = br.new_context(); pv, cs, body = sso(cv, VIEWER, E["OKTA_TEST_VIEWER_PW"])
    rv = row(VIEWER); tv = tpl(VIEWER)
    check("2a viewer: signs in through Okta (303) and is signed in", cs == 303 and "Sign out" in body, (cs, pv.url))
    check("2b viewer: groups claim -> MSP Read-only template (Auditor, read-only), not Admin", tv and tv["template_key"] == "msp_readonly" and "Admin" not in (rv["groups"] or ""), (rv, tv))
    for path in ("/settings/sso", "/settings/access"):
        s, u = status_of(pv, path); check(f"2c viewer: denied the Admin page {path}", s in (401, 403) or "/settings" not in u, (s, u))
    # 3. logout
    old = {c["name"]: c["value"] for c in ca.cookies() if c["name"] == "session"}
    p.goto(BASE + "/logout"); check("3a logout: ends on the MMIT login page", "/login" in p.url, p.url)
    s, u = status_of(p, "/"); check("3b logout: the browser is no longer signed in to MMIT", "/login" in u, u)
    rc = httpx.Client(base_url=BASE, cookies=old, follow_redirects=False).get("/")
    check("3c logout: a copy of the old session cookie no longer works", rc.status_code in (302, 303, 401) and "/login" in rc.headers.get("location", "/login"), rc.status_code)
    idp_host = urllib.parse.urlparse(E["OKTA_ISSUER"]).netloc
    info("RP-initiated logout: " + ("MMIT sent the browser to the IdP" if any(idp_host in x for x in [p.url]) else "MMIT signs out locally only; the IdP session stays (clicking SSO again signs straight back in)"))
    # 4. bad state / bad nonce / callback replay (the viewer context still has an Okta session, so no password prompt)
    pv.goto(BASE + "/logout")
    def bad_state(u):
        pr = urllib.parse.urlsplit(u); qs = dict(urllib.parse.parse_qsl(pr.query)); qs["state"] = "tampered-" + qs.get("state", "")[:8]
        return urllib.parse.urlunsplit(pr._replace(query=urllib.parse.urlencode(qs)))
    pb, cs, body = sso(cv, VIEWER, E["OKTA_TEST_VIEWER_PW"], rewrite_cb=bad_state)
    check("4a bad state: callback rejected (400)", cs == 400, cs)
    s, u = status_of(pb, "/"); check("4b bad state: no MMIT session created", "/login" in u, u)
    def bad_nonce(u):
        if "nonce=" not in u: return u
        pr = urllib.parse.urlsplit(u); qs = dict(urllib.parse.parse_qsl(pr.query)); qs["nonce"] = "attacker-nonce-" + qs["nonce"][:6]
        return urllib.parse.urlunsplit(pr._replace(query=urllib.parse.urlencode(qs)))
    pn, cs, body = sso(cv, VIEWER, E["OKTA_TEST_VIEWER_PW"], rewrite_auth=bad_nonce)
    check("4c bad nonce: ID token with another nonce rejected (401 Nonce mismatch)", cs == 401 and "Nonce" in body, (cs, body[:200]))
    s, u = status_of(pn, "/"); check("4d bad nonce: no MMIT session created", "/login" in u, u)
    pr_, cs, _ = sso(cv, VIEWER, E["OKTA_TEST_VIEWER_PW"])
    cap = {"u": LAST.get("cburl")}
    check("4e2 captured the real callback URL (with code and state) for the replay check", cap["u"] and "code=" in cap["u"] and "state=" in cap["u"], cap["u"] and cap["u"].split("?")[0])
    check("4e control: a clean sign-in in the same browser still works", cs == 303, cs)
    rr = pr_.goto(cap.get("u", BASE + "/sso/oidc/callback"))
    check("4f replaying the same callback URL (code + state) is rejected", rr and rr.status == 400, rr.status if rr else None)
    # 5. user whose groups map to nothing
    A.post("/settings/access/idp-map", data={"idp_group": VG, "remove": "1"})
    cu = br.new_context(); pu, cs, body = sso(cu, VIEWER, E["OKTA_TEST_VIEWER_PW"])
    check("5a unmapped group, default deny: sign-in refused (403) with an explanation", cs == 403 and "do not map" in body, (cs, body[:200]))
    s, u = status_of(pu, "/"); check("5b unmapped group: no MMIT session", "/login" in u, u)
    rv = row(VIEWER); check("5c unmapped group: IdP-granted access dropped (no role template, no Auditor group)", not tpl(VIEWER) or tpl(VIEWER)["source"] != "idp:oidc" or "Auditor" not in ((rv or {}).get("groups") or ""), (rv, tpl(VIEWER)))
    A.post("/settings/access/idp-default", data={"mode": "portal"})
    cu2 = br.new_context(); pu2, cs, body = sso(cu2, VIEWER, E["OKTA_TEST_VIEWER_PW"])
    rv = row(VIEWER)
    check("5d unmapped group, portal default on: signs in as least-privilege Customer portal user only", cs == 303 and rv and rv["groups"] == "Customer", (cs, rv))
    s, u = status_of(pu2, "/settings/sso"); check("5e portal user denied Admin pages", s in (401, 403) or "/settings/sso" not in u, (s, u))
    # restore
    A.post("/settings/access/idp-default", data={"mode": "deny"})
    A.post("/settings/access/idp-map", data={"idp_group": VG, "template_key": "msp_readonly", "scope": "assigned"})
    br.close()
bad = [n for n, ok in results if not ok]; print("SUMMARY", len(results) - len(bad), "pass", len(bad), "fail", bad); sys.exit(1 if bad else 0)
