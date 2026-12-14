"""Admin -> Users & access: list/filter, detail, create (temp password once + forced change), password reset, MFA reset,
disable/enable, session revocation, bulk actions, SSO read-only, customer-admin confinement. Synthetic data, isolated DB.
Optional browser pass (Playwright) saves dark-mode 1440x900 screenshots to E2E_SHOTS. Usage: BASE."""
import os, re, sys, sqlite3, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from app.db import hashpw
B = sys.argv[1].rstrip("/")
db = sqlite3.connect(os.environ["E2E_DB"]); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
def S(n, p, follow=False):
    c = httpx.Client(base_url=B, follow_redirects=follow, timeout=60, headers={"Accept": "text/html"}); c.get("/login")
    r = c.post("/login", data={"username": n, "password": p}, follow_redirects=False); assert r.status_code in (302, 303) and "/login" not in r.headers.get("location", ""), (n, r.status_code)
    return c
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
adm = S("admin", pw, True)
for n in ("UA Cust A", "UA Cust B"): db.execute("INSERT OR IGNORE INTO orgs(name, ts) VALUES(?, datetime('now'))", (n,))
db.commit()
A = db.execute("SELECT id FROM orgs WHERE name='UA Cust A'").fetchone()[0]; Bo = db.execute("SELECT id FROM orgs WHERE name='UA Cust B'").fetchone()[0]
for un in ("ua_alice", "ua_bob", "ua_carol", "ua_sso", "ua_cadmin", "ua_bcust"): db.execute("DELETE FROM users WHERE username=?", (un,)); db.execute("DELETE FROM rbac_assign WHERE username=?", (un,)); db.execute("DELETE FROM org_members WHERE username=?", (un,))
db.commit()
r = adm.post("/admin/users/new", data={"username": "ua_alice", "name": "Alice Example", "email": "alice@e2e.local", "template": "msp_noc", "org_ids": [str(A)]})
assert r.status_code == 200 and 'id="temp-pw"' in r.text, r.text[:300]
temp = re.search(r'id="temp-pw">([^<]+)<', r.text).group(1)
uid = db.execute("SELECT id FROM users WHERE username='ua_alice'").fetchone()[0]
assert 'id="temp-pw"' not in adm.get(f"/admin/users/{uid}?temp=1").text; ok("create user: temporary password shown exactly once")
assert temp not in " ".join(r[0] for r in db.execute("SELECT action FROM audit")); ok("temporary password never written to the audit log")
al = S("ua_alice", temp); r = al.get("/assets"); assert r.status_code == 303 and "/me/password" in r.headers["location"]
assert al.post("/me/password", data={"password": "Alice-New-Pass-123!", "confirm": "Alice-New-Pass-123!"}).status_code == 303
assert al.get("/assets").status_code == 200; ok("first sign-in forces a password change, then the account works")
lst = adm.get("/admin/users", params={"qs": "alice"}).text
assert "Alice Example" in lst and "MSP NOC" in lst and "ua_cadmin" not in lst; ok("list search shows name, template; filters work")
assert "MSP NOC" in adm.get("/admin/users", params={"tpl": "msp_noc"}).text and "Alice" not in adm.get("/admin/users", params={"tpl": "customer_user"}).text; ok("template filter")
d = adm.get(f"/admin/users/{uid}").text
assert "Effective permissions" in d and "Customers: UA Cust A" in d and "Monitoring" in d; ok("detail: effective permissions + data scope preview")
# revoke sessions
al2 = S("ua_alice", "Alice-New-Pass-123!"); assert al2.get("/assets").status_code == 200
adm.post(f"/admin/users/{uid}/revoke-sessions"); r = al2.get("/assets"); assert r.status_code == 303 and "/login" in r.headers["location"]; ok("revoke sessions signs the user out everywhere")
# reset password
r = adm.post(f"/admin/users/{uid}/reset-password"); t2 = re.search(r'id="temp-pw">([^<]+)<', r.text).group(1)
c = S("ua_alice", t2); assert "/me/password" in c.get("/").headers.get("location", ""); ok("admin password reset: one-time temp password, forced change")
# disable / enable
adm.post(f"/admin/users/{uid}/status", data={"active": "0"}); c0 = httpx.Client(base_url=B); c0.get("/login")
rr = c0.post("/login", data={"username": "ua_alice", "password": t2}, follow_redirects=False)
assert rr.status_code in (401, 403) or "/login" in rr.headers.get("location", ""), rr.status_code
assert db.execute("SELECT active FROM users WHERE id=?", (uid,)).fetchone()[0] == 0
adm.post(f"/admin/users/{uid}/status", data={"active": "1"}); assert db.execute("SELECT active FROM users WHERE id=?", (uid,)).fetchone()[0] == 1; ok("disable / enable")
db.execute("UPDATE users SET totp_enabled=1, totp_secret='JBSWY3DPEHPK3PXP' WHERE id=?", (uid,)); db.commit()
adm.post(f"/admin/users/{uid}/reset-mfa"); assert db.execute("SELECT totp_enabled FROM users WHERE id=?", (uid,)).fetchone()[0] == 0; ok("reset MFA")
assert adm.post(f"/admin/users/{uid}/unlock").status_code == 200; ok("clear sign-in lockout")
# SSO read-only
db.execute("INSERT INTO users(username,pw_hash,name,email,groups,source,active) VALUES('ua_sso',?,'Sso Person','s@e2e.local','Help Desk','oidc',1)", (hashpw("x" * 20),)); db.commit()
sid = db.execute("SELECT id FROM users WHERE username='ua_sso'").fetchone()[0]
d = adm.get(f"/admin/users/{sid}").text; assert "Managed by OIDC" in d and "readonly" in d
assert adm.post(f"/admin/users/{sid}/profile", data={"name": "x"}).status_code == 400 and adm.post(f"/admin/users/{sid}/reset-password").status_code == 400; ok("SSO-managed fields read-only with a badge")
# bulk
adm.post("/admin/users/new", data={"username": "ua_bob", "template": "customer_user", "org_ids": [str(A)]}); adm.post("/admin/users/new", data={"username": "ua_carol", "template": "customer_user", "org_ids": [str(A)]})
ids = [str(db.execute("SELECT id FROM users WHERE username=?", (n,)).fetchone()[0]) for n in ("ua_bob", "ua_carol")]
adm.post("/admin/users/bulk", data={"uid": ids, "action": "disable"}); assert db.execute("SELECT SUM(active) FROM users WHERE username IN ('ua_bob','ua_carol')").fetchone()[0] == 0
adm.post("/admin/users/bulk", data={"uid": ids, "action": "assign", "template": "customer_auditor", "org_ids": [str(A)]})
assert {r[0] for r in db.execute("SELECT template_key FROM rbac_assign WHERE username IN ('ua_bob','ua_carol')")} == {"customer_auditor"}; ok("bulk disable + bulk assign role")
# customer admin confinement
adm.post("/admin/users/new", data={"username": "ua_cadmin", "template": "customer_admin", "org_ids": [str(A)]})
adm.post("/admin/users/new", data={"username": "ua_bcust", "template": "customer_user", "org_ids": [str(Bo)]})
cid = db.execute("SELECT id FROM users WHERE username='ua_cadmin'").fetchone()[0]
db.execute("UPDATE users SET pw_hash=?, must_change_pw=0 WHERE id=?", (hashpw("Cadmin-Pass-1234!"), cid)); db.commit()
ca = S("ua_cadmin", "Cadmin-Pass-1234!", True)
l = ca.get("/admin/users").text; assert "ua_bob" in l and "ua_bcust" not in l and "ua_alice" not in l and ">admin</td>" not in l
bid = db.execute("SELECT id FROM users WHERE username='ua_bcust'").fetchone()[0]
assert ca.get(f"/admin/users/{bid}").status_code == 404 and ca.get(f"/admin/users/{uid}").status_code == 404
assert ca.post("/admin/users/new", data={"username": "ua_evil", "template": "msp_noc", "org_ids": [str(A)]}).status_code == 403
assert ca.post("/admin/users/new", data={"username": "ua_evil", "template": "customer_user", "org_ids": [str(Bo)]}).status_code == 403
bobid = ids[0]
assert ca.post(f"/admin/users/{bobid}/access", data={"template": "msp_super_admin", "org_ids": [str(A)]}).status_code == 403
assert ca.get("/settings/access").status_code == 403
ok("customer admin: sees/manages only own-customer, customer-side accounts; cannot grant MSP roles or reach other customers")

# ---- emailed reset link + self-service Forgot password (local fake SMTP catcher; nothing leaves the host)
import socketserver, threading, time
MAIL = []
class _H(socketserver.StreamRequestHandler):
    def handle(self):
        w = lambda x: self.wfile.write((x + "\r\n").encode())
        w("220 fake"); data = None
        while True:
            line = self.rfile.readline()
            if not line: return
            cmd = line.decode(errors="replace").strip()
            if data is not None:
                if cmd == ".": MAIL.append("\n".join(data)); data = None; w("250 queued")
                else: data.append(cmd)
                continue
            u = cmd.upper()
            if u.startswith(("EHLO", "HELO")): w("250 fake")
            elif u.startswith("DATA"): data = []; w("354 go")
            elif u.startswith("QUIT"): w("221 bye"); return
            else: w("250 ok")
srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _H); srv.daemon_threads = True
threading.Thread(target=srv.serve_forever, daemon=True).start()
for k, v in (("smtp_host", "127.0.0.1"), ("smtp_port", str(srv.server_address[1])), ("smtp_tls", ""), ("smtp_user", ""), ("smtp_from", "mmit@e2e.local")):
    db.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
db.commit()
db.execute("UPDATE users SET email='alice@e2e.local', active=1 WHERE id=?", (uid,)); db.commit()
r = adm.post(f"/admin/users/{uid}/email-reset"); assert "Reset link emailed" in r.text, r.text[:300]
time.sleep(0.5); assert MAIL, "no mail captured"
body = MAIL[-1]; link = re.search(r"/reset/([A-Za-z0-9_\-]+)", body).group(1)
assert "Password" not in body.split("Subject")[0] and t2 not in body; ok("admin emails a one-time reset link (no password in the mail)")
anon = httpx.Client(base_url=B, follow_redirects=False, timeout=30); anon.get("/login")
assert anon.get(f"/reset/{link}").status_code == 200
assert anon.post(f"/reset/{link}", data={"password": "Alice-Mail-Pass-456!", "confirm": "Alice-Mail-Pass-456!"}).status_code == 303
assert anon.get(f"/reset/{link}").status_code == 400; ok("reset link sets a new password and is single-use")
S("ua_alice", "Alice-Mail-Pass-456!")
db.execute("UPDATE pw_reset_tokens SET exp='2000-01-01 00:00:00'"); db.commit()
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE '%Alice-Mail-Pass%'").fetchone()[0] == 0
# Forgot password: off by default
assert anon.get("/forgot").status_code == 404 and "Forgot password?" not in anon.get("/login").text; ok("Forgot password is off by default")
adm.post("/admin/users/settings/forgot", data={"enabled": "on"})
assert "Forgot password?" in anon.get("/login").text
n0 = len(MAIL)
r1 = anon.post("/forgot", data={"username": "ua_alice"}); r2 = anon.post("/forgot", data={"username": "no_such_user_x"}); r3 = anon.post("/forgot", data={"username": "ua_sso"})
g = lambda r: re.sub(r' nonce="[^"]+"', "", re.sub(r'name="csrf_token" value="[^"]+"', "", r.text))   # per-response CSP nonce differs on every page
assert r1.status_code == r2.status_code == r3.status_code == 200 and g(r1) == g(r2) == g(r3); time.sleep(0.5)
assert len(MAIL) == n0 + 1 and "ua_alice" in MAIL[-1]; ok("Forgot password: same generic answer for real, unknown and SSO accounts; only the local account gets a link")
for _ in range(4): anon.post("/forgot", data={"username": "ua_alice"})
time.sleep(0.5); assert len(MAIL) <= n0 + 3; ok("Forgot password is rate-limited per account")
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'Forgot password%'").fetchone()[0] >= 3; ok("Forgot password requests are audit-logged")
adm.post("/admin/users/settings/forgot", data={"enabled": "off", "external_url": "https://reset.example.com/"})
assert "https://reset.example.com/" in anon.get("/login").text and anon.get("/forgot").status_code == 404
assert adm.post("/admin/users/settings/forgot", data={"enabled": "off", "external_url": "http://insecure.example.com"}).status_code == 400
adm.post("/admin/users/settings/forgot", data={"enabled": "off", "external_url": ""}); ok("AD/SSO users get only an admin-configured https link to their organization's reset portal; no public reset for them")
srv.shutdown()

shots = os.environ.get("E2E_SHOTS")
if shots:
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        print("SKIP-NOTE screenshots: playwright not importable:", e)
    else:
        os.makedirs(shots, exist_ok=True)
        with sync_playwright() as p:
            br = (p.chromium if os.environ.get("E2E_BROWSER") == "chromium" else p.firefox).launch(); pg = br.new_page(viewport={"width": 1440, "height": 900}, color_scheme="dark")
            pg.goto(B + "/login"); pg.fill("input[name=username]", "admin"); pg.fill("input[name=password]", pw); pg.press("input[name=password]", "Enter"); pg.wait_for_timeout(1500)
            if "/legal" in pg.url: pg.locator("form[action='/legal/ack'] button").first.click(); pg.wait_for_timeout(1000)
            pg.goto(B + "/theme/dark"); 
            for name, path in (("01-users-list", "/admin/users"), ("02-user-detail", f"/admin/users/{uid}"), ("03-user-detail-sso", f"/admin/users/{sid}"), ("04-access-roles", "/settings/access")):
                pg.goto(B + path); pg.wait_for_load_state(); assert "/login" not in pg.url, pg.url; pg.screenshot(path=f"{shots}/{name}.png", full_page=False)
            pg.goto(B + "/admin/users"); pg.fill("input[name=qs]", "alice"); pg.click("form[aria-label='Filter users'] button"); pg.wait_for_load_state()
            assert "Alice Example" in pg.content(); pg.screenshot(path=f"{shots}/05-users-search.png")
            br.close()
        ca_pg = None
        ok(f"browser: users list, search, detail, SSO badge, access matrix screenshots in {shots}")
print("ALL users & access OK")
