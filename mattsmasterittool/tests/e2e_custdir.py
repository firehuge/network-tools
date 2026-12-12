"""Customer contact directory + charge codes: tenant isolation, browser-path forms, no notifications."""
import os, re, sys, sqlite3, urllib.request, urllib.parse, urllib.error, http.cookiejar
from tests.isolation import require_isolated; require_isolated()

B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB") or os.environ["ITOPS_DB"]
db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
ok = lambda m: print("PASS", m)
P = "Custdir-Pass-3!"

class Browser:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.last_url = self.base + "/"
        self.last_body = ""

    def _url(self, path):
        if path.startswith("http"): return path
        return self.base + (path if path.startswith("/") else "/" + path)

    def _open(self, req):
        try:
            resp = self.opener.open(req, timeout=60)
            body = resp.read()
            self.last_url = resp.geturl()
            self.last_body = body.decode("utf-8", "replace")
            return resp.getcode() or 200, resp.headers, self.last_body
        except urllib.error.HTTPError as e:
            body = e.read()
            self.last_body = body.decode("utf-8", "replace")
            loc = e.headers.get("Location") or ""
            self.last_url = loc or self.last_url
            return e.code, e.headers, self.last_body

    def get(self, path):
        req = urllib.request.Request(self._url(path), method="GET", headers={"User-Agent": "mmit-custdir-e2e"})
        return self._open(req)

    def csrf(self, html=None):
        tok = None
        html = html if html is not None else self.last_body
        if html:
            m = (re.search(r'name="csrf-token"\s+content="([^"]*)"', html)
                 or re.search(r'name="csrf_token"\s+value="([^"]*)"', html))
            if m: tok = m.group(1)
        if not tok:
            for c in self.cj:
                if c.name == "csrf_token" and c.value:
                    tok = c.value; break
        return tok or ""

    def post(self, path, data=None, html=None):
        data = dict(data or {})
        tok = self.csrf(html)
        if tok and "csrf_token" not in data:
            data["csrf_token"] = tok
        # Support multi-value fields via list values
        pairs = []
        for k, v in data.items():
            if isinstance(v, (list, tuple)):
                for item in v: pairs.append((k, item))
            else:
                pairs.append((k, v))
        body = urllib.parse.urlencode(pairs).encode()
        req = urllib.request.Request(
            self._url(path), data=body, method="POST",
            headers={"User-Agent": "mmit-custdir-e2e", "Content-Type": "application/x-www-form-urlencoded"},
        )
        # Never send X-CSRF-Token — this is the browser-path check.
        assert "X-CSRF-Token" not in req.headers
        return self._open(req)

def login(username, password):
    b = Browser(B)
    code, _, html = b.get("/login")
    code, hdrs, html = b.post("/login", {"username": username, "password": password}, html=html)
    if "/legal" in (b.last_url or "") or 'action="/legal/ack"' in html:
        b.post("/legal/ack", {"ack": "1"}, html=html)
    code, _, html = b.get("/")
    assert "Sign out" in html or "Sign out" in b.last_body, (username, b.last_url, html[:300])
    return b

# cleanup leftover e2e rows
db.execute("DELETE FROM customer_contact_roles WHERE contact_id IN (SELECT id FROM customer_contacts WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CDIR %'))")
db.execute("DELETE FROM customer_contacts WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CDIR %')")
db.execute("DELETE FROM charge_codes WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CDIR %')")
db.execute("DELETE FROM tickets WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CDIR %') OR title LIKE 'CDIR-%'")
db.execute("DELETE FROM projects WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CDIR %') OR name LIKE 'CDIR-%'")
db.execute("DELETE FROM contracts WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CDIR %') OR name LIKE 'CDIR-%'")
db.execute("DELETE FROM budgets WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'CDIR %')")
db.execute("DELETE FROM org_members WHERE username LIKE 'cdir_%'")
db.execute("DELETE FROM users WHERE username LIKE 'cdir_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'CDIR %'")
db.commit()

plat = login("admin", pw)
code, _, html = plat.get("/orgs")
assert code == 200
plat.post("/orgs/new", {"name": "CDIR Acme"}, html=html)
code, _, html = plat.get("/orgs")
plat.post("/orgs/new", {"name": "CDIR Globex"}, html=html)
acme = db.execute("SELECT id FROM orgs WHERE name='CDIR Acme'").fetchone()[0]
glob = db.execute("SELECT id FROM orgs WHERE name='CDIR Globex'").fetchone()[0]

code, _, html = plat.get("/users") if False else plat.get("/settings")
# users/save is the standing create path
plat.post("/users/save", {"username": "cdir_a", "password": P, "name": "Cdir A", "email": "a@e2e.local", "groups": "Network,Finance,PM"})
plat.post(f"/orgs/{acme}/member", {"username": "cdir_a", "role": "tenant_admin"})
plat.post("/users/save", {"username": "cdir_b", "password": P, "name": "Cdir B", "email": "b@e2e.local", "groups": "Network,Finance,PM"})
plat.post(f"/orgs/{glob}/member", {"username": "cdir_b", "role": "tenant_admin"})
plat.post("/users/save", {"username": "cdir_ro", "password": P, "name": "Cdir RO", "email": "ro@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{acme}/member", {"username": "cdir_ro", "role": "readonly"})
A, Bu, Ro = login("cdir_a", P), login("cdir_b", P), login("cdir_ro", P)

# Seed roles visible
code, _, html = plat.get("/contacts/roles")
assert code == 200
for name in ("Project Manager", "Finance", "ISSO", "CISO", "After-hours/Emergency"):
    assert name in html, name
ok("seeded role list is present")

# Browser-path: platform admin creates a contact in each tenant
code, _, html = plat.get(f"/contacts/new?org={acme}")
assert code == 200
# pick a role id
role_pm = db.execute("SELECT id FROM contact_role_defs WHERE org_id IS NULL AND name='Project Manager'").fetchone()[0]
role_fin = db.execute("SELECT id FROM contact_role_defs WHERE org_id IS NULL AND name='Finance'").fetchone()[0]
code, _, html = plat.post("/contacts/new", {
    "org_id": str(acme), "name": "Ann Acme", "title": "PM", "email": "ann@acme.test",
    "phone": "555-0100", "phone2": "555-0101", "notes": "primary PM", "active": "1",
    "role": [str(role_pm), str(role_fin)], "primary": [str(role_pm)],
}, html=html)
assert code in (200, 302, 303) or "Ann Acme" in plat.last_body or "Contact saved" in plat.last_body or "/contacts/" in plat.last_url, (code, plat.last_url, plat.last_body[:400])
ann = db.execute("SELECT * FROM customer_contacts WHERE name='Ann Acme' AND org_id=?", (acme,)).fetchone()
assert ann, "Ann Acme not saved"
assert ann["email"] == "ann@acme.test" and ann["phone"] == "555-0100"
prim = db.execute("SELECT role_id, is_primary FROM customer_contact_roles WHERE contact_id=?", (ann["id"],)).fetchall()
assert {r["role_id"] for r in prim} >= {role_pm, role_fin}
assert any(r["role_id"] == role_pm and r["is_primary"] for r in prim)
ok("browser-path contact create (no X-CSRF-Token) for Acme")

code, _, html = plat.get(f"/contacts/new?org={glob}")
plat.post("/contacts/new", {
    "org_id": str(glob), "name": "Gary Globex", "title": "CISO", "email": "gary@globex.test",
    "phone": "555-0199", "notes": "", "active": "1", "role": [str(db.execute("SELECT id FROM contact_role_defs WHERE org_id IS NULL AND name='CISO'").fetchone()[0])],
}, html=html)
gary = db.execute("SELECT * FROM customer_contacts WHERE name='Gary Globex'").fetchone()
assert gary and gary["org_id"] == glob
ok("Globex contact created")

# Tenant isolation: A sees Ann, not Gary
code, _, html = A.get("/contacts")
assert code == 200 and "Ann Acme" in html
assert "Gary Globex" not in html
code, _, html = A.get(f"/contacts/{gary['id']}")
assert code in (403, 404), code
code, _, html = A.get("/contacts.csv")
assert code == 200
assert "Ann Acme" in html and "Gary Globex" not in html
# Platform CSV includes both
code, _, html = plat.get("/contacts.csv")
assert "Ann Acme" in html and "Gary Globex" in html
ok("tenant isolation on directory + CSV")

# Readonly cannot edit
code, _, html = Ro.get("/contacts/update?org=%s" % acme)
assert code == 200 and "Ann Acme" in html
code, _, html = Ro.post("/contacts/update", {
    "org_id": str(acme), "name": "Should Fail", "title": "", "email": "", "phone": "", "active": "1",
}, html=html)
assert code in (403, 404) or not db.execute("SELECT id FROM customer_contacts WHERE name='Should Fail'").fetchone()
ok("readonly cannot create contacts")

# Update-our-contacts form (tenant editor, browser path)
code, _, html = A.get(f"/contacts/update?org={acme}")
assert code == 200
A.post("/contacts/update", {
    "org_id": str(acme), "name": "On-call Acme", "title": "NOC", "email": "noc@acme.test",
    "phone": "555-0111", "notes": "after hours", "active": "1",
    "role": [str(db.execute("SELECT id FROM contact_role_defs WHERE org_id IS NULL AND name='After-hours/Emergency'").fetchone()[0])],
}, html=html)
assert db.execute("SELECT id FROM customer_contacts WHERE name='On-call Acme' AND org_id=?", (acme,)).fetchone()
ok("Update our contacts form saves for the tenant")

# Charge codes
code, _, html = A.get(f"/orgs/{acme}/customer")
assert code == 200 and "Ann Acme" in html and "On-call Acme" in html
assert "Gary Globex" not in html
A.post(f"/orgs/{acme}/charge-codes", {
    "code": "ACME-OPS", "description": "Ops default", "start_date": "2026-01-01", "end_date": "2026-12-31",
    "status": "active", "is_default": "1",
}, html=html)
A.get(f"/orgs/{acme}/customer")
A.post(f"/orgs/{acme}/charge-codes", {
    "code": "ACME-SEC", "description": "Security", "start_date": "2026-01-01", "end_date": "",
    "status": "active", "is_default": "1",
})
codes = list(db.execute("SELECT code, is_default FROM charge_codes WHERE org_id=? ORDER BY code", (acme,)))
assert {r["code"] for r in codes} == {"ACME-OPS", "ACME-SEC"}
assert sum(r["is_default"] for r in codes) == 1
assert [r for r in codes if r["code"] == "ACME-SEC"][0]["is_default"] == 1
ok("charge codes: one default per customer")

code, _, html = Bu.get(f"/orgs/{glob}/customer")
Bu.post(f"/orgs/{glob}/charge-codes", {"code": "GX-1", "description": "Globex", "status": "active"}, html=html)
gx = db.execute("SELECT id FROM charge_codes WHERE code='GX-1' AND org_id=?", (glob,)).fetchone()[0]
acme_sec = db.execute("SELECT id FROM charge_codes WHERE code='ACME-SEC' AND org_id=?", (acme,)).fetchone()[0]

# A cannot see Globex customer page or use GX-1
code, _, html = A.get(f"/orgs/{glob}/customer")
assert code in (403, 404), code

# Project with Acme code
code, _, html = A.get("/projects")
code, _, html = A.post("/projects/new", {
    "name": "CDIR-Acme-Proj", "owner": "cdir_a", "start": "2026-01-01", "finish": "2026-06-01",
    "description": "e2e", "org_id": str(acme), "charge_code_id": str(acme_sec),
}, html=html)
proj = db.execute("SELECT * FROM projects WHERE name='CDIR-Acme-Proj'").fetchone()
assert proj and proj["charge_code_id"] == acme_sec and proj["org_id"] == acme
ok("project accepts same-tenant charge code")

# Cross-tenant charge code rejected
code, _, html = A.get("/projects")
code, _, html = A.post("/projects/new", {
    "name": "CDIR-Should-Fail", "owner": "cdir_a", "start": "2026-01-01", "finish": "2026-06-01",
    "description": "e2e", "org_id": str(acme), "charge_code_id": str(gx),
}, html=html)
assert not db.execute("SELECT id FROM projects WHERE name='CDIR-Should-Fail'").fetchone()
assert code in (400, 403, 422, 200, 302, 303)  # 200 may be an error page
if code in (200, 302, 303):
    assert not db.execute("SELECT id FROM projects WHERE name='CDIR-Should-Fail'").fetchone()
ok("cross-tenant charge code is rejected")

# Contract + budget
code, _, html = A.get("/finance")
A.post("/finance/contract", {
    "org_id": str(acme), "name": "CDIR-Acme-Contract", "vendor": "AcmeCo", "kind": "Support",
    "category": "Network", "cost": "10", "start": "2026-01-01", "renewal_date": "2026-12-31",
    "owner": "cdir_a", "notes": "", "charge_code_id": str(acme_sec),
}, html=html)
con = db.execute("SELECT * FROM contracts WHERE name='CDIR-Acme-Contract'").fetchone()
assert con and con["charge_code_id"] == acme_sec
A.post("/finance/budget", {
    "fy": "2026", "category": "Network", "amount": "1000", "org_id": str(acme), "charge_code_id": str(acme_sec),
})
bud = db.execute("SELECT * FROM budgets WHERE fy=2026 AND category='Network' AND org_id=?", (acme,)).fetchone()
assert bud and bud["charge_code_id"] == acme_sec
ok("contract and budget accept same-tenant charge code")

# Ticket save charge code: insert a ticket then save via browser path
db.execute("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)",
           ("CDIR-tix", "e2e", "cdir_a", "Network", "P3", "New", "2026-11-10", acme))
db.commit()
tid = db.execute("SELECT id FROM tickets WHERE title='CDIR-tix' AND org_id=?", (acme,)).fetchone()[0]
code, _, html = A.get(f"/tickets/{tid}")
assert "Charge code" in html
A.post(f"/tickets/{tid}/save", {
    "title": "CDIR-tix", "description": "e2e", "priority": "P3", "status": "New",
    "group_name": "Network", "assignee": "", "note": "", "go": "",
    "charge_code_id": str(acme_sec),
}, html=html)
row = db.execute("SELECT charge_code_id FROM tickets WHERE id=?", (tid,)).fetchone()
assert row["charge_code_id"] == acme_sec
ok("ticket save sets charge code via browser path")

# Customer report includes contacts + charge codes, not the other tenant
code, _, html = A.get(f"/reports/customer?org={acme}")
assert code == 200
assert "Ann Acme" in html and "ACME-SEC" in html
assert "Gary Globex" not in html and "GX-1" not in html
ok("customer report shows this tenant's contacts and charge codes only")

# Customer page for platform lists both tenants' links; no notification wording regress
code, _, html = plat.get(f"/orgs/{acme}/customer")
assert "Ann Acme" in html and "ACME-OPS" in html
assert "does not send" in html.lower() or "reference" in html.lower() or "directory only" in html.lower() or "does not send email" in html.lower()
ok("customer page lists contacts and charge codes; no-send copy present")

# Module does not provide a mail/send path
src = open("app/p4/custdir.py", encoding="utf-8").read()
assert "smtplib" not in src and "send_mail" not in src and "send_email" not in src
ok("custdir module does not send email")

print("ALL CUSTDIR E2E PASS")
