"""SNMPv3-only: browser-path form save, encryption at rest, no v2c poll, tenant isolation."""
import os, re, sys, sqlite3, json
from tests.isolation import require_isolated; require_isolated()
import urllib.request, urllib.parse, http.cookiejar

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", os.environ["ITOPS_DB"])
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
ok = lambda m: print("PASS", m)
P2 = "SnmpV3-Tenant-Pass-9x"

class Browser:
    """Cookie session, hidden csrf_token only — no X-CSRF-Token header."""
    def __init__(self):
        self.cj = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.last = B
    def csrf(self, html=None):
        tok = None
        if html:
            m = (re.search(r'name="csrf-token"\s+content="([^"]*)"', html)
                 or re.search(r'name="csrf_token"\s+value="([^"]*)"', html)
                 or re.search(r'csrf_token" value="([^"]+)"', html))
            if m:
                tok = m.group(1)
        if not tok:
            for c in self.cj:
                if c.name == "csrf_token" and c.value:
                    tok = c.value
                    break
        return tok or ""
    def get(self, path):
        try:
            r = self.op.open(B + path)
            body = r.read().decode("utf-8", "replace")
            self.last = r.geturl()
            return r.status, body, dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)
    def post(self, path, data, body=None):
        data = dict(data)
        if body is None:
            _, body, _ = self.get(path if path != "/assets/save" else "/assets/0")
        tok = self.csrf(body)
        if tok:
            data["csrf_token"] = tok
        req = urllib.request.Request(B + path, urllib.parse.urlencode(data).encode(), method="POST")
        try:
            r = self.op.open(req)
            loc = r.headers.get("Location") or ""
            b = r.read().decode("utf-8", "replace")
            self.last = r.geturl()
            return r.status, b, loc
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), e.headers.get("Location") or ""

def login(user, password, start="/login"):
    b = Browser()
    st, body, _ = b.get("/login")
    assert st == 200, st
    st, page, loc = b.post("/login", {"username": user, "password": password}, body=body)
    assert st in (200, 302, 303), st
    if "/legal" in (b.last or "") or "/legal" in (loc or ""):
        st, legal, _ = b.get("/legal")
        b.post("/legal/ack", {"ack": "1"}, body=legal)
    st, home, _ = b.get("/")
    assert st == 200 and ("Sign out" in home or "log out" in home.lower() or user in home), home[:300]
    return b

def clean():
    db.execute("DELETE FROM org_members WHERE username LIKE 'snmpv3_%'")
    db.execute("DELETE FROM users WHERE username LIKE 'snmpv3_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'SNMPV3-%'")
    db.execute("DELETE FROM vault_creds WHERE name LIKE 'SNMPV3-%'")
    db.execute("DELETE FROM orgs WHERE name LIKE 'SNMPV3 %'")
    db.commit()
clean()

# --- migration of a leftover community (flag, then null; never poll) ---
from app import snmpv3, monitor
aid_legacy = db.execute("INSERT INTO assets(name,type,ip,snmp_community,demo,status) VALUES('SNMPV3-LEGACY','Switch','10.9.9.9','super-secret-community',0,'unknown')").lastrowid
db.commit()
n = snmpv3.migrate()
row = db.execute("SELECT snmp_community, snmp_needs_v3, snmp_had_v2c FROM assets WHERE id=?", (aid_legacy,)).fetchone()
assert row["snmp_community"] in (None, ""), row["snmp_community"]
assert row["snmp_needs_v3"] == 1 and row["snmp_had_v2c"] == 1
assert n >= 1
assert monitor.poll_asset(dict(db.execute("SELECT * FROM assets WHERE id=?", (aid_legacy,)).fetchone())) is None
ok("legacy v2c community flagged, nulled, and not polled")

plat = login("admin", pw)

# org + two tenants
# Use httpx-free urllib posts to /orgs/new. Need csrf from /orgs
st, orgp, _ = plat.get("/orgs")
assert st == 200
def post_from(b, path, data, csrf_page):
    return b.post(path, data, body=csrf_page)

st, loc_body, loc = post_from(plat, "/orgs/new", {"name": "SNMPV3 A", "parent_id": ""}, orgp)
oidA = db.execute("SELECT id FROM orgs WHERE name='SNMPV3 A'").fetchone()
assert oidA, "org A not created"
st, orgp, _ = plat.get("/orgs")
st, _, _ = post_from(plat, "/orgs/new", {"name": "SNMPV3 B", "parent_id": ""}, orgp)
oidB = db.execute("SELECT id FROM orgs WHERE name='SNMPV3 B'").fetchone()["id"]
oidA = oidA["id"]
st, orgp, _ = plat.get("/orgs")
plat.post(f"/orgs/{oidA}/user", {"username": "snmpv3_a", "name": "A", "email": "a@e2e.local", "groups": "Network", "role": "tenant_admin", "password": P2}, body=orgp)
st, orgp, _ = plat.get("/orgs")
plat.post(f"/orgs/{oidB}/user", {"username": "snmpv3_b", "name": "B", "email": "b@e2e.local", "groups": "Network", "role": "tenant_admin", "password": P2}, body=orgp)
ok("tenants A and B seeded")

ua = login("snmpv3_a", P2)
st, form, _ = ua.get("/assets/0")
assert st == 200
assert "SNMP v2c community" not in form
assert "snmp_community" not in form or 'name="snmp_community"' not in form
assert "SNMPv3" in form
# save via browser path (csrf in body only)
st, body, loc = ua.post("/assets/save", {
    "id": "0", "name": "SNMPV3-SW-A", "type": "Switch", "vendor": "Cisco", "model": "9300",
    "os_version": "", "serial": "", "ip": "10.9.3.10", "site": "Lab", "owner_group": "Network",
    "cost": "0", "eol_date": "", "org_id": str(oidA),
    "snmp_user": "mmit-a", "snmp_sec_level": "authPriv",
    "snmp_auth_proto": "SHA256", "snmp_priv_proto": "AES256",
    "snmp_auth_pass": "auth-pass-aaa1", "snmp_priv_pass": "priv-pass-aaa1",
}, body=form)
row = db.execute("SELECT * FROM assets WHERE name='SNMPV3-SW-A'").fetchone()
assert row, "asset not saved"
assert not row["snmp_community"]
blob = row["snmp_v3"]
assert blob and "auth-pass-aaa1" not in blob and "priv-pass-aaa1" not in (blob or "") and "mmit-a" not in blob
from app.snmpv3 import decrypt, public_view, asset_cfg
cfg = decrypt(blob)
assert cfg.get("user") == "mmit-a" and cfg.get("auth_key") == "auth-pass-aaa1" and cfg.get("priv_key") == "priv-pass-aaa1"
assert cfg.get("auth_proto") == "SHA256" and cfg.get("priv_proto") == "AES256"
# form GET must not show passphrases
st, page, _ = ua.get(f"/assets/{row['id']}")
assert st == 200
assert "auth-pass-aaa1" not in page and "priv-pass-aaa1" not in page
assert "mmit-a" in page
assert "SHA-256" in page or "SHA256" in page
ok("browser-path save encrypts at rest and never shows passphrases")

# tenant B cannot read A's blob via the app, and cannot save over it
ub = login("snmpv3_b", P2)
st, page, _ = ub.get(f"/assets/{row['id']}")
assert st in (403, 404) or (st == 200 and "SNMPV3-SW-A" not in page and "mmit-a" not in page)
st, formb, _ = ub.get("/assets/0")
st, _, _ = ub.post("/assets/save", {
    "id": str(row["id"]), "name": "HACKED", "type": "Switch", "vendor": "X", "model": "X",
    "ip": "10.9.3.10", "site": "", "owner_group": "Network", "cost": "0", "eol_date": "",
    "org_id": str(oidB),
    "snmp_user": "evil", "snmp_sec_level": "authPriv",
    "snmp_auth_proto": "SHA256", "snmp_priv_proto": "AES",
    "snmp_auth_pass": "auth-pass-bbb1", "snmp_priv_pass": "priv-pass-bbb1",
}, body=formb)
again = db.execute("SELECT name, snmp_v3, org_id FROM assets WHERE id=?", (row["id"],)).fetchone()
assert again["name"] == "SNMPV3-SW-A"
assert decrypt(again["snmp_v3"]).get("user") == "mmit-a"
ok("tenant isolation: B cannot read or overwrite A's SNMPv3 settings")

# B can create its own
st, _, _ = ub.post("/assets/save", {
    "id": "0", "name": "SNMPV3-SW-B", "type": "Switch", "vendor": "Cisco", "model": "9300",
    "ip": "10.9.3.20", "site": "", "owner_group": "Network", "cost": "0", "eol_date": "",
    "org_id": str(oidB),
    "snmp_user": "mmit-b", "snmp_sec_level": "authPriv",
    "snmp_auth_proto": "SHA512", "snmp_priv_proto": "AES",
    "snmp_auth_pass": "auth-pass-bbb1", "snmp_priv_pass": "priv-pass-bbb1",
}, body=formb)
rowB = db.execute("SELECT * FROM assets WHERE name='SNMPV3-SW-B'").fetchone()
assert rowB and decrypt(rowB["snmp_v3"]).get("user") == "mmit-b"
st, pageA, _ = ua.get(f"/assets/{rowB['id']}")
assert st in (403, 404) or (st == 200 and "mmit-b" not in pageA and "SNMPV3-SW-B" not in pageA)
ok("each tenant only sees its own SNMPv3 asset")

# posting a community must not persist or poll
db.execute("UPDATE assets SET snmp_community='should-not-stick' WHERE id=?", (row["id"],))
db.commit()
# migrate / save clears it
st, form, _ = ua.get(f"/assets/{row['id']}")
st, _, _ = ua.post("/assets/save", {
    "id": str(row["id"]), "name": "SNMPV3-SW-A", "type": "Switch", "vendor": "Cisco", "model": "9300",
    "ip": "10.9.3.10", "site": "Lab", "owner_group": "Network", "cost": "0", "eol_date": "",
    "snmp_community": "public-should-be-ignored",
    "snmp_user": "mmit-a", "snmp_sec_level": "authPriv",
    "snmp_auth_proto": "SHA256", "snmp_priv_proto": "AES256",
}, body=form)
row = db.execute("SELECT snmp_community, snmp_v3 FROM assets WHERE name='SNMPV3-SW-A'").fetchone()
assert not row["snmp_community"], row["snmp_community"]
assert decrypt(row["snmp_v3"]).get("auth_key") == "auth-pass-aaa1"  # kept
ok("posted v2c community is ignored; existing v3 passphrase kept when blank")

# list page shows needs-v3 for the legacy row
st, listing, _ = plat.get("/assets")
assert "SNMP needs v3 setup" in listing and "SNMPV3-LEGACY" in listing
ok("CMDB lists assets that need v3 setup")

clean()
print("ALL SNMPV3 E2E PASS")
