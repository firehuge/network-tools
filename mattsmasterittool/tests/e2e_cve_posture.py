"""CVE posture: tenant isolation, KEV filter, no patch installs. Usage: BASE"""
import os, re, sys, sqlite3, httpx
from datetime import date, timedelta
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
    assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s

plat = S("admin", pw)
db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
P = "Cve-Pos-Pass-3!"
db.execute("DELETE FROM vs_findings WHERE cve LIKE 'CVE-2098-%'")
db.execute("DELETE FROM asset_cves WHERE cve_id LIKE 'CVE-2098-%'")
db.execute("DELETE FROM cves WHERE cve_id LIKE 'CVE-2098-%'")
db.execute("DELETE FROM assets WHERE name LIKE 'CVEPOS-%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'cpos_%'")
db.execute("DELETE FROM users WHERE username LIKE 'cpos_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'CVEPOS %'")
db.commit()

plat.post("/orgs/new", data={"name": "CVEPOS Acme"})
plat.post("/orgs/new", data={"name": "CVEPOS Globex"})
acme = db.execute("SELECT id FROM orgs WHERE name='CVEPOS Acme'").fetchone()[0]
glob = db.execute("SELECT id FROM orgs WHERE name='CVEPOS Globex'").fetchone()[0]
plat.post("/users/save", data={"username": "cpos_a", "password": P, "name": "Cpos A", "email": "ca@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{acme}/member", data={"username": "cpos_a", "role": "tenant_admin"})
plat.post("/users/save", data={"username": "cpos_b", "password": P, "name": "Cpos B", "email": "cb@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{glob}/member", data={"username": "cpos_b", "role": "tenant_admin"})
A, Buser = S("cpos_a", P), S("cpos_b", P)

db.execute("INSERT INTO assets(name,type,status,org_id,ip) VALUES('CVEPOS-A','Server','up',?,?)", (acme, "10.1.1.1"))
db.execute("INSERT INTO assets(name,type,status,org_id,ip) VALUES('CVEPOS-B','Server','up',?,?)", (glob, "10.1.1.2"))
aid_a = db.execute("SELECT id FROM assets WHERE name='CVEPOS-A'").fetchone()[0]
aid_b = db.execute("SELECT id FROM assets WHERE name='CVEPOS-B'").fetchone()[0]
db.execute("INSERT INTO cves(cve_id,summary,cvss,severity,kev,source) VALUES('CVE-2098-0001','kev crit',9.8,'Critical',1,'e2e')")
db.execute("INSERT INTO cves(cve_id,summary,cvss,severity,kev,source) VALUES('CVE-2098-0002','other',5.0,'Medium',0,'e2e')")
today = date.today().isoformat()
db.execute("""INSERT INTO vs_findings(asset_id,cve,pkg,installed,fixed,cvss,kev,priority,status,first_seen,last_seen)
              VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
           (aid_a, "CVE-2098-0001", "openssl", "1.0", "1.1", 9.8, 1, "P1", "Open", today, today))
db.execute("INSERT INTO asset_cves(asset_id,cve_id,status,confidence) VALUES(?,?,?,?)",
           (aid_b, "CVE-2098-0002", "Open", "scanner"))
db.commit()

r = A.get("/posture/cve")   # Compliance phase 2: bare /posture/cve redirects to Vulnerabilities > By device; ?pick=1 is the customer picker
assert r.status_code == 200 and r.history and r.history[0].status_code == 303 and r.url.path == "/vulnerabilities/by-device", (r.status_code, str(r.url))
r = A.get("/posture/cve?pick=1")
assert r.status_code == 200 and "<h1>Patch status</h1>" in r.text
assert "CVEPOS Acme" in r.text and "CVEPOS Globex" not in r.text
ok("tenant form lists only own customer")

page = A.get(f"/posture/cve?org={acme}").text
assert "CVE-2098-0001" in page and "CVEPOS-A" in page
assert "CVE-2098-0002" not in page and "CVEPOS-B" not in page
assert "KEV" in page
ok("HTML posture tenant-isolated")

page = A.get(f"/posture/cve?org={acme}&kev=1").text
assert "CVE-2098-0001" in page
ok("KEV filter")

# Cross-tenant
r = A.get(f"/posture/cve?org={glob}")
assert r.status_code in (403, 404) or "CVEPOS-B" not in r.text
ok("cannot view other customer posture")

page = plat.get(f"/posture/cve?org={glob}").text
assert "CVE-2098-0002" in page and "CVE-2098-0001" not in page
ok("platform admin can view any customer")

# No auto-patch language / routes
assert "install patch" not in page.lower()
ok("no auto-patch wording")

print("ALL CVE POSTURE PASS")
