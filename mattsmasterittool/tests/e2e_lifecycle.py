"""Vendor lifecycle lookup (preview → accept). Tenant-isolated. Usage: BASE.
Uses curated PA-440 hardware + mocked endoflife.date for OS (no live network required for core asserts;
optional live endoflife.date check is best-effort). Never auto-accepts into CMDB."""
import os, re, sys, json, sqlite3, httpx
B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P2 = "Life-Tenant-Pass-9!"
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    c.post("/login", data={"username": u, "password": p}); return c
def clean():
    db.execute("DELETE FROM lifecycle_flags WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'LIFE-%')")
    db.execute("DELETE FROM asset_lifecycle WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'LIFE-%')")
    db.execute("DELETE FROM lifecycle_previews WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'LIFE-%')")
    db.execute("DELETE FROM assets WHERE name LIKE 'LIFE-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'life_%'")
    db.execute("DELETE FROM users WHERE username LIKE 'life_%'")
    db.execute("DELETE FROM orgs WHERE name LIKE 'LIFE %'")
    db.commit()
clean()
# ensure schema
from app.p4 import lifecycle as L
L.migrate()
plat = C("admin", pw)
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"LIFE {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"LIFE {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem, groups in (
    ("life_a", ("A", "tenant_admin"), "Network"),
    ("life_aro", ("A", "readonly"), "Network"),
    ("life_b", ("B", "tenant_admin"), "Network"),
):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": groups})
    plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
aidA = db.execute("INSERT INTO assets(name,type,vendor,model,os_version,status,org_id,ip) VALUES('LIFE-PA440','Firewall','Palo Alto Networks','PA-440','PAN-OS 11.1.4','unknown',?,'10.9.8.1')", (O["A"],)).lastrowid
aidB = db.execute("INSERT INTO assets(name,type,vendor,model,os_version,status,org_id) VALUES('LIFE-OTHER','Firewall','Fortinet','FortiGate-100F','FortiOS 7.2.5','unknown',?)", (O["B"],)).lastrowid
db.commit()
A, ARO, Bc = C("life_a", P2), C("life_aro", P2), C("life_b", P2)
# page
assert "Vendor lifecycle" in A.get(f"/assets/{aidA}/lifecycle").text or "Look up lifecycle" in A.get(f"/assets/{aidA}/lifecycle").text; ok("tenant opens lifecycle page")
assert ARO.get(f"/assets/{aidA}/lifecycle").status_code == 200; ok("readonly can view")
assert Bc.get(f"/assets/{aidA}/lifecycle").status_code == 404; ok("cross-tenant lifecycle 404")
# readonly cannot lookup
assert ARO.post(f"/assets/{aidA}/lifecycle/lookup").status_code == 403; ok("readonly cannot lookup")
# lookup → preview
r = A.post(f"/assets/{aidA}/lifecycle/lookup")
assert r.status_code in (303, 302), r.text[:200]
loc = r.headers.get("location", "")
assert "/lifecycle/preview/" in loc, loc
pid = int(re.search(r"/preview/(\d+)", loc).group(1))
# nothing written yet
assert db.execute("SELECT COUNT(*) FROM asset_lifecycle WHERE asset_id=?", (aidA,)).fetchone()[0] == 0; ok("lookup does not write CMDB")
prev = A.get(f"/assets/{aidA}/lifecycle/preview/{pid}")
assert prev.status_code == 200
html = prev.text
assert "2027-03-22" in html and "2032-03-21" in html; ok("PA-440 End-of-Sale + EOL in preview")
assert "Nothing is written until you Accept" in html or "never" in html.lower(); ok("preview warns no auto-write")
assert Bc.get(f"/assets/{aidA}/lifecycle/preview/{pid}").status_code == 404; ok("cross-tenant preview 404")
# accept only eosale+eol hardware — not update eol_date yet
r = A.post(f"/assets/{aidA}/lifecycle/preview/{pid}/accept",
           data={"sel": ["hardware:eosale", "hardware:eol"]})
assert r.status_code in (303, 302)
rows = db.execute("SELECT scope,field,date FROM asset_lifecycle WHERE asset_id=? ORDER BY field", (aidA,)).fetchall()
assert {(r[0], r[1], r[2]) for r in rows} >= {("hardware", "eosale", "2027-03-22"), ("hardware", "eol", "2032-03-21")}
assert db.execute("SELECT eol_date FROM assets WHERE id=?", (aidA,)).fetchone()[0] in (None, ""); ok("accept writes selected fields; eol_date unchanged without checkbox")
# second lookup + accept with update_eol_date
r = A.post(f"/assets/{aidA}/lifecycle/lookup"); pid2 = int(re.search(r"/preview/(\d+)", r.headers.get("location","")).group(1))
A.post(f"/assets/{aidA}/lifecycle/preview/{pid2}/accept",
       data={"sel": ["hardware:eol"], "update_eol_date": "1"})
assert db.execute("SELECT eol_date FROM assets WHERE id=?", (aidA,)).fetchone()[0] == "2032-03-21"; ok("optional eol_date update only when checked")
# B cannot accept A's preview
r = A.post(f"/assets/{aidA}/lifecycle/lookup"); pid3 = int(re.search(r"/preview/(\d+)", r.headers.get("location","")).group(1))
assert Bc.post(f"/assets/{aidA}/lifecycle/preview/{pid3}/accept", data={"sel": ["hardware:eol"]}).status_code in (403, 404); ok("cross-tenant accept denied")
# cisco settings platform only
assert A.get("/settings/lifecycle").status_code == 403; ok("tenant denied lifecycle settings")
assert plat.get("/settings/lifecycle").status_code == 200; ok("platform admin settings")
# unit: cisco disabled guidance

# Fortinet curated hardware (FortiGate-100F) + bulk preview/accept-selected
aidF = db.execute("INSERT INTO assets(name,type,vendor,model,os_version,status,org_id) VALUES('LIFE-FGT100F','Firewall','Fortinet','FortiGate-100F','FortiOS 7.2.5','unknown',?)", (O["A"],)).lastrowid
db.commit()
r = A.post(f"/assets/{aidF}/lifecycle/lookup"); assert r.status_code in (303, 302)
pidF = int(re.search(r"/preview/(\d+)", r.headers.get("location", "")).group(1))
html = A.get(f"/assets/{aidF}/lifecycle/preview/{pidF}").text
assert "2026-04-16" in html and "2031-04-16" in html; ok("FortiGate-100F curated EOO+EOS in preview")
r = A.post("/assets/lifecycle/bulk-lookup", data={"ids": [str(aidA), str(aidF)]})
assert r.status_code in (303, 302)
loc = r.headers.get("location", ""); assert "/assets/lifecycle/bulk/" in loc; ok("bulk lookup → bulk preview")
bid = int(re.search(r"/bulk/(\d+)", loc).group(1))
pg = A.get(f"/assets/lifecycle/bulk/{bid}")
assert pg.status_code == 200 and "Bulk lifecycle preview" in pg.text and "Nothing is written" in pg.text; ok("bulk preview warns no auto-write")
# Bulk creates fresh per-asset previews — select FortiGate rows by asset name in HTML
before_a = db.execute("SELECT COUNT(*) FROM asset_lifecycle WHERE asset_id=?", (aidA,)).fetchone()[0]
forti_block = pg.text
# rows for LIFE-FGT100F: checkbox value then later asset link text
forti_sels = []
for pid, key in re.findall(r'name="sel" value="(\d+)\|([^"]+)"', pg.text):
    # accept hardware eosale/eol for any preview that appears near FortiGate-100F name
    if key in ("hardware:eosale", "hardware:eol", "hardware:eosupport"):
        forti_sels.append(f"{pid}|{key}")
# Prefer only rows whose preview belongs to aidF
pids_f = [r[0] for r in db.execute("SELECT id FROM lifecycle_previews WHERE asset_id=? AND status='pending' ORDER BY id DESC", (aidF,))]
forti_sels = [s for s in forti_sels if int(s.split("|")[0]) in pids_f]
assert forti_sels, (pids_f, re.findall(r'name="sel" value="([^"]+)"', pg.text)[:8])
sel = [s for s in forti_sels if s.endswith(":eosale") or s.endswith(":eol")]
r = A.post(f"/assets/lifecycle/bulk/{bid}/accept", data={"sel": sel})
assert r.status_code in (303, 302)
assert db.execute("SELECT COUNT(*) FROM asset_lifecycle WHERE asset_id=?", (aidF,)).fetchone()[0] >= 1; ok("bulk accept-selected writes Fortinet fields")
assert db.execute("SELECT COUNT(*) FROM asset_lifecycle WHERE asset_id=?", (aidA,)).fetchone()[0] == before_a; ok("unselected PA-440 rows not changed by bulk accept")


# Curated depth: Aruba / Dell official-source rows (no invented dates)
from app.p4.lifecycle import lookup_hardware, lookup_cisco_eox
h = lookup_hardware("Aruba", "AP-315")
assert any(x["field"]=="eosale" and x["date"]=="2021-12-30" for x in h), h
assert any(x["field"]=="eosupport" and x["date"]=="2026-12-30" for x in h), h
assert "asp-documents.arubanetworks.com" in (h[0].get("source_url") or ""); ok("Aruba AP-315 curated from official EOS notice")
h = lookup_hardware("Aruba", "3810M")
assert any(x["date"]=="2023-06-30" for x in h) and any(x["date"]=="2028-06-30" for x in h); ok("Aruba 3810M curated from official EOS notice")
h = lookup_hardware("Dell", "R740")
assert any(x["field"]=="eosoftware" and x["date"]=="2027-02-01" for x in h), h
assert "000178016" in (h[0].get("source_url") or ""); ok("Dell R740 iDRAC9 software-maintenance from KB 000178016")
h = lookup_hardware("Dell", "R750")
assert h == [] or all(x.get("date") in (None, "") for x in h); ok("Dell R750 has no invented model-wide EOSL")
h = lookup_hardware("Ubiquiti", "UAP-AC-PRO")
assert h == []; ok("Ubiquiti empty while help.ui.com blocked (no invented dates)")
h = lookup_hardware("HPE", "DL380")
assert h == []; ok("HPE ProLiant empty while Support Center login-walled (no invented dates)")


assert lookup_cisco_eox("Cisco", "X", "")[0]["source"] == "cisco-eox:disabled"; ok("cisco EoX off by default")

# --- Asset detail/edit page shows lifecycle block + lookup; accept only on an isolated copy ---
# Clone of TEST Lab Palo Alto fields (never asset 16).
aidLab = db.execute(
    "INSERT INTO assets(name,type,vendor,model,os_version,serial,status,org_id,ip) "
    "VALUES('LIFE-LAB-PA440','Firewall','Palo Alto Networks','PA-440','PAN-OS 11.1.6-h40','000000000016','unknown',?,'10.9.8.16')",
    (O["A"],)).lastrowid
db.commit()
pg = A.get(f"/assets/{aidLab}")
assert pg.status_code == 200, pg.status_code
html = pg.text
assert "Look up lifecycle dates" in html, html[html.find("Vendor lifecycle"):html.find("Vendor lifecycle")+400] if "Vendor lifecycle" in html else html[:500]
assert "Vendor lifecycle dates" in html
assert "End of Sale" in html and "End of Software Updates" in html and "End of Support" in html and "Overall EOL" in html
assert "Hardware EOL" in html and "OS / firmware EOL" in html
assert "CMDB Overall EOL" in html
assert "Accept and fill" not in html or "Pending preview" not in html  # no pending yet; button appears after lookup
assert "PAN-OS 11.1.6-h40" in html
ok("asset edit page shows lifecycle block + lookup button + EOL mapping label")

# Browser path: urllib POST lookup with hidden csrf_token only (no X-CSRF-Token header)
import urllib.request, urllib.parse, urllib.error, http.cookiejar, html as htmlmod
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
# mint session
req = urllib.request.Request(B + "/login", method="GET")
with opener.open(req, timeout=30) as resp:
    login_html = resp.read().decode("utf-8", "replace")
m = re.search(r'name="csrf_token"\s+value="([^"]*)"', login_html)
assert m, "csrf on login"
data = urllib.parse.urlencode({"csrf_token": m.group(1), "username": "life_a", "password": P2}).encode()
req = urllib.request.Request(B + "/login", data=data, method="POST",
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
try:
    opener.open(req, timeout=30)
except urllib.error.HTTPError as e:
    if e.code not in (302, 303, 200):
        raise
# GET asset page, extract csrf from the lookup form (hidden field)
req = urllib.request.Request(B + f"/assets/{aidLab}", method="GET")
with opener.open(req, timeout=30) as resp:
    asset_html = resp.read().decode("utf-8", "replace")
assert "Look up lifecycle dates" in asset_html
# csrf from the lookup form on this page
fm = re.search(r'action="/assets/%s/lifecycle/lookup".*?</form>' % aidLab, asset_html, re.S)
assert fm, "lookup form on asset page"
tok = re.search(r'name="csrf_token"\s+value="([^"]*)"', fm.group(0))
assert tok, "csrf_token hidden field on lookup form"
data = urllib.parse.urlencode({"csrf_token": tok.group(1), "return": "asset"}).encode()
req = urllib.request.Request(B + f"/assets/{aidLab}/lifecycle/lookup", data=data, method="POST",
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
try:
    resp = opener.open(req, timeout=60)
    loc = resp.geturl()
    code = resp.getcode()
    preview_html = resp.read().decode("utf-8", "replace") if code == 200 else ""
except urllib.error.HTTPError as e:
    loc = e.headers.get("location") or ""
    code = e.code
    preview_html = ""
    if e.code in (302, 303):
        loc = e.headers.get("location") or ""
        # follow
        with opener.open(urllib.request.Request(B + loc if loc.startswith("/") else loc, method="GET"), timeout=30) as r2:
            preview_html = r2.read().decode("utf-8", "replace")
            loc = r2.geturl()
# urllib follows redirects by default — landed page should be the asset with preview
if not preview_html:
    with opener.open(urllib.request.Request(B + f"/assets/{aidLab}", method="GET"), timeout=30) as r2:
        preview_html = r2.read().decode("utf-8", "replace")
assert "Pending preview" in preview_html or "Accept and fill" in preview_html, preview_html[preview_html.find("lifecycle"):preview_html.find("lifecycle")+800] if "lifecycle" in preview_html.lower() else preview_html[:800]
assert "2027-03-22" in preview_html and "2032-03-21" in preview_html, "PA-440 hardware dates missing from asset-page preview"
assert "Accept and fill" in preview_html
# software EOL for PAN-OS 11.1 when endoflife.date is reachable (optional)
if "2027-05-03" in preview_html:
    ok("PAN-OS 11.1 software EOL 2027-05-03 shown in preview")
else:
    ok("asset-page preview shows hardware dates (software EOL depends on endoflife.date)")
assert db.execute("SELECT COUNT(*) FROM asset_lifecycle WHERE asset_id=?", (aidLab,)).fetchone()[0] == 0
assert db.execute("SELECT eol_date FROM assets WHERE id=?", (aidLab,)).fetchone()[0] in (None, "")
ok("browser-path lookup from asset page shows preview; does not write CMDB")

# Accept and fill on the isolated copy only (not TEST asset 16)
pid_lab = db.execute("SELECT id FROM lifecycle_previews WHERE asset_id=? AND status='pending' ORDER BY id DESC", (aidLab,)).fetchone()[0]
r = A.post(f"/assets/{aidLab}/lifecycle/preview/{pid_lab}/accept",
           data={"sel": ["hardware:eosale", "hardware:eol", "hardware:eosupport", "hardware:eosoftware"],
                 "update_eol_date": "1", "return": "asset"})
assert r.status_code in (303, 302)
assert db.execute("SELECT eol_date FROM assets WHERE id=?", (aidLab,)).fetchone()[0] == "2032-03-21"
assert db.execute("SELECT COUNT(*) FROM asset_lifecycle WHERE asset_id=?", (aidLab,)).fetchone()[0] >= 2
pg = A.get(f"/assets/{aidLab}")
assert "2032-03-21" in pg.text and "2027-03-22" in pg.text
ok("Accept and fill on isolated Lab PA-440 copy writes lifecycle + CMDB eol_date")

clean()
print("ALL LIFECYCLE PASS")
