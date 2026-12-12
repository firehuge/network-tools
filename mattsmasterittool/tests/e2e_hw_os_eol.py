"""Hardware/OS EOL fields and FortiGate-61E lookup preview (accept not clicked on the lab-like row)."""
import os, re, sys, sqlite3, httpx
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", os.environ["ITOPS_DB"])
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
ok = lambda m: print("PASS", m)

c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
r = c.post("/login", data={"username": "admin", "password": pw})
assert r.status_code in (200, 302, 303)

# Lab-like FortiGate-61E isolated copy — look up only, do not accept
aid = db.execute("INSERT INTO assets(name,type,vendor,model,os_version,ip,demo,status) VALUES('LIFE-LAB-FGT61E','Firewall','Fortinet','FortiGate-61E','FortiOS 7.2.8','10.9.9.61',0,'unknown')").lastrowid
db.commit()
r = c.post(f"/assets/{aid}/lifecycle/lookup", data={"return": "asset"})
assert r.status_code in (302, 303), r.status_code
loc = r.headers.get("location") or ""
assert "lifecycle_preview" in loc, loc
r = c.get(loc if loc.startswith("http") else loc)
assert r.status_code == 200
text = r.text
assert "2026-07-15" in text, "expected third-party 61E EOS date in preview"
assert "third-party" in text.lower() or "unofficial" in text.lower()
# not accepted
acc = db.execute("SELECT COUNT(*) n FROM asset_lifecycle WHERE asset_id=?", (aid,)).fetchone()[0]
assert acc == 0
ok("61E lookup preview shows third-party hardware EOS 2026-07-15 and was not accepted")

# browser-ish form: save two EOL fields (httpx still fine; sitecustomize may inject header, but csrf form also present)
r = c.get(f"/assets/{aid}")
assert "Hardware EOL" in r.text and "OS / firmware EOL" in r.text and "Overall EOL" in r.text
r = c.post("/assets/save", data={
    "id": str(aid), "name": "LIFE-LAB-FGT61E", "type": "Firewall", "vendor": "Fortinet",
    "model": "FortiGate-61E", "os_version": "FortiOS 7.2.8", "ip": "10.9.9.61",
    "site": "", "owner_group": "Network", "cost": "0",
    "hw_eol_date": "2026-07-15", "os_eol_date": "2029-01-01", "eol_date": "",
})
assert r.status_code in (302, 303), r.status_code
row = db.execute("SELECT hw_eol_date, os_eol_date, eol_date, is_virtual FROM assets WHERE id=?", (aid,)).fetchone()
assert row["hw_eol_date"] == "2026-07-15" and row["os_eol_date"] == "2029-01-01"
assert row["eol_date"] == "2026-07-15"  # overall = earliest
ok("form save writes Hardware EOL and OS EOL; Overall is the earliest")

# virtual toggle excludes hardware from overall
r = c.post("/assets/save", data={
    "id": str(aid), "name": "LIFE-LAB-FGT61E", "type": "VM", "vendor": "Fortinet",
    "model": "FortiGate-VM64", "os_version": "FortiOS 7.2.8", "ip": "10.9.9.61",
    "site": "", "owner_group": "Network", "cost": "0",
    "is_virtual": "1", "hw_eol_date": "2026-07-15", "os_eol_date": "2029-01-01",
})
row = db.execute("SELECT eol_date, is_virtual, hw_eol_date, os_eol_date FROM assets WHERE id=?", (aid,)).fetchone()
assert int(row["is_virtual"] or 0) == 1
assert row["eol_date"] == "2029-01-01"
ok("virtual toggle excludes Hardware EOL from Overall")
print("ALL HW/OS EOL E2E PASS")
