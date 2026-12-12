"""Per-system remediation rule drives POA&M (OSCAL deadline), eMASS export and ConMon overdue. ISSO only; validation; audited;
legacy systems are warned. Usage: BASE."""
import os, re, sys, json, sqlite3, datetime as dt, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B}); c.post("/login", data={"username": u, "password": p}); return c
def clean():
    db.execute("DELETE FROM findings WHERE title LIKE 'RP-%'"); db.execute("DELETE FROM grc_sys_assets WHERE system_id IN (SELECT id FROM grc_systems WHERE name LIKE 'RP %')")
    db.execute("DELETE FROM grc_systems WHERE name LIKE 'RP %'"); db.execute("DELETE FROM assets WHERE name LIKE 'RP-%'")
    db.execute("DELETE FROM cves WHERE cve_id='CVE-2099-7001'"); db.execute("DELETE FROM users WHERE username='rp_net'"); db.commit()
clean()
adm = C("admin", pw)
assert adm.post("/grc/systems", data={"name": "RP Payroll", "acronym": "RPP"}).status_code == 303
S = db.execute("SELECT id, remed_policy FROM grc_systems WHERE name='RP Payroll'").fetchone(); sid = S["id"]
assert S["remed_policy"] is None; t = adm.get(f"/grc/{sid}").text
assert "Remediation deadlines" in t and 'value="bod2604" selected' in t and "old fixed windows (30/90/180" not in t; ok("new system starts on BOD 26-04")
aid = db.execute("INSERT INTO assets(name,type,ip,public_exposed) VALUES('RP-SRV','Server','10.9.9.9',1)").lastrowid
db.execute("INSERT INTO cves(cve_id,summary,kev,kev_added,automatable,tech_impact,source) VALUES('CVE-2099-7001','rp',1,'2026-10-01','no','partial','cisa-kev')")
fc = db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,cve,first_seen) VALUES(?,'nessus','1','RP-kev','Moderate','Open','cve','CVE-2099-7001','2026-10-05')", (aid,)).lastrowid
fn = db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,first_seen) VALUES(?,'stig','V-9','RP-config','High','Open','config','2026-10-01')", (aid,)).lastrowid
db.commit(); adm.post(f"/grc/{sid}/assets", data={"asset_ids": [aid]})
def deadlines():
    j = adm.get(f"/grc/{sid}/export/poam.json").json()
    out = {}
    for it in j["plan-of-action-and-milestones"]["poam-items"]:
        for r in j["plan-of-action-and-milestones"].get("risks", []):
            pass
    for r in j["plan-of-action-and-milestones"].get("risks", []):
        out[r["title"] if "title" in r else r.get("description", "")] = (r.get("deadline") or "")[:10]
    return out, j
d, j = deadlines(); blob = json.dumps(j)
assert "2026-10-15" in blob, "BOD 26-04 KEV internet partial = 14 days from KEV date"; ok("BOD 26-04: KEV CVE due 14 days after KEV date in OSCAL POA&M")
assert "2026-10-31" in blob; ok("BOD 26-04: non-CVE finding uses fallback High 30")
# FedRAMP 2026 class C: Moderate -> PAIN-3, LEV (KEV) + IRV -> 16 days from first found 10-05 = 10-21; KEV BOD date 10-15 is earlier -> 10-15
assert adm.post(f"/grc/{sid}/policy", data={"remed_policy": "fedramp2026", "fedramp_class": "C"}).status_code == 303
blob = json.dumps(deadlines()[1]); assert "2026-10-15" in blob; ok("FedRAMP 2026: KEV never later than BOD 26-04")
# High config finding: PAIN-4, not LEV -> class C 64 days from 10-01 = 12-04
assert "2026-12-04" in blob; ok("FedRAMP 2026 class C: PAIN-4 not likely exploitable = 64 days")
assert adm.post(f"/grc/{sid}/policy", data={"remed_policy": "custom", "c_critical": "5", "c_high": "10", "c_moderate": "20", "c_low": "40"}).status_code == 303
blob = json.dumps(deadlines()[1]); assert "2026-10-25" in blob and "2026-10-11" in blob; ok("custom days per severity")
assert adm.post(f"/grc/{sid}/policy", data={"remed_policy": "custom", "c_critical": "0", "c_high": "10", "c_moderate": "20", "c_low": "40"}).status_code == 400; ok("custom days validated")
assert adm.post(f"/grc/{sid}/policy", data={"remed_policy": "fedramp2026", "fedramp_class": "Z"}).status_code == 400; ok("class validated")
assert adm.post(f"/grc/{sid}/policy", data={"remed_policy": "nope"}).status_code == 400
assert adm.post(f"/grc/{sid}/policy", data={"remed_policy": "legacy"}).status_code == 303
t = adm.get(f"/grc/{sid}").text; assert "still uses the old fixed windows" in t; ok("legacy system warned on system page")
t = adm.get(f"/conmon?sid={sid}&month=2026-11").text; assert "Old fixed windows" in t and "pick a current rule" in t; ok("ConMon names the rule and links to change it")
db.execute("UPDATE findings SET milestone='2027-02-02' WHERE id=?", (fn,)); db.commit()
assert "2027-02-02" in json.dumps(deadlines()[1]); ok("milestone date wins")
P = "Rp-Net-Pass-55!"; adm.post("/users/save", data={"username": "rp_net", "password": P, "name": "rp", "email": "rp@e2e.local", "groups": "Network"})
assert C("rp_net", P).post(f"/grc/{sid}/policy", data={"remed_policy": "bod2604"}).status_code == 403; ok("only ISSO changes the rule")
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE ?", (f"GRC: system #{sid} remediation policy%",)).fetchone()[0] >= 3; ok("rule changes are audited")
x = adm.get(f"/grc/{sid}/export/emass-poam.xlsx"); assert x.status_code == 200; ok("eMASS POA&M export still builds")
clean(); print("REMEDIATION POLICY ALL OK")
