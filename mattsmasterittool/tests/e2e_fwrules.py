"""Firewall rule analyzer e2e (PAN XML, PAN set via config backup, FortiGate CLI, CSV + hit counts, cleanup change).
Usage: tests/e2e_fwrules.py BASE (MMIT_PWFILE, E2E_DB, E2E_CFG_DIR = server's ITOPS_CFG_FIXTURE_DIR)"""
import os, re, sys, time, json, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db"); FX = os.environ.get("E2E_CFG_DIR", "/tmp/p3/cfgfx"); D = os.path.join(os.path.dirname(__file__), "fixtures")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB); db.row_factory = sqlite3.Row
def fid_of(r): return int(re.search(r"/fwrules/(\d+)", str(r.url)).group(1))
def finds(fid): return {(x["rule"], x["kind"]) for x in json.loads(db.execute("SELECT findings FROM fw_analyses WHERE id=?", (fid,)).fetchone()[0])}
r = c.post("/fwrules/run", data={"fmt": "auto"}, files={"file": ("pan.xml", open(f"{D}/pan_rules.xml", "rb"))}); f = fid_of(r); F = finds(f)
exp = {("any-any", "any-any"), ("block-web1", "shadowed"), ("allow-web1-dup", "redundant"), ("db-any", "permissive"), ("old-rule", "disabled")}
assert exp <= F, F; assert not any(n == "temp-vendor" for n, _ in F), F; ok(f"PAN XML #{f}: any-any, shadowed (group->addr), redundant, permissive, disabled; no false positive")
assert "Recommendations" in r.text and "delete rulebase security rules" in r.text; ok("report with PAN CLI fixes")
hits = "name,hits,last_hit\ntemp-vendor,0,\nallow-web,500,2026-11-01 08:00:00\n"
c.post(f"/fwrules/{f}/hits", files={"file": ("h.csv", hits.encode())}); assert ("temp-vendor", "unused") in finds(f); ok("hit-count CSV -> unused rule")
xml = "<response><result><rule-hit-count><vsys><entry name='vsys1'><rule-base><entry name='security'><rules><entry name='db-any'><hit-count>0</hit-count><last-hit-timestamp>0</last-hit-timestamp></entry></rules></entry></rule-base></entry></vsys></rule-hit-count></result></response>"
c.post(f"/fwrules/{f}/hits", files={"file": ("h.xml", xml.encode())}); assert ("db-any", "unused") in finds(f); ok("PAN rule-hit-count XML -> unused")
fs = json.loads(db.execute("SELECT findings FROM fw_analyses WHERE id=?", (f,)).fetchone()[0]); sel = [str(i) for i, x in enumerate(fs) if x["kind"] in ("shadowed", "any-any")]
r = c.post(f"/fwrules/{f}/change", data={"sel": sel}); cid = int(re.search(r"/changes/(\d+)", str(r.url)).group(1))
ch = db.execute("SELECT * FROM changes WHERE id=?", (cid,)).fetchone(); assert ch["status"] == "Draft" and "block-web1" in ch["description"] and "any-any" in ch["description"] and ch["risk"] == "High"
ok(f"cleanup change #{cid} drafted with selected items + CLI")
# FortiGate
r = c.post("/fwrules/run", data={"fmt": "auto", "text": open(f"{D}/fgt_policy.conf").read()}); F = finds(fid_of(r))
assert ("srv1-ssh (id 2)", "redundant") in F and ("wide-open (id 3)", "any-any") in F and not any(n.startswith("lan-to-srv") for n, _ in F), F; ok("FortiGate CLI: redundant + any-any")
# CSV with hits
r = c.post("/fwrules/run", data={"fmt": "csv"}, files={"file": ("r.csv", open(f"{D}/rules.csv", "rb"))}); F = finds(fid_of(r))
assert {("ssh-mgmt-narrow", "redundant"), ("ssh-mgmt-narrow", "unused"), ("legacy-ftp", "stale")} <= F, F; ok("CSV: redundant, unused, stale (>90 d)")
# PAN set format from a config backup
st = str(int(time.time())); aid = db.execute("INSERT INTO assets(name,type,ip,status) VALUES(?,?,?,'Active')", (f"e2e-pa-{st}", "Firewall", "10.250.0.10")).lastrowid; db.commit()
open(f"{FX}/{aid}.cfg", "w").write("set address h1 ip-netmask 10.5.5.5/32\nset rulebase security rules r1 from trust\nset rulebase security rules r1 to untrust\n"
  "set rulebase security rules r1 source any\nset rulebase security rules r1 destination any\nset rulebase security rules r1 service any\nset rulebase security rules r1 application any\nset rulebase security rules r1 action allow\n"
  "set rulebase security rules r2 from trust\nset rulebase security rules r2 to untrust\nset rulebase security rules r2 source [ 10.0.0.0/8 ]\nset rulebase security rules r2 destination h1\n"
  "set rulebase security rules r2 service service-https\nset rulebase security rules r2 application any\nset rulebase security rules r2 action deny\n")
c.post("/netcfg/targets", data={"asset_id": aid, "vendor": "paloalto", "method": "ssh"}); c.post(f"/netcfg/{aid}/pull")
r = c.post("/fwrules/run", data={"asset_id": aid, "use_backup": "1", "fmt": "auto"}); F = finds(fid_of(r))
assert ("r2", "shadowed") in F and ("r1", "any-any") in F, F; assert "config backup version" in r.text; ok("PAN set format from config backup: shadowed + any-any")
assert "Could not parse" in c.post("/fwrules/run", data={"text": "garbage text"}).text; ok("bad input rejected")
assert "Firewall rules" in c.get("/fwrules").text; ok("list page (title is the menu label, B-73)")
print("ALL FWRULES PASS")
