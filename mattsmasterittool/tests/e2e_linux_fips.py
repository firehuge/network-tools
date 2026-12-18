"""Linux FIPS posture end to end (LS-04), DB-level: drives scanner.compliance_linux with the SSH hop faked and answered from the real EL9 FIPS capture (FIPS off), then a FIPS-on variant.
Checks artifacts + hashes, the High finding, FIPS-01 / STIG V-ID / SSG rule / NIST SC-13 mapping, the scan summary, closing the finding when FIPS is on, and the unreadable case.
Usage: python tests/e2e_linux_fips.py [BASE]   (BASE unused; uses E2E_DB)"""
import os, re, sys, hashlib
DB = os.environ.get("E2E_DB") or os.environ.get("ITOPS_DB") or "/tmp/p3/itops.db"
os.environ.setdefault("ITOPS_DB", DB)
sys.path.insert(0, ".")
import app.main  # noqa: F401
from app import scanner, content, db
from app.db import q, ex
from app.compliance import linux_evidence as le

def ok(m): print("PASS", m)
def fail(m): print("FAIL", m); sys.exit(1)
db.init(); content.init8(); scanner.init9()
HERE = os.path.dirname(os.path.abspath(__file__))
CAP = {}
for m in re.finditer(r"@@@ (\S+) (\S+)\n(.*?)(?=@@@ |\Z)", open(os.path.join(HERE, "fixtures", "linux_fips_el9.txt")).read(), re.S): CAP[m.group(2)] = re.sub(r"__RC=\d+\s*$", "", m.group(3))
FIPS_CMDS = {le.build(c, None): op for op, c in le.FIPS_PLAN["ops"]}
state = {"mode": "off", "cmds": []}
def fips_out(op):
    t = CAP[op]
    if state["mode"] == "on":
        t = t.replace("fips_enabled=0", "fips_enabled=1").replace(" rd.lvm", " fips=1 rd.lvm").replace("DEFAULT\n", "FIPS\n")
    if state["mode"] == "unreadable" and op == "kernel": t = t.replace("fips_enabled=0", "fips_enabled=cat: /proc/sys/crypto/fips_enabled: No such file or directory")
    return t

SSG = os.path.join(scanner.DATA_DIR, "ssg"); os.makedirs(SSG, exist_ok=True)
open(os.path.join(SSG, "ssg-rl9-ds.xml"), "w").write('<root><platform idref="cpe:/o:rocky:rocky:9"/>'
    '<Rule id="xccdf_org.ssgproject.content_rule_sysctl_crypto_fips_enabled"><title>Set kernel parameter crypto.fips_enabled to 1</title><reference href="https://www.cyber.mil/stigs/srg-stig-tools/">V-258230</reference></Rule>'
    '<Rule id="xccdf_org.ssgproject.content_rule_plain_rule"><title>plain</title></Rule></root>')
xml = ('<Benchmark><TestResult id="xccdf_e2e_testresult"><rule-result idref="xccdf_org.ssgproject.content_rule_sysctl_crypto_fips_enabled" severity="high"><result>fail</result></rule-result>'
       '<rule-result idref="xccdf_org.ssgproject.content_rule_plain_rule" severity="medium"><result>pass</result></rule-result></TestResult></Benchmark>')

def fake_host_exec(job, a, cmd, cred=None, timeout=300):
    state["cmds"].append(cmd)
    if cmd.startswith("cat /etc/os-release"): return 0, 'ID="rocky"\nVERSION_ID="9.9"\nPRETTY_NAME="Rocky Linux 9.9"\n---\n/usr/bin/oscap\n', ""
    if cmd.startswith("oscap --version"): return 0, "OpenSCAP command line tool (oscap) 1.3.16\nSCE Version: 1.0\n", ""
    if cmd.startswith("id -u;"): return 0, "0\nPRIV_OK\n", ""
    if cmd in FIPS_CMDS: return 0, fips_out(FIPS_CMDS[cmd]), ""
    fail("unexpected remote command: " + cmd[:100])
def fake_oscap(job, a, cred, args, timeout):
    open(args[args.index("--results") + 1], "w").write(xml); return 2, "", ""
scanner.host_exec = fake_host_exec; scanner.oscap_cmd = fake_oscap
scanner.pick_profile = lambda d, want=None: ("xccdf_org.ssgproject.content_profile_stig", "DISA STIG")

class J:
    def __init__(s): s.id = ex("INSERT INTO scan_jobs(name,types,targets) VALUES('e2e-linux-fips','compliance','')"); s.dir = os.path.join(scanner.SCAN_DIR, f"job{s.id}"); os.makedirs(s.dir, exist_ok=True); s.opts = {}; s.counts = {}; s.logs = []
    def log(s, m): s.logs.append(m)
    def bump(s, k, n=1): pass

fips_fw = q("SELECT id FROM frameworks WHERE key='fips:140-3'", one=True)["id"]
stig_fw, _ = content.save_framework("stig:e2e_linux_fips", "E2E synthetic STIG", "V1R1", "stig", [dict(ctrl_id="RHEL-09-600001", vuln_id="V-258230", rule_id="SV-1r1_rule", title="fips", severity="high")], "e2e")
nist_fw, _ = content.save_framework("nist:e2e_linux_fips", "E2E synthetic NIST", "r5", "nist", [dict(ctrl_id="SC-13", vuln_id="", rule_id="", title="Cryptographic Protection", severity="medium"), dict(ctrl_id="SC-12", vuln_id="", rule_id="", title="Key Management", severity="medium")], "e2e")
aid = ex("INSERT INTO assets(name,ip) VALUES(?,?)", ("E2E-FIPS-rocky", "192.0.2.93"))
for fw in (fips_fw, stig_fw, nist_fw): ex("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aid, fw))
A = lambda: dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True))
def st(fw, ctrl):
    r = q("SELECT k.status, k.finding_details FROM checklist k JOIN fw_controls c ON c.id=k.control_pk WHERE k.asset_id=? AND c.framework_id=? AND c.ctrl_id=?", (aid, fw, ctrl), one=True); return r and r["status"]
latest = lambda: q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? ORDER BY id DESC LIMIT 1", (aid, le.FIPS_RULE), one=True)
finding = lambda: q("SELECT * FROM findings WHERE asset_id=? AND source='linux-evidence' AND ref=?", (aid, le.FIPS_RULE), one=True)
summary = lambda: q("SELECT summary FROM asset_scan WHERE asset_id=?", (aid,), one=True)["summary"]

j1 = J(); scanner.compliance_linux(j1, A(), None)
r = latest()
if not r or r["verdict"] != "fail" or "FIPS mode is OFF" not in r["reason"]: fail(f"FIPS off should fail: {r and dict(r)}")
if not any("FIPS posture" in l for l in j1.logs): fail("job log has no FIPS line")
ok("FIPS off (real EL9 capture): verdict fail with a clear reason, logged")
items = q("SELECT * FROM linux_evid_items WHERE result_id=?", (r["id"],))
if sorted(i["op"] for i in items) != ["kernel", "openssl", "policy"]: fail("expected 3 artifacts")
for i in items:
    if hashlib.sha256(open(i["path"], "rb").read()).hexdigest() != i["sha256"] or not i["ts"]: fail("artifact hash/timestamp")
ok("3 raw artifacts (kernel, policy, openssl) stored with SHA-256 and timestamp")
f = finding()
if not f or f["status"] != "Open" or f["severity"] != "High" or "FIPS mode is not enabled" not in f["title"] or "does not enable FIPS" not in (f["solution"] or ""): fail(f"finding: {f and dict(f)}")
if not q("SELECT 1 FROM finding_evidence WHERE finding_id=?", (f["id"],), one=True): fail("finding has no evidence attached")
if f["remed"]: fail("FIPS finding must not carry an automated fix")
ok("High finding 'FIPS mode is not enabled ...' with evidence attached and no automated fix")
ssg = q("SELECT f.id FROM frameworks f JOIN asset_frameworks x ON x.framework_id=f.id WHERE x.asset_id=? AND f.key LIKE 'ssg:%'", (aid,), one=True)["id"]
got = dict(fips01=st(fips_fw, "FIPS-01"), stig=st(stig_fw, "RHEL-09-600001"), ssg=st(ssg, "sysctl_crypto_fips_enabled"), sc13=st(nist_fw, "SC-13"), sc12=st(nist_fw, "SC-12"))
if got["fips01"] != "Open" or got["stig"] != "Open" or got["ssg"] != "Open" or got["sc13"] != "Open" or got["sc12"] is not None: fail(f"mapping: {got}")
ok("mapped: FIPS-01 Open, DISA STIG row by V-ID Open, SSG rule row Open, NIST SC-13 Open (SC-12 untouched)")
if "; FIPS OFF" not in summary(): fail("summary: " + summary())
ok("scan summary says FIPS OFF")

state["mode"] = "on"; j2 = J(); scanner.compliance_linux(j2, A(), None)
if latest()["verdict"] != "pass" or finding()["status"] != "Fixed": fail("FIPS on should pass and close the finding")
if st(fips_fw, "FIPS-01") != "NotAFinding" or st(nist_fw, "SC-13") != "NotAFinding" or "; FIPS ON" not in summary(): fail(f"FIPS on mapping/summary: {st(fips_fw,'FIPS-01')} {summary()}")
ok("FIPS on: pass, finding closed, FIPS-01 and SC-13 Not a Finding, summary FIPS ON")

state["mode"] = "unreadable"; j3 = J(); scanner.compliance_linux(j3, A(), None)
if latest()["verdict"] != "fail" or "; FIPS OFF" not in summary(): fail(f"missing kernel flag: {latest()['verdict']} {summary()}")
ok("missing /proc/sys/crypto/fips_enabled with no fips=1 on the command line: deterministically off (fail), summary FIPS OFF")

from fastapi.testclient import TestClient
from app.main import app, user
app.dependency_overrides[user] = lambda: dict(username="e2e_fips_admin", is_admin=True, is_platform_admin=True, groups="Admin", role="Admin")
c = TestClient(app, base_url="http://testserver")
pg = c.get(f"/linux-evidence?asset_id={aid}"); ap = c.get(f"/assets/{aid}")
if pg.status_code != 200 or "LNX-FIPS" not in pg.text: fail(f"evidence page does not list the FIPS plan ({pg.status_code})")
if ap.status_code != 200 or "FIPS off" not in ap.text.lower() and "FIPS OFF" not in ap.text: fail(f"asset page does not show the FIPS pill ({ap.status_code})")
app.dependency_overrides.clear()
ok("evidence page lists LNX-FIPS; asset page shows the FIPS status pill")
print("ALL LINUX FIPS E2E PASS")
