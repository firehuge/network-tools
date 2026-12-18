"""Linux evidence plans end to end (LS-02), DB-level: drives scanner.compliance_linux with the SSH hop faked (os-release, oscap, and the evidence commands answered from a real EL9 capture).
Checks collection + evaluation + checklist/finding wiring, artifact hashes, human sign-off, sign-off carry-forward, AI gating, and the openscap-engine-sce warning.
Usage: python tests/e2e_linux_evidence.py [BASE]   (BASE unused; uses E2E_DB)"""
import os, re, sys, shutil, tempfile, hashlib
DB = os.environ.get("E2E_DB") or os.environ.get("ITOPS_DB") or "/tmp/p3/itops.db"
os.environ.setdefault("ITOPS_DB", DB)
sys.path.insert(0, ".")
import app.main  # noqa: F401 - load the web app first so the p4 routers register (as in production)
from app import scanner, content, db
from app.db import q, ex
from app.compliance import linux_evidence as le

def ok(m): print("PASS", m)
def fail(m): print("FAIL", m); sys.exit(1)
db.init(); content.init8(); scanner.init9()

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "linux_evidence_el9.txt")
CAP = {}
for m in re.finditer(r"@@@ (\S+) (\S+)\n(.*?)(?=@@@ |\Z)", open(FIX).read(), re.S): CAP[(m.group(1), m.group(2))] = re.sub(r"__RC=\d+\s*$", "", m.group(3))
BY_CMD = {le.build(raw, None): CAP.get((r, op), "") for r, p in le.PLANS.items() for op, raw in p["ops"]}
for _m in re.finditer(r"@@@ (\S+) (\S+)\n(.*?)(?=@@@ |\Z)", open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "linux_fips_el9.txt")).read(), re.S):   # LS-04 FIPS plan runs on every scan
    BY_CMD[le.build(dict(le.FIPS_PLAN["ops"])[_m.group(2)], None)] = re.sub(r"__RC=\d+\s*$", "", _m.group(3))
RULES = sorted(le.PLANS) + ["plain_pass_rule"]
VID = {"crypto_policy_not_overridden": "V-900101", "account_temp_expire_date": "V-900102", "security_patches_up_to_date": "V-900103"}

SSG = os.path.join(scanner.DATA_DIR, "ssg"); os.makedirs(SSG, exist_ok=True)
rules = "".join(f'<Rule id="xccdf_org.ssgproject.content_rule_{k}"><title>{k} title</title>' + (f'<reference href="https://www.cyber.mil/stigs/srg-stig-tools/">{VID[k]}</reference>' if k in VID else "") + "</Rule>" for k in RULES)
open(os.path.join(SSG, "ssg-rl9-ds.xml"), "w").write('<root><platform idref="cpe:/o:rocky:rocky:9"/>' + rules + "</root>")
xml = '<Benchmark><TestResult id="xccdf_e2e_testresult">' + "".join(f'<rule-result idref="xccdf_org.ssgproject.content_rule_{k}" severity="medium"><result>{"pass" if k == "plain_pass_rule" else "notchecked"}</result></rule-result>' for k in RULES) + "</TestResult></Benchmark>"

state = {"sce": True, "priv": True, "cmds": []}
def fake_host_exec(job, a, cmd, cred=None, timeout=300):
    state["cmds"].append(cmd)
    if cmd.startswith("cat /etc/os-release"): return 0, 'ID="rocky"\nVERSION_ID="9.9"\nPRETTY_NAME="Rocky Linux 9.9"\n---\n/usr/bin/oscap\n', ""
    if cmd.startswith("oscap --version"): return 0, "OpenSCAP command line tool (oscap) 1.3.16\n" + ("==== Capabilities added by auto-loaded plugins ====\nSCE Version: 1.0 (from libopenscap_sce.so.33)\n" if state["sce"] else ""), ""
    if cmd.startswith("id -u;"): return 0, ("0\nPRIV_OK\n" if state["priv"] else "1000\n"), ""
    if cmd in BY_CMD: return 0, BY_CMD[cmd], ""
    fail("unexpected remote command (not in the evidence plans): " + cmd[:120])
def fake_oscap(job, a, cred, args, timeout):
    open(args[args.index("--results") + 1], "w").write(xml); return 2, "", ""
scanner.host_exec = fake_host_exec; scanner.oscap_cmd = fake_oscap
scanner.pick_profile = lambda d, want=None: ("xccdf_org.ssgproject.content_profile_stig", "DISA STIG")

class J:
    def __init__(s): s.id = ex("INSERT INTO scan_jobs(name,types,targets) VALUES('e2e-linux-evidence','compliance','')"); s.dir = os.path.join(scanner.SCAN_DIR, f"job{s.id}"); os.makedirs(s.dir, exist_ok=True); s.opts = {}; s.counts = {}; s.logs = []
    def log(s, m): s.logs.append(m)
    def bump(s, k, n=1): pass

sfid, _ = content.save_framework("stig:e2e_linux_evidence", "E2E synthetic STIG", "V1R1", "stig", [dict(ctrl_id=f"RHEL-09-9{i}", vuln_id=v, rule_id=f"SV-9{i}r1_rule", title=v, severity="medium") for i, v in enumerate(VID.values(), 1)], "e2e")
aid = ex("INSERT INTO assets(name,ip) VALUES(?,?)", ("E2E-LE-rocky", "192.0.2.91")); ex("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aid, sfid))
A = lambda: dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True))
def stat(rule):
    fw = q("SELECT f.id FROM frameworks f JOIN asset_frameworks af ON af.framework_id=f.id WHERE af.asset_id=? AND f.key LIKE 'ssg:%'", (aid,), one=True)["id"]
    r = q("SELECT k.status FROM checklist k JOIN fw_controls c ON c.id=k.control_pk WHERE k.asset_id=? AND c.framework_id=? AND c.ctrl_id=?", (aid, fw, rule), one=True); return r and r["status"]
latest = lambda rule: q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? ORDER BY id DESC LIMIT 1", (aid, rule), one=True)

j1 = J(); scanner.compliance_linux(j1, A(), None)
rows = {r["rule"]: r for r in q("SELECT * FROM linux_evid_results WHERE asset_id=? AND job_id=? AND rule!=?", (aid, j1.id, le.FIPS_RULE))}
if set(rows) != set(le.PLANS): fail(f"expected a result for each of the 11 notchecked rules, got {sorted(rows)}")
want = {"crypto_policy_not_overridden": "pass", "ssh_keys_passphrase_protected": "pass", "security_patches_up_to_date": "fail", "accounts_user_home_paths_only": "pass", "configured_firewalld_default_deny": "fail",
        "libreswan_approved_tunnels": "na", "sssd_has_trust_anchor": "na", "auditd_audispd_configure_sufficiently_large_partition": "pass", "account_temp_expire_date": "review", "configure_firewalld_ports": "review", "encrypt_partitions": "attest"}
if {k: v["verdict"] for k, v in rows.items()} != want: fail(f"verdicts differ: { {k: v['verdict'] for k, v in rows.items()} }")
ok("all 11 notchecked rules collected and evaluated (8 automated: 4 pass, 2 fail, 2 N/A; 2 needs review; 1 attestation)")
if q("SELECT 1 FROM findings WHERE asset_id=? AND ref='oscap-sce-missing'", (aid,)): fail("SCE warning raised although the engine is present")
if not any("plain_pass_rule" not in c for c in state["cmds"]): fail("no commands ran")
ok("openscap-engine-sce present: no warning")

if (stat("crypto_policy_not_overridden"), stat("security_patches_up_to_date"), stat("libreswan_approved_tunnels"), stat("account_temp_expire_date"), stat("encrypt_partitions")) != ("NotAFinding", "Open", "Not_Applicable", "Not_Reviewed", "Not_Reviewed"):
    fail("checklist statuses wrong")
cl = {r["ctrl_id"]: r["status"] for r in q("SELECT c.ctrl_id, k.status FROM checklist k JOIN fw_controls c ON c.id=k.control_pk WHERE k.asset_id=? AND c.framework_id=?", (aid, sfid))}
if cl.get("RHEL-09-91") != "NotAFinding" or cl.get("RHEL-09-93") != "Open" or "RHEL-09-92" in cl and cl["RHEL-09-92"] == "NotAFinding": fail(f"DISA STIG rows not filled from evidence: {cl}")
ok("checklist: pass -> NotAFinding, fail -> Open, N/A -> Not_Applicable, review/attest stay Not_Reviewed; DISA STIG rows filled by V-ID")
det = q("SELECT * FROM linux_evid_results WHERE id=?", (rows["account_temp_expire_date"]["id"],), one=True)
if "NEEDS REVIEW" not in (q("SELECT finding_details d FROM checklist k JOIN fw_controls c ON c.id=k.control_pk WHERE k.asset_id=? AND c.ctrl_id='account_temp_expire_date'", (aid,), one=True) or {}).get("d", ""): fail("review row has no 'NEEDS REVIEW' note")

n = 0
for it in q("SELECT i.* FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id WHERE r.asset_id=? AND r.job_id=?", (aid, j1.id)):
    b = open(it["path"], "rb").read(); n += 1
    if hashlib.sha256(b).hexdigest() != it["sha256"] or not it["ts"] or it["size"] != len(b): fail(f"artifact hash/ts mismatch for {it['op']}")
if n < 12: fail(f"expected >= 12 artifacts, got {n}")
ok(f"{n} raw artifacts stored with SHA-256, size and timestamp (hashes re-verified from disk)")

f = q("SELECT id, status, evidence FROM findings WHERE asset_id=? AND source='linux-evidence' AND ref='security_patches_up_to_date'", (aid,), one=True)
if not f or not q("SELECT 1 FROM finding_evidence WHERE finding_id=?", (f["id"],), one=True): fail("failed rule has no finding with attached evidence")
if q("SELECT 1 FROM findings WHERE asset_id=? AND source='linux-evidence' AND ref IN ('crypto_policy_not_overridden','account_temp_expire_date')", (aid,)): fail("pass/review rules must not create findings")
ok("failed rules get a finding with the collected evidence attached; pass/review rules create none")

if latest("account_temp_expire_date")["ai_verdict"]: fail("AI used although it is off by default")
ok("AI off by default: review row carries no AI output")
try: le.signoff(rows["account_temp_expire_date"]["id"], "isso1", "pass", "  "); fail("sign-off accepted without a note")
except ValueError: pass
le.signoff(rows["account_temp_expire_date"]["id"], "isso1", "pass", "svcadmin is the service account, no temporary accounts")
if stat("account_temp_expire_date") != "NotAFinding" or le.effective(latest("account_temp_expire_date")) != "pass": fail("sign-off did not set the checklist")
le.signoff(rows["encrypt_partitions"]["id"], "isso1", "pass", "volume encryption attested via hypervisor evidence ticket")
if stat("encrypt_partitions") != "NotAFinding": fail("attestation did not set the checklist")
ok("human sign-off (note required) sets the checklist for the review and attestation rows")

j2 = J(); state["cmds"].clear(); scanner.compliance_linux(j2, A(), None)
r2 = latest("account_temp_expire_date")
if r2["job_id"] != j2.id or r2["signoff_by"] != "isso1" or stat("account_temp_expire_date") != "NotAFinding": fail("identical evidence should carry the sign-off forward")
ok("re-scan with identical evidence carries the sign-off forward (no new review needed)")

for k, v in (("linux_ai_enabled", "1"), ("linux_ai_endpoint", "http://127.0.0.1:9/v1/chat/completions"), ("linux_ai_model", "local-test")): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
le.AI_POST = lambda u, b: '{"verdict":"pass","reasoning":"single service account"}'
BY_CMD_KEY = [k for k in BY_CMD if "chage" in k][0]; BY_CMD[BY_CMD_KEY] = BY_CMD[BY_CMD_KEY].replace("never", "never ") + "\n"
j3 = J(); scanner.compliance_linux(j3, A(), None); r3 = latest("account_temp_expire_date")
if r3["verdict"] != "review" or r3["ai_verdict"] != "pass" or r3["signoff_by"] or le.effective(r3) != "review": fail(f"AI proposal must stay a proposal: {dict(r3)}")
if latest("configure_firewalld_ports")["ai_verdict"] != "pass": fail("AI-assisted firewall rule did not get a proposal")
if latest("crypto_policy_not_overridden")["ai_verdict"]: fail("AI used on an automated rule")
ok("AI on: proposal + reasoning stored beside the evidence, verdict stays 'needs review', automated rules never use AI")

state["sce"] = False; j4 = J(); scanner.compliance_linux(j4, A(), None)
w = q("SELECT title, severity FROM findings WHERE asset_id=? AND ref='oscap-sce-missing'", (aid,), one=True)
if not w or "openscap-engine-sce" not in w["title"] or not any("WARNING" in l and "openscap-engine-sce" in l for l in j4.logs): fail("missing SCE engine not flagged")
if "openscap-engine-sce missing" not in q("SELECT summary FROM asset_scan WHERE asset_id=?", (aid,), one=True)["summary"]: fail("scan summary does not mention the missing SCE engine")
ok("missing openscap-engine-sce: job warning, finding with install advice, scan summary note")

state["sce"] = True; state["priv"] = False; j5 = J(); scanner.compliance_linux(j5, A(), None)
if latest("crypto_policy_not_overridden")["verdict"] != "review" or "root privilege" not in latest("crypto_policy_not_overridden")["reason"] or latest("security_patches_up_to_date")["verdict"] != "fail": fail("no-sudo scan must not turn missing privilege into a pass")
if not any("no root/sudo" in l for l in j5.logs): fail("no warning for a credential without sudo")
state["priv"] = True; scanner.compliance_linux(J(), A(), None)   # back to a normal scan so the page shows the AI proposals again
ok("credential without root/sudo: privileged rules become 'needs review' (never pass), unprivileged ones still evaluated, job warning")

# ---- routes (page, artifact download, sign-off, settings) with the user dependency overridden; CSRF header sent as the browser does ----
from fastapi.testclient import TestClient
from app.main import app, user
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)", ("e2e_le_admin", db.hashpw("E2e-Le-Admin-Pass-1"), "e2e_le_admin", "", "Admin,ISSO"))   # sign-off is e-signed: the signer must be a real account with a password
app.dependency_overrides[user] = lambda: dict(username="e2e_le_admin", is_admin=True, is_platform_admin=True, groups="Admin,ISSO", role="Admin")
c = TestClient(app, base_url="http://testserver", follow_redirects=False)
pg = c.get(f"/linux-evidence?asset_id={aid}"); H = {"Origin": "http://testserver", "X-CSRF-Token": c.cookies.get("csrf_token") or ""}
if pg.status_code != 200 or "LNX-LUKS" not in pg.text or "AI proposal (not final)" not in pg.text: fail(f"evidence page does not show the results / AI proposal ({pg.status_code})")
it = q("SELECT i.id, i.sha256 FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id WHERE r.asset_id=? LIMIT 1", (aid,), one=True); dl = c.get(f"/linux-evidence/item/{it['id']}")
if dl.status_code != 200 or dl.headers.get("x-evidence-sha256") != it["sha256"] or "# command:" not in dl.text: fail("artifact download")
rid = latest("configure_firewalld_ports")["id"]
if "required" not in c.post(f"/linux-evidence/{rid}/signoff", data=dict(decision="pass", note="", password="E2e-Le-Admin-Pass-1"), headers=H).headers["location"]: fail("route accepted a sign-off without a note")
c.post(f"/linux-evidence/{rid}/signoff", data=dict(decision="fail", note="8480/tcp not approved", password="E2e-Le-Admin-Pass-1"), files={"file": ("ticket.txt", b"ticket 1")}, headers=H)
if le.effective(latest("configure_firewalld_ports")) != "fail" or not q("SELECT 1 FROM linux_evid_items WHERE result_id=? AND op='attachment:ticket.txt'", (rid,), one=True): fail("route sign-off / attachment")
if "http" not in c.post("/linux-evidence/settings", data=dict(linux_ai_endpoint="ftp://x"), headers=H).headers["location"].replace("%20", " "): fail("settings accepted a non-http endpoint")
app.dependency_overrides[user] = lambda: dict(username="e2e_le_nobody", is_admin=False, is_platform_admin=False, groups="", role="")
if c.get("/linux-evidence").status_code != 403: fail("evidence page open to users without a compliance role")
app.dependency_overrides.clear()
ok("routes: page, artifact download with hash header, sign-off (note required, attachment kept), settings validation, role gate")
print("ALL LINUX EVIDENCE E2E PASS")
