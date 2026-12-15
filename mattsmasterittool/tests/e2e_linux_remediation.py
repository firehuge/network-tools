"""Per-finding Linux remediation end to end (LS-03), DB + routes: drives scanner.compliance_linux with the SSH hop and the oscap fix generation faked, then checks
per-rule playbooks on findings, risk gates, export of only the selected rules, the admin + confirm gate on the change, and that nothing is applied.
Usage: python tests/e2e_linux_remediation.py [BASE]   (BASE unused; uses E2E_DB)"""
import os, re, sys, subprocess, types
DB = os.environ.get("E2E_DB") or os.environ.get("ITOPS_DB") or "/tmp/p3/itops.db"
os.environ.setdefault("ITOPS_DB", DB)
sys.path.insert(0, ".")
import app.main  # noqa: F401 - load the web app first so the p4 routers register (as in production)
from app import scanner, content, db
from app.db import q, ex
from app.compliance import linux_evidence as le, linux_remediation as lr

def ok(m): print("PASS", m)
def fail(m): print("FAIL", m); sys.exit(1)
db.init(); content.init8(); scanner.init9()
HERE = os.path.dirname(os.path.abspath(__file__)); FX = os.path.join(HERE, "fixtures")
YML, SH = os.path.join(FX, "linux_fix_sample.yml"), os.path.join(FX, "linux_fix_sample.sh")
CAP = {}
for m in re.finditer(r"@@@ (\S+) (\S+)\n(.*?)(?=@@@ |\Z)", open(os.path.join(FX, "linux_evidence_el9.txt")).read(), re.S): CAP[(m.group(1), m.group(2))] = re.sub(r"__RC=\d+\s*$", "", m.group(3))
BY_CMD = {le.build(raw, None): CAP[(r, op)] for r, p in le.PLANS.items() for op, raw in p["ops"]}
for _m in re.finditer(r"@@@ (\S+) (\S+)\n(.*?)(?=@@@ |\Z)", open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "linux_fips_el9.txt")).read(), re.S):   # LS-04 FIPS plan runs on every scan
    BY_CMD[le.build(dict(le.FIPS_PLAN["ops"])[_m.group(2)], None)] = re.sub(r"__RC=\d+\s*$", "", _m.group(3))
FAIL = ["package_aide_installed", "sshd_set_idle_timeout", "configure_crypto_policy", "kernel_module_foo_disabled", "bash_only_rule", "no_fix_rule"]
NOTCHECKED = ["security_patches_up_to_date", "configured_firewalld_default_deny", "ssh_keys_passphrase_protected", "encrypt_partitions"]

SSG = os.path.join(scanner.DATA_DIR, "ssg"); os.makedirs(SSG, exist_ok=True)
open(os.path.join(SSG, "ssg-rl9-ds.xml"), "w").write('<root><platform idref="cpe:/o:rocky:rocky:9"/>' + "".join(f'<Rule id="xccdf_org.ssgproject.content_rule_{k}"><title>{k} title</title></Rule>' for k in FAIL + NOTCHECKED) + "</root>")
xml = '<Benchmark><TestResult id="xccdf_e2e_testresult">' + "".join(f'<rule-result idref="xccdf_org.ssgproject.content_rule_{k}" severity="medium"><result>{"fail" if k in FAIL else "notchecked"}</result></rule-result>' for k in FAIL + NOTCHECKED) + "</TestResult></Benchmark>"

def fake_host_exec(job, a, cmd, cred=None, timeout=300):
    if cmd.startswith("cat /etc/os-release"): return 0, 'ID="rocky"\nVERSION_ID="9.9"\nPRETTY_NAME="Rocky Linux 9.9"\n---\n/usr/bin/oscap\n', ""
    if cmd.startswith("oscap --version"): return 0, "OpenSCAP command line tool (oscap) 1.3.16\nSCE Version: 1.0\n", ""
    if cmd.startswith("id -u;"): return 0, "0\nPRIV_OK\n", ""
    if cmd in BY_CMD: return 0, BY_CMD[cmd], ""
    fail("unexpected remote command: " + cmd[:100])
def fake_oscap(job, a, cred, args, timeout):
    open(args[args.index("--results") + 1], "w").write(xml); return 2, "", ""
scanner.host_exec = fake_host_exec; scanner.oscap_cmd = fake_oscap
scanner.pick_profile = lambda d, want=None: ("xccdf_org.ssgproject.content_profile_stig", "DISA STIG")
class SP:   # oscap's own fix generation is answered from the synthetic fixtures; everything else is the real subprocess
    def __getattr__(s, n): return getattr(subprocess, n)
    def run(s, cmd, *a, **k):
        if cmd[:4] == ["oscap", "xccdf", "generate", "fix"]:
            ft = cmd[cmd.index("--fix-type") + 1]; open(cmd[cmd.index("--output") + 1], "w").write(open(YML if ft == "ansible" else SH).read()); return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.run(cmd, *a, **k)
scanner.subprocess = SP()

class J:
    def __init__(s): s.id = ex("INSERT INTO scan_jobs(name,types,targets) VALUES('e2e-linux-remed','compliance','')"); s.dir = os.path.join(scanner.SCAN_DIR, f"job{s.id}"); os.makedirs(s.dir, exist_ok=True); s.opts = {}; s.counts = {}; s.logs = []
    def log(s, m): s.logs.append(m)
    def bump(s, k, n=1): pass
aid = ex("INSERT INTO assets(name,ip) VALUES(?,?)", ("E2E-LR-rocky", "192.0.2.92")); j = J()
scanner.compliance_linux(j, dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True)), None)
F = {r["ref"]: r for r in q("SELECT * FROM findings WHERE asset_id=? AND source IN ('oscap','linux-evidence')", (aid,))}
FX = {r["rule"]: r for r in q("SELECT * FROM linux_fixes WHERE asset_id=?", (aid,))}

want = {"package_aide_installed": "confirm", "sshd_set_idle_timeout": "confirm", "configure_crypto_policy": "excluded", "kernel_module_foo_disabled": "confirm", "bash_only_rule": "ok", "no_fix_rule": "blocked",
        "security_patches_up_to_date": "confirm", "configured_firewalld_default_deny": "confirm"}
if {k: FX[k]["gate"] for k in want if k in FX} != want: fail(f"gates: { {k: v['gate'] for k, v in FX.items()} }")
if "ssh_keys_passphrase_protected" in F or "encrypt_partitions" in F: fail("passing / attestation rules must not create findings")
ok("scan stores a per-rule fix for each failed rule and each failing evidence rule, with the right risk gate")
for k, f in F.items():
    if k in ("bash_only_rule", "no_fix_rule", "fips_mode_enabled"):
        if f["remed"]: fail(f"{k} has no Ansible fix but remed={f['remed']}")
        continue
    body = open(f["remed"]).read()
    if k != "package_aide_installed" and "aide" in body.lower() and k != "kernel_module_foo_disabled": fail(f"{k} playbook contains another rule's tasks")
    if not f["remed"].startswith(os.path.realpath(scanner.SCAN_DIR)) and not f["remed"].startswith(scanner.SCAN_DIR): fail("playbook outside the scans dir (runner would refuse it)")
if "sshd_idle" in open(F["package_aide_installed"]["remed"]).read() or "ClientAlive" in open(F["package_aide_installed"]["remed"]).read(): fail("aide playbook has the sshd rule")
if "update-crypto-policies" not in open(F["configure_crypto_policy"]["remed"]).read(): fail("crypto playbook missing")
ok("each finding's playbook (finding.remed) holds only its own rule; rules without an Ansible fix have none")

from fastapi.testclient import TestClient
from app.main import app, user
def as_user(name, admin):
    app.dependency_overrides[user] = lambda: dict(username=name, is_admin=admin, is_platform_admin=admin, groups="Admin,ISSO,Server" if admin else "Server", group_list=["Server"], role="Admin" if admin else "Server")
c = TestClient(app, base_url="http://testserver", follow_redirects=False)
as_user("e2e_lr_admin", True); c.get("/linux-remediation"); H = {"Origin": "http://testserver", "X-CSRF-Token": c.cookies.get("csrf_token") or ""}
pg = c.get(f"/findings/{F['sshd_set_idle_timeout']['id']}/fix")
if pg.status_code != 200 or "lock operators out" not in pg.text or "ClientAliveInterval" not in pg.text or "bash" not in pg.text: fail(f"preview page ({pg.status_code})")
pv = c.get(f"/findings/{F['security_patches_up_to_date']['id']}/fix").text
if "reboot" not in pv or "security update" not in pv.lower(): fail("patch fix preview lacks its warning")
if "no automated fix" not in c.get(f"/findings/{F['no_fix_rule']['id']}/fix").text.lower() and "Blocked" not in c.get(f"/findings/{F['no_fix_rule']['id']}/fix").text and "blocked" not in c.get(f"/findings/{F['no_fix_rule']['id']}/fix").text: fail("blocked rule preview")
if "no_fix_rule" not in c.get("/linux-remediation").text: fail("list page")
ok("fix preview shows tasks, bash, risk notes; blocked and evidence-plan fixes are listed with warnings")

def export(data, who=("e2e_lr_admin", True)):
    as_user(*who); return c.post("/linux-remediation/export", data=data, headers=H)
r = export({"fid": [F["bash_only_rule"]["id"]], "kind": "bash"})
if r.status_code != 200 or "bash-only fix" not in r.text or "aide" in r.text: fail("single low-risk export")
if subprocess.run(["bash", "-n"], input=r.text, text=True, capture_output=True).returncode: fail("exported script has a syntax error")
r = export({"fid": [F["sshd_set_idle_timeout"]["id"]], "kind": "ansible"})
if r.status_code != 303 or "confirm" not in r.headers["location"].lower() and "disruptive" not in r.headers["location"].lower(): fail(f"disruptive export without confirmation must be refused: {r.status_code}")
r = export({"fid": [F["sshd_set_idle_timeout"]["id"], F["no_fix_rule"]["id"]], "kind": "ansible", "confirm": ["disruptive"]})
if r.status_code != 200 or "ClientAliveInterval" not in r.text or "package_aide" in r.text or "update-crypto" in r.text or "SKIPPED" not in r.text or "no_fix_rule" not in r.text: fail("selected-set export must hold only the selected rule and list the skipped one")
r = export({"fid": [F["configure_crypto_policy"]["id"]], "kind": "ansible", "confirm": ["disruptive", "crypto"]}, ("e2e_lr_ops", False))
if r.status_code not in (303, 403) or "update-crypto" in r.text: fail("crypto/FIPS export must be refused for a non-admin")
r = export({"fid": [F["configure_crypto_policy"]["id"]], "kind": "ansible", "confirm": ["disruptive"]})
if r.status_code != 303: fail("crypto/FIPS export without the crypto confirmation must be refused even for an admin")
r = export({"fid": [F["configure_crypto_policy"]["id"]], "kind": "ansible", "confirm": ["disruptive", "crypto"]})
if r.status_code != 200 or "update-crypto-policies" not in r.text: fail("admin with both confirmations may export the crypto fix")
r = export({"fid": [F["package_aide_installed"]["id"], F["security_patches_up_to_date"]["id"], F["configured_firewalld_default_deny"]["id"]], "kind": "ansible", "confirm": ["disruptive"]})
if r.status_code != 200 or "dnf" not in r.text or "set-target=DROP" not in r.text or "Install pending security" not in r.text or "sshd_set_idle" in r.text or "ClientAlive" in r.text: fail("evidence-plan fixes export with their warnings")
if "lock yourself out" not in r.text: fail("firewalld warning missing from the export")
if not q("SELECT 1 FROM finding_events WHERE finding_id=? AND text LIKE '%not applied%'", (F["package_aide_installed"]["id"],), one=True): fail("export not recorded on the finding")
ok("export: only selected rules, skipped list, disruptive and crypto/FIPS confirmations enforced (crypto = admin only), evidence-plan fixes carry warnings, event recorded")

n_jobs = lambda: q("SELECT COUNT(*) n FROM ansible_jobs", one=True)["n"]; n0 = n_jobs(); n_chg = lambda: q("SELECT COUNT(*) n FROM changes", one=True)["n"]; c0 = n_chg()
as_user("e2e_lr_ops", False); r = c.post("/linux-remediation/change", data={"fid": [F["bash_only_rule"]["id"]], "confirm_apply": "1"}, headers=H)
if r.status_code != 403 or n_chg() != c0: fail("non-admin must not create a Linux remediation change")
as_user("e2e_lr_admin", True)
r = c.post("/linux-remediation/change", data={"fid": [F["package_aide_installed"]["id"]], "confirm": ["disruptive"]}, headers=H)
if n_chg() != c0 or "understand" not in r.headers["location"]: fail("change created without the explicit apply confirmation")
r = c.post("/linux-remediation/change", data={"fid": [F["package_aide_installed"]["id"]], "confirm_apply": "1"}, headers=H)
if n_chg() != c0 or "disruptive" not in r.headers["location"].lower(): fail("change created without the rule's confirmation")
r = c.post("/linux-remediation/change", data={"fid": [F["package_aide_installed"]["id"], F["sshd_set_idle_timeout"]["id"]], "confirm": ["disruptive"], "confirm_apply": "1"}, headers=H)
if r.status_code != 303 or n_chg() != c0 + 1: fail(f"admin + confirmations should create one change: {r.status_code} {r.headers.get('location')}")
jobs = q("SELECT * FROM ansible_jobs WHERE id>?", (0,)); jobs = [x for x in jobs if "linux-fixes" in (x["playbook"] or "")]
st = sorted(x["status"] for x in jobs)
if st != ["Preview queued", "Queued"]: fail(f"expected a preview job and a held run job, got {st}")
body = open(jobs[0]["playbook"]).read()
if "ClientAliveInterval" not in body or "Ensure aide" not in body or "update-crypto" in body: fail("change playbook should hold exactly the two selected rules")
if q("SELECT status FROM changes ORDER BY id DESC LIMIT 1", one=True)["status"] != "Pending Approval": fail("change must wait for approval")
ok("change route: administrator + apply confirmation + rule confirmations required; creates a Pending Approval change with a check-mode preview job and a held run job over only the selected rules")

fid = F["package_aide_installed"]["id"]; c1 = n_chg()
as_user("e2e_lr_ops", False); r = c.post(f"/findings/{fid}/remediate", data={"confirm": ["disruptive"], "confirm_apply": "1"}, headers=H)
if n_chg() != c1 or r.status_code not in (303, 403): fail("finding remediate route must refuse non-admins for Linux fixes")
as_user("e2e_lr_admin", True)
r = c.post(f"/findings/{F['configure_crypto_policy']['id']}/remediate", data={"confirm": ["disruptive"], "confirm_apply": "1"}, headers=H)
if n_chg() != c1: fail("crypto fix queued without the crypto confirmation")
r = c.post(f"/findings/{fid}/remediate", data={"confirm": ["disruptive"]}, headers=H)
if n_chg() != c1: fail("queued without the apply confirmation")
r = c.post(f"/findings/{fid}/remediate", data={"confirm": ["disruptive"], "confirm_apply": "1"}, headers=H)
if n_chg() != c1 + 1: fail(f"finding remediate with admin + confirmations should queue: {r.headers.get('location')}")
pbs = [x["playbook"] for x in q("SELECT playbook FROM ansible_jobs ORDER BY id DESC LIMIT 2")]
if any(p != F["package_aide_installed"]["remed"] for p in pbs): fail(f"finding remediate must use the per-rule playbook, not the whole-scan one: {pbs}")
ex("UPDATE findings SET remed=? WHERE id=?", (os.path.join(scanner.SCAN_DIR, "job1", "fix-old.yml"), F["no_fix_rule"]["id"])); ex("DELETE FROM linux_fixes WHERE asset_id=? AND rule='no_fix_rule'", (aid,))
r = c.post(f"/findings/{F['no_fix_rule']['id']}/remediate", data={"confirm": ["disruptive"], "confirm_apply": "1"}, headers=H)
if n_chg() != c1 + 1 or "re-run" not in r.headers["location"].lower().replace("%20", " ").replace("+", " "): fail("old whole-scan playbook findings must be refused")
from app import main_p3
fx_, why_ = main_p3._linux_fix_gate(main_p3._fget(F["sshd_set_idle_timeout"]["id"]), dict(username="x", is_admin=False, is_platform_admin=False), ["disruptive"])
if "administrator" not in why_: fail("gate must refuse non-admins")
fx_, why_ = main_p3._linux_fix_gate(main_p3._fget(F["configure_crypto_policy"]["id"]), dict(username="x", is_admin=True), ["disruptive"])
if "crypto" not in why_: fail("gate must require the crypto confirmation")
as_user("e2e_lr_admin", True); ff = main_p3._fget(F["sshd_set_idle_timeout"]["id"])
if main_p3._queue_fix(999999, ff, "", dict(username="e2e_lr_admin", is_admin=True, is_platform_admin=True)) is not None: fail("bulk ticket path must skip fixes that need a confirmation")
ok("existing apply paths: per-rule playbook only, admin + explicit confirm, crypto confirmation, old whole-scan playbook refused, bulk ticket path skips confirm-required fixes")
app.dependency_overrides.clear()
print("ALL LINUX REMEDIATION E2E PASS")
