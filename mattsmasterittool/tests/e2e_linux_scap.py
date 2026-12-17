"""Linux OpenSCAP datastream choice for RHEL clones (LS-01) and DISA STIG checklist auto-fill by V-ID (LS-05), DB-level.
Drives scanner.compliance_linux with the SSH hop replaced: os-release is supplied, and the oscap step returns a synthetic XCCDF result.
When real Rocky scan results are available (MMIT_SCAP_REAL_DIR, default the private handoff folder) they are replayed too; otherwise that part is skipped.
Usage: python tests/e2e_linux_scap.py [BASE]   (BASE unused; uses E2E_DB)"""
import os, sys, shutil, tempfile
DB = os.environ.get("E2E_DB") or os.environ.get("ITOPS_DB") or "/tmp/p3/itops.db"
os.environ.setdefault("ITOPS_DB", DB)
sys.path.insert(0, ".")
from app import scanner, content, db
from app.db import q, ex

def ok(m): print("PASS", m)
def fail(m): print("FAIL", m); sys.exit(1)
db.init(); content.init8(); scanner.init9()

SSG = os.path.join(scanner.DATA_DIR, "ssg"); os.makedirs(SSG, exist_ok=True)
def ds(name, plats, refs):
    rules = "".join(f'<Rule id="xccdf_org.ssgproject.content_rule_{k}"><title>{k}</title>{"".join(refs.get(k, []))}</Rule>' for k in ("r1", "r2", "r3"))
    open(os.path.join(SSG, name), "w").write('<root>' + "".join(f'<platform idref="{p}"/>' for p in plats) + rules + '</root>')
V = lambda v: [f'<reference href="https://www.cyber.mil/stigs/srg-stig-tools/">{v}</reference>']
ds("ssg-rhel9-ds.xml", ["cpe:/o:redhat:enterprise_linux:9"], {"r1": V("V-900001"), "r2": V("V-900002")})
ds("ssg-rl9-ds.xml", ["cpe:/o:redhat:enterprise_linux:9", "cpe:/o:rocky:rocky:9"], {"r1": V("V-900001"), "r2": V("V-900002")})

def results_xml(path, rs):
    open(path, "w").write('<Benchmark><TestResult id="xccdf_e2e_testresult">' + "".join(f'<rule-result idref="xccdf_org.ssgproject.content_rule_{k}" severity="medium"><result>{v}</result></rule-result>' for k, v in rs.items()) + '</TestResult></Benchmark>')

state = {}
def fake_host_exec(job, a, cmd, cred=None, timeout=300):
    return 0, f'ID="{state["id"]}"\nVERSION_ID="{state["ver"]}"\nPRETTY_NAME="{state["id"]} {state["ver"]}"\n---\n/usr/bin/oscap\n', ""
def fake_oscap(job, a, cred, args, timeout):
    state["ds"] = args[-1]
    shutil.copy(state["results"], args[args.index("--results") + 1]); return 2, "", ""
scanner.host_exec = fake_host_exec; scanner.oscap_cmd = fake_oscap
scanner.ssg_profiles = lambda d: [("xccdf_org.ssgproject.content_profile_stig", "DISA STIG")]
scanner.pick_profile = lambda d, want=None: ("xccdf_org.ssgproject.content_profile_stig", "DISA STIG")

class J:
    def __init__(s): s.id = ex("INSERT INTO scan_jobs(name,types,targets) VALUES('e2e-linux-scap','compliance','')"); s.dir = os.path.join(scanner.SCAN_DIR, f"job{s.id}"); os.makedirs(s.dir, exist_ok=True); s.opts = {}; s.counts = {}; s.logs = []
    def log(s, m): s.logs.append(m)
    def bump(s, k, n=1): pass

fid, _ = content.save_framework("stig:e2e_linux_scap", "E2E synthetic RHEL 9 STIG", "V1R1", "stig",
    [dict(ctrl_id="RHEL-09-900001", vuln_id="V-900001", rule_id="SV-900001r1_rule", title="one", severity="medium"),
     dict(ctrl_id="RHEL-09-900002", vuln_id="V-900002", rule_id="SV-900002r1_rule", title="two", severity="medium")], "e2e")

def run(name, oid, ver, rs):
    tmp = tempfile.mkdtemp(); state.update(id=oid, ver=ver, results=os.path.join(tmp, "r.xml")); results_xml(state["results"], rs)
    aid = ex("INSERT INTO assets(name,ip) VALUES(?,?)", (name, "192.0.2.77"))
    ex("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aid, fid))
    j = J(); scanner.compliance_linux(j, dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True)), None)
    scan = dict(q("SELECT score, summary FROM asset_scan WHERE asset_id=?", (aid,), one=True) or {})
    warn = q("SELECT severity, status FROM findings WHERE asset_id=? AND ref='scap-not-applicable'", (aid,))
    stig = {r["ctrl_id"]: r["status"] for r in q("SELECT c.ctrl_id, k.status FROM checklist k JOIN fw_controls c ON c.id=k.control_pk WHERE k.asset_id=? AND c.framework_id=?", (aid, fid))}
    return os.path.relpath(state["ds"], SSG), scan, warn, stig, j.logs

GOOD = {"r1": "fail", "r2": "pass", "r3": "notapplicable"}
ALLNA = {"r1": "notapplicable", "r2": "notapplicable", "r3": "notapplicable"}

d, scan, warn, stig, logs = run("E2E-LS-rocky-rl", "rocky", "9.9", GOOD)
if d != "ssg-rl9-ds.xml": fail(f"Rocky should use ssg-rl9 when present, used {d}")
ok("Rocky 9 uses its own ssg-rl9 datastream when present")
if stig != {"RHEL-09-900001": "Open", "RHEL-09-900002": "NotAFinding"}: fail(f"STIG checklist not auto-filled by V-ID: {stig}")
ok("DISA STIG checklist auto-filled from SSG V-IDs (current SSG content has no RHEL-09 ids)")

os.remove(os.path.join(SSG, "ssg-rl9-ds.xml"))
d, scan, warn, stig, logs = run("E2E-LS-rocky-fallback", "rocky", "9.9", GOOD)
if d != os.path.join("clone", "ssg-rhel9-rocky9-ds.xml"): fail(f"Rocky fallback should evaluate the relaxed RHEL copy, used {d}")
if "platform idref" in open(os.path.join(SSG, d)).read(): fail("relaxed copy still has the benchmark platform restriction")
if not any("benchmark platform restriction" in l for l in logs): fail("job log does not mention the relaxed copy")
ok("Rocky 9 without rl9 content falls back to RHEL 9 content with the benchmark platform restriction removed")

d, scan, warn, stig, logs = run("E2E-LS-rhel", "rhel", "9.4", GOOD)
if d != "ssg-rhel9-ds.xml": fail(f"RHEL must keep using its own unmodified datastream, used {d}")
ok("RHEL 9 still uses the unmodified RHEL datastream")

d, scan, warn, stig, logs = run("E2E-LS-allna", "rocky", "9.9", ALLNA)
if not (scan.get("summary") or "").startswith("SCAN NOT VALID") or scan.get("score") is not None: fail(f"all-notapplicable scan not flagged: {scan}")
if not warn or warn[0]["severity"] != "High": fail("no High finding for an all-notapplicable scan")
ok("scan with every rule notapplicable is flagged: SCAN NOT VALID summary, no score, High finding")

d, scan, warn, stig, logs = run("E2E-LS-normal", "rocky", "9.9", GOOD)
if (scan.get("summary") or "").startswith("SCAN NOT VALID") or warn: fail(f"normal scan wrongly flagged: {scan}")
ok("normal scan (1 of 3 notapplicable) is not flagged")

REAL = os.environ.get("MMIT_SCAP_REAL_DIR", "/workspace/handoff/compliance/linux-openscap")
import glob; r9 = (sorted(glob.glob(os.path.join(REAL, "rocky9-*"))) or [REAL])[0]
if os.path.exists(os.path.join(r9, "rl9-mmitds-stig-results.xml")):
    for fn, want_flag in (("rl9-mmitds-stig-results.xml", True), ("rl9-stig-results.xml", False)):
        state.update(id="rocky", ver="9.9", results=os.path.join(r9, fn))
        aid = ex("INSERT INTO assets(name,ip) VALUES(?,?)", (f"E2E-LS-real-{fn}", "192.0.2.78"))
        scanner.compliance_linux(J(), dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True)), None)
        s = dict(q("SELECT score, summary FROM asset_scan WHERE asset_id=?", (aid,), one=True))
        flagged = (s["summary"] or "").startswith("SCAN NOT VALID")
        if flagged != want_flag: fail(f"real result {fn}: flagged={flagged}, expected {want_flag}")
        ok(f"real Rocky 9 result {fn}: {'flagged as SCAN NOT VALID' if flagged else 'accepted, ' + s['summary']}")
else:
    print("SKIP real Rocky scan results not present (set MMIT_SCAP_REAL_DIR)")
print("ALL LINUX SCAP E2E PASS")
