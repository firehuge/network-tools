"""Linux SCAP follow-ups LS-06..LS-10, DB-level. Drives scanner.compliance_linux with the SSH hop and oscap faked (synthetic XCCDF results; 192.0.2.x only).
Usage: python tests/e2e_linux_scap_followups.py [BASE]   (BASE unused; uses E2E_DB)"""
import os, sys, shutil, tempfile
DB = os.environ.get("E2E_DB") or os.environ.get("ITOPS_DB") or "/tmp/p3/itops.db"
os.environ.setdefault("ITOPS_DB", DB)
sys.path.insert(0, ".")
import app.main  # noqa: registers routers / schema like the server
from app import scanner, content, db
from app.db import q, ex
from app.compliance import linux_scans, linux_evidence

def ok(m): print("PASS", m)
def fail(m): print("FAIL", m); sys.exit(1)
def check(c, m): ok(m) if c else fail(m)
db.init(); content.init8(); scanner.init9()

SSG = os.path.join(scanner.DATA_DIR, "ssg"); os.makedirs(SSG, exist_ok=True)
P = "xccdf_org.ssgproject.content_profile_"; R = "xccdf_org.ssgproject.content_rule_"
open(os.path.join(SSG, "ssg-rl9-ds.xml"), "w").write("<ds:data-stream-collection xmlns:ds=\"x\"><ds:data-stream id=\"d\" timestamp=\"2026-12-13T00:00:00\"/><xccdf-1.2:version update=\"https://github.com/ComplianceAsCode/content/releases/latest\">0.1.83</xccdf-1.2:version><root><platform idref=\"cpe:/o:rocky:rocky:9\"/>" + "".join(f'<Rule id="{R}{k}"><title>{k} title</title></Rule>' for k in ("r1", "r2", "r3", "r4")) + "</root></ds:data-stream-collection>")
PROFILES = [(P + "stig", "DISA STIG"), (P + "cis_server_l1", "CIS Server L1")]
scanner.ssg_profiles = lambda d: PROFILES
def pick(d, want=None):
    for pid, t in PROFILES:
        if want and want in pid: return pid, t
    return PROFILES[0]
scanner.pick_profile = pick
scanner.ssg_rules = lambda d: {}
state = {}
BENCH = {P + 'stig': '44.109425', P + 'cis_server_l1': '61.5'}
def fake_host_exec(job, a, cmd, cred=None, timeout=300):
    return 0, 'ID="rocky"\nVERSION_ID="9.9"\nPRETTY_NAME="Rocky 9.9"\n---\n/usr/bin/oscap\n', ""
def fake_oscap(job, a, cred, args, timeout):
    pid = args[args.index("--profile") + 1]; rs = state["results"][pid]
    body = "".join(f'<rule-result idref="{R}{k}"{(' severity="' + sv + '"') if sv else ''}><result>{v}</result></rule-result>' for k, (v, sv) in rs.items())
    open(args[args.index("--results") + 1], "w").write('<Benchmark><TestResult id="xccdf_e2e_testresult">' + body + f'<score system="urn:xccdf:scoring:default" maximum="100.000000">{BENCH[pid]}</score></TestResult></Benchmark>')
    open(args[args.index("--report") + 1], "w").write("<html>report " + pid + "</html>"); return 2, "", ""
scanner.host_exec = fake_host_exec; scanner.oscap_cmd = fake_oscap
linux_evidence.run_fips = lambda *a, **k: ("fail", "fake")

class J:
    def __init__(s, opts):
        s.id = ex("INSERT INTO scan_jobs(name,types,targets) VALUES('e2e-linux-followups','compliance','')"); s.dir = os.path.join(scanner.SCAN_DIR, f"job{s.id}"); os.makedirs(s.dir, exist_ok=True)
        s.opts = opts; s.counts = {}; s.logs = []
    def log(s, m): s.logs.append(m)
    def bump(s, k, n=1): s.counts[k] = s.counts.get(k, 0) + n
    def step(s, *a, **k): pass

aid = ex("INSERT INTO assets(name,ip) VALUES(?,?)", ("E2E-LS-followups", "192.0.2.88"))
asset = lambda: dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True))
def run(opts, results):
    state["results"] = results; j = J(opts); r = scanner.compliance_linux(j, asset(), None)
    if r: linux_scans.close_stale(aid, j.id)   # the dispatcher's close step
    return j, r
open_refs = lambda: sorted(f["ref"] for f in q("SELECT ref FROM findings WHERE asset_id=? AND source='oscap' AND status='Open'", (aid,)))

# ---- LS-06: two profiles in one job, then one profile alone must not close the other's findings
STIG = {"r1": ("fail", "high"), "r2": ("pass", "medium"), "r3": ("fail", "low"), "r4": ("notapplicable", "low")}
CIS = {"r1": ("pass", "high"), "r2": ("fail", "medium"), "r3": ("pass", "low"), "r4": ("pass", "low")}
j, r = run({"profiles": "stig, cis_server_l1"}, {P + "stig": STIG, P + "cis_server_l1": CIS})
check(r, "multi-profile scan succeeds")
rows = linux_scans.profile_rows(aid)
check(sorted(x["profile_title"] for x in rows) == ["CIS Server L1", "DISA STIG"], "one result row per profile")
check(open_refs() == ["r1", "r2", "r3"], f"findings from both profiles open: {open_refs()}")
check(sorted((c["rule"], tuple(c["profiles"])) for c in linux_scans.combined(aid)) == [("r1", ("DISA STIG",)), ("r2", ("CIS Server L1",)), ("r3", ("DISA STIG",))], "combined failing-rules view lists each rule with its profiles")
scan = q("SELECT profile, score FROM asset_scan WHERE asset_id=?", (aid,), one=True)
check(scan["profile"] == "DISA STIG, CIS Server L1", "asset_scan lists every profile of the job")
# the same rule failing in both profiles shows both
CIS2 = dict(CIS, r1=("fail", "high"))
j, r = run({"profile": "cis_server_l1"}, {P + "cis_server_l1": CIS2})
check(open_refs() == ["r1", "r2", "r3"], f"CIS-only rescan keeps STIG findings open: {open_refs()}")
c1 = [c for c in linux_scans.combined(aid) if c["rule"] == "r1"][0]
check(c1["profiles"] == ["CIS Server L1", "DISA STIG"], "rule failing in two profiles lists both")
# STIG fixes r1/r3 alone: r1 still fails in CIS, r3 closes
j, r = run({"profile": "stig"}, {P + "stig": {"r1": ("pass", "high"), "r2": ("pass", "medium"), "r3": ("pass", "low"), "r4": ("pass", "low")}})
check(open_refs() == ["r1", "r2"], f"STIG rescan closes only rules no profile still fails: {open_refs()}")
check(len(linux_scans.history(aid)) == 4, "history keeps every profile run")

# ---- LS-07: artifacts per scan, SHA-256, SSG version/date
import hashlib
arts = linux_scans.artifacts(aid)
check({(x["kind"], x["profile_id"].split("_profile_")[-1]) for x in arts if x["job_id"] == j.id} == {("xccdf", "stig"), ("html", "stig")}, "XCCDF + HTML stored for the scan's profile")
x0 = [x for x in arts if x["kind"] == "xccdf"][0]
check(hashlib.sha256(open(x0["path"], "rb").read()).hexdigest() == x0["sha256"] and x0["size"] == os.path.getsize(x0["path"]), "stored artifact SHA-256 and size match the file")
check(x0["ssg_version"] == "0.1.83" and x0["ssg_date"] == "2026-12-13", f"SSG version/date recorded: {x0['ssg_version']} {x0['ssg_date']}")
check(all(p["ssg_version"] == "0.1.83" for p in linux_scans.profile_rows(aid)), "profile rows carry the SSG version")
for _ in range(linux_scans.ART_KEEP + 2): run({"profile": "stig"}, {P + "stig": STIG})
check(len({x["job_id"] for x in linux_scans.artifacts(aid, 500) if x["profile_id"].endswith("stig")}) == linux_scans.ART_KEEP, "artifacts pruned to the last 10 scans per profile")
check(all(os.path.exists(x["path"]) for x in linux_scans.artifacts(aid, 500)), "no dangling rows after pruning")

# ---- LS-08: benchmark score next to MMIT's score; severity 'unknown' stays Unknown
pr = {x["profile_title"]: x for x in linux_scans.profile_rows(aid)}
check(pr["DISA STIG"]["bench_score"] == 44.11 and pr["CIS Server L1"]["bench_score"] == 61.5, f"benchmark score stored per profile: {pr['DISA STIG']['bench_score']} / {pr['CIS Server L1']['bench_score']}")
check(linux_scans.history(aid, 1)[0]["bench_score"] is not None, "benchmark score kept in the history")
UNK = {"r1": ("fail", ""), "r2": ("fail", "high"), "r3": ("pass", "low"), "r4": ("notchecked", "")}
run({"profile": "stig"}, {P + "stig": UNK})
sev = {f["ref"]: f["severity"] for f in q("SELECT ref, severity FROM findings WHERE asset_id=? AND source='oscap' AND status='Open'", (aid,))}
check(sev.get("r1") == "Unknown" and sev.get("r2") == "High", f"rule with no severity is Unknown, not Medium: {sev}")
fw = q("SELECT c.severity FROM fw_controls c JOIN frameworks f ON f.id=c.framework_id WHERE f.key LIKE 'ssg:rl9:stig' AND c.ctrl_id='r1'", one=True)
check(fw and fw["severity"] == "Unknown", "checklist row keeps the Unknown severity")

# ---- LS-09: finding solution = the rule's real fix; rules without a fix say so
import subprocess
FXD = os.path.join("tests", "fixtures"); _real_run = subprocess.run
def fake_run(cmd, *a, **k):
    if isinstance(cmd, list) and cmd[:3] == ["oscap", "xccdf", "generate"]:
        src = "linux_fix_sample.yml" if "ansible" in cmd else "linux_fix_sample.sh"; shutil.copy(os.path.join(FXD, src), cmd[cmd.index("--output") + 1])
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return _real_run(cmd, *a, **k)
subprocess.run = fake_run
FIXR = {"package_aide_installed": ("fail", "medium"), "sshd_set_idle_timeout": ("fail", "medium"), "configure_crypto_policy": ("fail", "high"), "bash_only_rule": ("fail", "low"), "no_fix_rule": ("fail", "low")}
open(os.path.join(SSG, "ssg-rl9-ds.xml"), "a").close()
PROFILES.append((P + "fixprof", "Fix Profile")); BENCH[P + "fixprof"] = "10"
run({"profile": "fixprof"}, {P + "fixprof": FIXR}); subprocess.run = _real_run
sol = {f["ref"]: f["solution"] or "" for f in q("SELECT ref, solution FROM findings WHERE asset_id=? AND source='oscap' AND status='Open'", (aid,))}
check("Ensure aide is installed" in sol["package_aide_installed"] and "ansible.builtin.package" in sol["package_aide_installed"], "solution carries the rule's real Ansible fix")
check("tags:" not in sol["package_aide_installed"] and "low_disruption" not in sol["package_aide_installed"], "tag noise stripped from the fix text")
check("ClientAliveInterval" in sol["sshd_set_idle_timeout"] and "sshd_idle_timeout_value" in sol["sshd_set_idle_timeout"] and "600" in sol["sshd_set_idle_timeout"], "profile-resolved variable value shown with the fix")
check("Risk: disruption" in sol["sshd_set_idle_timeout"] and "lock operators out" in sol["sshd_set_idle_timeout"], "risk notes included")
check("shell script" in sol["bash_only_rule"], "bash-only rule falls back to its shell fix")
check(sol["no_fix_rule"].startswith("No automated fix is available"), f"rule without a fix is marked as having none: {sol['no_fix_rule'][:60]}")
check(all(len(v) <= 4000 for v in sol.values()), "solution text bounded")

# ---- LS-10: offline content bundle import, drop folder, optional online refresh (off by default)
import zipfile, io
from app.compliance import ssg_refresh as sr
def ds_xml(ver, date="2027-01-15"): return f'<ds:data-stream-collection xmlns:ds="x"><ds:data-stream id="d" timestamp="{date}T00:00:00"/><xccdf-1.2:version update="https://github.com/ComplianceAsCode/content/releases/latest">{ver}</xccdf-1.2:version></ds:data-stream-collection>'.encode()
def bundle(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in files.items(): z.writestr(n, d)
    return b.getvalue()
for f in os.listdir(sr.SSG_DIR):
    if f.endswith("-ds.xml") and f != "ssg-rl9-ds.xml": os.remove(os.path.join(sr.SSG_DIR, f))
scanner._BENCH["sentinel"] = {}
z1 = bundle({"scap-security-guide-9.9.9/ssg-rl9-ds.xml": ds_xml("9.9.9"), "scap-security-guide-9.9.9/ssg-rl10-ds.xml": ds_xml("9.9.9"), "scap-security-guide-9.9.9/readme.txt": b"x",
             "../ssg-evil-ds.xml": ds_xml("6.6.6"), "scap-security-guide-9.9.9/notes-ds.xml": ds_xml("1.0")})
r1 = sr.import_bundle(z1, "scap-security-guide-9.9.9.zip", "e2e_admin")
check(r1["files"] == ["ssg-evil-ds.xml", "ssg-rl10-ds.xml", "ssg-rl9-ds.xml"] and r1["version"] == "6.6.6, 9.9.9", f"zip import takes only ssg-*-ds.xml members by basename: {r1['files']}")
check(not os.path.exists(os.path.join(os.path.dirname(sr.SSG_DIR), "ssg-evil-ds.xml")), "archive path traversal cannot write outside the SSG folder")
check("sentinel" not in scanner._BENCH, "rule cache cleared after an import")
inv = {d["name"]: d for d in sr.inventory()}
check(inv["ssg-rl9-ds.xml"]["version"] == "9.9.9" and inv["ssg-rl9-ds.xml"]["date"] == "2027-01-15" and inv["ssg-rl9-ds.xml"]["active"], "inventory shows version and generation date")
check(scanner.ssg_datastream({"ID": "rocky", "VERSION_ID": "9.9"}) == os.path.join(sr.SSG_DIR, "ssg-rl9-ds.xml"), "scans pick the imported datastream")
for v in ("9.9.10", "9.9.11", "9.9.12"): sr.import_bundle(ds_xml(v), "ssg-rl10-ds.xml", "e2e_admin")
prev = [f for f in os.listdir(os.path.join(sr.SSG_DIR, "previous")) if f.startswith("ssg-rl10-")]
check(len(prev) == 2, f"only the last two replaced datastreams are kept: {sorted(prev)}")
before = open(os.path.join(sr.SSG_DIR, "ssg-rl10-ds.xml"), "rb").read()
for bad, args, why in ((z1, ("x.zip", "u", "0" * 64), "wrong checksum"), (b"not xml", ("ssg-x-ds.xml", "u"), "not a datastream"), (bundle({"a/readme.txt": b"x"}), ("y.zip", "u"), "no datastreams"),
                       (ds_xml("1"), ("evil.xml", "u"), "bad file name"), (b"PKbroken", ("z.zip", "u"), "corrupt zip")):
    try: sr.import_bundle(bad, *args); fail(f"{why} should be rejected")
    except ValueError: pass
check(open(os.path.join(sr.SSG_DIR, "ssg-rl10-ds.xml"), "rb").read() == before, "rejected bundles change nothing")
import hashlib as _h
good = ds_xml("9.9.20"); sr.import_bundle(good, "ssg-rl10-ds.xml", "u", _h.sha256(good).hexdigest().upper())
check(inv and sr.inventory()[[d["name"] for d in sr.inventory()].index("ssg-rl10-ds.xml")]["version"] == "9.9.20", "correct SHA-256 accepted (case-insensitive)")
os.makedirs(sr.DROP_DIR, exist_ok=True)
open(os.path.join(sr.DROP_DIR, "scap-security-guide-9.9.30.zip"), "wb").write(bundle({"s/ssg-rl9-ds.xml": ds_xml("9.9.30")}))
open(os.path.join(sr.DROP_DIR, "scap-security-guide-bad.zip"), "wb").write(b"junk"); open(os.path.join(sr.DROP_DIR, "unrelated.txt"), "w").write("x")
res = dict(sr.scan_drop_dir("e2e"))
check("imported" in res["scap-security-guide-9.9.30.zip"] and "rejected" in res["scap-security-guide-bad.zip"] and "unrelated.txt" not in res, f"drop folder: {res}")
check(os.path.exists(os.path.join(sr.DROP_DIR, "imported", "scap-security-guide-9.9.30.zip")) and os.path.exists(os.path.join(sr.DROP_DIR, "rejected", "scap-security-guide-bad.zip")) and os.path.exists(os.path.join(sr.DROP_DIR, "unrelated.txt")), "processed bundles are moved aside, other files left alone")
check(any(l["action"] == "reject" for l in sr.log_rows(50)) and any(l["action"] == "import" and l["sha256"] for l in sr.log_rows(50)), "every import/reject is logged with the bundle SHA-256")
calls = []
from app import content as _content
_content.update_ssg = lambda data=None, progress=None: calls.append(1) or {"version": "v9.9.40", "files": 3}
check(sr.online_enabled() is False and sr.online_refresh().get("skipped"), "online refresh is off by default and does nothing")
for k in ("ssg_last_drop_check", "ssg_last_online"): ex("DELETE FROM settings WHERE k=?", (k,))
sr.tick(); check(not calls, "scheduled tick never goes online while the setting is off")
sr.tick(); check(not calls and q("SELECT v FROM settings WHERE k='ssg_last_drop_check'", one=True), "tick is throttled (drop folder checked once a day)")
sr.set_setting("ssg_refresh_online", "1"); ex("DELETE FROM settings WHERE k='ssg_last_online'", ()); sr.tick(); sr.tick()
check(len(calls) == 1 and any(l["action"] == "online" for l in sr.log_rows(5)), "with the setting on, the tick refreshes online once per interval and logs it")
sr.set_setting("ssg_refresh_online", "0")

from fastapi.testclient import TestClient
from app.main import app, user
app.dependency_overrides[user] = lambda: dict(username="e2e_fu_admin", is_admin=True, is_platform_admin=True, groups="Admin,ISSO,Server", group_list=["Server"], role="Admin")
c = TestClient(app, base_url="http://testserver", follow_redirects=False)
pg = c.get(f"/linux-scans?asset_id={aid}")
check(pg.status_code == 200 and "CIS Server L1" in pg.text and "DISA STIG" in pg.text and "Combined failing rules" in pg.text, "profiles page renders per-profile rows and the combined view")
check(c.get("/linux-scans").status_code == 200, "all-assets profiles page renders")
check("44.1" in pg.text and "61.5" in pg.text and "OpenSCAP score" in pg.text, "profiles page shows the benchmark score and its explanation")
check("OpenSCAP score" in c.get(f"/assets/{aid}").text and "44.1" in c.get(f"/assets/{aid}").text, "asset card shows both scores")
xa = [x for x in linux_scans.artifacts(aid) if x["kind"] == "xccdf"][0]
dl = c.get(f"/linux-scans/artifact/{xa['id']}")
check(dl.status_code == 200 and "attachment" in dl.headers.get("content-disposition", "") and hashlib.sha256(dl.content).hexdigest() == xa["sha256"], "artifact downloads as an attachment, bytes match the SHA-256")
check(c.get("/linux-scans/artifact/99999").status_code == 404, "unknown artifact is a 404")
ex("UPDATE linux_scan_artifacts SET path=? WHERE id=?", ("/etc/passwd", xa["id"]))
check(c.get(f"/linux-scans/artifact/{xa['id']}").status_code == 404, "an artifact row pointing outside the store is refused")
ex("UPDATE linux_scan_artifacts SET path=? WHERE id=?", (xa["path"], xa["id"]))
fnd = q("SELECT id FROM findings WHERE asset_id=? AND source='oscap' AND status='Open' LIMIT 1", (aid,), one=True)
check("OpenSCAP artifacts" in c.get(f"/findings/{fnd['id']}").text, "finding page links the scan artifacts")

mb = lambda **k: {"files": {"file": ("ssg-rl9-ds.xml", ds_xml("9.9.50"), "application/xml")}, "data": k}
as_user = lambda adm: app.dependency_overrides.__setitem__(user, lambda: dict(username="e2e_fu_user", is_admin=adm, is_platform_admin=adm, groups="Admin,ISSO,Server" if adm else "Server", group_list=["Server"], role="Admin" if adm else "Server"))
c.get("/linux-scans"); H = {"Origin": "http://testserver", "X-CSRF-Token": c.cookies.get("csrf_token") or ""}
pg2 = c.get("/linux-scans")
check("SCAP Security Guide content" in pg2.text and "9.9.30" in pg2.text and "Import a content bundle" in pg2.text, "page shows the content inventory and the import form to administrators")
r_ = c.post("/linux-scans/content/import", headers=H, **mb(sha256=""))
check(r_.status_code == 303 and "Imported" in r_.headers["location"] and sr.inventory()[[d["name"] for d in sr.inventory()].index("ssg-rl9-ds.xml")]["version"] == "9.9.50", "admin imports a bundle through the page")
r_ = c.post("/linux-scans/content/import", headers=H, **mb(sha256="0" * 64))
check(r_.status_code == 303 and "rejected" in r_.headers["location"], "checksum mismatch is reported, not imported")
r_ = c.post("/linux-scans/content/settings", headers=H, data={"online": "on", "days": "3"}); check(sr.online_enabled() and sr.refresh_days() == 3, "admin can enable online refresh and set the interval")
c.post("/linux-scans/content/settings", headers=H, data={"days": "7"}); check(not sr.online_enabled(), "online refresh switches back off")
as_user(False); r_ = c.post("/linux-scans/content/import", headers=H, **mb(sha256=""))
check(r_.status_code in (302, 303, 403) and "Imported" not in r_.headers.get("location", ""), f"non-admin cannot import ({r_.status_code})")
as_user(True)
check("/linux-scans#ssg" in c.get("/library").text, "content library points to the SSG content page")
print("ALL PASS e2e_linux_scap_followups")
