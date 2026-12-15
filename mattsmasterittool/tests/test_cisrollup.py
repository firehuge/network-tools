"""B-21: CIS Controls roll-up. Parser, numeric order, status rules, percentages, IG filter, version warning, tenancy, RBAC, CSRF, exports, user-supplied
mapping upload, and the rule that no CIS text is stored or bundled. Script style (own temp DB), offline, synthetic data, 192.0.2.x addresses."""
import os, sys, tempfile, re, io, csv, json, itertools
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
import app.main as M
from app.main import app
from app import content
from app.p4 import cisrollup as R
from app.db import ex, hashpw, q, now
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

# ---- parser
B = "Description:\nsome text\n\nCIS Controls:\nv8 4.1 Establish and Maintain a Secure Configuration Process\n8.1 4.8 Uninstall or Disable\n5.2 title with 2.4 inside\nnot a line\n16.8\n4.1 duplicate\n\nProfile:\nLevel 1"
got = R.parse_block(B); assert got == [("4.1", "v8"), ("4.8", "8.1"), ("5.2", ""), ("16.8", "")], got; ok("parser keeps ids and printed versions, drops titles, malformed lines and duplicates")
assert R.parse_block("Profile:\nLevel 1\n\nCIS Controls:\nv7.1 9.2 x\n") == [("9.2", "v7.1")] and R.parse_block("") == [] and R.parse_block("CIS Controls:\n\n4.1") == []; ok("block found anywhere, empty block yields nothing")
assert sorted(["1.10", "1.2", "10.1", "2.1", "1.1"], key=R.sg_key) == ["1.1", "1.2", "1.10", "2.1", "10.1"]; ok("safeguards sort numerically, not alphabetically")
# status table: every combination of (pass, fail, unknown, na) counts up to 2
exp = lambda p, f, u, n: "not mapped" if p + f + u + n == 0 else "fail" if f else "n/a" if n == p + f + u + n else "pass" if p and not u else "partial" if p else "unknown"
for p, f, u, n in itertools.product(range(3), repeat=4): assert R._status(p, f, u, n, p + f + u + n) == exp(p, f, u, n), (p, f, u, n)
ok("status rule holds for all 81 count combinations")
assert R._pct({"pass": 1, "fail": 1, "partial": 1, "unknown": 1, "n/a": 9, "not mapped": 9}) == 25.0 and R._pct({"pass": 0, "fail": 0, "partial": 0, "unknown": 0, "n/a": 3, "not mapped": 1}) is None; ok("percentages exclude n/a and not mapped")
assert R._ver_ok("v8.1", "8") and R._ver_ok("8", "v8") and not R._ver_ok("v7.1", "8") and R._ver_ok("", "none") and not R._ver_ok("v8", "none") and R._ver_ok("v7", ""); ok("version filter")

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as aud, TestClient(app) as net:
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("tb", "Network", 0), ("aud", "Auditor", 0), ("hd", "Help Desk", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", O["A"], "tenant_admin")); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tb", O["B"], "tenant_admin"))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("aud", O["A"], "readonly")); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("hd", O["A"], "readonly"))
    TITLE = "Synthetic recommendation title"
    def rec(cid, disc): return dict(ctrl_id=cid, rule_id="CIS " + cid, title=TITLE + " " + cid, severity="", check_text="c", fix_text="f", discussion=disc, family=cid.split(".")[0], automated=None, baselines="Level 1", ccis="", nist="")
    rows = [rec("1.1.1", "Description:\nx\n\nCIS Controls:\nv8 4.1 Some Title Text\nv8 4.8 Other Title\n\nProfile:\nL1"), rec("1.1.2", "CIS Controls:\nv8 4.1\n"), rec("1.1.3", "CIS Controls:\nv7.1 9.2 Old numbering\n"),
            rec("1.1.4", "Description:\nno mapping here"), rec("1.1.5", "CIS Controls:\nnonsense\nv8 4.10\n"), rec("1.1.6", "CIS Controls:\nv8 3.3\n")]
    fid, n = content.save_framework("cis:synth:1", "CIS Synthetic Benchmark", "1.0", "cis", rows, "test", "", "synthetic test data"); assert n == 6
    pk = {r["ctrl_id"]: r["id"] for r in q("SELECT id, ctrl_id FROM fw_controls WHERE framework_id=?", (fid,))}
    assert q("SELECT COUNT(*) n FROM cis_ctrl_map WHERE framework_id=?", (fid,), one=True)["n"] == 6; ok("saving a framework extracts its mappings (4.1 twice, 4.8, 9.2, 4.10, 3.3)")
    assert not q("SELECT 1 FROM cis_controls_catalog WHERE title IS NOT NULL", one=True) and "Some Title Text" not in json.dumps([dict(r) for r in q("SELECT * FROM cis_ctrl_map")]); ok("no title text from the import is stored in the roll-up tables")
    assert R.extract(fid) == 6 and q("SELECT COUNT(*) n FROM cis_ctrl_map", one=True)["n"] == 6; ok("extract is idempotent")
    A = {}
    for nm, org in (("a1", O["A"]), ("a2", O["A"]), ("b1", O["B"])):
        A[nm] = ex("INSERT INTO assets(name,type,ip,org_id,status) VALUES(?,?,?,?,?)", (nm, "Server", "192.0.2.%d" % (10 + len(A)), org, "active"))
        ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (A[nm], fid))
    def st(a, c, s): ex("INSERT OR REPLACE INTO checklist(asset_id,control_pk,status,who,ts) VALUES(?,?,?,?,?)", (A[a], pk[c], s, "t", now()))
    st("a1", "1.1.1", "NotAFinding"); st("a1", "1.1.2", "Open"); st("a2", "1.1.1", "NotAFinding"); st("a2", "1.1.2", "NotAFinding"); st("a2", "1.1.6", "Not_Applicable"); st("b1", "1.1.1", "Open")
    login(plat, "padm"); login(ta, "ta"); login(tb, "tb"); login(aud, "aud"); login(net, "hd")
    csrf = lambda cl: cl.cookies.get("csrf_token", "")

    # ---- roll-up numbers equal direct SQL
    d = R.rollup({"is_platform_admin": True})
    by = {r["safeguard"]: r for r in d["rows"]}
    direct = lambda sg, s: q("SELECT COUNT(*) n FROM cis_ctrl_map m JOIN asset_frameworks x ON x.framework_id=m.framework_id LEFT JOIN checklist c ON c.asset_id=x.asset_id AND c.control_pk=m.control_pk WHERE m.safeguard=? AND COALESCE(c.status,'x')=?", (sg, s), one=True)["n"]
    assert by["4.1"]["mapped"] == 6 and by["4.1"]["passed"] == direct("4.1", "NotAFinding") == 3 and by["4.1"]["failed"] == direct("4.1", "Open") == 2 and by["4.1"]["unknown"] == 1 and by["4.1"]["status"] == "fail"; ok("platform admin roll-up matches direct SQL (4.1: 6 mapped, 3 pass, 2 fail, 1 unknown)")
    assert [r["safeguard"] for r in d["rows"]] == ["3.3", "4.1", "4.8", "4.10", "9.2"] or [r["safeguard"] for r in d["rows"]] == sorted(by, key=R.sg_key); ok("rows come back in numeric safeguard order (4.8 before 4.10)")
    assert by["3.3"]["status"] in ("n/a", "unknown") and by["9.2"]["status"] == "unknown"; ok("n/a and unreviewed safeguards are not counted as pass")
    assert "CIS Synthetic Benchmark" in d["older_versions"]; ok("a framework mapped to v7.1 raises the older-numbering warning")
    d1 = R.rollup({"is_platform_admin": True}, framework="cis:synth:1", asset=A["a2"]); b1 = {r["safeguard"]: r for r in d1["rows"]}; assert b1["4.1"]["status"] == "pass" and b1["4.1"]["mapped"] == 2; ok("single-asset scope")
    ex("INSERT INTO cis_attest(asset_id,control_pk,ctrl_id,framework_key,status,state,expires) VALUES(?,?,?,?,?,'signed',?)", (A["a1"], pk["1.1.2"], "1.1.2", "cis:synth:1", "NotAFinding", "2999-01-01 00:00:00"))
    d2 = {r["safeguard"]: r for r in R.rollup({"is_platform_admin": True}, asset=A["a1"])["rows"]}; assert d2["4.1"]["failed"] == 0 and d2["4.1"]["passed"] == 2; ok("a signed, unexpired attestation overrides the checklist row")
    ex("UPDATE cis_attest SET expires='2000-01-01 00:00:00'"); d2 = {r["safeguard"]: r for r in R.rollup({"is_platform_admin": True}, asset=A["a1"])["rows"]}; assert d2["4.1"]["failed"] == 1; ok("an expired attestation no longer overrides")
    ex("DELETE FROM cis_attest")

    # ---- IG filter: unknown without a catalog, works with an uploaded identifier file
    assert R.rollup({"is_platform_admin": True}, ig="IG1")["ig_unknown"] and len(R.rollup({"is_platform_admin": True}, ig="IG1")["rows"]) == len(d["rows"]); ok("IG filter is disabled and says so when membership is unknown")

    # ---- pages, tenancy, RBAC
    r = plat.get("/compliance/cis-controls"); assert r.status_code == 200 and "MMIT ships no CIS text" in r.text and "aria-sort" in r.text; ok("roll-up page renders with the licensing statement")
    nums = re.findall(r'<a href="/compliance/cis-controls/(\d+\.\d+)', r.text); assert nums == sorted(nums, key=R.sg_key) and "4.8" in nums and nums.index("4.8") < nums.index("4.10"); ok("page lists safeguards in numeric order")
    ra = ta.get("/compliance/cis-controls"); assert ra.status_code == 200 and "/compliance/cis-controls/4.1" in ra.text; ok("tenant admin sees the page")
    da = {r["safeguard"]: r for r in R.rollup({"is_platform_admin": False})["rows"]}
    assert ta.get("/compliance/cis-controls/4.1").status_code == 200 and "b1" not in ta.get("/compliance/cis-controls/4.1").text.split("<tbody>")[1]; ok("drill-down for tenant A never shows tenant B's asset")
    assert ta.get(f"/compliance/cis-controls?asset={A['b1']}").status_code == 404 and ta.get(f"/compliance/cis-controls/4.1?asset={A['b1']}").status_code == 404; ok("another customer's asset id is a 404")
    assert plat.get("/compliance/cis-controls/not-an-id").status_code == 404 and plat.get("/compliance/cis-controls/99.999").status_code == 404 and plat.get("/compliance/cis-controls/4.1%27%3B--").status_code == 404; ok("a safeguard path that is not an id is a 404")
    assert aud.get("/compliance/cis-controls").status_code == 200; ok("Auditor can read")
    assert net.get("/compliance/cis-controls").status_code == 403; ok("a Help Desk user is refused")
    assert aud.post("/compliance/cis-controls/rebuild", headers={"X-CSRF-Token": csrf(aud)}).status_code == 403 and ta.post("/compliance/cis-controls/rebuild", headers={"X-CSRF-Token": csrf(ta)}).status_code == 403; ok("only a global administrator can rebuild")
    assert plat.post("/compliance/cis-controls/rebuild").status_code == 403 and plat.post("/compliance/cis-controls/mapping/commit", data={"tok": "0" * 24}).status_code == 403; ok("POSTs without a CSRF token are refused")
    r = plat.post("/compliance/cis-controls/rebuild", headers={"X-CSRF-Token": csrf(plat)}, follow_redirects=False); assert r.status_code == 303; ok("rebuild with a CSRF token works")
    assert any(a["action"].startswith("cisrollup: rebuilt") for a in q("SELECT action FROM audit")) and any(a["action"].startswith("cisrollup: extracted framework=cis:synth:1") for a in q("SELECT action FROM audit")); ok("audit lines for extraction and rebuild")

    # ---- uploads (platform admin only), titles from the file, IG filter, formula guard
    up = lambda cl, name, body: cl.post("/compliance/cis-controls/mapping/preview", files={"file": (name, body.encode(), "text/csv")}, headers={"X-CSRF-Token": csrf(cl)})
    assert up(ta, "m.csv", "safeguard,ig1\n1.1,yes\n").status_code == 403; ok("a tenant admin cannot upload library mappings")
    r = up(plat, "bad.csv", "a,b\n1,2\n"); assert r.status_code == 200 and "header must be" in r.text; ok("a file with the wrong header is explained, not stored")
    cat = "safeguard,ig1,ig2,ig3,title\n3.3,yes,yes,yes,=1+1\n4.1,yes,yes,yes,\n4.8,,yes,yes,\n4.10,,,yes,\n9.2,,yes,yes,\n1.1,yes,yes,yes,\nbad,1,1,1,\n"
    r = up(plat, "ids.csv", cat); assert r.status_code == 200 and "Rows read: <b>6</b>" in r.text and "skipped" in r.text; tok = re.search(r'name="tok" value="([0-9a-f]{24})"', r.text).group(1); ok("preview counts rows and reports skipped ones")
    r = plat.post("/compliance/cis-controls/mapping/commit", data={"tok": tok}, headers={"X-CSRF-Token": csrf(plat)}, follow_redirects=False); assert r.status_code == 303; ok("commit stores the identifier list")
    assert plat.post("/compliance/cis-controls/mapping/commit", data={"tok": tok}, headers={"X-CSRF-Token": csrf(plat)}).status_code == 404; ok("a staged upload cannot be committed twice")
    assert any(a["action"].startswith("cisrollup: mapping imported file_sha=") and "titles=yes" in a["action"] for a in q("SELECT action FROM audit")); ok("audit line for the upload names the file hash and whether titles came with it")
    d3 = R.rollup({"is_platform_admin": True}, ig="IG1"); assert not d3["ig_unknown"] and [r["safeguard"] for r in d3["rows"]] == ["1.1", "3.3", "4.1"]; ok("IG filter works from the uploaded identifier list (and 1.1 appears as not mapped)")
    assert {r["safeguard"]: r["status"] for r in d3["rows"]}["1.1"] == "not mapped"; ok("a safeguard with no mapping shows as not mapped")
    html = plat.get("/compliance/cis-controls?ig=IG3").text; assert "4.10" in html and "1.1" in html; ok("IG filter in the page")
    mp = "framework_key,ctrl_id,safeguard,title\ncis:synth:1,1.1.4,6.1,\ncis:synth:1,9.9.9,6.1,\n"
    r = up(plat, "map.csv", mp); assert "not found in your imports: 1</b>" in r.text.replace("Recommendations not found in your imports: <b>1", "not found in your imports: 1</b>") or "found in your imports: 1" in r.text; tok = re.search(r'name="tok" value="([0-9a-f]{24})"', r.text).group(1)
    plat.post("/compliance/cis-controls/mapping/commit", data={"tok": tok}, headers={"X-CSRF-Token": csrf(plat)}); assert q("SELECT source FROM cis_ctrl_map WHERE safeguard='6.1'", one=True)["source"] == "user_mapping"; ok("a user mapping is stored with its source")
    R.rebuild_all(); assert q("SELECT COUNT(*) n FROM cis_ctrl_map WHERE safeguard='6.1'", one=True)["n"] == 1; ok("re-reading imports keeps the user's own mappings")

    # ---- exports: same rows as the page, tenancy, formula guard
    M._EXPORT_HITS.clear()
    r = plat.get("/compliance/cis-controls.csv", follow_redirects=True); assert r.status_code == 200 and r.content.startswith(b"\xef\xbb\xbf"); rowsx = list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))
    pg = plat.get("/compliance/cis-controls?per=200").text; n_page = len(re.findall(r'<a href="/compliance/cis-controls/\d+\.\d+', pg)); assert len(rowsx) == n_page and rowsx[0]["Safeguard"]; ok("CSV row count equals the page's")
    assert any((x.get("Title") or "").startswith("'=") or (x.get("Title") or "").startswith("\t=") for x in rowsx) or any("=1+1" in (x.get("Title") or "") and not (x.get("Title") or "").startswith("=") for x in rowsx); ok("a title that looks like a formula is neutralised in the CSV")
    M._EXPORT_HITS.clear(); r = plat.get("/compliance/cis-controls.csv?ig=IG1", follow_redirects=True); assert len(list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))) == 3; ok("scope parameters reach the export (IG1 gives 3 rows)")
    M._EXPORT_HITS.clear(); r = plat.get("/compliance/cis-controls.json?f_Status=fail", follow_redirects=True); j = r.json(); assert sorted(x["Safeguard"] for x in j["rows"]) == ["4.1", "4.8"] and j["count"] == 2; ok("grammar filters apply to the export (f_status=fail)")
    M._EXPORT_HITS.clear(); assert ta.get("/compliance/cis-controls.xlsx", follow_redirects=True).status_code == 200; ok("XLSX download")
    M._EXPORT_HITS.clear(); assert net.get("/compliance/cis-controls.csv", follow_redirects=False).status_code == 403 and net.get("/export/cis_controls?fmt=csv").status_code == 403; ok("a user outside the reviewer groups cannot export")
    assert "CIS Controls roll-up" in ta.get("/reports").text; ok("the roll-up is in the report catalogue for reviewers")

    # ---- repo contains no CIS text
    ids = R.IDS_FILE
    if os.path.isfile(ids):
        j = json.load(open(ids)); assert all(len(str(v)) <= 6 for v in j["safeguards"].values()) and all(R.SG_RX.match(k) for k in j["safeguards"]); ok("bundled identifier file holds ids only")
    else: ok("no identifier file is bundled (admin-generated from the customer's own CIS file)")
    srcs = open(os.path.join(ROOT, "app/p4/cisrollup.py")).read() + open(os.path.join(ROOT, "scripts/cis_controls_ids.py")).read()
    assert "Establish and Maintain" not in srcs; ok("code carries no CIS safeguard titles")
print("ALL PASS")
