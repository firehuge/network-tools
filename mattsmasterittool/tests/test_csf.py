"""B-22: NIST CSF 2.0 crosswalk. Importer (JSON, CSV, XLSX, ZIP; header-name matching), id validation, idempotence, exact and base 800-53 matching, roll-up rules,
profiles and gaps, tenancy, RBAC, CSRF, exports. Script style (own temp DB), offline, synthetic data (a made-up crosswalk, not NIST's), 192.0.2.x addresses."""
import os, sys, tempfile, re, io, csv, json, zipfile
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
import app.main as M
from app.main import app
from app import content
from app.p4 import csf as C
from app.db import ex, hashpw, q, now
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

# ---- identifiers
assert C.csf_kind("PR.AA-01") == ("subcategory", "PR.AA-01") and C.csf_kind("PR.AA-01: Identities are managed") == ("subcategory", "PR.AA-01") and C.csf_kind("pr.aa-01") is None
assert C.csf_kind("PR.AA") == ("category", "PR.AA") and C.csf_kind("GV") == ("function", "GV") and C.csf_kind("PR.AA-1") is None and C.csf_kind("XX.AA-01") is None and C.csf_kind("PR.AA-001") is None and C.csf_kind("") is None; ok("CSF id validation (function, category, subcategory; bad ids rejected)")
assert C.ctrl("ac-02 (01)") == "AC-2(1)" and C.ctrl("AC-2") == "AC-2" and C.ctrl("IA-12(3)") == "IA-12(3)" and C.ctrl("A-2") == "" and C.ctrl("AC-2.a") == "" and C.ctrl("hello") == ""; ok("800-53 id normalisation")
assert C.detect(["Focal Document Element", "Reference Document Element", "Relationship", "Reference Document"]) == {"csf": "Focal Document Element", "ref": "Reference Document Element", "rel": "Relationship", "doc": "Reference Document"}
assert C.detect(["Element Identifier", "Control", "Document", "Element Text"]) == {"csf": "Element Identifier", "ref": "Control", "doc": "Document", "text": "Element Text"}; ok("columns found by header name, two different layouts")
# status rule table
rows = [((0, 0, 0, 0), False, "no mapping"), ((0, 0, 0, 0), True, "unknown"), ((2, 0, 0, 0), True, "satisfied"), ((2, 0, 0, 3), True, "satisfied"), ((1, 0, 1, 0), True, "partial"), ((0, 0, 2, 0), True, "unknown"),
        ((0, 0, 0, 2), True, "n/a"), ((0, 0, 1, 2), True, "unknown"), ((3, 1, 0, 0), True, "not satisfied"), ((0, 1, 0, 0), True, "not satisfied"), ((5, 0, 0, 0), False, "no mapping")]
for (p, f, u, n), m, want in rows: assert C._status(p, f, u, n, m) == want, ((p, f, u, n), m, want)
ok("subcategory status rule table")
assert C.worst(["satisfied", "partial"]) == "partial" and C.worst(["satisfied", "not satisfied", "unknown"]) == "not satisfied" and C.worst(["n/a", "no mapping"]) == "n/a" and C.worst([]) == "n/a"; ok("category and function status is the worst of its children; n/a and no mapping do not count")
assert C._pct({"satisfied": 1, "partial": 1, "not satisfied": 1, "unknown": 1, "n/a": 9, "no mapping": 9}) == 25.0 and C._pct({"satisfied": 0, "partial": 0, "not satisfied": 0, "unknown": 0, "n/a": 3, "no mapping": 4}) is None; ok("percentage excludes n/a and no mapping")
assert C._match({"AC-2": {"PR.AA-01"}}, "AC-2(1)") == {"PR.AA-01": "base"} and C._match({"AC-2(1)": {"X"}, "AC-2": {"X"}}, "AC-2(1)") == {"X": "exact"} and C._match({"AC-2(1)": {"X"}}, "AC-2") == {}; ok("exact match first, then base control; never the other way round")

# ---- importer over four formats
HEAD = ["Focal Document Element", "Focal Document Element Description", "Relationship", "Reference Document Element"]
CROSS = [("PR.AA-01", "Identities and credentials are managed", "equal", "AC-2, IA-2"), ("PR.AA-03", "Users are authenticated", "subset of", "AC-17"), ("PR.PS-01", "Configuration practices are applied", "equal", "CM-6; CM-02"),
         ("DE.CM-01", "Networks are monitored", "equal", "SI-4"), ("GV.PO-01", "=Policy is established", "", ""), ("ID.AM-01", "Hardware is inventoried", "equal", "CM-8"), ("ID.AM-02", "Software is inventoried", "no relationship", "CM-8"),
         ("XX.YY-01", "bad", "equal", "AC-1"), ("PR.AA-1", "bad", "equal", "AC-1"), ("PR.DS-01", "Data at rest", "equal", "AC-2(1), notacontrol")]
def mkcsv(hd=HEAD, rows=CROSS, order=None):
    b = io.StringIO(); w = csv.writer(b); w.writerow(hd)
    for r in rows: w.writerow(r)
    return b.getvalue().encode()
DOC = "NIST SP 800-53 Rev 5 (synthetic test)"
def run(tables, doc=DOC, apply=""): return C.analyse(tables, {}, doc, apply)
t, pr = C.tables_from(mkcsv(), "x.csv"); assert len(t) == 1 and not pr
res = run(t); assert res["subcategories"] == 8 and res["refs"] == 8 and set(res["skipped"]) == {"XX.YY-01", "PR.AA-1", "notacontrol"} and res["docs"] == {DOC: 8}; ok("CSV: counts, 'no relationship' rows and bad ids skipped and listed, nothing guessed")
t2, _ = C.tables_from(mkcsv(["Element Identifier", "Element Text", "rel", "Control", "Document"], [(a, b, c, d, DOC) for a, b, c, d in CROSS]), "y.csv"); assert run(t2, "")["refs"] == 8; ok("CSV with different header names and a document column")
import openpyxl
wb = openpyxl.Workbook(); ws = wb.active; ws.title = "Relationships"; ws.append(["Some title row"]); ws.append([]); ws.append(HEAD)
for r in CROSS: ws.append(list(r))
bx = io.BytesIO(); wb.save(bx); t3, _ = C.tables_from(bx.getvalue(), "z.xlsx"); assert run(t3)["refs"] == 8; ok("XLSX with the header row below a title")
J = {"functions": [{"element_identifier": "PR", "categories": [{"id": "PR.AA", "subcategories": [{"id": "PR.AA-01", "text": "Identities managed", "informative_references": [{"document": DOC, "reference_element": "AC-2"}, {"document": DOC, "reference_element": "IA-2"}]},
     {"id": "PR.AA-03", "text": "Users authenticated", "informative_references": {DOC: ["AC-17", "IA-5"]}}]}]}]}
t4, _ = C.tables_from(json.dumps(J).encode(), "n.json"); r4 = run(t4); assert r4["subcategories"] == 2 and r4["refs"] == 4, r4; ok("JSON: nested layout with two reference shapes")
t5, p5 = C.tables_from(json.dumps({"hello": [1, 2]}).encode(), "u.json"); assert not t5 and "CSV" in p5[0]; ok("unrecognised JSON is explained and the CSV route offered")
zb = io.BytesIO(); z = zipfile.ZipFile(zb, "w"); z.writestr("a/x.csv", mkcsv()); z.writestr("a/readme.txt", "ignore me"); z.close(); t6, _ = C.tables_from(zb.getvalue(), "pack.zip"); assert len(t6) == 1 and run(t6)["refs"] == 8; ok("ZIP of crosswalk files")
assert C.tables_from(b"PK\x03\x04not a zip", "bad.zip")[1]; ok("a broken ZIP is reported, not a crash")
# NIST CSF 2.0 Reference Tool export layout (synthetic text): Subcategory 'ID: text', one 'Document: id' per line in Informative References
wb = openpyxl.Workbook(); ws = wb.active; ws.title = "CSF 2.0"; ws.append([None, "Synthetic banner"]); ws.append(["Function", "Category", "Subcategory", "Implementation Examples", "Informative References"])
ws.append(["GOVERN (GV): synthetic", None, None, None, "Other Doc: GV"]); ws.append([None, "Synthetic Category (GV.OC): synthetic", None, None, "Other Doc: GV.OC"])
ws.append([None, None, "GV.OC-01: Synthetic subcategory one", "Ex1: synthetic", "SP 800-53 Rev 5.2.0: AC-02\nSP 800-53 Rev 5.2.0: PM-11\nSP 800-53 Rev 5.2.0: PT\nOther Doc: X-1"])
ws.append([None, None, "ID.BE-01: [Withdrawn: Incorporated into GV.OC-01]", None, None]); ws.append([None, None, "GV.OC-02: Synthetic subcategory two", None, None])
bx = io.BytesIO(); wb.save(bx); t7, p7 = C.tables_from(bx.getvalue(), "csf2.xlsx"); r7 = run(t7, "")
assert not p7 and r7["subcategories"] == 2 and r7["refs"] == 3 and r7["docs"] == {"Other Doc": 1, "SP 800-53 Rev 5.2.0": 2} and "PT" in r7["skipped"], r7; ok("NIST CSF 2.0 Reference Tool layout: references exploded per line, withdrawn rows and family-only ids left out")

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as aud, TestClient(app) as net:
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("tb", "Network", 0), ("aud", "Auditor", 0), ("hd", "Help Desk", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", O["A"], "tenant_admin")); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tb", O["B"], "tenant_admin"))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("aud", O["A"], "readonly")); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("hd", O["A"], "readonly"))
    def rec(cid, nist): return dict(ctrl_id=cid, rule_id="S " + cid, title="Synthetic " + cid, severity="", check_text="c", fix_text="f", discussion="", family="x", automated=None, baselines="", ccis="", nist=nist)
    NK = {"k1": "AC-2", "k2": "IA-2, IA-2(1)", "k3": "CM-6", "k4": "CM-2", "k5": "SI-4", "k6": "CM-8", "k7": "AC-2(1)"}
    fid, n = content.save_framework("stig:synth", "Synthetic STIG", "1", "stig", [rec(k, v) for k, v in NK.items()], "test", "", "synthetic"); assert n == 7
    pk = {r["ctrl_id"]: r["id"] for r in q("SELECT id, ctrl_id FROM fw_controls WHERE framework_id=?", (fid,))}
    A = {}
    for nm, org in (("a1", O["A"]), ("a2", O["A"]), ("b1", O["B"])):
        A[nm] = ex("INSERT INTO assets(name,type,ip,org_id,status) VALUES(?,?,?,?,?)", (nm, "Server", "192.0.2.%d" % (10 + len(A)), org, "active")); ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (A[nm], fid))
    def st(a, c, s): ex("INSERT OR REPLACE INTO checklist(asset_id,control_pk,status,who,ts) VALUES(?,?,?,?,?)", (A[a], pk[c], s, "t", now()))
    for c, s in (("k1", "NotAFinding"), ("k2", "NotAFinding"), ("k3", "Open"), ("k4", "NotAFinding"), ("k7", "NotAFinding")): st("a1", c, s)
    for c, s in (("k1", "NotAFinding"), ("k2", "NotAFinding"), ("k3", "NotAFinding"), ("k4", "NotAFinding"), ("k6", "Not_Applicable"), ("k7", "NotAFinding")): st("a2", c, s)
    st("b1", "k1", "Open")
    for un in ("padm", "ta", "tb", "aud", "hd"): login({"padm": plat, "ta": ta, "tb": tb, "aud": aud, "hd": net}[un], un)
    csrf = lambda cl: cl.cookies.get("csrf_token", ""); H = lambda cl: {"X-CSRF-Token": csrf(cl)}
    PA = {"is_platform_admin": True}

    # ---- before any import
    assert q("SELECT COUNT(*) n FROM csf_elements WHERE kind='function'", one=True)["n"] == 6 and q("SELECT COUNT(*) n FROM csf_elements WHERE kind='category'", one=True)["n"] == 22; ok("bundled structure: 6 Functions and 22 Categories")
    assert not q("SELECT 1 FROM csf_elements WHERE kind='subcategory'", one=True) and not q("SELECT 1 FROM csf_xref", one=True); ok("no Subcategory text and no crosswalk is bundled")
    r = plat.get("/compliance/csf"); assert r.status_code == 200 and "Crosswalk not imported" in r.text and "/compliance/csf/import" in r.text; ok("overview says 'not imported' and links to the import")
    assert ta.get("/compliance/csf").status_code == 200 and "Import the crosswalk" not in ta.get("/compliance/csf").text; ok("tenant admin sees the page without an import button")

    # ---- upload flow
    up = lambda cl, name, body, ctype="text/csv": cl.post("/compliance/csf/import", files={"file": (name, body, ctype)}, headers=H(cl), follow_redirects=False)
    assert up(ta, "c.csv", mkcsv()).status_code == 403 and up(aud, "c.csv", mkcsv()).status_code == 403; ok("only a global administrator can upload")
    assert plat.post("/compliance/csf/import", files={"file": ("c.csv", mkcsv(), "text/csv")}, follow_redirects=False).status_code == 403; ok("upload without a CSRF token is refused")
    big = up(plat, "big.csv", b"a," * (33 * 1024 * 1024 // 2)); assert big.status_code in (400, 413), big.status_code; ok("a file over 32 MiB is refused")
    assert up(plat, "x.exe", b"MZ").status_code in (400, 415, 422); ok("an unexpected file type is refused")
    r = up(plat, "c.csv", mkcsv()); assert r.status_code == 303; loc = r.headers["location"]; tok = loc.split("tok=")[1]
    pv = plat.get(loc); assert pv.status_code == 200 and "Subcategories: <b>8</b>" in pv.text and "References: <b>0</b>" in pv.text and "Reference document name" in pv.text; ok("preview shows counts; with no document column the name is requested")
    assert not q("SELECT 1 FROM csf_xref", one=True); ok("previewing stores nothing")
    pv = plat.get(loc + "&docname=" + DOC.replace(" ", "+")); assert "References: <b>8</b>" in pv.text and "XX.YY-01" in pv.text and "never guessed" in pv.text; ok("preview with a document name: 8 references, skipped ids listed")
    assert plat.get("/compliance/csf/import?tok=../../etc/passwd").status_code == 404 and plat.get("/compliance/csf/import?tok=" + "0" * 24).status_code == 404; ok("staging tokens are validated")
    assert plat.post("/compliance/csf/import/commit", data={"tok": tok, "docname": DOC}).status_code == 403; ok("commit without CSRF token is refused")
    r = plat.post("/compliance/csf/import/commit", data={"tok": tok, "docname": DOC}, headers=H(plat), follow_redirects=False); assert r.status_code == 303 and "Imported" in r.headers["location"]; ok("commit stores the crosswalk")
    assert q("SELECT COUNT(*) n FROM csf_xref", one=True)["n"] == 8 and q("SELECT COUNT(*) n FROM csf_elements WHERE kind='subcategory'", one=True)["n"] == 8; ok("rows written: 8 references, 8 subcategories")
    assert any(a["action"].startswith("csf: imported file_sha=") and "subcategories=8 refs=8 skipped=3" in a["action"] for a in q("SELECT action FROM audit")); ok("audit line carries hash, counts and skipped")
    tok2 = up(plat, "c.csv", mkcsv()).headers["location"].split("tok=")[1]
    r = plat.post("/compliance/csf/import/commit", data={"tok": tok2, "docname": DOC}, headers=H(plat), follow_redirects=False); assert "already" in r.headers["location"] and q("SELECT COUNT(*) n FROM csf_xref", one=True)["n"] == 8 and q("SELECT COUNT(*) n FROM csf_import", one=True)["n"] == 1; ok("importing the same file again changes nothing")
    csv2 = mkcsv(rows=CROSS[:4]); tok3 = up(plat, "c2.csv", csv2).headers["location"].split("tok=")[1]
    plat.post("/compliance/csf/import/commit", data={"tok": tok3, "docname": DOC}, headers=H(plat)); n3 = q("SELECT COUNT(*) n FROM csf_xref", one=True)["n"]; assert n3 == 6, n3; ok("a newer file for the same document replaces its rows")
    tok4 = up(plat, "c.csv", mkcsv(rows=CROSS + [("GV.PO-02", "x", "equal", "PM-1")])).headers["location"].split("tok=")[1]; plat.post("/compliance/csf/import/commit", data={"tok": tok4, "docname": DOC}, headers=H(plat)); assert q("SELECT COUNT(*) n FROM csf_xref", one=True)["n"] == 9; ok("re-import with an extra row brings the full set back (9)")

    # ---- roll-up numbers
    d = C.compute(PA); S = {s["id"]: s for s in d["subs"]}
    assert d["ref"] == DOC and S["PR.AA-01"]["status"] == "not satisfied" and S["PR.AA-01"]["failed"] == 1; ok("platform view: PR.AA-01 not satisfied (the other customer's open row counts for a global admin)")
    d2 = {s["id"]: s for s in C.compute(PA, asset=A["a2"])["subs"]}
    assert d2["PR.AA-01"]["status"] == "satisfied" and d2["PR.AA-01"]["passed"] == 3 and d2["PR.AA-01"]["exact"] == 2 and d2["PR.AA-01"]["basem"] == 1; ok("single asset: all rows pass, 2 exact and 1 base match (AC-2(1) via AC-2)")
    assert d2["PR.PS-01"]["status"] == "satisfied" and d2["DE.CM-01"]["status"] == "unknown" and d2["ID.AM-01"]["status"] == "n/a" and d2["GV.PO-01"]["status"] == "no mapping"; ok("satisfied, unknown (no result), n/a and no mapping")
    d1 = {s["id"]: s for s in C.compute(PA, asset=A["a1"])["subs"]}; assert d1["PR.PS-01"]["status"] == "not satisfied"; ok("an open row makes the subcategory not satisfied")
    fnr = {f["id"]: f for f in C.compute(PA, asset=A["a2"])["funcs"]}
    assert [f["title"] for f in C.compute(PA)["funcs"]] == ["Detect", "Govern", "Identify", "Protect", "Recover", "Respond"]; ok("Functions are listed alphabetically by name")
    pr_ = fnr["PR"]["counts"]; assert fnr["PR"]["pct"] == round(100.0 * pr_["satisfied"] / (pr_["satisfied"] + pr_["not satisfied"] + pr_["partial"] + pr_["unknown"]), 1) and fnr["GV"]["counts"]["no mapping"] == 1 and fnr["GV"]["pct"] == 0.0; ok("Function percentage excludes 'no mapping'; GV with one unknown scores 0%")
    sql = q("SELECT COUNT(*) n FROM asset_frameworks x JOIN fw_controls fc ON fc.framework_id=x.framework_id LEFT JOIN checklist c ON c.asset_id=x.asset_id AND c.control_pk=fc.id WHERE x.asset_id=? AND (fc.nist LIKE '%AC-2%' OR fc.nist LIKE '%IA-2%') AND c.status='NotAFinding'", (A["a2"],), one=True)["n"]
    assert sql == 3 == d2["PR.AA-01"]["passed"]; ok("counts equal a direct SQL count")
    fi = ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind) VALUES(?,?,?,?,?,?,?)", (A["a2"], "scan", "synthetic-1", "Synthetic config finding", "high", "Open", "config"))
    assert {s["id"]: s for s in C.compute(PA, asset=A["a2"])["subs"]}["PR.PS-01"]["status"] == "not satisfied"; ok("an open finding mapped to CM-6 makes PR.PS-01 not satisfied"); ex("DELETE FROM findings WHERE id=?", (fi,))
    pl = ex("INSERT INTO poam_plans(org_id,system_name) VALUES(?,?)", (O["A"], "Synthetic system"))
    ip = ex("INSERT INTO poam_items(plan_id,org_id,item_key,security_control,status,asset_id) VALUES(?,?,?,?,?,?)", (pl, O["A"], "I-1", "SI-4", "Ongoing", A["a2"]))
    assert {s["id"]: s for s in C.compute(PA, asset=A["a2"])["subs"]}["DE.CM-01"]["status"] == "not satisfied"; ok("an open POA&M item on SI-4 makes DE.CM-01 not satisfied")
    ex("UPDATE poam_items SET status='Completed' WHERE id=?", (ip,)); assert {s["id"]: s for s in C.compute(PA, asset=A["a2"])["subs"]}["DE.CM-01"]["status"] == "unknown"; ok("a completed POA&M item no longer counts")

    # ---- pages, tenancy, RBAC
    r = plat.get("/compliance/csf"); assert r.status_code == 200 and "aria-sort" in r.text and "Detect" in r.text; ok("overview renders with the listview")
    ids = re.findall(r'<a href="/compliance/csf/[A-Z]{2}\?sub=([A-Z.\-0-9]+)', r.text); assert ids and ids == sorted(ids); ok("subcategories listed in order")
    assert plat.get("/compliance/csf/PR").status_code == 200 and plat.get("/compliance/csf/PR?sub=PR.AA-01").status_code == 200 and "Evidence behind PR.AA-01" in plat.get("/compliance/csf/PR?sub=PR.AA-01").text; ok("function page and evidence drill-down")
    assert plat.get("/compliance/csf/XX").status_code == 404 and plat.get("/compliance/csf/PR?sub=DE.CM-01").status_code == 404 and plat.get("/compliance/csf/PR?sub=../x").status_code == 404; ok("bad function or subcategory is a 404")
    dl = ta.get("/compliance/csf/PR?sub=PR.AA-01").text; assert "b1" not in dl.split("Evidence behind")[1] and "a1" in dl; ok("tenant A's drill-down never shows tenant B's asset")
    assert ta.get(f"/compliance/csf?asset={A['b1']}").status_code == 404; ok("another customer's asset id is a 404")
    assert aud.get("/compliance/csf").status_code == 200 and net.get("/compliance/csf").status_code == 403; ok("Auditor can read; Help Desk is refused")
    assert ta.get("/compliance/csf/import").status_code == 403; ok("import page is global-admin only")

    # ---- profile
    prof = lambda cl, **f: cl.post("/compliance/csf/profile/set", data=f, headers=H(cl), follow_redirects=False)
    assert prof(aud, org=O["A"], csf_id="PR.AA-01", target="satisfied").status_code == 403; ok("Auditor cannot edit a profile")
    assert ta.post("/compliance/csf/profile/set", data=dict(org=O["A"], csf_id="PR.AA-01", target="satisfied")).status_code == 403; ok("profile POST without CSRF is refused")
    assert prof(ta, org=O["B"], csf_id="PR.AA-01", target="satisfied").status_code == 404; ok("a tenant naming another customer's org gets 404")
    assert prof(ta, org=0, csf_id="PR.AA-01", target="satisfied").status_code == 403; ok("only a global admin edits the platform default")
    assert prof(ta, org=O["A"], csf_id="PR.AA-01", target="bogus").status_code == 400 and prof(ta, org=O["A"], csf_id="PR.AA-01", tier="9").status_code == 400 and prof(ta, org=O["A"], csf_id="nope", target="satisfied").status_code == 404; ok("bad state, tier or id is refused")
    assert prof(ta, org=O["A"], csf_id="PR.AA-01", target="satisfied", tier="3", note="goal for next year").status_code == 303; ok("tenant admin sets a target for their own org")
    assert any(a["action"] == f"csf: profile set org={O['A']} csf=PR.AA-01 current=- target=satisfied" for a in q("SELECT action FROM audit")); ok("audit line for the profile change")
    r = ta.post("/compliance/csf/profile/compute", data={"org": O["A"]}, headers=H(ta), follow_redirects=False); assert r.status_code == 303
    row = {x["csf_id"]: x for x in q("SELECT * FROM csf_profile WHERE org_id=?", (O["A"],))}
    assert row["PR.AA-01"]["current_state"] == "not satisfied" or row["PR.AA-01"]["current_state"] == "satisfied"; assert row["PR.AA-01"]["target_state"] == "satisfied" and "GV.PO-01" not in row; ok("compute current fills mapped subcategories, keeps the target, skips 'no mapping'")
    prof(ta, org=O["A"], csf_id="GV.PO-01", current="partial", target="satisfied", note="policy exists, needs review"); assert q("SELECT current_state FROM csf_profile WHERE csf_id='GV.PO-01'", one=True)["current_state"] == "partial"
    ta.post("/compliance/csf/profile/compute", data={"org": O["A"]}, headers=H(ta)); assert q("SELECT current_state FROM csf_profile WHERE csf_id='GV.PO-01'", one=True)["current_state"] == "partial"; ok("a manual value for a 'no mapping' subcategory survives a recompute")
    S = {s["id"]: s for s in C.compute({"is_platform_admin": False, "username": "ta", "group_list": ["Network"]}, org=str(O["A"]))["subs"]}
    assert S["GV.PO-01"]["gap"] == "yes" and S["GV.PO-01"]["current"] == "partial"; ok("gap = target differs from current")
    ex("UPDATE csf_profile SET target_state='partial' WHERE csf_id='GV.PO-01'"); S = {s["id"]: s for s in C.compute(PA, org=str(O["A"]))["subs"]}; assert S["GV.PO-01"]["gap"] == ""; ok("no gap when equal")
    assert "Org A" in plat.get(f"/compliance/csf/profile?org={O['A']}").text and aud.get("/compliance/csf/profile").status_code == 200 and tb.get(f"/compliance/csf/profile?org={O['A']}").status_code == 404; ok("profile page: reader sees it, another tenant gets 404")
    assert 'form="f1"' in plat.get("/compliance/csf/profile").text; ok("profile editor rows use a form per row")

    # ---- exports
    M._EXPORT_HITS.clear(); r = plat.get("/compliance/csf/export.csv", follow_redirects=True); assert r.status_code == 200 and r.content.startswith(b"\xef\xbb\xbf")
    rowsx = list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig")))); assert len(rowsx) == len(C.compute(PA)["subs"]) == 9 and [x["Subcategory"] for x in rowsx] == sorted(x["Subcategory"] for x in rowsx); ok("CSV rows equal the roll-up, in order")
    assert any(x["Subcategory"] == "GV.PO-01" and x["Title"].startswith(("'=", "\t=")) for x in rowsx); ok("imported text that looks like a formula is neutralised")
    M._EXPORT_HITS.clear(); r = plat.get("/compliance/csf/export.json?function=PR&asset=%d" % A["a2"], follow_redirects=True); j = r.json(); assert {x["Subcategory"][:2] for x in j["rows"]} == {"PR"} and j["count"] == 4; ok("scope parameters reach the export (function, asset)")
    M._EXPORT_HITS.clear(); assert ta.get("/compliance/csf/export.xlsx", follow_redirects=True).status_code == 200; ok("XLSX download")
    M._EXPORT_HITS.clear(); r = aud.get("/compliance/csf/xref.csv", follow_redirects=True); xr = list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig")))); assert len(xr) == 9 and xr[0]["Document"] == DOC; ok("imported crosswalk downloads for traceability")
    M._EXPORT_HITS.clear(); assert net.get("/compliance/csf/export.csv", follow_redirects=False).status_code == 403 and net.get("/export/csf_xref?fmt=csv").status_code == 403; ok("a user outside the reviewer groups cannot export")
    assert any(a["action"].startswith("csf: export fmt=csv") for a in q("SELECT action FROM audit")); ok("audit line for the export")
    assert "NIST CSF 2.0 crosswalk" in ta.get("/reports").text; ok("report catalogue lists the crosswalk")

    # ---- library upload option
    assert 'value="csf"' in plat.get("/library").text; ok("library upload page offers the CSF option")
    r = plat.post("/library/upload", data={"what": "csf"}, files={"file": ("c.csv", mkcsv(), "text/csv")}, headers=H(plat), follow_redirects=False); assert r.status_code == 303 and "/compliance/csf/import?tok=" in r.headers["location"]; ok("library upload of type csf goes to the preview")

    # ---- nothing licensed or third-party is bundled
    seed = json.load(open(C.SEED)); assert set(seed) == {"_note", "csf_version", "functions", "categories"} and len(seed["categories"]) == 22; ok("bundled data is the Function and Category structure only")
print("ALL PASS")
