"""B-08 control classification: seed integrity, classifier golden table, precedence, loader idempotency, hygiene, and the app level (hooks, dashboard numbers equal SQL,
RBAC, tenancy, CSRF, history and audit rows, formula guard on CSV and XLSX, checklist badge and filter). Script style, own temp DB, synthetic frameworks only."""
import os, sys, tempfile, re, csv, json, shutil, io, hashlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from collections import Counter
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app import content
from app.p4 import ctrlclass as cc
def ok(m): print("PASS", m)

# ---- seed integrity
net = list(csv.DictReader(open(os.path.join(cc.SEED_DIR, "network-class-seed.csv"), newline="")))
lin = list(csv.DictReader(open(os.path.join(cc.SEED_DIR, "linux-class-seed.csv"), newline="")))
assert len(net) == 786 and Counter(r["class"] for r in net) == {"A": 683, "B": 98, "C": 5}
assert Counter(r["state"] for r in net) == {"decides": 8, "partial": 107, "none": 671}
assert Counter(r["source_bucket"] for r in net) == {"cfg": 635, "automatable": 48, "ai-assisted": 98, "truly-manual": 5}
assert len({r["stig"] for r in net}) == 19 and len({r["rule_id"] for r in net}) == 656; ok("network seed: 786 rows, class, state and bucket totals")
assert len(lin) == 11 and Counter(r["class"] for r in lin) == {"A": 7, "B": 4}; ok("linux seed: 11 rows, A 7, B 4")
assert len({(r["stig"], r["rule_id"]) for r in net}) == 786 and all(r["stig"] and r["rule_id"] and r["class"] in "ABC" for r in net); ok("no duplicate (stig, rule_id); every row labelled")
assert not {"title", "text", "check_text"} & set(net[0]) and all(len(v) <= 40 for r in net for v in r.values()) and not {"title", "text"} & set(lin[0]) and all(len(v) <= 40 for r in lin for k, v in r.items() if k not in ("note", "rule_short_name")); ok("seed holds IDs and labels only (no titles, no long values)")
BANNED = re.compile("|".join(["GD" + "IT", "Gen" + r"eral\s+" + "Dyn" + "amics", "VI" + "TA", "Vir" + "gin", r"\b" + "R" + "DC" + r"\b", "NCM" + "MIS", "eMed" + "NY", "BS" + "OC", "NY" + "SOH", "NY" + "HX", r"\b" + "AT" + "OS" + r"\b", "Mc" + "Hugh", "Shreve" + "port", "Boss" + "ier", r"192\.168\.", r"\b10\.\d+\.\d+\.\d+", r"dev\d{5,}", r"RS-\d+"]))
for fn in (os.path.join(cc.SEED_DIR, "network-class-seed.csv"), os.path.join(cc.SEED_DIR, "linux-class-seed.csv"), os.path.join(ROOT, "app/p4/data/class_cues.json")):
    assert not BANNED.search(open(fn).read()), fn
ok("hygiene: seeds and cues carry no banned words or private addresses")

# ---- classifier golden table
FW = dict(key="stig:synthetic_generic", name="Synthetic", version="V1", kind="stig", device_type="")
def cl(title="", text="", **kw): return cc.classify(dict(ctrl_id="X-1", title=title, check_text=text, discussion=kw.get("disc", ""), automated=kw.get("automated")), kw.get("fw", FW))
crule = [r["rule_id"] for r in net if r["class"] == "C"]
C_TEXT = ["Verify the physical access log at the facility shows each visitor signed in.", "Interview personnel and confirm the background check was completed.",
          "Review the tamper seals on the cage and confirm visitor badges are returned.", "Verify training completed is recorded for all personnel.", "Confirm physical security of the facility housing the device."]
for i, t in enumerate(C_TEXT): assert cl("Physical and personnel safeguards", t).cls == "C", (i, t)
ok("5 truly-manual rules classify C from synthetic check text")
B_TEXT = ["Review the documented list of authorized ports and services with the ISSO.", "Verify the exception is justified and approved by the AO.", "Ask for the network diagram and review it.", "Review the roster of administrators.",
          "Verify the PPSM registration documents each port.", "Confirm least privilege is documented.", "Verify the plan is documented and reviewed.", "Review the authorized users list for the device."] * 3
for i, t in enumerate(B_TEXT[:20]): r_ = cl("The device must support a documented review", t); assert r_.cls == "B" and r_.source == "cues", (i, r_)
ok("20 B rules classify B")
A_TEXT = ["show running-config | include ntp" + chr(10) + "If no NTP server is configured, this is a finding.", "show version" + chr(10) + "If the version is not current, this is a finding.",
          "display current-configuration | include ssh", "get system global" + chr(10) + "If admintimeout is not 10, this is a finding.", "grep -i ciphers /etc/ssh/sshd_config", "execute ping 192.0.2.1"] * 4
for i, t in enumerate(A_TEXT[:20]): r_ = cl("The device must configure the setting", t); assert r_.cls == "A", (i, r_)
ok("20 config-stanza rules classify A")
assert cl("x", "x", automated="oscap").cls == "A" and cl("x", "x", automated="oscap").basis == "command"; ok("SSG rule with an OVAL check -> A (command)")
r_ = cl("The system must restrict access", "Review the authorized users and confirm each is justified.", automated="notchecked"); assert r_.cls == "B"; ok("OCIL-only rule with the 'authorized' cue -> B")
r_ = cl("", ""); assert r_.cls == "B" and r_.reason == "unclassified, needs review" and r_.state == "none"; ok("empty text -> fallback B with reason 'unclassified' (never silently A)")
assert cl("Set the timeout", "The value must be set to 10 minutes.").cls == "A" and cl("t", "A prose sentence with no stanza at all.").cls == "B"; ok("prose without cues defaults to B, set-value cues to A")
assert cl("Physical safeguards must be reviewed", "show version").cls == "C"; ok("tie-break: C beats B in the title")
assert cl("The device must be configured", "show x" + chr(10) * 2 + "z" * 400 + " physical").cls == "A"; ok("a cue past the first 300 characters does not outrank the stanza default")
# registry first
RFW = dict(key="stig:cisco_asa_ndm_synthetic", name="x", version="V1", kind="stig", device_type="")
rr = cc.classify(dict(ctrl_id="CASA-ND-001410", title="x", check_text="Review the documented list"), RFW); assert (rr.cls, rr.source, rr.state) == ("A", "registry", "decides"); ok("registry: a MMIT evaluator makes it A / decides")
rr = cc.classify(dict(ctrl_id="CASA-ND-000010", title="x", check_text=""), dict(RFW, key="stig:cisco_asa_ndm_synthetic")); assert rr.source == "registry"; ok("registry: B-10 network plans are found by STIG slug")
rr = cc.classify(dict(ctrl_id="3.1", title="x", check_text=""), dict(key="cis:synthetic", name="x", version="1", kind="cis", device_type="")); assert rr.source == "cues" and rr.cls == "B"; ok("no registry entry -> falls through")

# ---- precedence, state, loader (own connection to the DB)
from app.db import conn
with TestClient(app): pass   # start-up creates the schema
def row(key, cid): return q("SELECT * FROM control_class WHERE framework_key=? AND ctrl_id=?", (key, cid), one=True)
R = cc.Result
with conn() as c:
    cc.upsert(c, "stig:p", "P-1", R("A", "config", "config", "none", "cues", "c", None), "t")
    cc.upsert(c, "stig:p", "P-1", R("B", "text_review", "document", "none", "import", "i", None), "t")
assert row("stig:p", "P-1")["class"] == "B" and row("stig:p", "P-1")["source"] == "import"
with conn() as c: cc.upsert(c, "stig:p", "P-1", R("C", "personnel", "attestation", "none", "registry", "r", None), "t")
with conn() as c: cc.upsert(c, "stig:p", "P-1", R("A", "config", "config", "decides", "seed", "s", None), "t", base_state="decides")
with conn() as c: assert not cc.upsert(c, "stig:p", "P-1", R("C", "personnel", "attestation", "none", "registry", "r", None), "t")
with conn() as c: cc.upsert(c, "stig:p", "P-1", R("B", "text_review", "document", "none", "user", "mine", None), "me", force=True)
for src in ("seed", "registry", "import", "cues"):
    with conn() as c: assert not cc.upsert(c, "stig:p", "P-1", R("A", "config", "config", "decides", src, "x", None), "t")
x = row("stig:p", "P-1"); assert x["class"] == "B" and x["source"] == "user"; ok("precedence: user > seed > registry > import > cues; a lower source never overwrites")
assert q("SELECT COUNT(*) n FROM control_class_hist WHERE framework_key='stig:p'", one=True)["n"] == 5; ok("each change writes a history row")

# ---- app level
PW = "Pw-12345678!x"
def login(cl_, un):
    t = cl_.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl_.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl_): return re.search(r'name="csrf-token" content="([^"]+)"', cl_.get("/compliance/coverage").text).group(1)
def post(cl_, url, data=None, **kw): return cl_.post(url, data=dict(data or {}, csrf_token=tok(cl_)), headers={"x-csrf-token": tok(cl_)}, follow_redirects=False, **kw)
import app.p4.ctrlclass as ccm
def mkfw(key, name, ctrls, ver="V1", dev=""):
    fid, n = content.save_framework(key, name, ver, "stig", [dict(ctrl_id=c, vuln_id="V-" + c, title=t, severity=s, check_text=tx) for c, t, s, tx in ctrls], "test", dev)
    return fid
with TestClient(app) as plat, TestClient(app) as ia, TestClient(app) as ib, TestClient(app) as aud, TestClient(app) as anon:
    for un, g, pa in (("padm", "Admin", 1), ("issoa", "ISSO", 0), ("issob", "ISSO", 0), ("audi", "Auditor", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("issoa", O["A"], "tenant_admin")); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("issob", O["B"], "tenant_admin"))
    A1 = ex("INSERT INTO assets(name,type,vendor,org_id) VALUES(?,?,?,?)", ("dev-a", "Firewall", "Cisco", O["A"])); B1 = ex("INSERT INTO assets(name,type,vendor,org_id) VALUES(?,?,?,?)", ("dev-b", "Firewall", "Cisco", O["B"]))
    ctr1 = [("CASA-ND-001410", "send logs", "CAT I", "show logging"), ("CASA-ND-000010", "limit sessions", "CAT II", "show run | include quota"), ("CASA-ND-099999", "unlisted rule", "CAT III", "Review the documented plan with the ISSO.")]
    f1 = mkfw("stig:cisco_asa_ndm_synthetic", "Synthetic ASA NDM", ctr1)
    f2 = mkfw("stig:synthetic_other_benchmark", "=HYPERLINK(1)", [("ZZ-1", "t", "CAT II", "Walk the facility and check the badge reader.")], dev="")
    ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (A1, f1)); ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (B1, f2))
    for c_, u_ in ((plat, "padm"), (ia, "issoa"), (ib, "issob"), (aud, "audi")): login(c_, u_)
    r1 = row("stig:cisco_asa_ndm_synthetic", "CASA-ND-001410"); assert r1 and r1["class"] == "A" and r1["source"] in ("seed", "registry"); ok("save_framework hook classifies a new framework (seed, registry, cues)")
    assert q("SELECT COUNT(*) n FROM control_class WHERE framework_key='stig:cisco_asa_ndm_synthetic'", one=True)["n"] == 3 and row("stig:cisco_asa_ndm_synthetic", "CASA-ND-099999")["source"] == "cues"; ok("controls the seed does not know fall to the auto-classifier")
    assert row("stig:cisco_asa_ndm_synthetic", "CASA-ND-001410")["state"] == "decides"; ok("state comes from the registry (B-10 evaluator exists)")
    n0 = q("SELECT COUNT(*) n FROM control_class_hist", one=True)["n"]; cc.on_framework_saved(f1); cc.load_seed("t"); cc.load_seed("t"); cc.refresh_state()
    assert q("SELECT COUNT(*) n FROM control_class_hist", one=True)["n"] == n0; ok("re-running the hook, seed and refresh adds no history rows (idempotent)")
    L1 = q("SELECT COUNT(*) n FROM class_seed_load", one=True)["n"]; out = cc.load_seed("t"); assert all(o[4] for o in out) and q("SELECT COUNT(*) n FROM class_seed_load", one=True)["n"] == L1; ok("seed load skipped when the file hash is unchanged")
    tmp = tempfile.mkdtemp(); [shutil.copy(os.path.join(cc.SEED_DIR, f), tmp) for f in cc.SEEDS]
    with open(os.path.join(tmp, "network-class-seed.csv"), "a") as fh: fh.write("Synthetic_Other_Benchmark,V1,ZZ-1,V-ZZ-1,medium,X,R01,C,physical_or_process,none,truly-manual" + chr(10))
    old = cc.SEED_DIR; cc.SEED_DIR = tmp; out = cc.load_seed("t"); cc.SEED_DIR = old
    assert [o[4] for o in out] == [True, False] and row("stig:synthetic_other_benchmark", "ZZ-1")["class"] == "C"; ok("a changed seed file re-runs and a new framework picks up its class")
    with conn() as c: cc.upsert(c, "stig:synthetic_other_benchmark", "ZZ-1", R("A", "config", "config", "none", "user", "mine", None), "padm", force=True)
    cc.load_seed("t", force=True); assert row("stig:synthetic_other_benchmark", "ZZ-1")["class"] == "A"; ok("a user row survives a seed reload")
    # dashboard numbers equal SQL
    j = plat.get("/compliance/coverage.json?scope=library").json(); assert j["scope"] == "library"
    for r in j["rows"]:
        n = q("SELECT COUNT(*) n FROM fw_controls c JOIN frameworks f ON f.id=c.framework_id WHERE f.key=?", (r["key"],), one=True)["n"]
        by = {k: q("SELECT COUNT(*) n FROM control_class WHERE framework_key=? AND class=? AND COALESCE(reason,'') NOT LIKE 'unclassified%'", (r["key"], k), one=True)["n"] for k in "ABC"}
        st = {k: q("SELECT COUNT(*) n FROM control_class WHERE framework_key=? AND state=? AND COALESCE(reason,'') NOT LIKE 'unclassified%'", (r["key"], k), one=True)["n"] for k in ("decides", "partial", "none")}
        assert r["controls"] == n and (r["A"], r["B"], r["C"]) == (by["A"], by["B"], by["C"]) and (r["decides"], r["partial"], r["none"]) == (st["decides"], st["partial"], st["none"]), (r, n, by, st)
        assert r["A"] + r["B"] + r["C"] + r["unclassified"] == r["controls"]
    assert j["tiles"]["controls"] == sum(r["controls"] for r in j["rows"]); ok("coverage.json numbers equal direct SQL counts")
    a_dec = q("SELECT COUNT(*) n FROM control_class WHERE class='A' AND state='decides'", one=True)["n"]; assert j["totals"]["realized"] == a_dec; ok("automation realized = class A that MMIT decides")
    assert plat.get("/compliance/coverage?scope=library").status_code == 200 and "Class is potential, not coverage" in plat.get("/compliance/coverage").text and "<svg" in plat.get("/compliance/coverage?scope=library").text; ok("page loads with the honesty line and an SVG chart with a table")
    # RBAC and tenancy
    ja = ia.get("/compliance/coverage.json").json(); assert [r["key"] for r in ja["rows"]] == ["stig:cisco_asa_ndm_synthetic"] and ja["rows"][0]["assets"] == 1; ok("tenant ISSO A sees only its own device's framework")
    jb = ib.get("/compliance/coverage.json").json(); assert [r["key"] for r in jb["rows"]] == ["stig:synthetic_other_benchmark"]; ok("tenant ISSO B sees only its own device's framework")
    assert aud.get("/compliance/coverage").status_code == 200; ok("Auditor can read the dashboard")
    assert anon.get("/compliance/coverage", follow_redirects=False).status_code in (302, 303, 307) and "login" in anon.get("/compliance/coverage", follow_redirects=False).headers.get("location", ""); ok("unauthenticated is sent to the login page")
    for c_ in (aud, ia):
        assert post(c_, "/compliance/coverage/seed").status_code == 403 and post(c_, "/compliance/coverage/auto").status_code == 403
        assert post(c_, f"/library/{f1}/classify", {"class": "A", "basis": "config", "reason": "x", "ctrl_ids": "CASA-ND-099999"}).status_code == 403 and post(c_, f"/library/{f1}/classes/reviewed").status_code == 403
    ok("Auditor and tenant ISSO cannot seed, auto-classify, classify or mark reviewed")
    assert plat.post("/compliance/coverage/seed", data={}, follow_redirects=False).status_code == 403 and plat.post(f"/library/{f1}/classify", data={"class": "A"}, follow_redirects=False).status_code == 403; ok("missing CSRF token on a POST gets 403")
    assert post(plat, f"/library/{f1}/classify", {"class": "A", "basis": "text_review", "reason": "x", "ctrl_ids": "CASA-ND-099999"}).status_code == 400 and post(plat, f"/library/{f1}/classify", {"class": "A", "basis": "config", "reason": "", "ctrl_ids": "CASA-ND-099999"}).status_code == 400; ok("a basis that does not belong to the class, or no reason, is refused")
    # classify -> history, audit, dashboard, badge
    before = ja["rows"][0]["B"]; h0 = q("SELECT COUNT(*) n FROM control_class_hist WHERE framework_key='stig:cisco_asa_ndm_synthetic'", one=True)["n"]
    rr = post(plat, f"/library/{f1}/classify", {"class": "C", "basis": "physical_or_process", "reason": "needs a walk-through", "ctrl_ids": "CASA-ND-099999", "ai_disabled": "1"}); assert rr.status_code == 303
    x = row("stig:cisco_asa_ndm_synthetic", "CASA-ND-099999"); assert x["class"] == "C" and x["source"] == "user" and x["ai_disabled"] == 1 and x["set_by"] == "padm"
    assert q("SELECT COUNT(*) n FROM control_class_hist WHERE framework_key='stig:cisco_asa_ndm_synthetic'", one=True)["n"] == h0 + 1
    assert q("SELECT 1 FROM audit WHERE action LIKE 'classify: set stig:cisco_asa_ndm_synthetic CASA-ND-099999 B->C source=user reason=needs a walk-through%'", one=True); ok("classify writes a history row, an audit line, and keeps the user's class")
    ja2 = ia.get("/compliance/coverage.json").json(); assert ja2["rows"][0]["C"] == 1 and ja2["rows"][0]["B"] == before - 1; ok("dashboard changes after a platform admin classifies")
    assert "title=\"Manual, guided capture" in plat.get(f"/library/{f1}").text and ">C</span>" in plat.get(f"/library/{f1}").text and "Classify the selected controls" in plat.get(f"/library/{f1}").text; ok("control library shows Class and State and the classify form (platform admin)")
    assert "Classify the selected controls" not in ia.get(f"/library/{f1}").text; ok("the classify form is hidden from other roles")
    assert "CASA-ND-099999" in plat.get(f"/library/{f1}?cls=C").text and "CASA-ND-001410" not in plat.get(f"/library/{f1}?cls=C").text and "CASA-ND-001410" in plat.get(f"/library/{f1}?state=decides").text; ok("library filters ?class= and ?state=")
    post(plat, f"/library/{f1}/classes/reviewed"); assert q("SELECT COUNT(*) n FROM control_class WHERE framework_key='stig:cisco_asa_ndm_synthetic' AND reviewed_by='padm'", one=True)["n"] == 3 and q("SELECT 1 FROM audit WHERE action='classify: reviewed framework=stig:cisco_asa_ndm_synthetic'", one=True); ok("mark reviewed (audited)")
    assert [r for r in plat.get("/compliance/coverage.json?scope=library").json()["rows"] if r["key"].endswith("ndm_synthetic")][0]["reviewed_pct"] == 100; ok("reviewed % shows on the dashboard")
    # seed / auto endpoints
    assert post(plat, "/compliance/coverage/seed").status_code == 303 and q("SELECT 1 FROM audit WHERE action LIKE 'classify: seed loaded file=network-class-seed.csv sha=%'", one=True); ok("seed endpoint is audited")
    ex("INSERT INTO fw_controls(framework_id,ctrl_id,title,severity,check_text) VALUES(?,?,?,?,?)", (f2, "ZZ-2", "t2", "CAT I", "show version"))
    assert post(plat, "/compliance/coverage/auto", {"framework_id": str(f2)}).status_code == 303 and row("stig:synthetic_other_benchmark", "ZZ-2")["class"] == "A" and q("SELECT 1 FROM audit WHERE action LIKE 'classify: auto framework=stig:synthetic_other_benchmark n=1 unclassified=0'", one=True); ok("auto endpoint classifies new controls (audited)")
    # exports and formula guard
    from openpyxl import load_workbook
    cs = plat.get("/compliance/coverage.csv?scope=library").text; assert "'=HYPERLINK(1)" in cs and ",=HYPERLINK" not in cs; ok("CSV: a framework name starting with = is neutralised")
    wb = load_workbook(io.BytesIO(plat.get("/compliance/coverage.xlsx?scope=library").content)); vals = [c.value for r in wb.active.iter_rows() for c in r]; assert "'=HYPERLINK(1)" in vals and "=HYPERLINK(1)" not in vals and all(not (c.data_type == "f") for r in wb.active.iter_rows() for c in r); ok("XLSX: the same name is stored as text, not a formula")
    wl = plat.get("/compliance/coverage/worklist.csv?scope=library").text; assert wl.startswith("Framework,Version,Control,Severity") and ",ZZ-2," in wl and ",CASA-ND-001410," not in wl; ok("worklist CSV lists class A controls that are not decided yet, and only those")
    # device checklist badge and filter
    pg = ib.get(f"/devices/{B1}/checklist?fwk=stig&fw={f2}"); assert pg.status_code == 200 and "check not built yet" in pg.text and "title=\"Automatable\"" in pg.text; ok("device checklist shows the class badge and the check-not-built chip")
    pf = ia.get(f"/devices/{A1}/checklist?fwk=stig&fw={f1}&f_class=C"); assert "CASA-ND-099999" in pf.text and "CASA-ND-001410" not in pf.text; ok("device checklist filters by class")
print("ALL PASS")
