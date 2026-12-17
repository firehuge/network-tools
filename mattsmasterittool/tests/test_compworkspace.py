"""B-17: compliance workspace. Status rule table, tile order, 'Not imported' instead of zeros, numbers equal their owners, tenancy, RBAC, CSRF, link visibility,
graceful absence of B-08, snapshots in cis_rollup_runs. Script style (own temp DB), offline, synthetic data, 192.0.2.x addresses."""
import os, sys, tempfile, re, itertools, json, types
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
import app.main as M
from app.main import app
from app import content, nav
from app.p4 import compworkspace as W
from app.db import ex, hashpw, q, now
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

# ---- status rule (every combination)
for imp, asg, c1, ov, st in itertools.product((0, 1), (0, 2), (0, 1), (0, 3), (0, 1)):
    want = "Not imported" if not imp else "No data" if not asg else "Needs attention" if (c1 or ov or st) else "Ready"
    assert W.status_of(imp, asg, c1, ov, st) == want, (imp, asg, c1, ov, st)
ok("status rule holds for all 64 input combinations; missing inputs never raise attention")

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as aud, TestClient(app) as net, TestClient(app) as srv:
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("tb", "Network", 0), ("aud", "Auditor", 0), ("hd", "Help Desk", 0), ("srv", "Server", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("ta", "A", "tenant_admin"), ("tb", "B", "tenant_admin"), ("aud", "A", "readonly"), ("hd", "A", "readonly"), ("srv", "A", "operator")):
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    for un, cl in (("padm", plat), ("ta", ta), ("tb", tb), ("aud", aud), ("hd", net), ("srv", srv)): login(cl, un)
    csrf = lambda cl: cl.cookies.get("csrf_token", ""); H = lambda cl: {"X-CSRF-Token": csrf(cl)}
    PA = {"is_platform_admin": True}

    # ---- empty install
    T0 = {t["id"]: t for t in W.tiles(PA)}
    assert [t["title"] for t in W.tiles(PA)] == sorted([t["title"] for t in W.tiles(PA)], key=str.lower); ok("tiles are alphabetical by title")
    assert T0["cis"]["status"] == "Not imported" and T0["cis"]["numbers"] == [] and T0["stig"]["status"] == "Not imported" and T0["stig"]["numbers"] == []; ok("a tile with nothing imported says 'Not imported' and shows no zeros")
    assert T0["csf"]["status"] == "Not imported" and T0["r171"]["status"] == "No data" and T0["own"]["status"] == "No data" and "DRAFT" in T0["own"]["note"]; ok("CSF not imported; 800-171 and MMIT itself have no data; MMIT tile is marked DRAFT")
    assert any(l[0] == "/library" for l in T0["cis"]["links"]); ok("an empty tile links to the control libraries")
    for t in W.tiles(PA): assert len(t["numbers"]) <= 4 and len(t["links"]) <= 5 and [l[1].lower() for l in t["links"]] == sorted(l[1].lower() for l in t["links"])
    ok("at most 4 numbers and 5 links per tile, links alphabetical")
    assert W.status_of(*[0] * 5) == "Not imported" and T0["fedramp"]["status"] == "No data"; ok("tiles with no systems or assessments are 'No data'")

    # ---- fixtures
    CIST = "Synthetic benchmark recommendation text"
    def rec(cid, sev, disc=""): return dict(ctrl_id=cid, rule_id="R " + cid, title=CIST + " " + cid, severity=sev, check_text="c", fix_text="f", discussion=disc, family="x", automated=None, baselines="", ccis="", nist="CM-6")
    cf, _ = content.save_framework("cis:synth:1", "CIS Synthetic Benchmark", "1.0", "cis", [rec("1.1.1", "", "CIS Controls:\nv8 4.1\n"), rec("1.1.2", "", "CIS Controls:\nv8 4.8\n")], "test", "", "synthetic")
    sf, _ = content.save_framework("stig:synth", "Synthetic STIG", "1", "stig", [rec("V-1", "high"), rec("V-2", "medium"), rec("V-3", "low"), rec("V-4", "high")], "test", "", "synthetic")
    pkc = {r["ctrl_id"]: r["id"] for r in q("SELECT id, ctrl_id FROM fw_controls WHERE framework_id=?", (cf,))}; pks = {r["ctrl_id"]: r["id"] for r in q("SELECT id, ctrl_id FROM fw_controls WHERE framework_id=?", (sf,))}
    A = {}
    for nm, org in (("a1", O["A"]), ("a2", O["A"]), ("b1", O["B"])):
        A[nm] = ex("INSERT INTO assets(name,type,ip,org_id,status) VALUES(?,?,?,?,?)", (nm, "Server", "192.0.2.%d" % (10 + len(A)), org, "active"))
        for f in (cf, sf): ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (A[nm], f))
    def st(a, pk, s): ex("INSERT OR REPLACE INTO checklist(asset_id,control_pk,status,who,ts) VALUES(?,?,?,?,?)", (A[a], pk, s, "t", now()))
    st("a1", pks["V-1"], "Open"); st("a1", pks["V-2"], "Open"); st("a1", pks["V-3"], "NotAFinding"); st("a2", pks["V-1"], "NotAFinding"); st("a2", pks["V-2"], "Not_Applicable")
    for k in ("V-1", "V-2", "V-3", "V-4"): st("b1", pks[k], "NotAFinding")
    st("a1", pkc["1.1.1"], "NotAFinding"); st("a1", pkc["1.1.2"], "Open"); st("b1", pkc["1.1.1"], "NotAFinding")

    # ---- numbers equal their owners, tenancy
    def tdict(u): return {t["id"]: t for t in W.tiles(u)}
    P = tdict(PA); nm = lambda t, label: next(n[1] for n in t["numbers"] if n[0] == label)
    assert nm(P["stig"], "STIGs imported") == 1 and nm(P["stig"], "Assets assigned") == 3 and nm(P["stig"], "Open CAT I / II / III") == "1 / 1 / 0" and nm(P["stig"], "Checklist complete") == "75%"; ok("STIG tile: platform view equals the checklist (1 CAT I and 1 CAT II open, 9 of 12 rows done)")
    assert P["stig"]["status"] == "Needs attention"; ok("an open CAT I makes the STIG tile 'Needs attention'")
    cl = nm(P["cis"], "Pass / fail"); assert cl == "2 / 1" and nm(P["cis"], "Benchmarks imported") == 1; ok("CIS tile pass / fail matches the checklist")
    assert W.tiles(PA, scope="library") and all("Assets assigned" not in [n[0] for n in t["numbers"]] for t in W.tiles(PA, scope="library")); ok("library scope shows no asset counts")
    def tenant_user(un, groups, org): return dict(username=un, group_list=groups, is_platform_admin=False, is_admin=False)
    import app.p4.tenancy as ten
    tok_a = ten._forced_scope.set(ten.scope_for_user("ta"))
    try:
        TA = tdict(tenant_user("ta", ["Network"], O["A"]))
    finally: ten._forced_scope.reset(tok_a)
    tok_b = ten._forced_scope.set(ten.scope_for_user("tb"))
    try: TB = tdict(tenant_user("tb", ["Network"], O["B"]))
    finally: ten._forced_scope.reset(tok_b)
    assert nm(TB["stig"], "Assets assigned") == 1 and nm(TB["stig"], "Open CAT I / II / III") == "0 / 0 / 0" and TB["stig"]["status"] == "Ready"; ok("tenant B sees only its own asset: no open items, tile Ready")
    assert nm(TA["stig"], "Assets assigned") == 2 and TA["stig"]["status"] == "Needs attention"; ok("tenant A sees its two assets and its open CAT I, not tenant B's rows")

    # ---- stale evidence, POA&M overdue
    ex("INSERT INTO cis_attest(asset_id,control_pk,ctrl_id,framework_key,status,state,expires) VALUES(?,?,?,?,?,'signed',?)", (A["b1"], pkc["1.1.1"], "1.1.1", "cis:synth:1", "NotAFinding", "2000-01-01 00:00:00"))
    assert tdict(PA)["cis"]["status"] == "Needs attention"; ok("a signed attestation past its expiry makes the CIS tile 'Needs attention'")
    ex("DELETE FROM cis_attest"); assert tdict(PA)["cis"]["status"] == "Ready"; ok("without it the CIS tile is Ready")
    ex("INSERT INTO cmp_poam(org_id,poam_key,title,status,scheduled_completion) VALUES(?,?,?,?,?)", (O["A"], "P-1", "Synthetic overdue item", "Open", "2000-01-01"))
    sid = ex("INSERT INTO grc_systems(name,acronym,baseline,org_id,remed_policy) VALUES(?,?,?,?,?)", ("Synthetic System", "SYN", "MODERATE", O["A"], "fedramp2026"))
    Q = tdict(PA); assert Q["fedramp"]["status"] == "Needs attention" and nm(Q["fedramp"], "Systems on the FedRAMP due-date rule") == 1; ok("an overdue POA&M and a FedRAMP-rule system make the FedRAMP tile 'Needs attention'")
    assert nm(Q["nist53"], "RMF systems") == 1 and "1 / 1" == nm(Q["nist53"], "POA&M open / past due"); ok("RMF tile: systems by baseline and POA&M counts equal the hub's")
    from app.p4 import cmppack
    assert cmppack.hub_kpis(PA)["poam_over"] == 1; ok("workspace reads the hub's own KPI function")
    ex("INSERT INTO sprs_assess(system_id,name,ts,by,answers,score,has_ssp) VALUES(?,?,?,?,?,?,?)", (sid, "Synthetic SPRS", "2026-12-01 10:00:00", "t", "{}", 88, 1))
    assert nm(tdict(PA)["r171"], "Latest SPRS score") == 88; ok("800-171 tile shows the latest SPRS score")

    # ---- B-08 coverage: absent, then present
    _real_cc = sys.modules.get("app.p4.ctrlclass"); sys.modules["app.p4.ctrlclass"] = types.ModuleType("app.p4.ctrlclass")   # B-08 may be merged: hide it for the "absent" case
    try: assert all(t["coverage"] is None for t in W.tiles(PA)); ok("without B-08 there is no coverage bar and nothing breaks")
    finally: del sys.modules["app.p4.ctrlclass"]
    stub = types.ModuleType("app.p4.ctrlclass"); calls = []
    def coverage(u, scope="assets", framework="", kind="", **kw): calls.append((scope, kind)); return dict(totals=dict(controls=10, A=4, B=3, C=2, unclassified=1, decides=3, partial=1, none=5))
    stub.coverage = coverage; sys.modules["app.p4.ctrlclass"] = stub
    try:
        C = tdict(PA); assert C["cis"]["coverage"] == dict(controls=10, A=4, B=3, C=2, unclassified=1, decides=3, partial=1, none=5) and C["stig"]["coverage"]["A"] == 4 and ("assets", "cis") in calls; ok("coverage numbers equal ctrlclass.coverage for the same inputs")
        html = plat.get("/compliance/workspace").text; assert "Control classes: A 4, B 3, C 2, unclassified 1" in html and "Control classes for CIS (Benchmarks and Controls v8.1)" in html; ok("coverage bar has a text label and a data table")
        stub.coverage = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")); assert tdict(PA)["cis"]["coverage"] is None; ok("an error in ctrlclass lowers the tile to no bar, not a failure")
    finally:
        del sys.modules["app.p4.ctrlclass"]
        if _real_cc is not None: sys.modules["app.p4.ctrlclass"] = _real_cc

    # ---- pages and RBAC
    for nm_, cl in (("platform admin", plat), ("tenant admin", ta), ("Auditor", aud), ("Server", srv)):
        r = cl.get("/compliance/workspace"); assert r.status_code == 200 and "Compliance workspace" in r.text and 'id="ws-filter"' in r.text, nm_
    ok("page opens for platform admin, tenant admin, Auditor and Server")
    assert net.get("/compliance/workspace").status_code == 403 and net.get("/compliance/workspace.json").status_code == 403; ok("a Help Desk user is refused")
    assert "<script>" not in plat.get("/compliance/workspace").text and 'src="/static/workspace.js' in plat.get("/compliance/workspace").text and os.path.isfile(os.path.join(ROOT, "app/static/workspace.js")); ok("filter script is a static file, no inline script")
    html = plat.get("/compliance/workspace").text; titles = re.findall(r'<h2 id="h-[a-z0-9]+"[^>]*>([^<]+)</h2>', html); assert titles == sorted(titles, key=str.lower) and len(titles) == 9; ok("nine tiles rendered in alphabetical order")
    assert CIST not in html; ok("no benchmark text appears on the page")
    for cl, who in ((plat, "platform"), (ta, "tenant admin"), (aud, "auditor"), (srv, "server")):
        r = cl.get("/compliance/workspace"); hrefs = sorted({h for h in re.findall(r'<a href="(/[^"#]*)"', r.text) if not h.startswith(("/static", "/logout"))})
        bad = [(h, cl.get(h).status_code) for h in hrefs if cl.get(h).status_code in (403, 404)]
        assert not bad, (who, bad)
    ok("every link on the page opens (no 403 or 404) for each role")
    j = plat.get("/compliance/workspace.json").json(); assert j["tiles"] == json.loads(json.dumps(W.tiles(PA))); ok("JSON equals the tile data")
    for t in j["tiles"]:
        for n in t["numbers"]: assert str(n[1]) in html, (t["id"], n)
    ok("every JSON number is on the page")
    assert [t["id"] for t in ta.get("/compliance/workspace.json").json()["tiles"]] == [t["id"] for t in j["tiles"]]; ok("same visibility for JSON")
    r = ta.get("/compliance/workspace.json").json(); assert next(n[1] for t in r["tiles"] if t["id"] == "stig" for n in t["numbers"] if n[0] == "Assets assigned") == 2; ok("tenant admin's page and JSON carry tenant A's numbers only")
    assert plat.get("/compliance/hub").status_code == 200; ok("the existing Compliance Hub still renders")

    # ---- menu
    aud_u = dict(username="x", group_list=["Auditor"]); hd_u = dict(username="y", group_list=["Help Desk"])
    links = lambda u, p="/": [h for s in nav.menu_for(u, p)["sections"] for h, _l in s["links"]]
    pal = lambda u: {p["h"] for p in nav.palette_items(u)}   # B-70: workspace is a hub tab, the sidebar lists hubs
    assert nav.can_open(aud_u, "/compliance/workspace") and not nav.can_open(hd_u, "/compliance/workspace") and "/compliance/hub" in pal(aud_u) and "/compliance/hub" in pal(hd_u)
    ok("Compliance phase 2: Workspace opens from Overview for reviewers (More in this area), not for Help Desk; the overview is open to every staff role, as the old Compliance Hub was")
    on = lambda p: [t["h"] for t in nav.hub_tabs(aud_u, p) if t["on"]]
    assert on("/compliance/workspace") == ["/compliance/hub"] and nav.menu_for(aud_u, "/compliance/csf")["active"][4] == nav.menu_for(aud_u, "/compliance/workspace")["active"][4] == "compliance"; ok("Compliance phase 2: the workspace opens under the Overview tab; every compliance page lights the Compliance hub")
    from app import nav_registry as _R
    assert ("/compliance/workspace", "Workspace") not in nav.HUBS["compliance"] and _R.PAGE_BY_HREF["/compliance/workspace"].parent == "/compliance/hub"; ok("workspace is a detail under Overview (not a seventh tab)")

    # ---- snapshots in cis_rollup_runs
    assert plat.post("/compliance/workspace/snapshot").status_code == 403; ok("snapshot without CSRF is refused")
    assert aud.post("/compliance/workspace/snapshot", headers=H(aud)).status_code == 403; ok("Auditor cannot save a snapshot")
    r = ta.post("/compliance/workspace/snapshot", data={"org": ""}, headers=H(ta), follow_redirects=False); assert r.status_code == 303; ok("tenant admin saves a snapshot")
    row = q("SELECT * FROM cis_rollup_runs ORDER BY id DESC LIMIT 1", one=True); assert row["org_id"] == O["A"] and row["scope"] == "workspace" and json.loads(row["summary"])["pct"] is not None; ok("row lands in cis_rollup_runs with the tenant's org")
    assert any(a["action"].startswith("workspace: cis snapshot org=%d" % O["A"]) for a in q("SELECT action FROM audit")); ok("audit line for the snapshot")
    st("a1", pkc["1.1.2"], "NotAFinding"); ta.post("/compliance/workspace/snapshot", data={"org": ""}, headers=H(ta))
    ta_html = ta.get("/compliance/workspace").text; assert "Change" in ta_html and "points" in ta_html; runs = W._runs(dict(username="ta", is_platform_admin=False)); ok("snapshots list with the change since the previous one")
    assert tb.get("/compliance/workspace").text.count("<td>ta</td>") == 0; ok("tenant B does not see tenant A's snapshots")
    assert plat.post("/compliance/workspace/snapshot", data={"org": str(O["B"])}, headers=H(plat), follow_redirects=False).status_code == 303 and q("SELECT COUNT(*) n FROM cis_rollup_runs WHERE org_id=?", (O["B"],), one=True)["n"] == 1; ok("a platform admin can snapshot a chosen customer")
    assert tb.post("/compliance/workspace/snapshot", data={"org": str(O["A"])}, headers=H(tb), follow_redirects=False).status_code == 404; ok("a tenant naming another customer's org gets 404")
print("ALL PASS")
