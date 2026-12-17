"""B-72: the ISSO roll-up on /compliance/hub (Overview of Security & Compliance).
Roles (ISSO edit, Auditor read-only, everyone else 403), worst-first order, Linux/Windows server split, empty states, tenancy, drill-down, labels."""
import os, sys, tempfile, re, pathlib
D = tempfile.mkdtemp(prefix="mmit-b72-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
from app.p4 import issorollup as R
def ok(m): print("PASS", m)
PW = "B72-Rollup-Pass-77!"

# ---- pure rules, no database ----
assert R.type_label("Server", "Windows Server 2022") == "Windows servers"
assert R.type_label("Server", "Ubuntu 22.04 LTS") == "Linux servers" and R.type_label("server", "Red Hat Enterprise Linux 9") == "Linux servers"
assert R.type_label("Server", "") == R.SERVERS_UNSET and R.type_label("Firewall", None) == "Firewalls" and R.type_label("", "") == "Other devices"
ok("device groups: servers split into Linux and Windows by the asset OS; blank OS is called out, not guessed")
rows = [dict(name="C", score=None, fail=0, crit=0), dict(name="B", score=90, fail=1, crit=0), dict(name="A", score=40, fail=3, crit=0), dict(name="D", score=40, fail=9, crit=0), dict(name="E", score=0, fail=0, crit=0)]
assert [r["name"] for r in sorted(rows, key=R.sort_key)] == ["E", "D", "A", "B", "C"]
ok("worst first: lowest score, then most failing, unscored last")
devs = [dict(id=i, name="d%d" % i, group="g", fail=i, crit=0, stale=0) for i in range(8)] + [dict(id=99, name="clean", group="g", fail=0, crit=0, stale=0)]
t = R.top_to_fix(devs); assert [d["id"] for d in t] == [7, 6, 5, 4, 3] and "clean" not in [d["name"] for d in t] and t[0]["why"] == "7 failing checks"
ok("Top 5 to fix: five worst devices, clean devices left out")

with TestClient(app):
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('B72 Org A', NULL, '2026-01-01')")
    ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('B72 Org B', NULL, '2026-01-01')")
    oc = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('B72 Org C', NULL, '2026-01-01')")
    USERS = [("b72_isso", "ISSO", oa), ("b72_aud", "Auditor", oa), ("b72_net", "Network", oa), ("b72_srv", "Server", oa), ("b72_exec", "Executive", oa), ("b72_bd", "BD", oa), ("b72_cust", "Customer", oa), ("b72_isso_c", "ISSO", oc), ("b72_tadm", "Network", oa), ("b72_hd", "Help Desk", oa), ("b72_fin", "Finance", oa), ("b72_pm", "PM", oa), ("b72_hr", "HR", oa)]
    for un, g, o in USERS:
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)", (un, hashpw(PW), un, un + "@example.invalid", g))
        with conn() as k: k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (un, o, "tenant_admin" if un == "b72_tadm" else "operator"))

    def login(un):
        cl = TestClient(app); tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        r = cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=True)
        assert "Sign out" in r.text, un; return cl

    # empty state first: org C has no devices
    cc = login("b72_isso_c"); r = cc.get("/compliance/hub"); assert r.status_code == 200
    assert "No devices to report on yet" in r.text and 'data-empty="none"' in r.text and 'href="/assets"' in r.text and "security guide (STIG) or CIS benchmark" in r.text and 'id="ru-cards"' not in r.text
    ok("empty state tells the user what to do next (add devices, import a benchmark, record results)")

    def asset(name, typ, os_, org, ip):
        a = ex("INSERT INTO assets(name,type,os_version,ip,demo) VALUES(?,?,?,?,0)", (name, typ, os_, ip))
        with conn() as k: k.execute("UPDATE assets SET org_id=? WHERE id=?", (org, a))
        return a
    fw1 = asset("fw-edge-1", "Firewall", "PAN-OS 11", oa, "192.0.2.1"); fw2 = asset("fw-edge-2", "Firewall", "PAN-OS 11", oa, "192.0.2.2")
    sw1 = asset("sw-core-1", "Switch", "IOS-XE 17", oa, "192.0.2.3")
    lx = asset("srv-lin-1", "Server", "Ubuntu 22.04 LTS", oa, "192.0.2.4"); lx2 = asset("srv-lin-2", "Server", "Rocky Linux 9", oa, "192.0.2.5")
    wn = asset("srv-win-1", "Server", "Windows Server 2022", oa, "192.0.2.6"); un = asset("srv-unk-1", "Server", "", oa, "192.0.2.7")
    other = asset("zz-other-tenant-fw", "Firewall", "PAN-OS 11", ob, "192.0.2.8")
    # no results yet: devices exist, nothing recorded
    ci = login("b72_isso"); r = ci.get("/compliance/hub"); assert r.status_code == 200 and "No checks have been recorded yet" in r.text and 'data-empty="waiting"' in r.text and "No score yet" in r.text
    ok("devices without results: page explains that scores appear after the first results, shows no fake score")

    # results from the built-in control set (compliance table) and from imported content (checklist)
    def ctrl(fw, n): return ex("INSERT INTO controls(framework,control_id,title,device_type,severity,check_text,ansible_hook) VALUES(?,?,?,?,?,?,?)", (fw, "X-%d" % n, "example %d" % n, "Firewall", "high", "check", ""))
    stig = [ctrl("DISA STIG", i) for i in range(3)]; cis = [ctrl("CIS L1", 10 + i) for i in range(3)]
    assert len(stig) == 3 and len(cis) == 3
    def res(a, pk, st): ex("INSERT OR REPLACE INTO compliance(asset_id, control_pk, status, ts, who) VALUES(?,?,?,?,?)", (a, pk, st, "2026-01-01", "t"))
    for pk in stig + cis: res(fw1, pk, "Fail")             # fw-edge-1: all failing
    for pk in stig: res(fw2, pk, "Pass")
    res(fw2, cis[0], "Fail")                                 # fw-edge-2: 3 pass 1 fail
    for pk in stig + cis: res(sw1, pk, "Pass")               # switch: clean
    fid = ex("INSERT INTO frameworks(key,name,version,kind,device_type,n) VALUES('b72-stig','Example Linux guide','1','stig','Server',3)")
    cp = [ex("INSERT INTO fw_controls(framework_id, ctrl_id, title, severity) VALUES(?,?,?,?)", (fid, "C%d" % i, "check %d" % i, "high")) for i in range(3)]
    for a in (lx, lx2, wn):
        ex("INSERT INTO asset_frameworks(asset_id, framework_id) VALUES(?,?)", (a, fid))
    for pk in cp: ex("INSERT INTO checklist(asset_id, control_pk, status) VALUES(?,?,'NotAFinding')", (lx, pk))                       # linux 1: clean
    for pk in cp: ex("INSERT INTO checklist(asset_id, control_pk, status) VALUES(?,?,'Open')", (wn, pk))                              # windows: failing
    ex("INSERT INTO checklist(asset_id, control_pk, status) VALUES(?,?,'Open')", (lx2, cp[0]))                                        # linux 2: 1 fail, 2 not reviewed
    ex("INSERT INTO findings(asset_id, source, ref, title, severity, status) VALUES(?,?,?,?,?,?)", (fw1, "scan", "x1", "Example critical", "Critical", "Open"))
    ex("INSERT INTO findings(asset_id, source, ref, title, severity, status) VALUES(?,?,?,?,?,?)", (other, "scan", "x2", "Other tenant", "Critical", "Open"))

    r = ci.get("/compliance/hub"); T = r.text; assert r.status_code == 200
    body = re.sub(r"<[^>]+>", " ", T)
    # worst first by type: Windows servers (0%) < Firewalls (...) < Linux servers < Switches (100%) ; unscored (unknown-OS servers) last
    order = [T.index(">%s<" % n) for n in ("Windows servers", "Firewalls", "Linux servers", "Switches", R.SERVERS_UNSET)]
    assert order == sorted(order), order
    ok("device-type table sorts worst first (unscored last)")
    tbl = T[T.index('id="ru-types"'):T.index("</table>", T.index('id="ru-types"'))]
    assert ">Linux servers<" in tbl and ">Windows servers<" in tbl and ">Servers<" not in tbl
    ok("Servers are shown as Linux servers and Windows servers (plus a row for servers whose OS is not set)")
    for h in ("Devices", "Score", "Failing", "Needs review", "Critical vulns", "Stale evidence"): assert ">%s</th>" % h in tbl, h
    assert "pass / fail / review" not in tbl and 'id="ru-fw-toggle"' in T and "Show by framework" in T
    ok("six default columns; framework breakdown hidden until 'Show by framework'")
    rf = ci.get("/compliance/hub?by=framework").text; assert "Security guide (STIG) pass / fail / review" in rf and "CIS pass / fail / review" in rf and "Hide by framework" in rf
    ok("'Show by framework' adds the STIG, CIS and open-vulnerability columns")
    assert 'id="ru-top"' in T and T.index('id="ru-cards"') < T.index('id="ru-top"') < T.index('id="ru-types"')
    top = T[T.index('id="ru-top"'):T.index('id="ru-types"')]
    assert top.index("fw-edge-1") < top.index("srv-win-1") and "sw-core-1" not in top and top.count("<li>") <= 5 and "1 critical vulnerability" in top
    ok("Top 5 to fix sits under the score cards, worst device first, clean devices left out")
    assert "zz-other-tenant-fw" not in T and "Other tenant" not in T
    card = re.search(r'id="ru-cards".*?Devices</span><span class="kn">(\d+)</span>', T, re.S); assert card.group(1) == "7", card.group(1)
    assert "Critical vulnerabilities</span><span class=\"kn\">1<" in T
    assert "zz-other-tenant-fw" not in ci.get("/compliance/hub?type=Firewalls").text and "zz-other-tenant-fw" not in ci.get("/compliance/hub?type=Firewalls&by=framework").text
    ok("tenancy: other organizations' devices and vulnerabilities are not counted or listed")

    # drill-down: type -> devices -> existing device checks
    d = ci.get("/compliance/hub?type=Windows%20servers"); assert d.status_code == 200 and f'href="/compliance/{wn}"' in d.text and "srv-lin-1" not in d.text and "All device types" in d.text
    f = ci.get("/compliance/hub?type=Firewalls").text; assert f.index("fw-edge-1") < f.index("fw-edge-2")
    assert f'href="/compliance/{fw1}"' in f and f"/findings?asset={fw1}" in f
    assert ci.get("/compliance/hub?type=Nope").status_code == 200 and 'id="ru-devices"' not in ci.get("/compliance/hub?type=Nope").text
    assert ci.get(f"/compliance/{fw1}").status_code == 200
    ok("drill-down org > device type > device; devices worst first and each links to the existing device checks")

    # roles
    assert "Review and fix checks" in d.text and "Fix checks" in T
    ca = login("b72_aud"); da = ca.get("/compliance/hub?type=Windows%20servers"); assert da.status_code == 200 and "View checks" in da.text and "fix checks" not in da.text.lower() and "Read-only" in ca.get("/compliance/hub").text
    ok("ISSO sees the working view, Auditor sees the same numbers read-only")
    # Admin ruling: every role that could open the old Compliance Hub keeps a read-only view; the edit links are ISSO only
    for un in ("b72_tadm", "b72_net", "b72_srv", "b72_hd", "b72_fin", "b72_pm", "b72_hr"):
        c = login(un)
        for p in ("/compliance/hub", "/compliance/hub?type=Firewalls", "/compliance/hub?by=framework"):
            r = c.get(p, follow_redirects=False); assert r.status_code == 200, (un, p, r.status_code)
            assert "fix checks" not in r.text.lower() and "Read-only" in r.text, (un, p)
        assert "zz-other-tenant-fw" not in c.get("/compliance/hub").text and "zz-other-tenant-fw" not in c.get("/compliance/hub?type=Firewalls").text, un
    ok("tenant admin, Network, Server, Help Desk, Finance, PM and HR get the roll-up read-only (no edit links), still limited to their organization")
    for un in ("b72_exec", "b72_bd", "b72_cust"):
        c = login(un)
        for p in ("/compliance/hub", "/compliance/hub?type=Firewalls", "/compliance/hub?by=framework"):
            assert c.get(p, follow_redirects=False).status_code == 403, (un, p)
    ok("Executive, BD (business-only) and Customer still get 403, as on the old page")
    assert ci.post("/compliance/hub", data={}, follow_redirects=False).status_code in (403, 405) and ca.post("/compliance/hub", data={}, follow_redirects=False).status_code in (403, 405)
    ok("the page has no write route (POST refused), so there is nothing to protect with CSRF; edits happen on the device checks page")

    # labels: plain English, no internal IDs, spelled-out acronyms
    for pat in (r"\bB-\d+\b", r"\bE-\d+\b", r"\bRS-\d+\b", r"\bISO\b", r"\bITIL\b", r"\bServiceNow\b"):
        assert not re.search(pat, body), pat
    from app import nav_registry as NR
    pg = NR.PAGE_BY_HREF["/compliance/hub"]; assert pg.label == "Overview" and pg.roles is None and NR.tabs("compliance")[0][0].href == "/compliance/hub"
    ok("labels are plain English with no internal IDs; Overview is the first Security & Compliance tab and the registry shows it to every staff role, as the page does")
    # "policies due" notice, as the old Compliance Hub showed it
    pid = ex("INSERT INTO cmp_policies(name, version, renewal_days, required_groups, active) VALUES('Example acceptable use', '1.0', 365, '', 1)")
    rn = ci.get("/compliance/hub"); assert 'id="my-acks"' in rn.text and "Example acceptable use" in rn.text and 'href="/compliance/policies"' in rn.text, rn.text[:200]
    ex("INSERT INTO cmp_policy_acks(policy_id, username, version, ts) VALUES(?, 'b72_isso', '1.0', '2099-01-01 00:00:00')", (pid,))
    left = ci.get("/compliance/hub").text; left = left[left.index('id="my-acks"'):left.index("</div>", left.index('id="my-acks"'))] if 'id="my-acks"' in left else ""
    assert "Example acceptable use" not in left, left
    ok("the Overview tab shows the policies-due notice until the user has acknowledged")
print("ALL PASS test_b72_rollup")
