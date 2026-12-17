"""Compliance phase 2 (B-74): 6-tab Compliance area, merged Vulnerabilities page, Device > Compliance tab, menu moves (File changes,
Firewall rules), old-route guards + redirects, Export auditor package (ISSO and Auditor only), tenancy and CSRF.
Script style and pytest-collectible. Temp DB, synthetic fixtures only (192.0.2.x addresses, no company names)."""
import os, sys, re, tempfile, datetime as dt
D = tempfile.mkdtemp(prefix="mmit-b74p2-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, q, hashpw, now
from app import nav, nav_registry as R
from app.compliance import cstatus as CS, devicecomp as DC
N = 0
def ok(m):
    global N; N += 1; print("PASS", m)

# ---------------------------------------------------------------- registry: tabs, labels, menu moves, old rows keep their roles
TABS = ["Overview", "Findings", "Devices", "Controls", "Exceptions & POA&M", "Scans & imports"]
HREFS = ["/compliance/hub", "/compliance/findings", "/compliance/devices", "/compliance/controls", "/compliance/exceptions", "/compliance/scans"]
ct = R.tabs("compliance", live=False)
assert [p.label for p, _x in ct] == TABS and [p.href for p, _x in ct] == HREFS and R.HUB_BY_KEY["compliance"].label == "Compliance"
assert all(len(p.label) <= 28 and not re.search(r"\b[BE]-\d\d\b", p.label + p.help) and p.help for p, _x in ct)
assert not any(p.href == "/compliance/export" for p, _x in ct) and R.PAGE_BY_HREF["/compliance/export"].kind == "detail"
ok("Compliance area: exactly 6 tabs in task order, plain labels (<= 28 characters, no internal IDs), each with a help line; Export is not a tab")
assert [p.label for p, _x in R.tabs("vulnerabilities", live=False)] == ["By vulnerability", "By device"]
ok("Vulnerabilities: one merged page with By vulnerability and By device")
assert R.PAGE_BY_HREF["/fim"].section == "ops" and R.PAGE_BY_HREF["/fim"].hub == "monitoring" and "/fim" in [p.href for p, _x in R.tabs("monitoring", live=False)]
assert R.PAGE_BY_HREF["/fwrules"].section == "ops" and R.HUB_BY_KEY[R.PAGE_BY_HREF["/fwrules"].hub].label == "Firewalls"
assert R.section_label("ops") == "Network & Servers" and R.problems() == []
assert all(len(R.tabs(h.key, live=False)) <= 8 for h in R.HUBS) and all(len(R.hubs(s)) <= 8 for s, _l in R.SECTIONS)
ok("menu moves: File changes -> Network & Servers > Monitoring, Firewall rules -> Network & Servers > Firewalls; every hub <= 8 tabs, every section <= 8 entries")
OLD = {"/vulns": None, "/posture/cve": ("Network", "ISSO", "Server", "Finance", "Auditor"), "/evidence-package": ("ISSO", "Auditor"),
       "/vuln-due": ("Network", "Server", "ISSO", "Auditor", "PM", "Finance", "Help Desk"), "/isso": ("ISSO", "Server", "Network"), "/findings": None,
       "/evidence/stale": ("Auditor", "ISSO", "Network", "Server"), "/network-evidence": ("ISSO", "Network", "Server"), "/poam": ("ISSO", "Network", "Server", "Finance"),
       "/linux-scans": ("ISSO", "Network", "Server"), "/compliance/csf": ("ISSO", "Auditor", "Network", "Server")}
for h, roles in OLD.items():
    assert R.PAGE_BY_HREF[h].kind in ("redirect", "detail") and R.PAGE_BY_HREF[h].roles == roles, (h, R.PAGE_BY_HREF[h])
    assert h in R.GATED or h in ("/evidence/stale", "/linux-scans"), h   # these two were never gated; GATED is unchanged
assert all(R.PAGE_BY_HREF[h].parent in HREFS for h in OLD if R.PAGE_BY_HREF[h].kind == "detail")
assert R.page_for("/linux-evidence").href == "/compliance/devices" and R.page_for("/vulnscan").href == "/compliance/scans" and R.page_for("/isso").href == "/compliance/findings"
ok("old menu rows keep exactly their old roles (the server gate is unchanged) and open under their new Compliance tab")

# ---------------------------------------------------------------- one status rule: cross-device roll-up lives in cstatus
assert CS.rollup_state(["pass", "fail", "exception"]) == "fail" and CS.rollup_state(["pass", "review"]) == "review" and CS.rollup_state(["exception", "pass"]) == "exception"
assert CS.rollup_state(["na", "pass"]) == "pass" and CS.rollup_state(["na"]) == "na" and CS.rollup_state([]) == "review" and CS.rollup_state(["bogus"]) == "review"
assert not any(hasattr(DC, n) for n in ("control_status", "is_active_exception")), "devicecomp must not carry its own status rule"
ok("roll-up across devices comes from cstatus.rollup_state (any failing device fails the control); devicecomp has no status rule of its own")

# ---------------------------------------------------------------- app level
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def ackall(cl):
    for path in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=/compliance/hub").text)
        if m: cl.post(path + "/ack", data={"agree": "1", "next": "/compliance/hub", "csrf_token": m.group(1)})
def tok(cl, page="/compliance/findings"):
    for _ in range(3):
        m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get(page).text)
        if m: return m.group(1)
        ackall(cl)
    raise AssertionError("no csrf token")
def post(cl, url, data, token=True, page="/compliance/findings"):
    t = tok(cl, page) if token else ""
    return cl.post(url, data={**data, **({"csrf_token": t} if token else {})}, headers={"x-csrf-token": t} if token else {}, follow_redirects=False)
def get(cl, url): return cl.get(url, follow_redirects=False)

TODAY = dt.date.today(); FUT = (TODAY + dt.timedelta(days=200)).isoformat(); PAST = (TODAY - dt.timedelta(days=10)).isoformat()
RAN = False
USERS = (("padm", "Admin", 1), ("isso1", "ISSO", 0), ("audi", "Auditor", 0), ("net1", "Network", 0), ("fin1", "Finance", 0), ("hd1", "Help Desk", 0),
         ("isso2", "ISSO", 0), ("cust1", "Customer", 0))
with TestClient(app) as plat, TestClient(app) as i1, TestClient(app) as aud, TestClient(app) as net, TestClient(app) as fin, TestClient(app) as hd, \
     TestClient(app) as i2, TestClient(app) as cu:
    CS.migrate()
    for un, g, pa in USERS:
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("isso1", "A", "isso"), ("audi", "A", "readonly"), ("net1", "A", "operator"), ("fin1", "A", "readonly"), ("hd1", "A", "operator"),
                        ("isso2", "B", "isso"), ("cust1", "A", "readonly")):
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    FWA = ex("INSERT INTO assets(name,type,vendor,ip,org_id,owner_group) VALUES(?,?,?,?,?,?)", ("fw-a1", "Firewall", "Juniper", "192.0.2.11", O["A"], "Network"))
    SRA = ex("INSERT INTO assets(name,type,os_version,ip,org_id,owner_group) VALUES(?,?,?,?,?,?)", ("srv-a1", "Server", "Rocky Linux 9", "192.0.2.12", O["A"], "Server"))
    FWB = ex("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES(?,?,?,?,?)", ("fw-b1", "Firewall", "Juniper", "192.0.2.21", O["B"]))
    # device checklist: one standard with five controls, assigned to fw-a1 and fw-b1
    FW = ex("INSERT INTO frameworks(key,name,version,kind,device_type) VALUES(?,?,?,?,?)", ("test-fw-stig", "Test firewall guide", "1", "STIG", "Firewall"))
    C = {v: ex("INSERT INTO fw_controls(framework_id,ctrl_id,vuln_id,title,severity) VALUES(?,?,?,?,?)", (FW, "SV-" + v[2:] + "r1_rule", v, t, s))
         for v, t, s in (("V-100001", "Admin sessions time out", "high"), ("V-100002", "Banner is shown", "medium"), ("V-100003", "Logs go to a central server", "medium"),
                         ("V-100004", "Unused services are off", "low"), ("V-100005", "Clock uses a time server", "low"))}
    for aid in (FWA, FWB): ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (aid, FW))
    for aid in (FWA, FWB):
        for v, st in (("V-100001", "Open"), ("V-100002", "NotAFinding"), ("V-100003", "Open"), ("V-100004", "Open"), ("V-100005", "Not_Applicable")):
            ex("INSERT INTO checklist(asset_id,control_pk,status,who,ts) VALUES(?,?,?,?,?)", (aid, C[v], st, "isso1", now()))
    # exceptions on fw-a1: V-100003 approved with NO review date (undated); V-100004 approved until a future date (active)
    for key, exp in (("control:V-100003", ""), ("control:V-100004", FUT)):
        ex("""INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,created_by,created_ts,decided_by,decided_ts,org_id)
              VALUES('asset',?,?,?,?,'approved','net1',?,'isso1',?,?)""", (FWA, key, "Vendor limitation", exp, now(), now(), O["A"]))
    ex("""INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,created_by,created_ts,decided_by,decided_ts,org_id)
          VALUES('asset',?,?,?,?,'approved','isso2',?,'isso2',?,?)""", (FWB, "control:V-100001", "Other tenant secret reason", FUT, now(), now(), O["B"]))
    # built-in device check
    DCK = ex("INSERT INTO controls(framework,control_id,title,device_type,severity) VALUES(?,?,?,?,?)", ("Device checks", "DC-1", "Remote admin uses SSH only", "Firewall", "high"))
    ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?)", (FWA, DCK, "Fail", now(), "net1"))
    # findings: the same CVE on two org-A devices and one org-B device; an accepted risk with no review date
    def F(aid, title, cve=None, ref="Plugin 77", sev="High", status="Open", **kw):
        fid = ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,cve,ts,kind,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?)", (aid, "nessus", ref, title, sev, status, cve, now(), "vuln", now()))
        for k, v in kw.items(): ex(f"UPDATE findings SET {k}=? WHERE id=?", (v, fid))
        return fid
    FA = [F(FWA, "TLS flaw", "CVE-2025-0001"), F(SRA, "TLS flaw", "CVE-2025-0001")]; FB = F(FWB, "TLS flaw", "CVE-2025-0001")
    RISK = F(SRA, "Old cipher allowed", None, ref="Plugin 88", status="Accepted Risk", isso_status="Risk Accepted", isso_by="isso1", milestone=None, disp_just="Legacy client")
    # action items (cmp_poam) and the older tracker (poam_items)
    ex("INSERT INTO cmp_poam(org_id,poam_key,title,severity,owner,scheduled_completion,status,created,updated,who) VALUES(?,?,?,?,?,?,?,?,?,?)",
       (O["A"], "POAM-A1", "Replace end-of-life switch", "High", "net1", PAST, "Open", now(), now(), "isso1"))
    ex("INSERT INTO cmp_poam(org_id,poam_key,title,severity,owner,scheduled_completion,status,created,updated,who) VALUES(?,?,?,?,?,?,?,?,?,?)",
       (O["B"], "POAM-B1", "Other tenant hidden item", "High", "isso2", FUT, "Open", now(), now(), "isso2"))
    PL = ex("INSERT INTO poam_plans(org_id,system_name) VALUES(?,?)", (O["A"], "Lab system"))
    ex("INSERT INTO poam_items(plan_id,org_id,item_key,weakness,poc,scheduled_completion,status,asset_id) VALUES(?,?,?,?,?,?,?,?)", (PL, O["A"], "OLD-1", "Weak password rule", "isso1", FUT, "Ongoing", SRA))
    # vulnerabilities
    ex("INSERT INTO cves(cve_id,summary,cvss,severity,kev) VALUES(?,?,?,?,?)", ("CVE-2025-0001", "TLS library flaw", 9.8, "CRITICAL", 1))
    for aid in (FWA, SRA, FWB): ex("INSERT INTO asset_cves(asset_id,cve_id,status,confidence,first_seen) VALUES(?,?,?,?,?)", (aid, "CVE-2025-0001", "Open", "confirmed", now()))
    ex("INSERT INTO scan_jobs(name,status,created,who,org_id) VALUES(?,?,?,?,?)", ("Weekly lab scan", "done", now(), "isso1", O["A"]))
    CL = dict(padm=plat, isso1=i1, audi=aud, net1=net, fin1=fin, hd1=hd, isso2=i2, cust1=cu)
    for un, c_ in CL.items(): login(c_, un); ackall(c_)

    # ---- all 6 tabs render with the tab bar; customers get 403
    for h, lab in zip(HREFS, TABS):
        r = get(i1, h); assert r.status_code == 200, (h, r.status_code); t = r.text
        bar = t.split('class="hubtabs', 1)[1].split("</nav>", 1)[0]
        assert all(x.replace("&", "&amp;") in bar for x in TABS), (h, bar[:400])
        assert re.search(r"<h1>" + re.escape(lab.replace("&", "&amp;")), t), (h, lab)
        assert not re.search(r"\b[BE]-\d\d\b", t.split('<main id="main">', 1)[1]), h
        assert get(cu, h).status_code == 403, h
    ok("every Compliance tab renders for ISSO with the 6-tab bar and its own heading (no internal IDs); customer users get 403")

    # ---- Overview: status breakdown + Export button (ISSO/Auditor only)
    t = get(i1, "/compliance/hub").text
    assert 'id="ov-status"' in t and "Fail: " in t and "Exception: " in t and 'id="export-auditor-package"' in t
    assert 'id="export-auditor-package"' in get(aud, "/compliance/hub").text
    for c_ in (net, hd, fin): assert 'id="export-auditor-package"' not in get(c_, "/compliance/hub").text
    ok("Overview: status breakdown from the one rule and the Export auditor package button for ISSO and Auditor only")

    # ---- Findings: one row per problem, owner column, bulk assign (CSRF, back to the tab), tenancy
    t = get(i1, "/compliance/findings").text
    rows = re.findall(r'name="gids" value="([0-9,]+)"', t)
    tls = [x for x in rows if str(FA[0]) in x.split(",")]; assert len(tls) == 1 and sorted(map(int, tls[0].split(","))) == sorted(FA), rows
    assert "fw-b1" not in t and str(FB) not in tls[0].split(",") and "<th scope=\"col\">Owner</th>" in t and "Network team" in t
    assert "Assign selected" in t and "Assign selected" not in get(aud, "/compliance/findings").text
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "group:Server", "gids": tls[0], "back": "/compliance/findings"}, token=False)
    assert r.status_code in (400, 403) and q("SELECT COUNT(*) n FROM findings WHERE owner IS NOT NULL", one=True)["n"] == 0
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "group:Server", "gids": tls[0], "back": "/compliance/findings"})
    assert r.status_code == 303 and r.headers["location"].startswith("/compliance/findings"), (r.status_code, r.headers.get("location"))
    assert {x["owner"] for x in q(f"SELECT owner FROM findings WHERE id IN ({FA[0]},{FA[1]})")} == {"group:Server"} and q("SELECT owner FROM findings WHERE id=?", (FB,), one=True)["owner"] is None
    r = post(i1, "/findings/bulk", {"action": "assign", "owner": "group:Server", "gids": str(FB), "back": "/compliance/findings"}); assert r.status_code == 404
    assert "Server team" in get(i1, "/compliance/findings?owner=group:Server").text and get(i1, "/compliance/findings?owner=none").text.count('name="gids"') == 0
    ok("Findings: the same problem on 2 devices is 1 row, owner column and filter, bulk assign returns to the tab; no CSRF token or another tenant's finding changes nothing")

    # ---- Devices: roll-up per device from the one rule, links to the device Compliance tab
    t = get(i1, "/compliance/devices").text
    assert f'href="/assets/{FWA}#compliance"' in t and "fw-a1" in t and "fw-b1" not in t and "Exception needs a review date" in t
    rm = DC.rows_for_assets([FWA]); s = DC.summary(rm[FWA])
    assert s == {"Exception": 1, "Fail": 2, "Needs review": 1, "Pass": 1, "N/A": 1}, s
    ok("Devices: per-device counts from cstatus (V-100004 Exception, V-100001 + device check Fail, undated V-100003 Needs review), linking to /assets/{id}#compliance, tenant-scoped")

    # ---- Controls: cstatus.control_card, undated note, roll-up across devices, by device view, tenancy
    t = get(i1, "/compliance/controls").text
    row = lambda html, cid: html.split(f"<code>{cid}</code>", 1)[1].split("</tr>", 1)[0]
    assert "Fail" in row(t, "V-100001") and "Not met." in row(t, "V-100001") and "<td>1<br>" in row(t, "V-100001") and "fw-a1" in row(t, "V-100001") and "fw-b1" not in t
    assert "Needs review" in row(t, "V-100003") and "Exception needs a review date" in row(t, "V-100003")
    assert ">Exception<" in row(t, "V-100004") and "Covered by an approved exception" in row(t, "V-100004")
    assert 'id="export-auditor-package"' in t and 'id="export-auditor-package"' not in get(net, "/compliance/controls").text
    pt = get(plat, "/compliance/controls").text; assert "<td>2<br>" in row(pt, "V-100001") and "fw-b1" not in row(pt, "V-100001")   # global admin: 2 devices, fw-b1 covered by its exception
    assert "Exception" in row(get(plat, f"/compliance/controls?device={FWB}").text, "V-100001")
    f = get(i1, "/compliance/controls?status=Fail").text; assert "<code>V-100001</code>" in f and "<code>V-100002</code>" not in f
    bd = get(i1, "/compliance/controls?by=device").text; assert 'id="cc-bydev"' in bd and f'href="/assets/{FWA}#compliance"' in bd and "V-100001" in bd and "fw-b1" not in bd
    ok("Controls: plain-English card per control (Not met / Covered by an approved exception), 'Exception needs a review date' on the undated one, status filter, By device view, Export for ISSO/Auditor, tenant-scoped")

    # ---- Exceptions & POA&M: 4 tables, undated = Needs review, tenancy
    t = get(i1, "/compliance/exceptions").text
    ce = t.split('id="ce-table"', 1)[1]
    trs = ce.split("</tr>")
    und = [x for x in trs if "V-100003" in x]; assert und and "Needs review" in und[0] and "Exception needs a review date" in und[0] and "No date" in und[0], und
    act = [x for x in trs if "V-100004" in x]; assert act and ">Active<" in act[0] and FUT in act[0]
    rk = [x for x in trs if "Old cipher allowed" in x]; assert rk and "Needs review" in rk[0] and "Exception needs a review date" in rk[0]
    assert "POAM-A1" in ce and "Overdue" in [x for x in trs if "POAM-A1" in x][0] and "OLD-1" in ce
    assert "POAM-B1" not in t and "Other tenant secret reason" not in t and "fw-b1" not in t
    assert {"Accepted risk", "Approved deviation", "Action item", "Older action item"} <= set(re.findall(r"<tr data-state=\"[^\"]+\"><td>([^<]+)</td>", ce))
    assert "POAM-B1" in get(i2, "/compliance/exceptions").text and "POAM-A1" not in get(i2, "/compliance/exceptions").text
    ok("Exceptions & POA&M: accepted risks, deviations, action items and the older tracker in one read-only list; undated approved exceptions read Needs review with 'Exception needs a review date'; each tenant sees only its own")

    # ---- Scans & imports
    t = get(i1, "/compliance/scans").text; assert "Weekly lab scan" in t and 'href="/scans/imports"' in t and 'href="/vulnscan"' in t
    assert 'href="/vulnscan"' not in get(aud, "/compliance/scans").text and "Weekly lab scan" not in get(i2, "/compliance/scans").text
    ok("Scans & imports: one tab for scans, imports, server scans, scan profiles and libraries; links only to tools the role may open; tenant-scoped")

    # ---- merged Vulnerabilities
    t = get(i1, "/vulnerabilities").text; assert t.count("<code>CVE-2025-0001</code>") == 1 and "2 device(s)" in t and "fw-b1" not in t
    assert "3 device(s)" in get(plat, "/vulnerabilities").text
    t = get(i1, "/vulnerabilities/by-device").text; assert "fw-a1" in t and "srv-a1" in t and "fw-b1" not in t and 'id="vu-bydev"' in t
    assert 'action="/posture/cve"' in t and 'action="/posture/cve"' not in get(hd, "/vulnerabilities/by-device").text
    r = post(i1, "/vulns/status", {"asset_id": FWA, "cve_id": "CVE-2025-0001", "status": "Patch Scheduled", "back": "/vulnerabilities/by-device"}, token=False)
    assert r.status_code in (400, 403) and q("SELECT status FROM asset_cves WHERE asset_id=?", (FWA,), one=True)["status"] == "Open"
    r = post(i1, "/vulns/status", {"asset_id": FWA, "cve_id": "CVE-2025-0001", "status": "Patch Scheduled", "back": "/vulnerabilities/by-device"}, page="/vulnerabilities/by-device")
    assert r.status_code == 303 and r.headers["location"] == "/vulnerabilities/by-device" and q("SELECT status FROM asset_cves WHERE asset_id=?", (FWA,), one=True)["status"] == "Patch Scheduled"
    r = post(i1, "/vulns/status", {"asset_id": FWB, "cve_id": "CVE-2025-0001", "status": "Patched"}, page="/vulnerabilities")
    assert r.status_code == 404 and q("SELECT status FROM asset_cves WHERE asset_id=?", (FWB,), one=True)["status"] == "Open"
    ok("Vulnerabilities: By vulnerability lists each CVE once with its device count, By device lists devices; status change needs CSRF, returns to the view and cannot touch another tenant's device")

    # ---- Device > Compliance tab
    t = get(i1, f"/assets/{FWA}").text; slot = t.split('id="tab-compliance"', 1)[1].split("</section>", 1)[0]
    assert 'data-slot="b74-device-compliance"' in slot and 'id="compliance"' in slot and "Needs my action (3)" in slot
    act = slot.split('id="cmp-table"', 1)[1].split("</table>", 1)[0]
    assert "V-100001" in act and "DC-1" in act and 'data-status="Needs review"' in act and 'data-note="undated"' in act and "Exception needs a review date" in act
    assert "V-100004" not in act and "V-100004" in slot.split('id="cmp-rest"', 1)[1] and f'href="/checklist/{FWA}/{FW}"' in slot and f'href="/compliance/{FWA}"' in slot
    assert "Exception: 1" in slot and "Fail: 2" in slot
    assert "tab-compliance" not in get(hd, f"/assets/{FWA}").text and "b74-device-compliance" not in get(fin, f"/assets/{FWA}").text
    assert get(i2, f"/assets/{FWA}").status_code == 404
    ok("Device > Compliance tab: Needs my action first (Fail, device check, undated exception pill), the rest folded, links to checklist and device checks; hidden without compliance read; other tenant 404")

    # ---- old routes: own guard first, then a clean redirect
    r = get(i1, "/vulns"); assert r.status_code == 303 and r.headers["location"] == "/vulnerabilities"
    r = get(i1, "/vulns?msg=hello"); assert r.status_code == 303 and r.headers["location"] == "/vulnerabilities?msg=hello"
    for c_ in (net, fin, aud, i1):
        r = get(c_, "/posture/cve"); assert r.status_code == 303 and r.headers["location"] == "/vulnerabilities/by-device", r.status_code
    assert get(hd, "/posture/cve").status_code == 403 and get(fin, f"/posture/cve?org={O['A']}").status_code == 200
    for c_ in (i1, aud):
        r = get(c_, "/evidence-package"); assert r.status_code == 303 and r.headers["location"] == "/compliance/export"
        assert get(c_, "/compliance/export").status_code == 200
    for c_ in (net, hd, fin):
        assert get(c_, "/evidence-package").status_code == 403 and get(c_, "/compliance/export").status_code == 403
    assert get(i1, "/evidence-package?msg=done").headers["location"] == "/compliance/export?msg=done"
    for h in ("/findings", "/isso", "/vuln-due", "/scans", "/linux-evidence", "/compliance/poam", "/compliance", "/fim", "/fwrules"):
        assert get(i1, h).status_code == 200, h   # consolidated detail pages keep working from their new tab
    assert get(hd, "/isso").status_code == 403 and get(aud, "/linux-evidence").status_code == 403 and get(fin, "/poam").status_code == 200
    ok("old routes: /vulns, /posture/cve and /evidence-package check their own roles before a 303; Help Desk keeps 403 on Patch status, Finance keeps the customer report; detail pages keep their own access")

    # ---- Admin ruling (pre-0.42): Overview counts come from the same status rule (cstatus) as the status cards, evidence included
    from app.compliance import linux_evidence as le
    def agree(cl, aids, where):
        """Fails whenever the Overview's Failing / Needs review cards, its status breakdown and the devicecomp (cstatus) rows disagree."""
        t = get(cl, "/compliance/hub").text
        rm = DC.rows_for_assets(aids); want = DC.summary([r for rows in rm.values() for r in rows])
        card = lambda lab: int(re.search(re.escape(lab) + r'</span><span class="kn">(\d+)</span>', t).group(1))
        pills = {k: int(n) for k, n in re.findall(r">(Exception|Fail|Needs review|Pass|N/A): (\d+)</a>", t)}
        assert card("Failing checks") == want["Fail"], (where, "Overview Failing checks", card("Failing checks"), "cstatus Fail", want["Fail"])
        assert card("Needs review") == want["Needs review"], (where, card("Needs review"), want["Needs review"])
        assert pills == want, (where, "status breakdown", pills, "cstatus", want)
        if sum(len(rows) for rows in rm.values()): assert "No checks have been recorded yet" not in t, (where, "Overview says no checks although cstatus has results")
        return t, want
    aids_a = [FWA, SRA]
    agree(i1, aids_a, "legacy rows only")
    meta = lambda ids, title: {"ctrl_ids": ids, "title": title, "severity": "Medium"}
    le.store_result(SRA, None, "sshd_permit_root", "P-1", "auto", "fail", "PermitRootLogin yes found", {"cfg": (0, "PermitRootLogin yes\n", "cat /etc/ssh/sshd_config")}, meta(["V-230296"], "Root SSH login"))
    le.store_result(SRA, None, "pass_min_len", "P-1", "auto", "pass", "15 >= 15", {"defs": (0, "PASS_MIN_LEN 15\n", "grep PASS_MIN_LEN /etc/login.defs")}, meta(["V-230369"], "Password length"))
    assert q("SELECT COUNT(*) n FROM compliance WHERE asset_id=?", (SRA,), one=True)["n"] == 0 and q("SELECT COUNT(*) n FROM checklist WHERE asset_id=?", (SRA,), one=True)["n"] == 0
    t, want = agree(i1, aids_a, "evidence-backed results on srv-a1")
    assert want["Fail"] >= 3 and "srv-a1" in t.split('id="ru-top"', 1)[1].split('id="ru-types"', 1)[0]
    ok("Overview: Failing checks, Needs review, the status breakdown and the empty-state check agree with the cstatus rollup, including an evidence-backed Fail with no legacy scan rows")

    # ---- Devices tab: the description line appears once (page header), not twice
    t = get(i1, "/compliance/devices").text; main = t.split('<main id="main">', 1)[1]
    n_desc = len(re.findall(r"Compliance for each device, worst first", main))
    assert n_desc == 1, ("Devices tab description shown", n_desc, "times")
    ok("Devices tab shows its description line once")

    # ---- menus: Security & Compliance and Network & Servers
    def U(un):
        u = dict(q("SELECT * FROM users WHERE username=?", (un,), one=True)); u["group_list"] = [g.strip() for g in u["groups"].split(",")]
        u["is_platform_admin"] = bool(u["platform_admin"]); u["is_admin"] = u["is_platform_admin"]; return u
    m = nav.menu_for(U("isso1"), "/compliance/hub"); secs = {s["name"]: s["links"] for s in m["sections"]}
    assert ("/compliance/hub", "Compliance") in secs["Security & Compliance"] and ("/vulnerabilities", "Vulnerabilities") in secs["Security & Compliance"]
    ops = {s["name"]: s["links"] for s in nav.menu_for(U("padm"), "/fwrules")["sections"]}["Network & Servers"]
    assert ("/fwrules", "Firewalls") in ops and len(ops) <= 8 and all(len(v) <= 8 for v in secs.values()) and not any(h == "/ipam" for h, _l in ops)
    assert "/fim" in [d["h"] for d in nav.hub_tabs(U("isso1"), "/monitoring")] and "/fim" not in [d["h"] for d in nav.hub_tabs(U("net1"), "/monitoring")]
    assert [d["h"] for d in nav.hub_tabs(U("isso1"), "/compliance/hub")] == HREFS
    ok("menus: Security & Compliance > Compliance (6 tabs) and Vulnerabilities; Network & Servers > Firewalls; File changes under Monitoring for its own roles")

    # ---- CSRF on the vulnerability actions the new page posts to
    r = post(i1, "/vulns/patch", {"asset_id": SRA, "cve_id": "CVE-2025-0001", "patch_date": FUT}, token=False); assert r.status_code in (400, 403)
    r = post(i1, "/vulns/patch", {"asset_id": FWB, "cve_id": "CVE-2025-0001", "patch_date": FUT}, page="/vulnerabilities"); assert r.status_code == 404
    ok("schedule patch: CSRF required, another tenant's device is 404")
    RAN = True

import shutil
shutil.rmtree(D, ignore_errors=True)
print(f"ALL B-74 PHASE 2 TESTS PASSED ({N})")

def test_b74_phase2_ran(): assert RAN
