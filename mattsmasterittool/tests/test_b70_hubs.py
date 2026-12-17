"""B-70 item 10: Network & Servers and Security & Compliance hubs on the nav registry (app/nav_registry.py, item 8).
Checks hub membership, tab order, the Monitoring tab limit with SNMP traps, the supply-chain cross-link, and that
business-only users and customers see only tabs they may open. Script style, own temp DB."""
import os, re, tempfile
D = tempfile.mkdtemp(prefix="mmit-b70h-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from fastapi.testclient import TestClient
from app import db, nav, nav_registry as R
from app.db import hashpw
from app.main import app

# Compliance phase 2: IP addresses folded into Network map to make room for Firewalls (Firewall rules); Scans & checks and Config evidence
# merged into the 6-tab Compliance area
OPS = ("monitoring", "patching", "backups_configs", "network_map", "firewalls", "logs", "passwords_access", "automation")
SEC = ("compliance", "vulnerabilities", "evidence_files", "plans_action_items", "audits_reviews", "contractor_security")
assert [h.key for h in R.hubs("ops")] == list(OPS), [h.key for h in R.hubs("ops")]
assert [h.key for h in R.hubs("sec")] == list(SEC), [h.key for h in R.hubs("sec")]
assert R.problems() == [], R.problems()
print("PASS Network & Servers has 8 hubs and Security & Compliance 6; registry is consistent")

mon = [p.href for p, _x in R.tabs("monitoring", live=False)]
assert "/monitoring/traps" in mon and "/fim" in mon and "/noc" not in mon and len(mon) == 8, mon
print("PASS Monitoring has 8 tabs including SNMP traps and File changes, the limit (Wall display opens from Devices and Alerts)")

assert [p.label for p, _x in R.tabs("compliance", live=False)] == ["Overview", "Findings", "Devices", "Controls", "Exceptions & POA&M", "Scans & imports"]
assert [p.label for p, _x in R.tabs("vulnerabilities", live=False)] == ["By vulnerability", "By device"] and [p.href for p, _x in R.tabs("firewalls", live=False)] == ["/fwrules"]
print("PASS Compliance: 6 tabs; Vulnerabilities: By vulnerability, By device; Firewalls: Firewall rules")

cs = R.tabs("contractor_security", live=False)
assert [p.href for p, x in cs if not x] == ["/cmmc", "/sprs", "/conmon", "/dfars/incidents", "/dfars/fedramp", "/sbom", "/export-control"], cs
assert [(p.href, x) for p, x in cs if x] == [("/supply-chain", True)] and R.page_for("/supply-chain").hub == "purchasing"
assert R.PAGE_BY_HREF["/sbom"].label == "Software & vendor risk"
print("PASS Contractor security: CMMC, SPRS, monthly monitoring, DFARS pages, software parts, export; supply chain is a cross-link")

def mk(name, groups, plat=0):
    db.ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
          (name, hashpw("B70-test-pass-1"), name, name + "@x.invalid", groups, plat))
    u = dict(db.q("SELECT * FROM users WHERE username=?", (name,), one=True))
    u["group_list"] = [g.strip() for g in (u.get("groups") or "").split(",") if g.strip()]
    u["is_platform_admin"] = bool(plat); u["is_admin"] = bool(plat) or "Admin" in u["group_list"]
    return u

with TestClient(app):
    adm = mk("b70adm", "Admin", 1)
    for path in ("/monitoring", "/netpatch", "/netcfg", "/ipam", "/vulnerabilities", "/scans", "/linux-evidence", "/approvals", "/cmmc", "/sprs/1", "/dfars/incidents"):
        t = nav.hub_tabs(adm, path)
        assert len(t) > 1 and all(nav.can_open(adm, d["h"]) for d in t), (path, t)
    print("PASS hub tab bars render for the admin, including detail pages under a tab")

    for grp in sorted(nav.BUSINESS_ROLES):
        u = mk("b70" + grp.lower(), grp)
        for path in ("/supply-chain", "/cmmc", "/sprs", "/conmon", "/monitoring", "/vulnerabilities"):
            for d in nav.hub_tabs(u, path):
                assert nav.business_may_open(u, d["h"]) and nav.can_open(u, d["h"]), (grp, path, d)
    print("PASS business-only users see only tabs they may open")

    cust = mk("b70cust", "Customer")
    for path in ("/cmmc", "/sprs", "/netcfg", "/linux-evidence", "/vulnerabilities", "/monitoring"):
        for d in nav.hub_tabs(cust, path):
            assert nav.can_open(cust, d["h"]), (path, d)
    print("PASS customer tabs stay limited to pages the customer may open")

    c = TestClient(app)
    m = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text)
    r = c.post("/login", data={"username": "b70adm", "password": "B70-test-pass-1", **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=False)
    assert r.status_code in (302, 303), r.status_code
    page = c.get("/cmmc").text
    assert 'class="hubtabs' in page and "CMMC assessments" in page and "Monthly monitoring" in page, "contractor tab bar missing"
    assert 'href="/supply-chain"' in page and "xlink" in page, "supply-chain cross-link tab missing"
    print("PASS /cmmc renders the Contractor security tab bar with the supply-chain cross-link")
print("ALL PASS test_b70_hubs")
