"""B-70 items 9, 13, 14: role-built sidebar of hubs (Home + six sections, Reports in the top bar), breadcrumbs, Ctrl-K from the
registry, global search (pages, records, actions) and the shared empty state. Run: python tests/test_b70_nav_v2.py (or pytest)."""
import os, sys, re, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw
from app import nav
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def U(*g, **kw): return {"username": "u_" + "_".join(g).lower().replace(" ", ""), "group_list": list(g), "is_tenant_admin": False, **kw}
ADMIN = {"username": "a", "is_platform_admin": True, "is_admin": True, "group_list": ["Admin"]}
BIZ = ("BD", "Proposal", "Pricing", "Contracts", "Executive", "FSO", "TimeApprover")

def entries(u): return [l for s in nav.menu_for(u, "/")["sections"] for _h, l in s["links"]]

def test_sidebar_limits_and_roles():
    M = nav.menu_for(ADMIN, "/")
    assert [s["name"] for s in M["sections"]] == ["Service Desk", "Assets", "Network & Servers", "Security & Compliance", "Business", "Admin"]
    assert len(entries(ADMIN)) <= 45 and M["reports"][0] == "/reports"
    for r in ("Network", "Server", "ISSO", "Auditor", "Help Desk", "Finance", "PM", "HR") + BIZ:
        m = nav.menu_for(U(r), "/"); assert len(m["sections"]) + 1 <= 7, r
        for s in m["sections"]: assert len(s["links"]) <= 8, (r, s["name"])
    for r in BIZ:
        m = nav.menu_for(U(r), "/"); names = [s["name"] for s in m["sections"]]
        assert len(entries(U(r))) <= 12 and not {"Network & Servers", "Security & Compliance", "Admin"} & set(names), (r, names)
        itsm = [l for s in m["sections"] if s["key"] == "itsm" for _h, l in s["links"]]; assert set(itsm) <= {"Tickets", "Knowledge"}, (r, itsm)
    hd = nav.menu_for(U("Help Desk"), "/"); assert len(entries(U("Help Desk"))) <= 10 and hd["sections"][0]["links"][0] == ("/tickets", "Tickets")
    ok(f"sidebar: admin {len(entries(ADMIN))} hub entries, <= 7 top-level for every role, business roles <= 12 and no IT sections, Help Desk opens on Tickets with {len(entries(U('Help Desk')))}")
    for u in (U("Network"), U("Help Desk"), U("Contracts"), U("BD"), ADMIN):
        for s in nav.menu_for(u, "/")["sections"]:
            for h, _l in s["links"]: assert nav.can_open(u, h), (u["group_list"], h)
    ok("every sidebar link opens for its role (first visible tab of each hub)")

def test_breadcrumbs_and_palette():
    assert [l for l, _h in nav.crumbs(ADMIN, "/linux-evidence")] == ["Home", "Security & Compliance", "Compliance", "Devices", "Linux servers"]   # Compliance phase 2: evidence pages open under Compliance > Devices
    assert [l for l, _h in nav.crumbs(ADMIN, "/tickets")] == ["Home", "Service Desk", "Tickets"]
    assert [l for l, _h in nav.crumbs(ADMIN, "/reports")][:2] == ["Home", "Reports"]
    pal = nav.palette_items(U("Contracts")); hs = {p["h"] for p in pal}
    assert "/contracts" in hs and all(nav.can_open(U("Contracts"), h) for h in hs) and not any(p["s"] == "Network & Servers" for p in pal)
    ok("breadcrumbs Home > Section > Hub > Tab (collapsed when hub = tab); Ctrl-K lists only registry pages the role may open")

def login(cl, un):
    tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

def test_pages_search_empty():
    with TestClient(app):
        for un, g, pa in (("v2_adm", "Admin", 1), ("v2_bd", "BD", 0), ("v2_ctr", "Contracts", 0), ("v2_cust", "Customer", 0)):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", g, pa))
        a = TestClient(app); login(a, "v2_adm"); t = a.get("/tickets").text
        side = t[t.index('<aside class="side'):t.index("</aside>")]
        assert "Jump to" not in side and 'id="ws-sel"' not in side and 'class="topbtn' in t and 'href="/legal">Legal notice' in t
        assert '<nav class="crumbs"' in t and "Service Desk" in t[t.index('<nav class="crumbs"'):][:400]
        ok("page: no Jump-to button or workspace picker in the sidebar; Reports in the top bar; Legal notice in the user menu")
        t = a.get("/search?q=tick").text; assert 'id="search-pages"' in t and 'href="/tickets"' in t
        t = a.get("/search?q=new").text; assert 'id="search-actions"' in t and "New ticket" in t
        t = a.get("/search?q=zzqqxx").text; assert 'id="search-empty"' in t and "Try fewer words" in t and "Service Desk" in t
        ok("search v2: Pages group from the registry, Actions group, no-results text lists the sections")
        ex("INSERT INTO fin_customer_contracts(name, status, created) VALUES('Alpha support contract','Active','2026-12-01')")
        t = a.get("/search?q=Alpha").text; assert "Alpha support contract" in t   # same scope as /contracts (kcontracts.visible)
        b = TestClient(app); login(b, "v2_bd"); t = b.get("/search?q=Alpha").text; assert "Alpha support contract" not in t
        t = b.get("/search?q=sec").text; assert 'href="/vault"' not in t and 'href="/compliance/hub"' not in t
        ok("search v2: contracts only for roles that may open Contracts; no IT pages for business-only users")
        t = b.get("/proposals/capture").text; assert 'class="card empty-state"' in t and "No opportunities yet." in t and 'href="/proposals/forecasts/import"' in t
        t = b.get("/proposals/capture?naics=999999").text; assert 'data-empty="filtered"' in t and "Clear filters" in t
        ok("empty state: Opportunities shows the shared component (nothing yet, filtered-to-nothing variants)")
        t = b.get("/proposals/capture").text; assert t.count('class="hubtabs') == 1 and 'class="tabs"' not in t
        ok("hub pages show one tab bar (the registry hub tabs replace the in-page tab row)")

if __name__ == "__main__":
    test_sidebar_limits_and_roles(); test_breadcrumbs_and_palette(); test_pages_search_empty(); print("ALL B70 NAV V2 PASS")
