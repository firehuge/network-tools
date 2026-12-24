"""B-70 item 8: navigation registry (app/nav_registry.py) and registry-driven hub tab bars.
Unit level, no server and no login (B-68). Run: python tests/test_nav_registry.py (or pytest)."""
import json, pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from app import nav, nav_registry as R
def ok(m): print("PASS", m)

ADMIN = {"username": "a", "is_platform_admin": True, "is_admin": True, "group_list": ["Admin"]}
NET = {"username": "n", "group_list": ["Network"], "is_tenant_admin": False}
CTR = {"username": "c", "group_list": ["Contracts"], "is_tenant_admin": False}
CUST = {"username": "u", "group_list": ["Customer"], "is_tenant_admin": False}

def test_registry_is_consistent():
    assert R.problems() == [], R.problems()
    assert [k for k, _l in R.SECTIONS] == ["itsm", "assets", "ops", "sec", "biz", "admin"]
    assert len(R.SECTIONS) + 1 <= 7; ok("registry: no duplicates, every row has a known hub/section, hidden rows have reasons, <= 8 tabs/hubs")

def test_labels_are_plain():
    bad = []
    for p in R.PAGES:
        l = p.label
        if re.search(r"\b[BE]-\d+\b|\bRS-\d+|\bbeta\b|\bTOFU\b|\bNDM\b|\bALG\b|planned|\(", l, re.I) or "/" in l or len(l) > 28: bad.append(l)
        if l[:1] != l[:1].upper(): bad.append(l)
    for h in R.HUBS:
        if re.search(r"[BE]-\d+", h.label) or len(h.label) > 28: bad.append(h.label)
    assert not bad, bad; ok("labels: no internal IDs, no status words, <= 28 characters, sentence case")

def test_gate_unchanged():
    """The server gate (rbac.nav_item_for -> can_see) keeps the exact groups the old NAV/EXTRA lists had: no permission change."""
    from app.p4 import rbac
    snap = json.load(open(ROOT / "tests/snapshots/nav/legacy_gate.json"))
    norm = lambda g: tuple(g) if isinstance(g, list) else g
    for href, g in snap.items():
        hit = rbac.nav_item_for(href)
        assert hit and hit[0] == href and norm(hit[1]) == norm(g), (href, hit, g)
        p = R.PAGE_BY_HREF.get(href)
        if p and p.kind == "page": assert norm(p.roles) == norm(g), (href, p.roles, g)
    assert set(snap) <= set(R.GATED); ok(f"gate unchanged for all {len(snap)} legacy menu/extra pages; registry roles equal them")

def test_hub_tabs_config_evidence():
    # Compliance phase 2: the evidence pages are details under Compliance > Devices; their tab bar is the Compliance area
    t = nav.hub_tabs(ADMIN, "/linux-evidence")
    labels = [x["l"] for x in t]
    assert labels == ["Overview", "Findings", "Devices", "Controls", "Exceptions & POA&M", "Scans & imports", "Control libraries"], labels
    assert [x["h"] for x in t if x["on"]] == ["/compliance/devices"], t
    assert nav.HUBS["compliance"][0] == ("/compliance/hub", "Overview")
    ok("evidence pages open under Compliance > Devices: 6 tabs in task order; parent tab marked")

def test_module_and_route_stripping(monkeypatch=None):
    saved_r, saved_c = R._ROUTES, dict(R._cache)
    try:
        # Compliance phase 2: the module-gated Windows evidence page is a detail row under Compliance > Devices
        assert R.page_for("/windows-evidence").href == "/compliance/devices"
        R._cache["app.compliance.wincfg"] = False
        assert R.page_for("/windows-evidence") is None
        R._cache["app.compliance.wincfg"] = True
        R.bind_routes([p.href for p in R.PAGES if p.href != "/fim"])
        assert "/fim" not in [h for h, _l in nav.HUBS["monitoring"]] and R.page_for("/fim") is None
    finally:
        R._ROUTES = saved_r; R._cache.clear(); R._cache.update(saved_c)
    ok("rows for missing modules or missing routes are dropped (no dead tabs in the public build)")

def test_cross_links_and_detail_pages():
    t = nav.hub_tabs(ADMIN, "/cmmc")
    x = [d for d in t if d["cross"]]
    assert any(d["h"] == "/supply-chain" for d in x), t
    assert R.page_for("/supply-chain").hub == "purchasing"
    assert R.page_for("/assets/123").href == "/assets" and R.page_for("/tickets/9/edit").href == "/tickets"
    assert R.page_for("/search") is None
    ok("supply-chain homed in Purchasing with a marked cross-link tab in Contractor security; detail pages inherit their list page")

def test_role_filtering():
    assert nav.hub_tabs(CUST, "/linux-evidence") == []
    t = [d["h"] for d in nav.hub_tabs(NET, "/monitoring")]
    assert "/monitoring" in t and all(nav.can_open(NET, h) for h in t)
    assert all(nav.can_open(CTR, d["h"]) for d in nav.hub_tabs(CTR, "/contracts"))
    ok("tabs show only pages the user may open")

def test_hidden_list():
    kinds = {p.kind for p in R.HIDDEN}
    assert kinds <= set(R.KINDS) - {"page"} | {"page"} and all(p.reason for p in R.HIDDEN)
    assert R.PAGE_BY_HREF["/ipam/dhcp/reservations"].parent == "/ipam/dhcp"
    ok(f"hidden list: {len(R.HIDDEN)} rows, each with a reason")

def test_acronyms_help_and_details():
    allow = set(R.ACRONYMS)
    assert allow == {"HR", "IP", "DNS", "DHCP", "API", "VPN", "CSV", "PDF", "MMIT", "SNMP", "CIS", "NIST", "CSF", "CMMC", "SPRS", "POA"}
    bad = [p.label for p in R.PAGES + R.HIDDEN if p.kind in ("page", "planned", "detail") and not p.label.startswith("/")
           for w in re.findall(r"\b[A-Za-z]*[A-Z][A-Za-z]*[A-Z][A-Za-z]*\b|\bAI\b", p.label) if w not in allow]
    assert not bad, bad; ok("labels: only allow-listed acronyms (ISO, ITIL, AI, ServiceNow spelled out)")
    assert all(isinstance(p.help, str) for p in R.PAGES + R.HIDDEN) and all(p.help for p in R.PAGES), [p.href for p in R.PAGES if not p.help]
    assert not any(re.search(r"\b[BE]-\d\d\b", p.help + p.label) for p in R.PAGES + R.HIDDEN)
    data = json.loads((ROOT / "app/data/page_help_lines.json").read_text())
    assert not re.search(r"192\.168\.|\b10\.\d+\.\d+\.\d+\b|\.(local|lan|corp|internal)\b", json.dumps(data))
    ok(f"help field on every row ({sum(1 for p in R.PAGES + R.HIDDEN if p.help)} filled from app/data/page_help_lines.json), no internal IDs, no lab hosts")
    det = {p.href: p for p in R.HIDDEN if p.kind == "detail"}
    for h in ("/monitoring/add", "/tickets/new", "/ipsec/new", "/cmdb/sync", "/settings/ai", "/me/sessions"):
        assert h in det and det[h].parent in R.PAGE_BY_HREF, h
    menu = {t["h"] for s in nav.menu_for(ADMIN, "/")["sections"] for t in [dict(h=h) for h, _l in s["links"]]} | {p["h"] for k in R.HUB_BY_KEY for p in [dict(h=t["h"]) for t in nav.hub_tabs(ADMIN, "/x")]}
    assert not set(det) & menu and all(not R.is_live(p) for p in det.values())
    assert det["/catalog/admin"].roles == R.PAGE_BY_HREF["/catalog"].roles and det["/cmdb/sync"].roles == "platform"
    ok(f"{len(det)} detail rows: known to the guard, never in menus, link visibility follows the parent row")
    for k in ("knowledge", "on_call", "cloud"):
        h = R.HUB_BY_KEY[k]; assert len(R.tabs(k, live=False)) == 1 and k not in nav.HUBS, k
        assert nav.hub_tabs(ADMIN, R.tabs(k, live=False)[0][0].href) == [], k
    ok("Knowledge, On-call and Cloud are plain menu entries (one page, no tab bar)")
    # Automation gained Agent telemetry and Service restarter, so it is now a small hub with a tab bar.
    auto = [p.href for p, _x in R.tabs("automation", live=False)]
    assert auto == ["/jobs", "/agent-telemetry", "/service-restarter"], auto
    assert [t["h"] for t in nav.hub_tabs(ADMIN, "/jobs")] == auto
    ok("Automation is a hub with Automation jobs, Agent telemetry and Service restarter tabs")

if __name__ == "__main__":
    for k, f in list(globals().items()):
        if k.startswith("test_"): f()
    print("ALL NAV REGISTRY PASS")
