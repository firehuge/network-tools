"""0.37.0 Business navigation: Business section (Capture & growth / Finance / Projects), Reports on its own, stockroom under
Inventory > Assets, Projects out of Service Desk, Vendors & cases in Service Desk and the Finance hub tabs, workspace renamed Business."""
import os, sys, pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from app import nav
def ok(m): print("PASS", m)
admin = {"username": "a", "groups": "Admin", "is_platform_admin": True, "is_admin": True}
M = nav.menu_for(admin, "/")
secs = {s["key"]: s for s in M["sections"]}
assert [s["name"] for s in M["sections"]] == ["Service Desk", "Inventory", "Operate", "Security & Compliance", "Business", "Reports", "Admin"]
biz = secs["biz"]
assert [(b["name"], [l for _h, l in b["links"]]) for b in biz["subs"]] == [
    ("Capture & growth", ["Customer report", "Proposals & pipeline"]),
    ("Finance", ["Capital budget", "Cost showback (TBM)", "Finance", "Procurement"]),
    ("Projects", ["Project templates", "Projects"])], biz["subs"]
for b in biz["subs"]: assert [l for _h, l in b["links"]] == sorted([l for _h, l in b["links"]], key=str.lower)
ok("Business section: Capture & growth, Finance, Projects sub-headings, alphabetical inside each")
assert [l for _h, l in secs["rep"]["links"]] == ["Reports"]; ok("Reports is its own section")
assert "/projects" not in dict(secs["itsm"]["links"]) and "/vendors" in dict(secs["itsm"]["links"]); ok("Projects left Service Desk; Vendors & cases stays")
inv = {b["name"]: [h for h, _l in b["links"]] for b in secs["assets"]["subs"]}
assert "/stockroom" in inv["Assets"]; ok("Hardware stockroom under Inventory > Assets")
assert ("/vendors", "Vendors & cases") in nav.HUBS["finance"] and [l for _h, l in nav.HUBS["finance"]] == sorted([l for _h, l in nav.HUBS["finance"]], key=str.lower); ok("Finance hub tabs include Vendors & cases, alphabetical")
assert dict(nav.WORKSPACES)["pm"] == "Business" and [l for _k, l in nav.WORKSPACES][1:] == sorted([l for _k, l in nav.WORKSPACES][1:], key=str.lower)
assert nav.in_workspace("pm", "biz", "/projects") and nav.in_workspace("pm", "rep", "/reports"); ok("workspace 'Business' (key pm kept) shows Business + Reports")
print("ALL NAV BUSINESS PASS")
