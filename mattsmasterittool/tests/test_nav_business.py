"""0.37.0 Business navigation: Business section (Capture & growth / Finance / Projects), Reports on its own, stockroom under
Inventory > Assets, Projects out of Service Desk, Vendors & cases in Service Desk and the Finance hub tabs, workspace renamed Business."""
import os, sys, pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from app import nav
def ok(m): print("PASS", m)
admin = {"username": "a", "groups": "Admin", "is_platform_admin": True, "is_admin": True}
M = nav.menu_for(admin, "/")
secs = {s["key"]: s for s in M["sections"]}
assert [s["name"] for s in M["sections"]] == ["Service Desk", "Assets", "Network & Servers", "Security & Compliance", "Business", "Admin"]
assert M["reports"] and M["reports"][1] == "Reports"; ok("B-70: Home + six sections; Reports in the top bar")
biz = secs["biz"]
assert [l for _h, l in biz["links"]] == ["Opportunities", "Proposals & pricing", "Contracts", "Finance", "Purchasing", "Time", "Projects", "People & HR"], biz["links"]
ok("Business section lists hubs in task order (Proposals & pricing hidden until its pages exist)")
assert "/projects" not in dict(secs["itsm"]["links"]) and "Contacts & vendors" in [l for _h, l in secs["itsm"]["links"]]; ok("Projects in Business; vendor cases under Contacts & vendors")
assert ("/stockroom", "Stockroom") in nav.HUBS["stock_property"]; ok("Stockroom under Assets > Stock & property")
assert ("/vendors", "Vendor cases") in nav.HUBS["contacts_vendors"] and nav.HUBS["finance"][0] == ("/finance", "Overview"); ok("B-70 hubs: Vendor cases under Contacts & vendors; Finance hub starts on Overview")
assert dict(nav.WORKSPACES)["pm"] == "Business" and [l for _k, l in nav.WORKSPACES][1:] == sorted([l for _k, l in nav.WORKSPACES][1:], key=str.lower)
assert nav.in_workspace("pm", "biz", "/projects") and nav.in_workspace("pm", "rep", "/reports"); ok("workspace 'Business' (key pm kept) shows Business + Reports")
print("ALL NAV BUSINESS PASS")
