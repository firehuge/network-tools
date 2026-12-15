"""Left menu: one definition, role-aware.

Each item is (href, label, groups):
- groups: None = every signed-in user; a tuple = the user needs one of these groups (global administrators see everything);
  "platform" = global administrators only; "tenant_admin" = global administrators or a tenant admin.
Expanding a section shows every item the user may open, grouped under optional sub-headings (SUBS) and alphabetical
inside each block (no nested "More" expander). Home + seven task groups since 0.37.0 (Business and Reports split out of Reports & Finance); every URL is unchanged.
The groups mirror each page's own require() check. tests/e2e_nav_roles.py fails when a visible link would 403 or a
hidden one would open, so the menu and the pages cannot drift apart. Labels match the page title (h1)."""

HD = ("Help Desk",)
# Home + six task groups (0.36.0 information architecture). Sections are ordered by task and frequency; inside a
# section, items sit under optional sub-headings (SUBS) and are alphabetical (case-insensitive) inside each block.
NAV = [
    ("Service Desk", "itsm", [
        ("/calendar", "Change calendar", None),
        ("/changes", "Changes", None),
        ("/contacts", "Contact directory", None),
        ("/hr", "HR requests", None),
        ("/people", "People directory", None),
        ("/kb", "Knowledge base", None),
        ("/mir", "Major incidents", ("ISSO", "Server", "Network", "Help Desk")),
        ("/oncall", "On-call", None),
        ("/change/cab", "CAB agenda", None),
        ("/catalog", "Request catalog", None),
        ("/portal", "Self-service portal", None),
        ("/problems", "Problems", ("ISSO", "Server", "Network", "Help Desk", "PM")),
        ("/services", "Service catalogue", None),
        ("/statuspage", "Status page", ("Help Desk", "Server", "Network", "ISSO")),
        ("/tickets", "Tickets", None),
        ("/contacts/update", "Update our contacts", None),
        ("/vendors", "Vendors & cases", None),
    ]),
    ("Inventory", "assets", [
        ("/circuits", "Circuits", None),
        ("/cloud", "Cloud & FinOps", None),
        ("/assets", "CMDB", None),
        ("/cmdb/sync", "CMDB Sync", "platform"),
        ("/dcim", "Data center (DCIM)", ("Network", "Server", "ISSO", "Help Desk")),
        ("/dcim/library", "DCIM model library", ("Network", "Server", "ISSO", "Help Desk")),
        ("/ipam/dhcp", "DHCP", ("Network", "Server", "ISSO", "Help Desk", "Auditor")),
        ("/ipam/dns", "DNS audit", ("Network", "Server", "ISSO", "Help Desk", "Auditor")),
        ("/ipam", "IPAM", None),
        ("/ipsec", "IPsec tunnels", None),
        ("/dcim/pdus", "PDU power", ("Network", "Server", "ISSO", "Help Desk")),
        ("/assets/lifecycle/property", "Property register", ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")),
        ("/software", "Software inventory", None),
        ("/stockroom", "Hardware stockroom", ("Finance", "PM", "Auditor", "Network", "Server", "ISSO", "Help Desk")),
        ("/ports", "Switch ports", None),
        ("/topology", "Topology map", ("Network", "Server", "ISSO")),
    ]),
    ("Operate", "ops", [
        ("/alerts/routing", "Alert routing", ("Network", "Server", "ISSO", "Help Desk", "Auditor", "PM", "Finance")),
        ("/alerts", "Alerts", ("Network", "Server", "ISSO", "Help Desk", "Auditor", "PM", "Finance")),
        ("/jobs", "Automation (Ansible)", None),
        ("/backups", "Backup jobs", ("Server", "Network", "ISSO")),
        ("/certauto", "Certificate Automation", ("Network", "Server", "ISSO", "Auditor")),
        ("/certs", "Certificates", None),
        ("/netcfg/exports", "Config backup export", "platform"),
        ("/netcfg", "Config backups", None),
        ("/assets/lifecycle/edge", "Edge devices past end of support", ("Network", "ISSO", "Server", "Finance", "Auditor", "PM")),
        ("/licenses", "License compliance", ("Finance", "Server", "Auditor", "ISSO", "PM")),
        ("/assets/lifecycle/eol", "Lifecycle / EOL", ("Network", "ISSO", "Server", "Finance")),
        ("/logs", "Logs / SIEM", None),
        ("/monitoring/maintenance", "Maintenance windows", ("Network", "Server", "ISSO", "Help Desk", "Auditor", "PM", "Finance")),
        ("/monitoring", "Monitoring", None),
        ("/flows", "NetFlow / sFlow", ("Network", "Server", "ISSO")),
        ("/noc", "NOC wallboard", ("Network", "Server", "ISSO", "Help Desk", "Auditor", "PM", "Finance")),
        ("/netpatch", "Network patching", ("Network", "ISSO", "Server", "Auditor", "PM")),
        ("/reminders", "Renewal & EOL reminders", ("Network", "ISSO", "Server", "Finance", "Auditor", "PM")),
        ("/patching", "Server patching", ("Server", "ISSO", "Network", "Auditor", "PM")),
        ("/health", "System health", None),
        ("/monitoring/thresholds", "Threshold rules", ("Network", "Server", "ISSO", "Help Desk", "Auditor", "PM", "Finance")),
    ]),
    ("Security & Compliance", "sec", [
        ("/approvals", "Approvals & e-sign", ("ISSO", "Auditor", "Network", "Server", "Finance", "PM")),
        ("/evidence-package", "Audit evidence package", ("ISSO", "Auditor")),
        ("/audit", "Audit log", ("ISSO", "Auditor")),
        ("/checklists/attestations", "CIS attestations", None),
        ("/checklists/manual", "CIS manual checks", ("ISSO", "Network", "Server", "Auditor", "PM")),
        ("/compliance", "Compliance", None),
        ("/compliance/hub", "Compliance Hub", None),
        ("/compliance/coverage", "Control coverage", ("ISSO", "Network", "Server", "Auditor")),
        ("/compliance/workspace", "Compliance workspace", ("ISSO", "Auditor", "Network", "Server")),
        ("/conmon", "ConMon & SPRS", ("ISSO", "Auditor")),
        ("/library", "Control libraries", None),
        ("/vault", "Credential vault", ("ISSO", "Server", "Network")),
        ("/vulnscan", "Credentialed scan", ("Server", "ISSO")),
        ("/posture/cve", "CVE posture", ("Network", "ISSO", "Server", "Finance", "Auditor")),
        ("/vulns", "CVEs", None),
        ("/fim", "File integrity", ("ISSO", "Server", "Auditor")),
        ("/findings", "Findings", None),
        ("/fwrules", "Firewall rule analyzer", None),
        ("/frameworks", "Framework rollups", None),
        ("/isso", "ISSO remediation", ("ISSO", "Server", "Network")),
        ("/scans/imports", "Nessus / CKL import", None),
        ("/pam", "Privileged access", ("Network", "Server", "ISSO")),
        ("/grc", "RMF / SSP & POA&M", ("ISSO", "Auditor")),
        ("/sbom", "SBOM & vendor risk", ("Server", "ISSO", "Finance", "Auditor", "PM")),
        ("/scans", "Scans", None),
        ("/vuln-due", "Vulnerability due dates", ("Network", "Server", "ISSO", "Auditor", "PM", "Finance", "Help Desk")),
    ]),
    ("Business", "biz", [
        ("/finance/capital", "Capital budget", ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")),
        ("/finance/tbm", "Cost showback (TBM)", ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")),
        ("/reports/customer", "Customer report", "tenant_admin"),
        ("/finance", "Finance", None),
        ("/finance/procurement", "Procurement", ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO", "Help Desk")),
        ("/projects/templates", "Project templates", None),
        ("/projects", "Projects", None),
        ("/proposals", "Proposals & pipeline", ("Finance", "PM")),
    ]),
    ("Reports", "rep", [
        ("/reports", "Reports", None),
    ]),
    ("Admin", "admin", [
        ("/about", "About", None),
        ("/apidocs", "API docs", "platform"),
        ("/setup/assign", "Assign existing records", "platform"),
        ("/auditors", "Auditor accounts", "tenant_admin"),
        ("/settings/backup", "Backup & HA", "platform"),
        ("/setup/customer", "Customer setup", "platform"),
        ("/admin/crypto", "Crypto & keys (FIPS)", "platform"),
        ("/settings/access", "Access & roles", "platform"),
        ("/admin/users", "Users & access", "tenant_admin"),
        ("/orgs", "Customers & API", "platform"),
        ("/diagnostics", "Diagnostics", "platform"),
        ("/setup/checklist", "First-run checklist", "platform"),
        ("/legal", "Legal", None),
        ("/integrations/servicenow", "ServiceNow (beta)", "tenant_admin"),
        ("/settings", "Settings", "platform"),
        ("/settings/profiles", "Compliance profiles", ("Auditor", "ISSO", "Network", "Server", "tenant_admin")),
        ("/settings/security", "Sign-in security", "platform"),
        ("/settings/password-policy", "Password policy", "platform"),
        ("/settings/sessions", "Session controls", "platform"),
        ("/settings/sso", "SSO / SCIM / CAC", "platform"),
        ("/settings/time", "Time / NTP", "platform"),
        ("/itsm/sla", "SLA policies", "platform"),
    ]),
]

# Sub-headings inside a section: (section key) -> [(sub-heading, {hrefs})], in task order. Items not listed sit in an
# unlabelled block first. The sub-headings are labels only (no extra clicks); every block is alphabetical.
SUBS = {
    "assets": [("Assets", {"/assets", "/cmdb/sync", "/cloud", "/assets/lifecycle/property", "/software", "/stockroom"}),
               ("Network", {"/circuits", "/ipam/dhcp", "/ipam/dns", "/ipam", "/ipsec", "/ports", "/topology"}),
               ("Data center", {"/dcim", "/dcim/library", "/dcim/pdus"})],
    "ops": [("Patching", {"/netpatch", "/patching"}),
            ("Monitoring", {"/alerts", "/alerts/routing", "/monitoring", "/monitoring/maintenance", "/monitoring/thresholds", "/logs", "/flows", "/noc", "/health"}),
            ("Automation & backups", {"/jobs", "/backups", "/netcfg", "/netcfg/exports"}),
            ("Lifecycle & certificates", {"/certs", "/certauto", "/assets/lifecycle/eol", "/assets/lifecycle/edge", "/licenses", "/reminders"})],
    "biz": [("Capture & growth", {"/reports/customer", "/proposals"}),
            ("Finance", {"/finance/capital", "/finance/tbm", "/finance", "/finance/procurement"}),
            ("Projects", {"/projects/templates", "/projects"})],
    "sec": [("Vulnerabilities", {"/posture/cve", "/vulns", "/vulnscan", "/fim", "/findings", "/fwrules", "/isso", "/scans/imports", "/scans", "/vuln-due"}),
            ("Compliance & Audit", {"/approvals", "/evidence-package", "/audit", "/checklists/attestations", "/checklists/manual", "/compliance", "/compliance/coverage", "/compliance/hub", "/compliance/workspace",
                                    "/conmon", "/library", "/frameworks", "/grc", "/sbom"}),
            ("Access", {"/vault", "/pam"})],
}

def sub_of(key, href):
    for name, hrefs in SUBS.get(key, ()):
        if href in hrefs: return name
    return ""

# People whose only role is Customer (requesters at a customer) get a short, request-focused menu.
# The other pages keep their own permission checks; this only removes clutter.
CUSTOMER_MENU = {"/portal", "/tickets", "/catalog", "/kb", "/changes", "/calendar", "/statuspage", "/contacts", "/contacts/update", "/reports/customer", "/health", "/about", "/legal"}

# Server-side allow-list for customer accounts (users whose only role is Customer).
# Everything else is IT-staff only and answers with the friendly 403, whatever the method.
CUSTOMER_ALLOW = ("/", "/portal", "/search", "/tickets", "/catalog", "/kb", "/changes", "/calendar", "/statuspage", "/contacts",
                  "/health", "/about", "/legal", "/logout", "/login", "/theme", "/settings/mfa", "/banner", "/me/timezone", "/me/password", "/me/sessions", "/lock", "/status", "/status.json", "/page", "/contacts.csv",
                  "/api/search/quick", "/api/ui", "/api/activity", "/preview/exit")
CUSTOMER_TENANT_ADMIN_ALLOW = ("/reports/customer", "/orgs", "/admin/users")

# Roles that make someone IT staff. Anyone without one of these (Customer only, no role at all, or only
# unknown/retired role names) is a portal user: customer pages only, enforced server-side in tenancy.enforce_module_locks.
STAFF_ROLES = frozenset({"Admin", "Network", "Server", "ISSO", "Help Desk", "Finance", "PM", "Auditor", "HR"})

def _groups(u):
    if u.get("group_list") is not None: return list(u.get("group_list") or [])
    from .db import canon_groups
    return canon_groups(u.get("groups") or "")

def is_customer_only(u):
    """True for portal users: not a global admin and no IT-staff role (Customer only, no role, or unknown roles)."""
    return bool(u) and not u.get("is_platform_admin") and not u.get("platform_admin") and not (set(_groups(u)) & STAFF_ROLES)

def has_no_role(u):
    """Portal user who was never given any role (not even Customer) — shown a 'ask an admin for a role' hint."""
    return is_customer_only(u) and not _groups(u)

CUSTOMER_DENY = ("/changes/new", "/changes/bulk")  # staff-only pages under an allowed prefix

def customer_may_open(u, path):
    if any(path == p or path.startswith(p + "/") for p in CUSTOMER_DENY): return False
    def hit(prefixes): return any(path == p or (p != "/" and path.startswith(p.rstrip("/") + "/")) for p in prefixes)
    if hit(CUSTOMER_ALLOW): return True
    return hit(CUSTOMER_TENANT_ADMIN_ALLOW) and _tenant_admin(u)

def can_see(u, groups):
    if not u: return False
    if u.get("is_platform_admin") or u.get("is_admin"): return True
    if groups is None: return True
    if groups == "platform": return False
    if groups == "tenant_admin": return bool(u.get("tenant_admin_orgs") or u.get("is_tenant_admin"))
    if "tenant_admin" in groups and _tenant_admin(u): return True
    return bool(set(groups) & set(u.get("group_list") or []))

def _tenant_admin(u):
    if u.get("is_platform_admin"): return True
    if "is_tenant_admin" in u or "tenant_admin_orgs" in u: return bool(u.get("is_tenant_admin") or u.get("tenant_admin_orgs"))
    try:
        from .p4 import tenancy
        sc = tenancy.scope_for_user(u["username"]); return bool(sc and sc.get("admin_orgs"))
    except Exception: return False

# Role-based sidebar workspaces (Enterprise UX & QoL pack). All Tools first, then alphabetical. A workspace only HIDES menu links
# visually (class ws-off); every link the user may open stays in the page and in Ctrl-K, and permissions are unchanged.
WORKSPACES = [("all", "All Tools"), ("pm", "Business"), ("helpdesk", "Helpdesk / ITSM"), ("isso", "ISSO / Compliance"), ("noc", "NOC / Network"), ("people", "People / HR")]   # key "pm" kept so saved preferences survive the rename
WS_SECTIONS = {"helpdesk": {"itsm", "admin"}, "isso": {"sec", "admin"}, "noc": {"assets", "ops", "admin"}, "people": {"admin"}, "pm": {"biz", "rep", "admin"}}
WS_EXTRA = {
    "helpdesk": {"/alerts", "/assets", "/health", "/monitoring", "/noc"},
    "people": {"/contacts", "/hr", "/kb", "/people", "/portal", "/stockroom", "/tickets"},
    "isso": {"/assets", "/changes", "/hr", "/kb", "/people", "/problems", "/reports", "/tickets"},
    "noc": {"/change/cab", "/changes", "/fwrules", "/hr", "/kb", "/mir", "/oncall", "/people", "/problems", "/statuspage", "/tickets", "/vault"},
    "pm": {"/approvals", "/assets/lifecycle/eol", "/assets/lifecycle/property", "/calendar", "/changes", "/cloud", "/licenses", "/hr", "/people", "/compliance/hub", "/projects", "/proposals", "/services", "/tickets", "/vendors"},
}
WS_ROLE = {"Help Desk": "helpdesk", "ISSO": "isso", "Auditor": "isso", "Network": "noc", "Server": "noc", "PM": "pm", "Finance": "pm", "HR": "people"}
def default_workspace(u):
    """Global admins -> All Tools. Staff whose roles map to exactly one workspace -> that workspace; mixed roles -> All Tools."""
    if not u or u.get("is_platform_admin") or u.get("is_admin"): return "all"
    w = {WS_ROLE[g] for g in _groups(u) if g in WS_ROLE}
    return w.pop() if len(w) == 1 else "all"
def in_workspace(ws, key, href):
    return ws in (None, "", "all") or ws not in WS_SECTIONS or key in WS_SECTIONS[ws] or href in WS_EXTRA.get(ws, ())

# Hub tab bars: sibling list pages shown as one-click tabs (labels match the menu; alphabetical).
HUBS = {
    "monitoring": [("/alerts/routing", "Alert routing"), ("/alerts", "Alerts"), ("/monitoring/maintenance", "Maintenance windows"), ("/monitoring", "Monitoring"), ("/monitoring/thresholds", "Threshold rules")],
    "finance": [("/finance/capital", "Capital budget"), ("/finance/tbm", "Cost showback (TBM)"), ("/finance", "Finance"),
                ("/finance/procurement", "Procurement"), ("/vendors", "Vendors & cases")],
    "compliance": [("/compliance/access-reviews", "Access reviews"), ("/compliance/calendar", "Audit calendar"), ("/compliance/capa", "CAPA register"),
                   ("/compliance/cdrl", "CDRL deliverables"), ("/compliance/cis-controls", "CIS Controls roll-up"), ("/compliance/hub", "Compliance Hub"), ("/compliance/workspace", "Compliance workspace"), ("/compliance/dr", "DR & continuity"), ("/reports/iso", "ISO/ITIL evidence"), ("/poam", "Legacy POA&M"),
                   ("/compliance/csf", "NIST CSF 2.0"), ("/compliance/poam", "POA&M & risks"), ("/compliance/policies", "Policies & training"), ("/reports/qbr", "QBR report")],
    "people": [("/hr", "HR requests"), ("/people/org-chart", "Org chart"), ("/people", "People directory")],
    "projects": [("/projects/templates", "Project templates"), ("/projects", "Projects"), ("/proposals", "Proposals & pipeline")],
    "itsm": [("/change/cab", "CAB agenda"), ("/changes", "Changes"), ("/kb", "Knowledge base"), ("/problems", "Problems"), ("/services", "Service catalogue"), ("/tickets", "Tickets")],
}

def ws_hidden(M, ws):
    """{section key: hrefs hidden by workspace ws} for a menu_for() result (the active page is never hidden)."""
    act = (M.get("active") or (None,))[0]
    return {s["key"]: {h for h, _l in s["links"] if h != act and not in_workspace(ws, s["key"], h)} for s in M.get("sections", [])}

def menu_for(u, path="/"):
    """-> dict(sections=[{name, key, links:[(href,label)], subs:[{name, links}], open}], active=(href,label,section,sub) or None, tab=(href,label) of the hub tab the page sits under or None).
    Section order is fixed; inside a section the visible items are grouped under SUBS sub-headings (task order) and
    alphabetized by label (case-insensitive) inside each block. links is the flat list in display order."""
    if not u: return {"sections": [], "active": None}
    uu = dict(u)
    if any(g == "tenant_admin" for _s, _k, it in NAV for _h, _l, g in it): uu["is_tenant_admin"] = _tenant_admin(u)
    best = None
    secs = []
    if path.startswith("/change/"): path = "/changes/" + path[len("/change/"):]
    tab = None
    for th, tl in HUBS["compliance"]:   # Compliance Hub pages (and the legacy /poam tracker) light up one menu entry; the breadcrumb keeps the real tab
        if (path == th or path.startswith(th + "/")) and (tab is None or len(th) > len(tab[0])): tab = (th, tl)
    if tab and tab[0] == "/compliance/workspace": tab = None   # has its own menu entry
    elif tab and tab[0] != "/compliance/hub": path = "/compliance/hub"
    elif tab: tab = None
    cust = is_customer_only(uu)
    for name, key, items in NAV:
        vis = [(h, l) for h, l, g in items if can_see(uu, g) and (not cust or h in CUSTOMER_MENU)]
        if not vis: continue
        for h, l in vis:
            if (path == h or path.startswith(h.rstrip("/") + "/")) and (best is None or len(h) > len(best[0])): best = (h, l, name, sub_of(key, h))
        order = [""] + [n for n, _hs in SUBS.get(key, ())]
        subs = []
        for sn in order:
            blk = sorted([(h, l) for h, l in vis if sub_of(key, h) == sn], key=lambda x: x[1].lower())
            if blk: subs.append({"name": sn, "links": blk})
        secs.append({"name": name, "key": key, "links": [x for b in subs for x in b["links"]], "subs": subs})
    for s in secs: s["open"] = bool(best and best[2] == s["name"])
    return {"sections": secs, "active": best, "tab": tab if best and best[0] == "/compliance/hub" else None}

def palette_items(u, path="/"):
    """Command palette (Ctrl-K / Cmd-K) entries: every page this user's menu shows, with its section and sub-heading."""
    M = menu_for(u, path)
    out = [{"h": "/", "l": "Home", "s": "", "g": ""}]
    for s in M["sections"]:
        for b in s["subs"]:
            out += [{"h": h, "l": l, "s": s["name"], "g": b["name"]} for h, l in b["links"]]
    return out

def all_items():
    """(href, label, groups, section) for every menu item."""
    return [(h, l, g, name) for name, _k, items in NAV for h, l, g in items]

# Extra pages linked from inside other pages (not in the menu) with their own role checks.
_CMP_ALL = ("ISSO", "Auditor", "Network", "Server", "Help Desk", "Finance", "PM", "HR")
EXTRA = {"/compliance/access-reviews": ("ISSO", "Auditor"), "/compliance/calendar": None, "/compliance/capa": None, "/compliance/cdrl": ("ISSO", "Auditor", "PM", "Finance"), "/compliance/cis-controls": ("ISSO", "Auditor", "Network", "Server"), "/compliance/csf": ("ISSO", "Auditor", "Network", "Server"),
         "/compliance/dr": None, "/compliance/poam": None, "/compliance/policies": None, "/reports/iso": None, "/reports/schedules": None, "/reports/schedules/new": None, "/reports/qbr": ("ISSO", "Auditor", "PM", "Finance"),
         "/poam": ("ISSO", "Network", "Server", "Finance"), "/people/org-chart": None, "/projects/templates": None, "/netcfg/destinations": ("Network", "ISSO"), "/mir/settings": "platform", "/approvals/verify": ("ISSO", "Auditor")}

def can_open(u, href):
    """Template helper: hide in-page links the user would only get a 403 from."""
    if is_customer_only(u) and not customer_may_open(u, href): return False
    g = EXTRA.get(href, None) if href in EXTRA else next((g for h, _l, g, _s in all_items() if h == href), None)
    return can_see(dict(u or {}, is_tenant_admin=_tenant_admin(u)) if g == "tenant_admin" and u else u, g)
