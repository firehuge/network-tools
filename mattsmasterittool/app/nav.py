"""Left menu and permissions helpers, role-aware.

B-70 (clean navigation): the menu, hub tab bars, Ctrl-K, breadcrumbs and the guard tests read one registry,
app/nav_registry.py (see its docstring for the Page/Hub API). The sidebar shows Home plus six sections
(Service Desk, Assets, Network & Servers, Security & Compliance, Business, Admin), each listing hubs only; Reports and the
user menu are in the top bar. Every URL is unchanged. Groups mirror each page's own require() check: None = every signed-in
staff user; a tuple = one of these groups (global administrators see everything); "platform" = global administrators only;
"tenant_admin" = global administrators or a tenant admin. tests/e2e_nav_roles.py fails when a visible link would 403."""

HD = ("Help Desk",)

# People whose only role is Customer (requesters at a customer) get a short, request-focused menu.
# The other pages keep their own permission checks; this only removes clutter.
CUSTOMER_MENU = {"/portal", "/tickets", "/catalog", "/kb", "/changes", "/calendar", "/statuspage", "/contacts", "/contacts/update", "/reports/customer", "/health", "/about", "/legal"}

# Server-side allow-list for customer accounts (users whose only role is Customer).
# Everything else is IT-staff only and answers with the friendly 403, whatever the method.
CUSTOMER_ALLOW = ("/", "/portal", "/search", "/tickets", "/catalog", "/kb", "/changes", "/calendar", "/statuspage", "/contacts",
                  "/health", "/about", "/legal", "/logout", "/login", "/theme", "/settings/mfa", "/banner", "/me/timezone", "/me/password", "/me/security-keys", "/me/webauthn", "/me/sessions", "/lock", "/session/lock", "/status", "/status.json", "/page", "/contacts.csv",
                  "/api/search/quick", "/api/ui", "/api/activity", "/preview/exit", "/home/start-here")
CUSTOMER_TENANT_ADMIN_ALLOW = ("/reports/customer", "/orgs", "/admin/users")

# Roles that make someone IT staff. Anyone without one of these (Customer only, no role at all, or only
# unknown/retired role names) is a portal user: customer pages only, enforced server-side in tenancy.enforce_module_locks.
STAFF_ROLES = frozenset({"Admin", "Network", "Server", "ISSO", "Help Desk", "Finance", "PM", "Auditor", "HR",
                         "BD", "Contracts", "Executive", "FSO", "Pricing", "Proposal", "TimeApprover"})   # E-00 business groups are provider staff

# E-00: users whose only staff roles are business groups are provider staff, but a narrower "MSP Business" scope, not full IT
# staff. They may open only their own account pages, the shared staff basics and the business pages below (plus anything their
# business group is explicitly granted later); every IT, security, compliance and admin page answers 403. Users who also hold an
# IT staff role keep that role's access unchanged.
BUSINESS_ROLES = frozenset({"BD", "Contracts", "Executive", "FSO", "Pricing", "Proposal", "TimeApprover"})
IT_STAFF_ROLES = STAFF_ROLES - BUSINESS_ROLES
BUSINESS_PAGES = ("/", "/home/start-here", "/about", "/legal", "/health", "/status", "/status.json", "/logout", "/theme", "/banner", "/settings/mfa",
                  "/me", "/search", "/api/search", "/api/ui", "/api/activity", "/preview",
                  "/portal", "/tickets", "/catalog", "/kb", "/changes", "/change", "/calendar", "/contacts", "/people", "/hr",
                  "/assets", "/services", "/vendors",
                  "/finance", "/proposals", "/proposals/win-loss", "/library", "/pricing", "/teaming", "/projects", "/reports", "/approvals", "/contracts", "/timekeeping", "/timesheets",
                  "/export/assets",
                  # Business-role routes for E-01 / E-06 / E-07 / E-11 (pages not on main yet; each page keeps its own role checks,
                  # e.g. global-admin-only feed run / search settings, Finance-only /time/codes)
                  "/time", "/finance/budget", "/finance/rules", "/finance/requests", "/finance/attachments", "/approvals/delegations",
                  "/proposals/capture", "/proposals/feed", "/proposals/searches", "/proposals/vehicles", "/proposals/forecasts", "/intel", "/exec", "/exec/roi", "/portfolio", "/persona",
                  "/contracts/new", "/contracts/clauses", "/contracts/ecfr", "/contracts/vehicles", "/contracts/past-performance",
                  # Supply-chain pages for the E-00 business groups (E-08 Executive affirmation, E-09 FSO, E-11 Contracts / FSO waivers);
                  # each page keeps its own role checks, so other business groups still get 403 there
                  "/cmmc", "/dfars", "/export-control", "/supply-chain",
                  "/sprs")   # /sprs added by B-70 item 3 (its own role list, Auditor, Executive and ISSO, still decides)
BUSINESS_DENY = ("/assets/lifecycle", "/change/cab", "/reports/iso", "/reports/qbr", "/reports/customer", "/changes/bulk")

def is_business_only(u):
    """True for provider staff whose only staff roles are E-00 business groups (no IT staff role, not a global admin)."""
    if not u or u.get("is_platform_admin") or u.get("platform_admin"): return False
    g = set(_groups(u))
    return bool(g & BUSINESS_ROLES) and not (g & IT_STAFF_ROLES)

def business_may_open(u, path):
    path = path or "/"
    hit = lambda p: path == p or (p != "/" and path.startswith(p.rstrip("/") + "/"))
    if any(hit(p) for p in BUSINESS_DENY): return False
    return any(hit(p) for p in BUSINESS_PAGES)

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
    if groups == "staff":
        from .p4 import entroles
        return entroles.staff(u)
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
WS_ROLE = {"Help Desk": "helpdesk", "ISSO": "isso", "Auditor": "isso", "Network": "noc", "Server": "noc", "PM": "pm", "Finance": "pm", "HR": "people",
           "BD": "pm", "Proposal": "pm", "Pricing": "pm", "Contracts": "pm", "Executive": "pm", "FSO": "pm", "TimeApprover": "pm"}   # B-70 item 1: every business role maps
def default_workspace(u):
    """Global admins -> All Tools. Staff whose roles map to exactly one workspace -> that workspace; mixed roles -> All Tools."""
    if not u or u.get("is_platform_admin") or u.get("is_admin"): return "all"
    w = {WS_ROLE[g] for g in _groups(u) if g in WS_ROLE}
    return w.pop() if len(w) == 1 else "all"
def in_workspace(ws, key, href):
    return ws in (None, "", "all") or ws not in WS_SECTIONS or key in WS_SECTIONS[ws] or href in WS_EXTRA.get(ws, ())

# ---------------------------------------------------------------------------------------------------------------
# B-70 menu: everything below reads the registry (app/nav_registry.py). Sidebar = Home + the six sections, each listing
# hubs only (one entry per hub, opening its first tab the user may open); Reports and the user menu live in the top bar.
from . import nav_registry as R

BUSINESS_HELP_HUBS = ("tickets", "knowledge")   # "Get help" for business-only users (spec section 5): Service Desk shows just these

def _uu(u):
    uu = dict(u or {}); uu["is_tenant_admin"] = _tenant_admin(u) if u else False
    return uu

# Sidebar by role (spec section 5): which sections (all their hubs) or single hubs an IT role sees in the sidebar. Menu only:
# every page the role may open stays reachable through hub tabs, search and Ctrl-K, and permissions do not change.
# Users holding several roles see the union; global admins, tenant admins and roles not listed here see every hub they may open.
ROLE_HUBS = {
    "Help Desk": {"itsm", "all_assets", "monitoring"},
    "Network": {"itsm", "assets", "ops", "vulnerabilities", "scans_checks", "config_evidence", "projects", "time"},
    "Server": {"itsm", "assets", "ops", "vulnerabilities", "scans_checks", "config_evidence", "projects", "time"},
    "ISSO": {"sec", "itsm", "assets", "purchasing", "projects"},
    "Auditor": {"sec", "itsm", "assets", "purchasing", "projects"},
    "Finance": {"finance", "purchasing", "time", "projects", "contracts", "stock_property", "lifecycle"},
    "PM": {"projects", "contracts", "time", "finance", "itsm"},
    "HR": {"people", "contacts_vendors", "tickets", "knowledge"},
}

def _role_scope(u):
    """Set of section/hub keys for the sidebar, or None = no trimming."""
    if not u or u.get("is_platform_admin") or u.get("is_admin") or u.get("is_tenant_admin"): return None
    g = [x for x in _groups(u) if x in IT_STAFF_ROLES]
    if not g or any(x not in ROLE_HUBS for x in g): return None
    out = set()
    for x in g: out |= ROLE_HUBS[x]
    for x in _groups(u):
        if x in BUSINESS_ROLES: out |= {"biz", "tickets", "knowledge", "all_assets"}
    return out

def _hub_shown(u, h):
    if is_business_only(u):   # spec 5: business roles never see Network & Servers, Security & Compliance or Admin in the sidebar
        if h.section == "itsm": return h.key in BUSINESS_HELP_HUBS
        if h.section == "assets": return h.key == "all_assets"
        return h.section in ("biz", R.TOP)
    sc = _role_scope(u)
    return sc is None or h.section in ("admin", R.TOP) or h.section in sc or h.key in sc

def visible_tabs(u, key, cross=True):
    """[(Page, is_cross_link)] of one hub that u may open (registry order)."""
    cust = is_customer_only(u)
    return [(p, x) for p, x in R.tabs(key) if (cross or not x) and can_open(u, p.href) and (not cust or p.href in CUSTOMER_MENU)]

def hub_entry(u, key):
    """(href, label) of a hub's sidebar entry for u (its first own tab u may open), or None."""
    h = R.hub(key)
    if not h or not _hub_shown(u, h): return None
    vis = visible_tabs(u, key, cross=False)
    return (vis[0][0].href, h.label) if vis else None

def hub_tabs(u, path):
    """Hub tab bar for the page at path: [{"h", "l", "on", "cross"}] for the tabs u may open; [] when the page has no hub or
    fewer than two visible tabs. Cross-link tabs (spec 3.4) are marked cross=True and open the page in its own hub."""
    pg = R.page_for(path)
    if not pg or not pg.hub or pg.hub == "user_menu": return []
    vis = visible_tabs(u, pg.hub)
    if len(vis) < 2: return []
    return [{"h": p.href, "l": p.label, "on": p.href == pg.href, "cross": x} for p, x in vis]

def hub_of(path):
    """(Hub, Page) the path belongs to, or (None, None)."""
    pg = R.page_for(path)
    return (R.hub(pg.hub), pg) if pg else (None, None)

def menu_for(u, path="/"):
    """-> dict(sections=[{name, key, links:[(href, hub label)], subs:[{name:"", links}], open}], active=(href, hub label,
    section name, "", hub key) or None, tab=(href, tab label) of the current page or None, page=registry Page or None,
    reports=(href, label) for the top-bar Reports button or None). One link per hub; the hub's tabs are the second click."""
    if not u: return {"isso_nav": False, "sections": [], "active": None, "tab": None, "page": None, "reports": None}
    uu = _uu(u); pg = R.page_for(path); active = None; secs = []
    for key, name in R.SECTIONS:
        links = []
        for h in R.hubs(key):
            e = hub_entry(uu, h.key)
            if not e: continue
            links.append(e)
            if pg and pg.hub == h.key: active = (e[0], e[1], name, "", h.key)
        if links: secs.append({"name": name, "key": key, "links": links, "subs": [{"name": "", "links": links}], "open": False})
    for s in secs: s["open"] = bool(active and active[2] == s["name"])
    from . import rolehome as _rh   # ISSO Home: compliance-only users see Security & Compliance open, so Compliance is one click away
    isso_nav = _rh.is_isso_home(uu)
    if isso_nav:
        for s in secs:
            if s["key"] == "sec": s["open"] = True
    rep = hub_entry(uu, "reports")
    return {"isso_nav": isso_nav, "sections": secs, "active": active, "tab": (pg.href, pg.label) if pg else None, "page": pg, "reports": rep and (rep[0], "Reports")}

def crumbs(u, path):
    """Breadcrumb Home > Section > Hub > Tab as [(label, href)]; the caller adds the record name on detail pages.
    Hub and tab collapse into one crumb when they read the same."""
    out = [("Home", "/")]
    pg = R.page_for(path)
    if not pg: return out
    uu = _uu(u)
    if pg.section == R.TOP:
        e = hub_entry(uu, pg.hub)
        if pg.hub == "reports" and e: out.append(("Reports", e[0]))
    else:
        first = next((hub_entry(uu, h.key) for h in R.hubs(pg.section) if hub_entry(uu, h.key)), None)
        out.append((R.section_label(pg.section), first[0] if first else None))
        e = hub_entry(uu, pg.hub); h = R.hub(pg.hub)
        same = lambda x: (x or "").lower().replace("all ", "", 1)
        if h and same(h.label) != same(pg.label): out.append((h.label, e[0] if e else None))   # "All assets" hub over the "Assets" tab reads once
    if out[-1][0] != pg.label: out.append((pg.label, pg.href))
    det = R.detail_for(path)   # Compliance phase 2: a page that opens under another tab names itself after that tab
    if det is not None and out[-1][0] != det.label: out.append((det.label, det.href))
    return out

def palette_items(u, path="/"):
    """Ctrl-K entries: every page u may open, from the registry: h=href, l=label, s=section, g=hub."""
    if not u: return []
    uu = _uu(u); out = [{"h": "/", "l": "Home", "s": "", "g": ""}]; seen = {"/"}
    for h in R.HUBS:
        if is_business_only(uu) and not _hub_shown(uu, h) and h.section in ("ops", "admin", "assets", "itsm"): continue   # business roles: no IT hubs; contractor-security pages their role opens (Executive: CMMC affirmation) stay findable
        for p, _x in visible_tabs(uu, h.key, cross=False):
            if p.href in seen: continue
            seen.add(p.href); out.append({"h": p.href, "l": p.label, "s": R.section_label(h.section), "g": h.label})
    return out

def all_items():
    """(href, label, groups, section) for every live menu page in the registry (signature kept from 0.x)."""
    return [(p.href, p.label, p.roles, R.section_label(p.section)) for p in R.pages()]

def gate_items():
    """(href, groups) the server gate (rbac.gate) enforces: GATED rows only, so B-70 changes no permission."""
    return [(h, R.PAGE_BY_HREF[h].roles) for h in sorted(R.GATED) if h in R.PAGE_BY_HREF]

class _NavView(list):
    """Read-only 0.x view [(section name, key, [(href, label, groups)])] built from the registry."""
    def __init__(self): super().__init__()
    def _d(self):
        return [(name, key, [(p.href, p.label, p.roles) for p in R.pages() if p.section == key]) for key, name in R.SECTIONS + ((R.TOP, "Reports"),)]
    def __iter__(self): return iter(self._d())
    def __len__(self): return len(self._d())
    def __getitem__(self, i): return self._d()[i]
NAV = _NavView()
SUBS = {}
def sub_of(key, href): return ""
EXTRA = {}   # 0.x in-page pages: now registry rows (kept so old imports work)

def _hubs_view():
    out = {h.key: [(p.href, p.label) for p, _x in R.tabs(h.key)] for h in R.HUBS}
    return {k: v for k, v in out.items() if len(v) > 1}   # a hub with one tab is a plain menu entry (no tab bar)
class _HubsView(dict):
    """{hub key: [(href, tab label)]} in task order (own tabs, then cross-link tabs); recomputed on access."""
    def _d(self): return _hubs_view()
    def __getitem__(self, k): return self._d()[k]
    def __contains__(self, k): return k in self._d()
    def __iter__(self): return iter(self._d())
    def __len__(self): return len(self._d())
    def keys(self): return self._d().keys()
    def values(self): return self._d().values()
    def items(self): return self._d().items()
    def get(self, k, d=None): return self._d().get(k, d)
HUBS = _HubsView()

def ws_hidden(M, ws):
    """0.x workspace filter: the workspace picker is gone (B-70, menus are role-built); nothing is hidden."""
    return {s["key"]: set() for s in M.get("sections", [])}

def can_open(u, href):
    """Template helper: hide in-page links the user would only get a 403 from."""
    if is_customer_only(u) and not customer_may_open(u, href): return False
    if is_business_only(u) and not business_may_open(u, href): return False
    p = R.PAGE_BY_HREF.get(href); g = p.roles if p else None
    return can_see(dict(u or {}, is_tenant_admin=_tenant_admin(u)) if g == "tenant_admin" and u else u, g)
