"""B-70 nav guard helpers (tests only, no server, no sign-in). One place that knows how to read the navigation, so the guard
keeps working when nav.py v2 / app/nav_registry.py lands: only the functions marked ADAPTER below need to learn the new shape.

Data files (all in tests/, plain JSON, no banned terms, no lab data):
  nav_guard_hidden.json  routes that are deliberately not menu pages (api, file, fragment, redirect, auth, mobile ...) with a reason
  nav_guard_allow.json   the ratchet: today's violations. A fixed item must be removed (the guard fails on a stale entry), so the list only shrinks
  nav_guard_limits.json  the spec limits (phase B, hard once app/nav_registry.py exists) and today's baseline (phase A, "menus must not grow")
"""
import importlib.util, json, os, pathlib, re

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
STRIP = os.environ.get("NAV_GUARD_STRIP") == "1" or not (ROOT / "docs" / "handoff").is_dir()   # stripped public tree (it never ships docs/handoff): modules may be absent, role snapshots are not compared
KINDS = ("api", "auth", "file", "fragment", "mobile", "redirect", "static", "topbar")

# Visible internal build ids: backlog (B-20), epic (E-01), release-step (RS plus digits). Not P-384 / SHA-256 / TLS-1: a digit run must follow the letters and nothing word-like may touch it.
ID_RE = re.compile(r"(?<![A-Za-z0-9_/.-])(?:B-\d{1,3}|E-\d{2}|RS-\d{2,4})(?![A-Za-z0-9_-])")

# The 19 role snapshots of the spec (section 9.2, G5). groups -> the same shape the session user has (group_list).
def _u(name, groups=(), **kw):
    d = {"username": "guard_" + re.sub(r"\W+", "_", name.lower()), "groups": ",".join(groups), "group_list": list(groups)}
    d.update(kw); return d
ROLES = {
    "Global admin": _u("Global admin", ["Admin"], is_platform_admin=True, is_admin=True),
    "Tenant admin": _u("Tenant admin", ["Customer"], is_tenant_admin=True, tenant_admin_orgs=[1]),
    "Network": _u("Network", ["Network"]), "Server": _u("Server", ["Server"]), "ISSO": _u("ISSO", ["ISSO"]), "Auditor": _u("Auditor", ["Auditor"]),
    "Help Desk": _u("Help Desk", ["Help Desk"]), "Finance": _u("Finance", ["Finance"]), "PM": _u("PM", ["PM"]), "HR": _u("HR", ["HR"]),
    "BD": _u("BD", ["BD"]), "Proposal": _u("Proposal", ["Proposal"]), "Pricing": _u("Pricing", ["Pricing"]), "Contracts": _u("Contracts", ["Contracts"]),
    "Executive": _u("Executive", ["Executive"]), "FSO": _u("FSO", ["FSO"]), "TimeApprover": _u("TimeApprover", ["TimeApprover"]),
    "Customer": _u("Customer", ["Customer"]), "Network + BD": _u("Network BD", ["Network", "BD"]),
}
BUSINESS_ONLY = ("BD", "Contracts", "Executive", "FSO", "Pricing", "Proposal", "TimeApprover")

def jload(name):
    return json.loads((TESTS / name).read_text())

def iter_routes(routes, prefix=""):
    """Flatten the framework's wrapped routers (FastAPI _IncludedRouter) into (path, route)."""
    for r in routes:
        if type(r).__name__ == "_IncludedRouter":
            yield from iter_routes(r.original_router.routes, prefix + (r.include_context.prefix or ""))
        elif hasattr(r, "path"):
            yield prefix + r.path, r

def get_routes():
    """{path template: route} for every GET route (Mount objects such as /static have no methods and are skipped)."""
    from app.main import app
    return {p: r for p, r in iter_routes(app.routes) if "GET" in (getattr(r, "methods", None) or ())}

def has_v2():
    """True once the nav registry of the spec (app/nav_registry.py) exists: the hard limits turn on."""
    forced = os.environ.get("NAV_GUARD_PHASE")
    if forced in ("A", "B"): return forced == "B"
    try: return importlib.util.find_spec("app.nav_registry") is not None
    except Exception: return False

class Registry:
    """pages: {href: {"label", "section", "hub", "kind"}}; hubs: {hub name: [(href, tab label)]}."""
    def __init__(self): self.pages, self.hubs = {}, {}
    def add(self, href, label=None, section="", hub="", kind="page"):
        cur = self.pages.setdefault(href, {"label": label, "section": section, "hub": hub, "kind": kind})
        if label and not cur["label"]: cur["label"] = label
        if section and not cur["section"]: cur["section"] = section
        if hub and not cur["hub"]: cur["hub"] = hub
        return cur

def registry():
    """ADAPTER 1: every page the navigation knows. v1 = nav.NAV + nav.EXTRA + nav.HUBS; v2 = app.nav_registry rows (Page(href, label, section, hub, tab, kind ...))."""
    reg = Registry()
    if has_v2():
        from app import nav_registry as nr   # v2 (B-70 item 8): Page rows + hidden list; hubs = live tabs incl. cross-links
        for p in nr.PAGES + nr.HIDDEN:
            if p.kind == "page" and not nr.is_live(p): continue
            reg.add(p.href, p.label, nr.section_label(p.section) if p.section else "", p.hub or "", p.kind)
        for h in nr.HUBS:
            t = [(p.href, p.label) for p, _x in nr.tabs(h.key)]
            if len(t) > 1: reg.hubs[h.key] = t   # a one-tab hub (Knowledge, On-call, Cloud, Automation) is a plain menu entry
        return reg
    from app import nav
    for name, _k, items in nav.NAV:
        for h, l, _g in items: reg.add(h, l, name)
    for h in nav.EXTRA: reg.add(h)
    for hub, tabs in nav.HUBS.items():
        reg.hubs[hub] = list(tabs)
        for h, l in tabs: reg.add(h, l, hub=hub)
    return reg

def role_menu(user):
    """ADAPTER 2: the sidebar for one user -> {"top": [section names incl. Home], "sections": {name: [(href, label)]}} (v2: the links are hubs)."""
    from app import nav
    M = nav.menu_for(user, "/")
    secs = {s["name"]: [(h, l) for h, l in s["links"]] for s in M["sections"]}
    return {"top": ["Home"] + list(secs), "sections": secs}

def hidden_matcher(entries):
    def hit(path):
        for e in entries:
            m, p = e.get("match", "exact"), e["path"]
            if (m == "exact" and path == p) or (m == "prefix" and path.startswith(p)): return e
        return None
    return hit

def base_of(path):
    """/capture/{tid:int}/x -> /capture (the part before the first parameter)."""
    return (path.split("{")[0].rstrip("/")) or "/"

def covered(path, reg, hidden, extra=()):
    """The audit's rule: reachable = a registry row, a hub tab, hidden with a reason, or under a registered parent (/tickets/new under /tickets).
    extra = allow-listed orphan pages: a detail route under one of them is not reported twice."""
    if path == "/" or path in reg.pages or hidden(path) or path in extra: return True
    q = path
    while True:
        q = q.rsplit("/", 1)[0] or "/"
        if q == "/": return False
        if (q in reg.pages and reg.pages[q]["kind"] in ("page", "detail")) or hidden(q) or q in extra: return True

def find_orphans(routes, reg, hidden, extra=()):
    """G1 -> (pages, details): GET page routes with no home, and parameter routes (details) with no registered parent."""
    pages, details = set(), set()
    for p in routes:
        if hidden(p): continue
        if "{" in p:
            if not covered(base_of(p), reg, hidden, extra): details.add(p)
        elif not covered(p, reg, hidden): pages.add(p)
    return sorted(pages), sorted(details)

def _strip_template(t):
    blank = lambda m: "\n" * m.group(0).count("\n")
    t = re.sub(r"\{#.*?#\}", blank, t, flags=re.S); t = re.sub(r"<!--.*?-->", blank, t, flags=re.S)
    return re.sub(r"<(script|style)\b.*?</\1>", blank, t, flags=re.S | re.I)

def scan_visible_ids(root=None):
    """G3. {"file::ID": first line} for ids in visible template text (comments, script and style blanked) and in string constants of app/*.py (docstrings skipped)."""
    import ast
    root = pathlib.Path(root or ROOT); out = {}
    for p in sorted((root / "app" / "templates").rglob("*.html")):
        for i, line in enumerate(_strip_template(p.read_text(errors="ignore")).split("\n"), 1):
            for m in ID_RE.finditer(line): out.setdefault(f"{p.relative_to(root)}::{m.group(0)}", i)
    for p in sorted((root / "app").rglob("*.py")):
        try: tree = ast.parse(p.read_text(errors="ignore"))
        except SyntaxError: continue
        docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body and isinstance(n.body[0], ast.Expr) and isinstance(getattr(n.body[0], "value", None), ast.Constant)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
                for m in ID_RE.finditer(n.value): out.setdefault(f"{p.relative_to(root)}::{m.group(0)}", n.lineno)
    return out

def label_problems(reg):
    """Internal ids in menu labels, hub tab labels and registry labels -> ["href: label"]."""
    seen = {(h, d["label"]) for h, d in reg.pages.items() if d["label"]} | {(h, l) for tabs in reg.hubs.values() for h, l in tabs}
    return sorted(f"{h}: {l}" for h, l in seen if ID_RE.search(l))

def ratchet(found, allowed, what):
    """-> (new, stale): new = found but not allow-listed (fail), stale = allow-listed but no longer found (fail: delete the entry)."""
    found, allowed = set(found), set(allowed)
    return sorted(found - allowed), sorted(allowed - found)

def limit_report(menus, tabs_per_hub, L):
    """G2 against the spec limits L -> list of breach strings. menus = {role: role_menu()}; tabs_per_hub = {hub: n}."""
    out = []
    for role, m in menus.items():
        n_top, n_all = len(m["top"]), sum(len(v) for v in m["sections"].values())
        if n_top > L["top_level_max"]: out.append(f"{role}: {n_top} top-level entries > {L['top_level_max']}")
        for s, links in m["sections"].items():
            if len(links) > L["hubs_per_section_max"]: out.append(f"{role}: section '{s}' has {len(links)} entries > {L['hubs_per_section_max']}")
        if role == "Global admin" and n_all > L["admin_sidebar_max"]: out.append(f"{role}: sidebar {n_all} entries > {L['admin_sidebar_max']}")
        if role in BUSINESS_ONLY and n_all > L["business_sidebar_max"]: out.append(f"{role}: sidebar {n_all} entries > {L['business_sidebar_max']}")
    for hub, n in tabs_per_hub.items():
        if n > L["tabs_per_hub_max"]: out.append(f"hub '{hub}': {n} tabs > {L['tabs_per_hub_max']}")
        if n < 2: out.append(f"hub '{hub}': {n} tab (a hub with one tab is a plain entry)")
    return sorted(out)

def baseline_counts(menus, tabs_per_hub):
    """The numbers the phase A ratchet protects: nothing may grow past them."""
    return {"role_top": {r: len(m["top"]) for r, m in menus.items()},
            "role_entries": {r: sum(len(v) for v in m["sections"].values()) for r, m in menus.items()},
            "max_tabs_per_hub": max(tabs_per_hub.values() or [0])}
