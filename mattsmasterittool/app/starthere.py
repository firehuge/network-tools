"""B-73: the "Start here" card on each role's Home (wording from app/data/start_here.json, written for B-73 by the Admin task).

Rules (ux/START-HERE-LISTS.md "How to show these"): one card under the number tiles; one sentence per step with the menu label as
the link; a step is ticked automatically when MMIT can see it is done, otherwise the person ticks it; only steps whose pages the
person can open and that exist in this build are shown; the card shows until every step is ticked or the person hides it, and
they can bring it back. State is per user in settings (start_here:<username>): {"done": [step keys], "hidden": bool}."""
import datetime as dt, json, pathlib
from . import nav as _nav
from .db import q, ex

DATA = json.loads((pathlib.Path(__file__).resolve().parent / "data" / "start_here.json").read_text())["roles"]
# A person sees one list: the first of these that fits them.
GROUP_ORDER = ("ISSO", "Network", "Server", "Help Desk", "Auditor", "Finance", "PM", "HR",
               "Executive", "Contracts", "BD", "Proposal", "Pricing", "FSO", "TimeApprover")

def role_for(u):
    if not u: return None
    if u.get("is_platform_admin") or u.get("platform_admin"): return "Global admin"
    if _nav.is_customer_only(u): return "Customer"
    g = set(_nav._groups(u))
    for r in GROUP_ORDER:
        if r in g: return r
    if "Admin" in g or _nav._tenant_admin(u): return "Tenant admin"
    return None

def _routes(app=None):
    """Pages that exist in this build: the navigation registry (every built page has a row; planned pages have none)."""
    from . import nav_registry as R
    return {h for h in R.PAGE_BY_HREF if h and "{" not in h} | {"/"}

def _state(u):
    row = q("SELECT v FROM settings WHERE k=?", (f"start_here:{u['username']}",), one=True)
    try: s = json.loads(row["v"]) if row and row.get("v") else {}
    except ValueError: s = {}
    return {"done": list(s.get("done") or []), "hidden": bool(s.get("hidden"))}

def _save(u, s):
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (f"start_here:{u['username']}", json.dumps(s)))

def _n(sql, args=()):
    try: return (q(sql, args, one=True) or {}).get("n", 0) or 0
    except Exception: return 0

def _auto_done(u, href):
    """True when MMIT can see the step is done (only for steps with a clear signal)."""
    if href == "/assets": return _n("SELECT COUNT(*) n FROM assets WHERE COALESCE(demo,0)=0") > 0
    if href in ("/scans", "/vulnscan"): return _n("SELECT COUNT(*) n FROM scan_jobs") > 0
    if href == "/admin/users": return _n("SELECT COUNT(*) n FROM users") > 1
    if href == "/time":
        mon = (dt.date.today() - dt.timedelta(days=dt.date.today().weekday())).isoformat()
        return _n("SELECT COUNT(*) n FROM time_entries WHERE who=? AND day>=?", (u["username"], mon)) > 0
    return False

def step_key(role, i): return f"{role}:{i}"

def for_user(u, app):
    """{"role", "steps": [{"key", "parts", "done", "auto"}], "hidden", "all_done"} or None when there is no list for this person."""
    role = role_for(u)
    if not role or role not in DATA: return None
    routes = _routes(app); st = _state(u); steps = []
    for i, s in enumerate(DATA[role]):
        hrefs = s["hrefs"]
        if not hrefs or any(h not in routes or not _nav.can_open(u, h) for h in hrefs): continue   # unbuilt or not allowed: hide the step
        key = step_key(role, i + 1); auto = _auto_done(u, hrefs[0])
        steps.append({"key": key, "parts": s["parts"], "done": auto or key in st["done"], "auto": auto})
    if not steps: return None
    return {"role": role, "steps": steps, "hidden": st["hidden"], "all_done": all(s["done"] for s in steps)}

def tick(u, key, done=True):
    s = _state(u); keys = set(s["done"])
    role = role_for(u)
    if not role or not key.startswith(role + ":"): return False
    (keys.add if done else keys.discard)(key); s["done"] = sorted(keys); _save(u, s); return True

def set_hidden(u, hidden):
    s = _state(u); s["hidden"] = bool(hidden); _save(u, s)
