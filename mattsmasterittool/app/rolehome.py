"""B-70 items 2 and 11: role Homes. One Home page, a different tile set per role (spec section 5).

Business-only users (BD, Proposal, Pricing, Contracts, Executive, FSO, TimeApprover; no IT role) get a business Home instead of
the IT dashboard: up to four link tiles for their main pages and a short "Needs your attention" list. Rules: no tile for a page
the user cannot open (nav.can_open), every tile is a link, no IT tiles, no counts across customers (attention rows only use
the user's own records). B-34 and E-10 build richer tiles on this template later."""
import datetime as dt
from . import nav as _nav
from .db import q

# role -> [(href, label, one-line purpose)] in daily-use order (spec section 5). Labels are the registry labels.
ROLE_TILES = {
    "BD": [("/proposals/capture", "Opportunities", "Your pipeline by bid decision gate."), ("/proposals/feed", "Opportunity feed", "New notices from the government feed."),
           ("/proposals/searches", "Saved searches", "Searches that fill the feed."), ("/time", "My timesheet", "Log this week's hours.")],
    "Proposal": [("/proposals/capture", "Opportunities", "Active pursuits and their deadlines."), ("/proposals/searches", "Saved searches", "Searches that fill the feed."),
                 ("/time", "My timesheet", "Log this week's hours."), ("/kb", "Knowledge base", "Answers and how-to articles.")],
    "Pricing": [("/proposals/capture", "Opportunities", "Pursuits that need pricing."), ("/time", "My timesheet", "Log this week's hours."),
                ("/kb", "Knowledge base", "Answers and how-to articles."), ("/tickets", "Tickets", "Ask IT for help.")],
    "Contracts": [("/contracts", "Contracts", "Money, deadlines and deliverables."), ("/contracts/clauses", "Clause library", "Clauses and where they apply."),
                  ("/supply-chain", "Supply-chain screening", "Supplier checks before you buy."), ("/time", "My timesheet", "Log this week's hours.")],
    "Executive": [("/exec", "Executive dashboard", "Pipeline, backlog, utilization, compliance and board packs."), ("/contracts", "Contracts", "Backlog and run-out."),
                  ("/proposals/capture", "Opportunities", "Pipeline and win chance."), ("/finance/budget", "Budget", "Committed against budget.")],
    "FSO": [("/supply-chain", "Supply-chain screening", "Waivers and supplier checks."), ("/people", "People directory", "Staff and contacts."),
            ("/time", "My timesheet", "Log this week's hours."), ("/tickets", "Tickets", "Ask IT for help.")],
    "TimeApprover": [("/time/approve", "Approvals", "Timesheets waiting for you."), ("/time", "My timesheet", "Log this week's hours."),
                     ("/kb", "Knowledge base", "Answers and how-to articles."), ("/tickets", "Tickets", "Ask IT for help.")],
}
ORDER = ("Executive", "Contracts", "BD", "Proposal", "Pricing", "FSO", "TimeApprover")

def tiles_for(u):
    """Up to four (href, label, purpose) tiles the user may open, from their business roles (first role in ORDER leads)."""
    g = set(_nav._groups(u)); out = []; seen = set()
    for role in ORDER:
        if role not in g: continue
        for t in ROLE_TILES[role]:
            if t[0] not in seen and _nav.can_open(u, t[0]): seen.add(t[0]); out.append(t)
    if not out:   # no role template: the first menu entries
        out = [(h, l, "") for s in _nav.menu_for(u, "/")["sections"] for h, l in s["links"]][:3]
    return out[:4]

def attention_for(u):
    """[(href, text)] from the user's own records only (max 5); hidden when there is nothing to do."""
    out = []
    try:
        if _nav.can_open(u, "/time"):
            mon = (dt.date.today() - dt.timedelta(days=dt.date.today().weekday())).isoformat()
            n = q("SELECT COALESCE(SUM(hours),0) h FROM time_entries WHERE who=? AND day>=?", (u["username"], mon), one=True)["h"]
            if not n: out.append(("/time", "You have no time entries this week."))
    except Exception: pass
    try:
        if _nav.can_open(u, "/finance/procurement"):
            n = q("SELECT COUNT(*) n FROM fin_requests WHERE requester=? AND status='Draft'", (u["username"],), one=True)["n"]
            if n: out.append(("/finance/procurement", f"{n} of your purchase requests are still drafts."))
    except Exception: pass
    return out[:5]

def home(u):
    return {"tiles": tiles_for(u), "attention": attention_for(u)}

# ISSO Home (after 0.42): users whose staff roles are only compliance roles (ISSO, optionally Auditor) get a calm,
# compliance-first Home with a Compliance snapshot built from the same status rule (cstatus) as the Compliance Overview.
COMPLIANCE_ROLES = frozenset({"ISSO", "Auditor"})

def is_isso_home(u):
    """True for staff whose only staff roles are ISSO (and optionally Auditor): not admins, not ops roles, not portal users."""
    if not u or u.get("is_platform_admin") or u.get("platform_admin") or u.get("is_admin"): return False
    if _nav.is_customer_only(u) or _nav.is_business_only(u): return False
    g = set(_nav._groups(u)) & _nav.STAFF_ROLES
    return "ISSO" in g and g <= COMPLIANCE_ROLES

def isso_snapshot(u):
    """Compliance snapshot for the ISSO Home: the Overview's own numbers (cstatus rows through issorollup.apply_cstatus),
    plus plain-English links the user may open, alphabetical by label."""
    from .compliance import devicecomp as DC
    from .p4 import issorollup as IR
    ids = {a["id"] for a in DC.visible_assets()}
    devs = [d for d in IR.collect() if d["id"] in ids]
    rowmap = DC.rows_for_assets([d["id"] for d in devs])
    IR.apply_cstatus(devs, rowmap)
    org, _rows = IR.rollup(devs)
    breakdown = DC.summary([r for rs in rowmap.values() for r in rs])
    failing = sorted([d for d in devs if d["fail"]], key=lambda d: (-d["fail"], (d["name"] or "").lower()))
    links = [(h, l) for h, l in (("/compliance/hub", "Compliance"), ("/reports", "Evidence & Reports"),
                                 ("/compliance/exceptions", "Exceptions & POA&M"), ("/compliance/devices", "Failing devices"))
             if _nav.can_open(u, h)]
    links.sort(key=lambda x: x[1].lower())
    return {"fail": breakdown.get("Fail", 0), "review": breakdown.get("Needs review", 0), "score": org["score"],
            "devices": org["devices"], "failing_devices": len(failing), "state": IR.state(devs),
            "top": failing[:3], "links": links, "breakdown": breakdown}
