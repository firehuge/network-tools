"""In-app report viewer: filter/sort/search/group/date-range over any exports.REPORTS entry; saved views per user and per role; scheduled email."""
import datetime as dt, json, re, html
from .db import q, ex, now, conn
from . import exports

SCHEMA6 = """
CREATE TABLE IF NOT EXISTS report_views(id INTEGER PRIMARY KEY, name TEXT, report TEXT, params TEXT, owner TEXT, role TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS report_schedules(id INTEGER PRIMARY KEY, view_id INTEGER, freq TEXT, fmt TEXT, emails TEXT, owner TEXT, last_sent TEXT, enabled INTEGER DEFAULT 1);
"""
PRESETS = [  # (role, name, report, params)
    ("ISSO", "Open KEV exposure", "vulnerabilities", {"f_kev": "1", "sort": "bod_due", "group": "asset"}),
    ("ISSO", "POA&M - Ongoing CAT I/High", "poam", {"q": "", "group": "Raw Severity"}),
    ("ISSO", "Compliance failures", "compliance", {"f_status": "Fail", "group": "framework"}),
    ("Finance", "Renewals next 120 days", "contracts", {"sort": "renewal_date", "max_days_left": "120"}),
    ("Finance", "Cloud cost by account (30d)", "cloud_costs", {"group": "account", "sum": "cost", "days": "30"}),
    ("Finance", "EOL replacement budget", "eol_budget", {"sort": "eol_date", "sum": "cost"}),
    ("PM", "Open tickets by group", "tickets", {"f_status": "!Closed", "group": "group_name"}),
    ("PM", "Project tasks", "projects", {"group": "project"}),
    ("Server", "Expiring certificates", "certs", {"sort": "days_left", "max_days_left": "60"}),
    ("Server", "Assets by status", "assets", {"group": "status"}),
    ("Network", "Circuits by carrier", "circuits", {"group": "carrier", "sum": "monthly_cost"}),
]
def init6():
    with conn() as c: c.executescript(SCHEMA6)
    if not q("SELECT 1 FROM report_views WHERE role IS NOT NULL LIMIT 1"):
        for role, name, rep, p in PRESETS:
            ex("INSERT INTO report_views(name,report,params,owner,role,created) VALUES(?,?,?,?,?,?)", (name, rep, json.dumps(dict(p, r=rep)), "system", role, now()))
    migrate_to_saved_views()


def migrate_to_saved_views():
    """Idempotently copy report_views rows into saved_views with page='report:<name>'. Running twice leaves row count unchanged."""
    from urllib.parse import urlencode
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS saved_views(id INTEGER PRIMARY KEY, page TEXT, name TEXT, query TEXT, owner TEXT, shared INTEGER DEFAULT 0, org_id INTEGER, ts TEXT)")
        rows = c.execute("SELECT id, name, report, params, owner, role, created FROM report_views ORDER BY id").fetchall()
        copied = 0
        for r in rows:
            page = "report:" + (r["report"] or "")
            name = r["name"] or ""
            owner = r["owner"] or "system"
            if c.execute("SELECT 1 FROM saved_views WHERE page=? AND name=? AND owner=?", (page, name, owner)).fetchone():
                continue
            try:
                p = json.loads(r["params"] or "{}")
                p.pop("r", None)
                qs = urlencode(sorted((str(k), str(v)) for k, v in p.items() if v not in (None, "")))
            except Exception:
                qs = ""
            shared = 1 if r["role"] else 0
            c.execute("INSERT INTO saved_views(page, name, query, owner, shared, org_id, ts) VALUES(?,?,?,?,?,?,?)",
                      (page, name, qs, owner, shared, None, r["created"] or now()))
            copied += 1
    return copied

GOOD = {"up", "pass", "ok", "closed", "done", "resolved", "implemented", "approved", "green", "confirmed", "active", "completed", "used"}
WARN = {"warn", "warning", "pending", "pending approval", "in progress", "waiting", "medium", "cat ii", "yellow", "possible", "ongoing", "new", "queued", "draft - not yet submitted to vendor"}
BAD = {"down", "fail", "failed", "critical", "high", "cat i", "red", "open", "expired", "p1", "overdue", "rejected"}
def cell_color(col, v):
    if v is None or v == "": return ""
    s = str(v).strip().lower()
    if col in ("days_left",) and isinstance(v, (int, float)): return "red" if v < 30 else "yellow" if v <= 60 else "green"
    if col in ("kev",) and str(v) == "1": return "red"
    if col in ("cvss",) and isinstance(v, (int, float)): return "red" if v >= 9 else "yellow" if v >= 7 else ""
    if s in BAD: return "red"
    if s in WARN: return "yellow"
    if s in GOOD: return "green"
    return ""

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")
def date_cols(cols, rows):
    return [c for i, c in enumerate(cols) if any(isinstance(r[i], str) and DATE_RE.match(r[i]) for r in rows[:50])]
def num(v):
    try: return float(v)
    except Exception: return None

def apply(name, p):
    """p: dict of query params. Returns a dict with everything the template / export needs."""
    cols, rows = exports.REPORTS[name]()
    rows = [list(r) for r in rows]; dcols = date_cols(cols, rows)
    # column filters f_<col>=value ("!x" = not x, "a|b" = any)
    for c in cols:
        v = p.get("f_" + c)
        if v:
            i = cols.index(c); neg = v.startswith("!"); opts = [o.lower() for o in v.lstrip("!").split("|")]
            rows = [r for r in rows if (str(r[i] if r[i] is not None else "").lower() in opts) != neg]
    if p.get("q"):
        ql = p["q"].lower(); rows = [r for r in rows if any(ql in str(x).lower() for x in r if x is not None)]
    dc = p.get("datecol") or (dcols[0] if dcols else None)
    if dc in cols:
        i = cols.index(dc); fr, to = p.get("from"), p.get("to")
        if p.get("days"): fr = (dt.date.today() - dt.timedelta(days=int(p["days"]))).isoformat()
        if fr: rows = [r for r in rows if r[i] and str(r[i])[:10] >= fr]
        if to: rows = [r for r in rows if r[i] and str(r[i])[:10] <= to]
    if p.get("max_days_left") and "days_left" in cols:
        i = cols.index("days_left"); rows = [r for r in rows if r[i] is not None and r[i] <= int(p["max_days_left"])]
    if p.get("sort") in cols:
        i = cols.index(p["sort"]); rev = p.get("dir") == "desc"
        def _k(v):  # numbers before text; never compare a number with a string (mixed columns used to 500)
            n = num(v)
            return (0, n, "") if n is not None else (1, 0, str(v).lower())
        rows.sort(key=lambda r: ((r[i] is None),) + _k(r[i]) if not rev else ((r[i] is not None),) + _k(r[i]), reverse=rev)
    shown = [c for c in (p.get("cols") or "").split(",") if c in cols] or cols
    # summary & group-by
    sumcol = p.get("sum") if p.get("sum") in cols else None
    groups = []
    if p.get("group") in cols:
        gi = cols.index(p["group"]); si = cols.index(sumcol) if sumcol else None; acc = {}
        for r in rows:
            k = str(r[gi]) if r[gi] not in (None, "") else "(blank)"; a = acc.setdefault(k, [0, 0.0]); a[0] += 1
            if si is not None: a[1] += num(r[si]) or 0
        groups = sorted(([k, n, round(s, 2)] for k, (n, s) in acc.items()), key=lambda x: -(x[2] if sumcol else x[1]))
    colors = {}
    for c in shown:
        i = cols.index(c)
        for r in rows:
            cc = cell_color(c, r[i])
            if cc: colors[cc] = colors.get(cc, 0) + 1
    total = round(sum(num(r[cols.index(sumcol)]) or 0 for r in rows), 2) if sumcol else None
    trend = []
    if dc in cols and rows:
        i = cols.index(dc); si = cols.index(sumcol) if sumcol else None; t = {}
        by_month = len({str(x[i])[:10] for x in rows if x[i]}) > 62  # computed once (was per row: O(n^2), ~6 s on 7k alerts)
        for r in rows:
            if r[i]: d = str(r[i])[:7] if by_month else str(r[i])[:10]; t[d] = t.get(d, 0) + ((num(r[si]) or 0) if si is not None else 1)
        trend = sorted(t.items())
    return dict(cols=cols, rows=rows, shown=shown, dcols=dcols, datecol=dc, groups=groups, sumcol=sumcol, total=total, colors=colors, trend=trend)

def view_rows(d):
    idx = [d["cols"].index(c) for c in d["shown"]]
    return d["shown"], [[r[i] for i in idx] for r in d["rows"]]

PAL = ["#2563eb", "#16a34a", "#eab308", "#dc2626", "#7c3aed", "#0891b2", "#ea580c", "#64748b"]
def svg_bar(groups, use_sum):
    g = groups[:12]
    if not g: return ""
    mx = max((x[2] if use_sum else x[1]) for x in g) or 1; H = 22 * len(g) + 10
    out = [f'<svg class="chart" viewBox="0 0 520 {H}" role="img">']
    for i, x in enumerate(g):
        v = x[2] if use_sum else x[1]; w = 300 * v / mx; y = 5 + i * 22
        out.append(f'<text x="150" y="{y + 14}" text-anchor="end" class="cl">{html.escape(str(x[0]))[:24]}</text><rect x="156" y="{y + 2}" width="{w:.0f}" height="16" rx="3" fill="{PAL[i % 8]}"/>'
                   f'<text x="{160 + w:.0f}" y="{y + 14}" class="cl">{v:,.2f}</text>' if use_sum else
                   f'<text x="150" y="{y + 14}" text-anchor="end" class="cl">{html.escape(str(x[0]))[:24]}</text><rect x="156" y="{y + 2}" width="{w:.0f}" height="16" rx="3" fill="{PAL[i % 8]}"/><text x="{160 + w:.0f}" y="{y + 14}" class="cl">{v}</text>')
    return "".join(out) + "</svg>"

def svg_pie(colors):
    import math
    tot = sum(colors.values())
    if not tot: return ""
    fills = {"green": "#16a34a", "yellow": "#eab308", "red": "#dc2626"}; a0 = -math.pi / 2; out = ['<svg class="chart" viewBox="0 0 220 120" role="img">']
    for i, (k, v) in enumerate(sorted(colors.items())):
        a1 = a0 + 2 * math.pi * v / tot
        if v == tot: out.append(f'<circle cx="60" cy="60" r="50" fill="{fills.get(k, "#64748b")}"/>')
        else:
            x0, y0, x1, y1 = 60 + 50 * math.cos(a0), 60 + 50 * math.sin(a0), 60 + 50 * math.cos(a1), 60 + 50 * math.sin(a1)
            out.append(f'<path d="M60,60 L{x0:.1f},{y0:.1f} A50,50 0 {1 if a1 - a0 > math.pi else 0},1 {x1:.1f},{y1:.1f} Z" fill="{fills.get(k, "#64748b")}"/>')
        out.append(f'<rect x="125" y="{20 + i * 22}" width="12" height="12" fill="{fills.get(k)}"/><text x="142" y="{31 + i * 22}" class="cl">{k} {v}</text>'); a0 = a1
    return "".join(out) + "</svg>"

def svg_trend(trend):
    if len(trend) < 2: return ""
    mx = max(v for _, v in trend) or 1; n = len(trend); W, H = 520, 140
    pts = " ".join(f"{40 + (W - 50) * i / (n - 1):.0f},{H - 20 - (H - 35) * v / mx:.0f}" for i, (_, v) in enumerate(trend))
    return (f'<svg class="chart" viewBox="0 0 {W} {H}" role="img"><polyline points="{pts}" fill="none" stroke="#2563eb" stroke-width="2"/>'
            f'<text x="40" y="{H - 4}" class="cl">{trend[0][0]}</text><text x="{W - 10}" y="{H - 4}" text-anchor="end" class="cl">{trend[-1][0]}</text>'
            f'<text x="2" y="14" class="cl">{mx:,.0f}</text><line x1="40" x2="{W - 10}" y1="{H - 20}" y2="{H - 20}" class="axis"/></svg>')

def send_scheduled(force_id=None):
    """RETIRED (B-33 follow-up). Old saved-view email schedules sent with no tenant scope, no check of the owner's permissions and no recipient list, so they are now
    migrated, paused and marked "needs review" onto the scheduled-reports engine (app/p4/repsched.py), which runs as the owner with their permissions, inside their tenant
    scope, and only to allow-listed recipients. This stub stays so old imports keep working; it sends nothing."""
    return []
