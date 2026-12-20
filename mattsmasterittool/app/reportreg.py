"""Report registry (B-12): one definition per report, used by the catalogue, /export, /api, the viewer and the export bar.
No routes. Legacy entries of exports.REPORTS are wrapped automatically (columns and types come from the rows they return), so the existing reports keep
working unchanged; a migrated list registers its own ReportDef next to its route. Every query goes through db.q(), so tenancy is applied by the scope hook."""
from __future__ import annotations
import logging, re
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping
from fastapi import HTTPException
from . import listquery as lq
from .listquery import Col

log = logging.getLogger("mmit.reportreg")
CATEGORIES = ("Assets", "Compliance", "Finance", "ITSM", "Monitoring", "People", "Projects", "Security")
FORBIDDEN = re.compile(r"password|secret|token|key|community|psk|hash|private", re.I)
FORMATS = ("csv", "xlsx", "pdf", "json")
REGISTRY: dict = {}
CATEGORY_OF = {"assets": "Assets", "eol_budget": "Finance", "vulnerabilities": "Security", "tickets": "ITSM", "changes": "ITSM", "compliance": "Compliance", "findings": "Security",
               "scan_jobs": "Security", "ticket_notes": "ITSM", "change_assets": "ITSM", "ticket_changes": "ITSM", "finding_links": "Security", "alerts": "Monitoring", "audit": "Security",
               "ipam_subnets": "Assets", "ipam_ips": "Assets", "certs": "Assets", "contracts": "Finance", "budget": "Finance", "eol_forecast": "Finance", "poam": "Compliance",
               "ansible_jobs": "Monitoring", "cloud_resources": "Finance", "cloud_costs": "Finance", "cloud_recs": "Finance", "circuits": "Assets", "vendor_cases": "ITSM", "projects": "Projects", "licenses": "Finance", "people": "People"}
TAGS = {"audit": ("800-53:AU-2", "800-53:AU-6"), "vulnerabilities": ("800-53:RA-5", "800-53:SI-2"), "findings": ("800-53:RA-5", "800-53:CA-7"), "poam": ("800-53:CA-5",),
        "compliance": ("800-53:CA-2", "800-53:CM-6"), "assets": ("800-53:CM-8",), "changes": ("800-53:CM-3", "ISO20000-1:8.5"), "tickets": ("ISO20000-1:8.6",),
        "alerts": ("800-53:SI-4", "CSF:DE.CM"), "certs": ("800-53:SC-17",), "scan_jobs": ("800-53:RA-5",), "licenses": ("ISO19770-1",), "contracts": ("ISO20000-1:8.3",), "projects": ("PMBOK",)}

@dataclass(frozen=True)
class ReportDef:
    key: str; title: str; audience: str = "Everyone"; category: str = "Assets"
    cols: tuple = ()                      # empty = inferred from the rows (legacy reports)
    base_sql: str = ""; fn: Callable | None = None
    default_sort: str = ""; default_dir: str = "desc"
    groups: tuple = (); scope: str = "org"       # scope: org (tenant rewritten by q()) | platform (global admin only)
    formats: tuple = FORMATS; extra_formats: dict = field(default_factory=dict); tags: tuple = (); href: str = ""; row_limit: int = 100000

def _check(d: ReportDef):
    if not re.match(r"^[a-z][a-z0-9_]*$", d.key): raise ValueError(f"bad report key {d.key!r}")
    if d.category not in CATEGORIES: raise ValueError(f"{d.key}: category {d.category!r} is not one of {CATEGORIES}")
    if d.scope not in ("org", "platform"): raise ValueError(f"{d.key}: bad scope")
    if bool(d.base_sql) == bool(d.fn): raise ValueError(f"{d.key}: give exactly one of base_sql and fn")
    bad = [c.key for c in d.cols if FORBIDDEN.search(c.key)]
    if bad: raise ValueError(f"{d.key}: column names that look like secrets: {bad}")
    if d.cols and d.default_sort and d.default_sort not in [c.key for c in d.cols]: raise ValueError(f"{d.key}: default_sort is not a column")

def register(d: ReportDef) -> None:
    _check(d)
    if d.key in REGISTRY and REGISTRY[d.key].fn is not None and getattr(REGISTRY[d.key].fn, "legacy", False) is False and getattr(d.fn, "legacy", False): return   # a migrated def wins over the legacy wrapper
    REGISTRY[d.key] = d

def get(key):
    d = REGISTRY.get(key)
    if d is None: raise HTTPException(404, "unknown report")
    return d

def from_legacy(name, cols_fn, title, audience="Everyone") -> ReportDef:
    def fn(ctx=None):
        cols, rows = cols_fn(); return [dict(zip(cols, r)) for r in rows]
    fn.legacy = True
    return ReportDef(key=name, title=title, audience=audience, category=CATEGORY_OF.get(name, "Assets"), fn=fn, tags=TAGS.get(name, ()), href=f"/reports/view/{name}",
                     scope="platform" if name == "audit" else "org")

def sync_legacy():
    """Wrap every exports.REPORTS entry not already registered; idempotent (REPORT_INFO is extended by other modules at import time)."""
    from . import exports
    info = {n: (l, w) for n, l, w in exports.REPORT_INFO}
    for name, fn in exports.REPORTS.items():
        if name in REGISTRY: continue
        t, w = info.get(name, (name.replace("_", " ").title(), "Everyone"))
        REGISTRY[name] = from_legacy(name, fn, t, w)

def all_for(u):
    """Definitions this user may open, alphabetical by title. Applies the same authorisation as the export route."""
    from . import exports
    sync_legacy(); out = []
    for d in REGISTRY.values():
        try: exports.authorize(d.key, u)
        except HTTPException: continue
        if d.groups and not (set(d.groups) & set((u or {}).get("group_list") or [])) and not (u or {}).get("is_platform_admin"): continue
        if d.scope == "platform" and not (u or {}).get("is_platform_admin") and u is not None and not _platform_ok(u): continue
        out.append(d)
    return sorted(out, key=lambda d: (d.title.lower(), d.key))

def _platform_ok(u):
    from .p4 import tenancy as ten
    return not isinstance(ten.current(), dict)

# ---------- running a report ----------
def _key(n):
    k = re.sub(r"\W", "_", str(n)); return k if re.match(r"^[A-Za-z_]", k) else "c_" + k

def infer_cols(names, rows):
    """Column definitions from the data: Python types decide int, num, money, date and datetime columns. Columns that look like secrets are dropped.
    Col.key is a safe identifier; Col.label keeps the original header text."""
    out = []
    for n in names:
        if FORBIDDEN.search(str(n)): log.warning("report column %r dropped: name looks like a secret", n); continue
        vals = [r.get(n) for r in rows if r.get(n) not in (None, "")][:200]; t = "text"
        if vals and all(isinstance(v, bool) for v in vals): t = "bool"
        elif vals and all(isinstance(v, int) and not isinstance(v, bool) for v in vals): t = "int"
        elif vals and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in vals): t = "money" if re.search(r"cost|price|amount|budget|saving|spend", str(n)) else "num"
        elif vals and all(isinstance(v, str) and re.fullmatch(r"\d{4}-\d\d-\d\d", v) for v in vals): t = "date"
        elif vals and all(isinstance(v, str) and re.fullmatch(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d)?.*", v) for v in vals): t = "datetime"
        out.append((n, Col(_key(n), str(n), t)))
    return out

@dataclass
class Result:
    cols: list; rows: list; qy: object; total: int; truncated: bool; names: list; allcols: list = field(default_factory=list)

def run(d: ReportDef, params: Mapping, *, me="", today=None, limit=None, data=None) -> Result:
    """Rows of a report for the given query grammar: all pages (export) in the grammar's order, limited to row_limit. Unknown filter columns are a 400:
    an export never silently ignores a filter. data=(names, row lists) uses already computed rows (the viewer)."""
    if data is not None: names, rows = data[0], [dict(zip(data[0], r)) for r in data[1]]
    elif d.base_sql:
        from .db import q
        rows = q(d.base_sql); names = list(rows[0].keys()) if rows else [c.key for c in d.cols]
    else:
        rows = [dict(r) for r in d.fn({k: v for k, v in (params or {}).items() if isinstance(v, str) and not k.startswith("f_") and k not in ("q", "sort", "dir", "cols", "fmt", "per", "page")})]; names = list(rows[0].keys()) if rows else []
    if d.cols: cols = list(d.cols)
    else:
        pairs = infer_cols(names, rows); cols = [c for _, c in pairs]; keymap = {n: c.key for n, c in pairs}
        rows = [{keymap[n]: r.get(n) for n in keymap} for r in rows]
    by = {c.key: c for c in cols}
    for k, v in (params or {}).items():
        if k.startswith("f_") and str(v).strip() and k[2:] not in by: raise HTTPException(400, f"Cannot filter this export by '{k[2:]}': not a column of the export")
    default = d.default_sort if d.default_sort in by else ""
    qy = lq.parse({k: v for k, v in (params or {}).items() if isinstance(v, str)}, cols, default_sort=default, default_dir=d.default_dir, me=me, today=today)
    out = lq.apply_py(qy, rows, cols) if (qy.filters or qy.q or qy.sort) else rows
    total = len(out); cap = limit or d.row_limit; trunc = total > cap; out = out[:cap]
    allcols = list(cols)
    if qy.cols: cols = [by[k] for k in qy.cols]
    return Result(cols, out, qy, total, trunc, names, allcols)
