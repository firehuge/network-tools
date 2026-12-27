"""Enterprise list view (B-13): sortable columns (up to three sort keys), typed per-column filters, keyword search, breadcrumbs of active filters,
pagination. One grammar, app/listquery.py, drives the SQL here and the exports, so a page and its CSV/XLSX/JSON/PDF agree row for row.
build() wraps any base SELECT as a subquery so computed columns filter and sort like real ones. Column keys are whitelisted, values are bound
parameters, so there is no SQL injection. cols: (key, label[, type[, enum values]]) tuples or listquery.Col objects."""
from urllib.parse import urlencode
from . import listquery as lq
from .db import q
PER = lq.PER
KEEP = ("view",)      # page-level switches that are not part of the query grammar

def _enum_cols(cs, base_sql, args):
    """Enum columns with no fixed values offer the distinct values present in the data (already tenant-scoped through q())."""
    out = []
    for c in cs:
        if c.type == "enum" and not c.values:
            col_q = f'"{c.key}"'
            enum_sql = "".join(("SELECT DISTINCT CAST(", col_q, " AS TEXT) v FROM (", base_sql, ") x WHERE ", col_q, " IS NOT NULL AND ", col_q, "<>'' ORDER BY LOWER(v) LIMIT 100"))
            vals = [r["v"] for r in q(enum_sql, list(args))]
            c = lq.Col(c.key, c.label, c.type, c.sortable, c.filterable, c.searchable, tuple(vals), c.width, c.align, c.link)
        out.append(c)
    return out

def _enum_py(cs, rows):
    out = []
    for c in cs:
        if c.type == "enum" and not c.values:
            vals = sorted({str(r.get(c.key)) for r in rows if r.get(c.key) not in (None, "")}, key=str.lower)[:100]
            c = lq.Col(c.key, c.label, c.type, c.sortable, c.filterable, c.searchable, tuple(vals), c.width, c.align, c.link, c.hidden)
        out.append(c)
    return out

def build_py(request, rows, cols, default_sort, default_dir="desc", *, me="", params=None, keep_keys=()):
    """Same page model as build(), for rows computed in Python (roll-ups). rows: list of dicts; the grammar filters, sorts and pages them in memory."""
    p = dict(params if params is not None else request.query_params); cs = _enum_py(lq.cols_of(cols), rows)
    qy = lq.parse(p, cs, default_sort=default_sort, default_dir="asc" if default_dir == "asc" else "desc", me=me)
    allr = lq.apply_py(qy, rows, cs); total = len(allr); pages = max(1, (total + qy.per - 1) // qy.per)
    if qy.page > pages:
        qy.page = pages
        if pages > 1: qy.raw["page"] = str(pages)
        else: qy.raw.pop("page", None)
    return _shape(request, p, qy, cs, allr[(qy.page - 1) * qy.per: qy.page * qy.per], total, pages, keep_keys)

def build(request, base_sql, args, cols, default_sort, default_dir="desc", *, me="", params=None, keep_keys=()):
    p = dict(params if params is not None else request.query_params)
    cs = _enum_cols(lq.cols_of(cols), base_sql, args)
    qy = lq.parse(p, cs, default_sort=default_sort, default_dir="asc" if default_dir == "asc" else "desc", me=me)
    sql, a = lq.to_sql(qy, base_sql, args, cs, count=True); total = q(sql, a, one=True)["n"]
    pages = max(1, (total + qy.per - 1) // qy.per)
    if qy.page > pages:
        qy.page = pages
        if pages > 1: qy.raw["page"] = str(pages)
        else: qy.raw.pop("page", None)
    sql, a = lq.to_sql(qy, base_sql, args, cs); rows = q(sql, a)
    return _shape(request, p, qy, cs, rows, total, pages, keep_keys)

def _shape(request, p, qy, cs, rows, total, pages, keep_keys=()):
    path = request.url.path; keep = {k: p[k] for k in KEEP + tuple(keep_keys) if p.get(k)}
    def u(**ch):
        s = lq.url(qy, **ch); pre = urlencode(keep)
        return "?" + "&".join(x for x in (pre, s) if x)
    sk = {k: (i, d) for i, (k, d) in enumerate(qy.sort)}
    hdr = []
    for c in cs:
        cur = sk.get(c.key); nxt = "asc" if not cur or cur[1] == "desc" else "desc"
        spec = lambda keys: ",".join(("-" if d == "desc" else "") + k for k, d in keys)
        add = [x for x in qy.sort if x[0] != c.key][:2] + [(c.key, nxt)]
        hdr.append({"key": c.key, "label": c.label, "type": c.type, "values": list(c.values), "hidden": c.hidden, "sortable": c.sortable, "filterable": c.filterable, "align": c.align,
                    "sorted": cur[1] if cur else "", "rank": (cur[0] + 1) if cur and len(qy.sort) > 1 else 0, "aria": ("ascending" if cur[1] == "asc" else "descending") if cur else "none",
                    "url": u(sort=spec([(c.key, nxt)]), dir=None, page=None) if c.sortable else "", "url_add": u(sort=spec(add), dir=None, page=None) if c.sortable and len(qy.sort) < 3 else "",
                    "val": qy.raw.get("f_" + c.key, "")})
    crumbs = []
    for t in qy.q: crumbs.append({"label": ("Excluding: " if t.neg else "Keyword: ") + t.text, "drop": u(q=" ".join(('-' if x.neg else '') + (f'"{x.text}"' if ' ' in x.text else x.text) for x in qy.q if x is not t) or None, page=None)})
    for f, c in zip(qy.filters, lq.crumbs(qy, cs, "")[len(qy.q):]):
        crumbs.append({"label": c["label"], "drop": u(**{"f_" + f.col: None, "page": None})})
    for s in qy.ignored: crumbs.append({"label": "Ignored (not understood): " + s, "drop": ""})
    page = qy.page
    return {"rows": rows, "hdr": hdr, "crumbs": crumbs, "total": total, "page": page, "pages": pages, "per": qy.per, "q": qy.raw.get("q", ""), "first": (page - 1) * qy.per + 1 if total else 0,
            "last": min(total, page * qy.per), "prev": u(page=page - 1 if page > 2 else None) if page > 1 else "", "next": u(page=page + 1) if page < pages else "",
            "clear": path + ("?" + urlencode(keep) if keep else ""), "keep": {**keep, **({"sort": qy.raw["sort"]} if "sort" in qy.raw else {}), **({"per": str(qy.per)} if qy.per != 20 else {})},
            "per_choices": list(PER), "qy": qy, "ignored": list(qy.ignored), "filtered": bool(qy.filters or qy.q), "more_than_page": total > qy.per}
