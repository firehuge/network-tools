"""ServiceNow-style list view: sortable columns, per-column filters, global search, breadcrumb of active filters, pagination.
build() wraps any base SELECT as a subquery so computed columns filter/sort like real ones. Column keys are whitelisted -> no SQL injection."""
from urllib.parse import urlencode
from .db import q
PER = (20, 50, 100)
def build(request, base_sql, args, cols, default_sort, default_dir="desc"):
    p = request.query_params; keys = [c[0] for c in cols]
    sort = p.get("sort") if p.get("sort") in keys else default_sort; d = "asc" if p.get("dir", default_dir) == "asc" else "desc"
    where, a, crumbs = [], list(args), []
    for k, label in cols:
        v = (p.get("f_" + k) or "").strip()
        if not v: continue
        if v.startswith("="): where.append(f"CAST({k} AS TEXT)=?"); a.append(v[1:])
        elif v.startswith("!="): where.append(f"COALESCE(CAST({k} AS TEXT),'')!=?"); a.append(v[2:])
        else: where.append(f"CAST({k} AS TEXT) LIKE ?"); a.append(f"%{v}%")
        crumbs.append({"label": f"{label} {'=' if v[0] == '=' else '≠' if v.startswith('!=') else 'contains'} {v.lstrip('!=')}", "drop": _url(p, drop="f_" + k)})
    s = (p.get("q") or "").strip()
    if s: where.append("(" + " OR ".join(f"CAST({k} AS TEXT) LIKE ?" for k in keys) + ")"); a += [f"%{s}%"] * len(keys); crumbs.append({"label": f"Keywords: {s}", "drop": _url(p, drop="q")})
    w = (" WHERE " + " AND ".join(where)) if where else ""
    total = q(f"SELECT COUNT(*) n FROM ({base_sql}) x{w}", a, one=True)["n"]
    try: per = int(p.get("per", 20))
    except ValueError: per = 20
    per = per if per in PER else 20
    pages = max(1, (total + per - 1) // per)
    try: page = min(pages, max(1, int(p.get("page", 1))))
    except ValueError: page = 1
    rows = q(f"SELECT * FROM ({base_sql}) x{w} ORDER BY {sort} IS NULL, {sort} {d}, id {d} LIMIT ? OFFSET ?", a + [per, (page - 1) * per])
    hdr = [{"key": k, "label": l, "sorted": d if k == sort else "", "url": _url(p, sort=k, dir="asc" if (k != sort or d == "desc") else "desc", page=1), "val": p.get("f_" + k, "")} for k, l in cols]
    return {"rows": rows, "hdr": hdr, "crumbs": crumbs, "total": total, "page": page, "pages": pages, "per": per, "q": s, "first": (page - 1) * per + 1 if total else 0,
            "last": min(total, page * per), "prev": _url(p, page=page - 1) if page > 1 else "", "next": _url(p, page=page + 1) if page < pages else "",
            "clear": request.url.path + ("?view=" + p["view"] if p.get("view") else ""), "keep": {k: v for k, v in p.items() if k in ("sort", "dir", "per", "view")}}
def _url(p, drop=None, **kw):
    d = {k: v for k, v in p.items() if k != drop and v != ""}; d.update({k: v for k, v in kw.items()})
    return "?" + urlencode(d)
