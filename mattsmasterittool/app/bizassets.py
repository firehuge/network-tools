"""E-00: business-only users see the CMDB read-only and limited to business fields.

One field allowlist (BUSINESS_FIELDS) drives every asset view these users get: the asset list, the asset detail page, search,
quick search, CSV/XLSX/JSON exports and the asset API. Everything else on an asset (IPs, MACs, serials, config backups,
credentials, findings, vulnerabilities, monitoring and network detail) is never rendered for them. Asset mutations and asset
sub-routes are refused with 403 in guard(). Users who also hold an IT staff role are not business-only and keep full access."""
import csv, io, re


class BizView(Exception):
    def __init__(self, resp): self.resp = resp
from fastapi import HTTPException
from fastapi.responses import Response, JSONResponse
from .db import q

# key, label, SQL expression over assets a (the allowlist)
BUSINESS_FIELDS = [
    ("id", "ID", "a.id"),
    ("name", "Name", "a.name"),
    ("type", "Type", "a.type"),
    ("owner", "Owner", "COALESCE(NULLIF(a.assigned_to, ''), a.owner_group)"),
    ("project", "Project", "(SELECT GROUP_CONCAT(DISTINCT p.name) FROM pm_links l JOIN projects p ON p.id=l.project_id WHERE l.kind IN ('asset','decom') AND l.ref_id=a.id)"),
    ("cost", "Cost", "a.cost"),
    ("pr_po", "PR/PO", "COALESCE(NULLIF(a.po_ref, ''), (SELECT po_number FROM asset_property ap WHERE ap.asset_id=a.id), "
                       "(SELECT o.po_number FROM fin_request_lines fl JOIN fin_orders o ON o.request_id=fl.request_id WHERE fl.asset_id=a.id ORDER BY o.id DESC LIMIT 1), "
                       "(SELECT r.number FROM fin_request_lines fl JOIN fin_requests r ON r.id=fl.request_id WHERE fl.asset_id=a.id ORDER BY r.id DESC LIMIT 1))"),
    ("warranty", "Warranty", "(SELECT MAX(c.renewal_date) FROM contracts c WHERE c.asset_id=a.id AND (LOWER(COALESCE(c.kind,'')) LIKE '%warrant%' OR LOWER(COALESCE(c.category,'')) LIKE '%warrant%' OR LOWER(COALESCE(c.name,'')) LIKE '%warrant%'))"),
    ("eol_date", "EOL", "a.eol_date"),
    ("hw_eol_date", "Hardware EOL", "a.hw_eol_date"),
    ("os_eol_date", "OS EOL", "a.os_eol_date"),
    ("lifecycle_state", "Lifecycle state", "a.lifecycle_state"),
]
KEYS = [k for k, _l, _e in BUSINESS_FIELDS]
_SEL = ", ".join(f"{e} AS {k}" for k, _l, e in BUSINESS_FIELDS)
_ASSET_ID = re.compile(r"^/assets/(\d+)$")
_MUTATING = ("POST", "PUT", "PATCH", "DELETE")
# other exports that carry asset technical detail (serials, IPs, vulnerabilities, findings, compliance, alerts, audit)
ASSET_DETAIL_EXPORTS = frozenset({"eol_budget", "vulnerabilities", "compliance", "findings", "finding_links", "scan_jobs", "change_assets", "alerts", "audit"})


def _biz(u):
    from . import nav
    return bool(u) and nav.is_business_only(u)


def guard(request, u):
    """403 for business-only users on any asset mutation, the new-asset form, and every asset sub-route or asset API sub-path."""
    if not _biz(u): return
    p = (request.url.path or "/").rstrip("/") or "/"
    m = request.method.upper()
    if p == "/assets" or _ASSET_ID.match(p):
        if m in _MUTATING or p == "/assets/0": raise HTTPException(403, "Business roles have read-only access to the CMDB.")
        return
    if p.startswith("/assets/") or p.startswith("/assets.") or p.startswith("/api/assets/") or p.startswith("/api/v1/assets/"):
        raise HTTPException(403, "Business roles have read-only access to the CMDB business fields.")
    if p.startswith("/export/") and p.split("/")[2] in ASSET_DETAIL_EXPORTS:
        raise HTTPException(403, "Business roles can export the CMDB business fields only (/export/assets).")
    if p.startswith("/export/") and m in _MUTATING:
        raise HTTPException(403, "Business roles have read-only access to the CMDB.")


def _rows(where="", args=(), order="LOWER(a.name), a.id", limit=None):
    parts = ["SELECT", _SEL, "FROM assets a", where, "ORDER BY", order]
    params = list(args)
    if limit:
        parts.append("LIMIT ?")
        params.append(int(limit))
    return [dict(r) for r in q(" ".join(p for p in parts if p), params)]


def _fmt(k, v):
    if v is None: return ""
    if k == "cost":
        try: return "$" + format(float(v), ",.0f")
        except (TypeError, ValueError): return str(v)
    return str(v)


def _table_html(request, u, rows, title, sub, term=None):
    from .main import render
    cols = [(k, l) for k, l, _e in BUSINESS_FIELDS if k != "id"]
    return render(request, "assets_business.html", u, rows=rows, cols=cols, fmt=_fmt, title=title, sub=sub, term=term)


def _csv(rows):
    b = io.StringIO(); w = csv.writer(b)
    w.writerow([l for _k, l, _e in BUSINESS_FIELDS])
    for r in rows: w.writerow(["" if r.get(k) is None else r.get(k) for k in KEYS])
    return "\ufeff" + b.getvalue()


def _xlsx(rows):
    from openpyxl import Workbook
    wb = Workbook(); ws = wb.active; ws.title = "Assets"
    ws.append([l for _k, l, _e in BUSINESS_FIELDS])
    for r in rows: ws.append([r.get(k) for k in KEYS])
    out = io.BytesIO(); wb.save(out); return out.getvalue()


def _export(request, rows):
    fmt = (request.query_params.get("fmt") or "csv").lower()
    if fmt == "xlsx":
        return Response(_xlsx(rows), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        headers={"Content-Disposition": 'attachment; filename="assets.xlsx"'})
    if fmt == "json":
        return JSONResponse({"report": "assets", "columns": [{"key": k, "label": l} for k, l, _e in BUSINESS_FIELDS],
                             "rows": [{k: r.get(k) for k in KEYS} for r in rows], "count": len(rows)})
    if fmt == "pdf":
        raise HTTPException(403, "Business roles can export the CMDB business fields as CSV, XLSX or JSON.")
    return Response(_csv(rows), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="assets.csv"'})


def view(request, u):
    """Replacement response for a business-only user's asset read, or None when the path is not an asset view."""
    if request.method.upper() not in ("GET", "HEAD") or not _biz(u): return None
    p = (request.url.path or "/").rstrip("/") or "/"
    term = (request.query_params.get("q") or "").strip()[:100]
    if p == "/assets":
        rows = _rows("WHERE a.name LIKE ?", (f"%{term}%",)) if term else _rows()
        return _table_html(request, u, rows, "CMDB", "Business view: read-only, business fields only.", term)
    m = _ASSET_ID.match(p)
    if m and m.group(1) != "0":
        rows = _rows("WHERE a.id=?", (int(m.group(1)),))
        if not rows: raise HTTPException(404, "Asset not found")
        return _table_html(request, u, rows, rows[0]["name"] or "Asset", "Business view: read-only, business fields only.")
    if p == "/export/assets":
        return _export(request, _rows())
    if p == "/api/v1/assets":
        return JSONResponse({"items": [{k: r.get(k) for k in KEYS} for r in _rows(order="a.id")]})
    return None


def search_rows(term):
    like = f"%{term}%"
    return [dict(href=f"/assets/{r['id']}", title=r["name"], sub=" / ".join(str(x) for x in (r["type"], r["owner"], r["project"]) if x))
            for r in _rows("WHERE a.name LIKE ?", (like,), limit=25)]
