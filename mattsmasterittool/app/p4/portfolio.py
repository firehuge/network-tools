"""Multi-Org MSP / Executive Portfolio Rollup (0.57.0-beta.1).

Strictly platform-admin / Executive multi-tenant portfolio view aggregating per-tenant
ConMon readiness, overdue POA&Ms & SLA posture, open High/Critical findings, CP-9
backup restore health, and expiring contracts/licenses strictly across the caller's
authorized organizations (zero cross-tenant leakage).
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Iterable, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import db as _db
from .. import exports_pdf
from .. import main as _main
from ..main import audit, render, user
from . import apiq
from . import conmon as _conmon
from . import entroles as R
from . import tenancy as ten
from .apiq import ApiError

router = APIRouter()

DEFAULT_EXPIRING_DAYS = 60
VALID_STATUSES = frozenset({"ready", "attention_required", "not_ready"})
_CLOSED_CONTRACT_STATUSES = frozenset(
    {"closed", "cancelled", "canceled", "terminated", "archived", "inactive", "expired_closed"}
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

COLS_PORTFOLIO: tuple[tuple[str, str], ...] = (
    ("org_id", "int"),
    ("org_name", "text"),
    ("readiness_score", "int"),
    ("readiness_status", "text"),
    ("open_poams", "int"),
    ("overdue_poams", "int"),
    ("sla_breached_count", "int"),
    ("open_critical_findings", "int"),
    ("open_high_findings", "int"),
    ("open_high_critical_findings", "int"),
    ("cp9_latest_status", "text"),
    ("cp9_schedule_enabled", "bool"),
    ("cp9_total_runs", "int"),
    ("cp9_passing_runs", "int"),
    ("cp9_failing_runs", "int"),
    ("expiring_contracts_count", "int"),
    ("expiring_licenses_count", "int"),
    ("expiring_total", "int"),
)
KEEP_PORTFOLIO: tuple[str, ...] = tuple(c[0] for c in COLS_PORTFOLIO)


def _clamp_expiring_days(val: Any) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return DEFAULT_EXPIRING_DAYS
    return max(1, min(365, n))


def _parse_iso_dt(val: Any) -> Optional[datetime]:
    s = str(val or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt_obj = datetime.fromisoformat(s)
        if dt_obj.tzinfo is None:
            dt_obj = dt_obj.replace(tzinfo=timezone.utc)
        return dt_obj
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _parse_date(val: Any) -> Optional[date]:
    s = str(val or "").strip()
    if len(s) < 10:
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return None


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    stripped = s.lstrip(" ")
    if stripped.startswith(_FORMULA_PREFIXES) or s.startswith(_FORMULA_PREFIXES):
        return "'" + s
    return s


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def _table_has_col(conn: sqlite3.Connection, table_name: str, col_name: str) -> bool:
    if table_name not in ("contracts", "fin_customer_contracts", "sam_entitlements", "entitlements", "assets", "backup_restore_tests"):
        return False
    if not _table_exists(conn, table_name):
        return False
    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
    return col_name in cols


def _cp9_restore_counts(conn: sqlite3.Connection, org_id: int) -> dict[str, int]:
    oid = int(org_id)
    if not _table_exists(conn, "backup_restore_tests"):
        return {"total_runs": 0, "passing_runs": 0, "failing_runs": 0}
    rows = conn.execute(
        "SELECT LOWER(COALESCE(status, '')) AS st FROM backup_restore_tests WHERE org_id = ?",
        (oid,),
    ).fetchall()
    total = len(rows)
    passing = sum(1 for r in rows if r["st"] in ("passed", "pass", "ok", "success"))
    failing = sum(1 for r in rows if r["st"] in ("failed", "fail", "error"))
    return {"total_runs": total, "passing_runs": passing, "failing_runs": failing}


def _count_expiring_contracts_and_licenses(
    conn: sqlite3.Connection,
    org_id: int,
    *,
    as_of_date: date,
    expiring_days: int,
) -> dict[str, int]:
    """Count org-scoped contracts and licenses expiring within expiring_days (or already expired)."""
    oid = int(org_id)
    cutoff = as_of_date + timedelta(days=expiring_days)
    exp_contracts = 0
    exp_licenses = 0

    if _table_has_col(conn, "contracts", "org_id"):
        rows = conn.execute(
            "SELECT renewal_date FROM contracts "
            "WHERE org_id = ? AND renewal_date IS NOT NULL AND TRIM(renewal_date) != ''",
            (oid,),
        ).fetchall()
        for r in rows:
            d = _parse_date(r["renewal_date"])
            if d is not None and d <= cutoff:
                exp_contracts += 1

    if _table_has_col(conn, "fin_customer_contracts", "org_id"):
        rows = conn.execute(
            "SELECT end_date, COALESCE(status, 'Active') AS st FROM fin_customer_contracts "
            "WHERE org_id = ? AND end_date IS NOT NULL AND TRIM(end_date) != ''",
            (oid,),
        ).fetchall()
        for r in rows:
            st = str(r["st"] or "").strip().lower()
            if st in _CLOSED_CONTRACT_STATUSES:
                continue
            d = _parse_date(r["end_date"])
            if d is not None and d <= cutoff:
                exp_contracts += 1

    if _table_has_col(conn, "sam_entitlements", "org_id"):
        rows = conn.execute(
            "SELECT end_date FROM sam_entitlements "
            "WHERE org_id = ? AND end_date IS NOT NULL AND TRIM(end_date) != ''",
            (oid,),
        ).fetchall()
        for r in rows:
            d = _parse_date(r["end_date"])
            if d is not None and d <= cutoff:
                exp_licenses += 1

    if _table_exists(conn, "entitlements") and _table_has_col(conn, "assets", "org_id"):
        rows = conn.execute(
            "SELECT e.expires FROM entitlements e "
            "JOIN assets a ON a.id = e.asset_id "
            "WHERE a.org_id = ? AND e.expires IS NOT NULL AND TRIM(e.expires) != ''",
            (oid,),
        ).fetchall()
        for r in rows:
            d = _parse_date(r["expires"])
            if d is not None and d <= cutoff:
                exp_licenses += 1

    return {
        "expiring_contracts_count": exp_contracts,
        "expiring_licenses_count": exp_licenses,
        "expiring_total": exp_contracts + exp_licenses,
    }


def _gate_portfolio(u: dict[str, Any]) -> None:
    """Multi-Org Portfolio Rollup: platform administrators and provider Executives only."""
    if not u:
        raise HTTPException(401, "Sign in required")
    if R.is_admin(u) or u.get("is_platform_admin"):
        return
    if not R.staff(u):
        raise HTTPException(403, "Portfolio rollup is restricted to platform administrators and executives")
    if "Executive" not in R.groups(u):
        raise HTTPException(403, "Executive or platform administrator role required")


def _web_allowed_orgs(u: dict[str, Any], requested_org: Optional[int] = None) -> tuple[list[int], list[dict[str, Any]]]:
    """Return (target_org_ids, all_authorized_orgs_meta) strictly within caller's scope."""
    if R.is_admin(u) or u.get("is_platform_admin"):
        org_rows = ten.q_raw("SELECT id, name FROM orgs ORDER BY LOWER(name) ASC, id ASC")
        allowed_set = {int(r["id"]) for r in org_rows}
    else:
        sc = ten.scope_for_user(u["username"])
        if sc is None:
            org_rows = ten.q_raw("SELECT id, name FROM orgs ORDER BY LOWER(name) ASC, id ASC")
            allowed_set = {int(r["id"]) for r in org_rows}
        elif sc.get("deny"):
            allowed_set = set()
            org_rows = []
        else:
            allowed_set = {int(x) for x in (sc.get("allowed") or ())}
            org_rows = [
                r for r in ten.q_raw("SELECT id, name FROM orgs ORDER BY LOWER(name) ASC, id ASC")
                if int(r["id"]) in allowed_set
            ]

    if not allowed_set:
        raise HTTPException(403, "No organization access")

    if requested_org is not None and requested_org > 0:
        if int(requested_org) not in allowed_set:
            raise HTTPException(403, "Requested organization is outside your scope")
        return [int(requested_org)], org_rows

    return [int(r["id"]) for r in org_rows], org_rows


def build_portfolio_rollup(
    conn: sqlite3.Connection,
    allowed_org_ids: Iterable[int],
    *,
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q_text: str = "",
    as_of: Optional[str] = None,
) -> dict[str, Any]:
    """Aggregate per-tenant executive portfolio metrics strictly across allowed_org_ids."""
    oid_set = sorted({int(x) for x in allowed_org_ids if int(x) > 0})
    exp_days = _clamp_expiring_days(expiring_days)
    as_of_dt = _parse_iso_dt(as_of) if as_of else datetime.now(timezone.utc)
    if as_of_dt is None:
        as_of_dt = datetime.now(timezone.utc)
    as_of_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    as_of_date = as_of_dt.date()

    s_clean = status.strip().lower()
    qt = q_text.strip().lower()

    oid_lookup = set(oid_set)
    if not oid_lookup:
        org_rows: list[sqlite3.Row] = []
    else:
        all_org_rows = conn.execute(
            "SELECT id, name FROM orgs ORDER BY LOWER(name) ASC, id ASC"
        ).fetchall()
        org_rows = [r for r in all_org_rows if int(r["id"]) in oid_lookup]

    all_items: list[dict[str, Any]] = []
    for org in org_rows:
        oid = int(org["id"])
        oname = str(org["name"] or f"Org #{oid}")
        cm = _conmon.build_conmon_readiness(conn, oid, as_of=as_of_iso)
        pillars = cm["summary"]["pillars"]
        try:
            sla = _conmon.build_conmon_sla_status(conn, oid, as_of=as_of_iso)
            sla_breached = int(sla.get("breached_count") or 0)
        except sqlite3.Error:
            sla_breached = 0

        cp9_counts = _cp9_restore_counts(conn, oid)
        exp_counts = _count_expiring_contracts_and_licenses(
            conn, oid, as_of_date=as_of_date, expiring_days=exp_days
        )

        row = {
            "org_id": oid,
            "org_name": oname,
            "readiness_score": int(cm["readiness_score"]),
            "readiness_status": str(cm["readiness_status"]),
            "open_poams": int(pillars["poam"]["open_total"]),
            "overdue_poams": int(pillars["poam"]["overdue_total"]),
            "sla_breached_count": sla_breached,
            "open_critical_findings": int(pillars["findings"]["open_critical"]),
            "open_high_findings": int(pillars["findings"]["open_high"]),
            "open_high_critical_findings": int(pillars["findings"]["open_total"]),
            "cp9_latest_status": str(pillars["backup_restore"]["latest_status"]),
            "cp9_schedule_enabled": bool(pillars["backup_restore"]["schedule_enabled"]),
            "cp9_total_runs": int(cp9_counts["total_runs"]),
            "cp9_passing_runs": int(cp9_counts["passing_runs"]),
            "cp9_failing_runs": int(cp9_counts["failing_runs"]),
            "expiring_contracts_count": int(exp_counts["expiring_contracts_count"]),
            "expiring_licenses_count": int(exp_counts["expiring_licenses_count"]),
            "expiring_total": int(exp_counts["expiring_total"]),
        }
        all_items.append(row)

    all_items.sort(key=lambda r: (r["org_name"].lower(), r["org_id"]))

    items: list[dict[str, Any]] = []
    for r in all_items:
        if s_clean and r["readiness_status"] != s_clean:
            continue
        if qt:
            hay = f"{r['org_name']} {r['readiness_status']} {r['cp9_latest_status']} {r['org_id']}".lower()
            if qt not in hay:
                continue
        items.append(r)

    visible_count = len(items)
    avg_score = round(sum(r["readiness_score"] for r in items) / visible_count, 1) if visible_count else 0.0
    summary = {
        "as_of": as_of_iso,
        "as_of_date": as_of_date.isoformat(),
        "expiring_days": exp_days,
        "visible_orgs": visible_count,
        "total_authorized_orgs": len(all_items),
        "avg_readiness_score": avg_score,
        "ready_orgs": sum(1 for r in items if r["readiness_status"] == "ready"),
        "attention_required_orgs": sum(1 for r in items if r["readiness_status"] == "attention_required"),
        "not_ready_orgs": sum(1 for r in items if r["readiness_status"] == "not_ready"),
        "total_open_poams": sum(r["open_poams"] for r in items),
        "total_overdue_poams": sum(r["overdue_poams"] for r in items),
        "total_sla_breached": sum(r["sla_breached_count"] for r in items),
        "total_open_critical_findings": sum(r["open_critical_findings"] for r in items),
        "total_open_high_findings": sum(r["open_high_findings"] for r in items),
        "total_open_high_critical_findings": sum(r["open_high_critical_findings"] for r in items),
        "failing_cp9_orgs": sum(
            1 for r in items if r["cp9_latest_status"] in ("fail", "failed", "error") or r["cp9_failing_runs"] > 0
        ),
        "total_expiring_contracts": sum(r["expiring_contracts_count"] for r in items),
        "total_expiring_licenses": sum(r["expiring_licenses_count"] for r in items),
        "total_expiring_contracts_licenses": sum(r["expiring_total"] for r in items),
    }

    return {
        "as_of": as_of_iso,
        "expiring_days": exp_days,
        "summary": summary,
        "items": items,
    }


def get_portfolio_rollup(
    allowed_org_ids: Iterable[int],
    *,
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q_text: str = "",
    as_of: Optional[str] = None,
) -> dict[str, Any]:
    with _db.conn() as c:
        return build_portfolio_rollup(
            c,
            allowed_org_ids,
            status=status,
            expiring_days=expiring_days,
            q_text=q_text,
            as_of=as_of,
        )


def build_portfolio_csv(
    allowed_org_ids: Iterable[int],
    *,
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q_text: str = "",
) -> bytes:
    res = get_portfolio_rollup(
        allowed_org_ids,
        status=status,
        expiring_days=expiring_days,
        q_text=q_text,
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(list(KEEP_PORTFOLIO))
    for it in res["items"]:
        writer.writerow([_csv_safe(it.get(col)) for col in KEEP_PORTFOLIO])
    return buf.getvalue().encode("utf-8")


def build_portfolio_json(
    allowed_org_ids: Iterable[int],
    *,
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q_text: str = "",
) -> bytes:
    res = get_portfolio_rollup(
        allowed_org_ids,
        status=status,
        expiring_days=expiring_days,
        q_text=q_text,
    )
    body = {
        "report": "multi_org_portfolio_rollup",
        "as_of": res["as_of"],
        "expiring_days": res["expiring_days"],
        "summary": res["summary"],
        "items": res["items"],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return (json.dumps(body, indent=2, sort_keys=True) + "\n").encode("utf-8")


def build_portfolio_pdf(
    allowed_org_ids: Iterable[int],
    *,
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q_text: str = "",
    actor: str = "system",
) -> bytes:
    res = get_portfolio_rollup(
        allowed_org_ids,
        status=status,
        expiring_days=expiring_days,
        q_text=q_text,
    )
    cols = [
        SimpleNamespace(key="org_name", label="Organization", type="text", width=130),
        SimpleNamespace(key="readiness_score", label="ConMon Score", type="int", width=65),
        SimpleNamespace(key="readiness_status", label="Status", type="text", width=85),
        SimpleNamespace(key="overdue_poams", label="Overdue POA&Ms", type="int", width=75),
        SimpleNamespace(key="open_high_critical_findings", label="High/Crit Findings", type="int", width=80),
        SimpleNamespace(key="cp9_latest_status", label="CP-9 Restore", type="text", width=75),
        SimpleNamespace(key="expiring_contracts_count", label="Exp. Contracts", type="int", width=70),
        SimpleNamespace(key="expiring_licenses_count", label="Exp. Licenses", type="int", width=70),
    ]
    rows = res["items"]
    s = res["summary"]
    digest = hashlib.sha256(
        json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    filters_desc = [
        f"Authorized Orgs: {s['visible_orgs']}/{s['total_authorized_orgs']}",
        f"Avg ConMon Score: {s['avg_readiness_score']}/100",
        f"Overdue POA&Ms: {s['total_overdue_poams']}",
        f"Open High/Crit Findings: {s['total_open_high_critical_findings']}",
        f"Failing CP-9 Orgs: {s['failing_cp9_orgs']}",
        f"Expiring Contracts/Licenses ({s['expiring_days']}d): {s['total_expiring_contracts_licenses']}",
    ]
    if status:
        filters_desc.append(f"Status={status}")
    if q_text:
        filters_desc.append(f"Query={q_text[:40]}")

    now_utc = res["as_of"]
    meta = {
        "title": "Multi-Org MSP / Executive Portfolio Rollup",
        "key": "portfolio-rollup",
        "version": getattr(_main, "VERSION", "0.57.0-beta.1"),
        "build": getattr(_main, "BUILD", "dev"),
        "user": actor,
        "generated_utc": now_utc,
        "generated_local": now_utc,
        "filters": filters_desc,
        "count": len(rows),
        "truncated": False,
        "marking": "",
        "digest": digest,
    }
    return exports_pdf.build(cols, rows, meta)


# ---------------- Web UI Routes (/portfolio) ----------------

@router.get("/portfolio", response_class=HTMLResponse)
def ui_portfolio_rollup(
    request: Request,
    org_id: str = "",
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q: str = "",
    u=Depends(user),
):
    _gate_portfolio(u)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    target_orgs, authorized_orgs = _web_allowed_orgs(u, req_oid)
    s_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    exp_clean = _clamp_expiring_days(expiring_days)
    q_clean = q.strip()[:120]

    data = get_portfolio_rollup(
        target_orgs,
        status=s_clean,
        expiring_days=exp_clean,
        q_text=q_clean,
    )
    return render(
        request,
        "portfolio.html",
        u,
        rollup=data,
        summary=data["summary"],
        items=data["items"],
        authorized_orgs=authorized_orgs,
        selected_org=req_oid or 0,
        filter_status=s_clean,
        filter_expiring_days=exp_clean,
        filter_q=q_clean,
    )


@router.get("/portfolio/export.csv")
def ui_portfolio_export_csv(
    org_id: str = "",
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q: str = "",
    u=Depends(user),
):
    _gate_portfolio(u)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    target_orgs, _ = _web_allowed_orgs(u, req_oid)
    s_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    exp_clean = _clamp_expiring_days(expiring_days)
    q_clean = q.strip()[:120]
    data = build_portfolio_csv(
        target_orgs,
        status=s_clean,
        expiring_days=exp_clean,
        q_text=q_clean,
    )
    audit(u, f"Exported Multi-Org Portfolio Rollup CSV ({len(target_orgs)} orgs)")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-portfolio-rollup.csv"'},
    )


@router.get("/portfolio/export.json")
def ui_portfolio_export_json(
    org_id: str = "",
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q: str = "",
    u=Depends(user),
):
    _gate_portfolio(u)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    target_orgs, _ = _web_allowed_orgs(u, req_oid)
    s_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    exp_clean = _clamp_expiring_days(expiring_days)
    q_clean = q.strip()[:120]
    data = build_portfolio_json(
        target_orgs,
        status=s_clean,
        expiring_days=exp_clean,
        q_text=q_clean,
    )
    audit(u, f"Exported Multi-Org Portfolio Rollup JSON ({len(target_orgs)} orgs)")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-portfolio-rollup.json"'},
    )


@router.get("/portfolio/export.pdf")
def ui_portfolio_export_pdf(
    org_id: str = "",
    status: str = "",
    expiring_days: int = DEFAULT_EXPIRING_DAYS,
    q: str = "",
    u=Depends(user),
):
    _gate_portfolio(u)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    target_orgs, _ = _web_allowed_orgs(u, req_oid)
    s_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    exp_clean = _clamp_expiring_days(expiring_days)
    q_clean = q.strip()[:120]
    actor = str(u.get("username") or "unknown")
    data = build_portfolio_pdf(
        target_orgs,
        status=s_clean,
        expiring_days=exp_clean,
        q_text=q_clean,
        actor=actor,
    )
    audit(u, f"Exported Multi-Org Portfolio Rollup PDF ({len(target_orgs)} orgs)")
    return Response(
        data,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="mmit-portfolio-rollup.pdf"'},
    )


# ---------------- REST API v1 (/api/v1/portfolio/summary) ----------------

@router.get("/api/v1/portfolio/summary")
def api_portfolio_summary(
    request: Request,
    org_id: Optional[int] = None,
    status: Optional[str] = None,
    expiring_days: Optional[int] = None,
    q: Optional[str] = None,
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")

    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_orgs = {int(org_id)}
    else:
        target_orgs = set(allowed)

    s_clean = (status or "").strip().lower()
    if s_clean and s_clean not in VALID_STATUSES:
        raise ApiError(
            400,
            "invalid_parameter",
            "status must be 'ready', 'attention_required', or 'not_ready'",
        )
    exp_clean = _clamp_expiring_days(DEFAULT_EXPIRING_DAYS if expiring_days is None else expiring_days)
    q_clean = (q or "").strip()[:120]

    res = get_portfolio_rollup(
        target_orgs,
        status=s_clean,
        expiring_days=exp_clean,
        q_text=q_clean,
    )
    resp = apiq.listing_py(request, tok, "portfolio_summary", res["items"], COLS_PORTFOLIO, KEEP_PORTFOLIO)
    payload = json.loads(resp.body)
    payload["summary"] = res["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)
