"""Live RIPE Stat Announced Prefixes & BGP Route-Leak/Hijack Visibility Firewall Auditor (FWV170A).

Audits BGP perimeter prefix announcements, unexpected sub-prefix hijack/more-specific leaks,
max-prefix ceiling enforcement, and IRR/RPKI egress prefix filtering.
Supports live zero-key verification against RIPE Stat (`stat.ripe.net/data/announced-prefixes/data.json`).
"""
from __future__ import annotations

import html
import http.client
import json
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_KEY = "fw_enterprise_live_ripe_announced_prefixes_bgp_hijack_fw_auditor"
ROUTE_BASE = "/network/live-ripe-announced-prefixes-bgp-hijack-fw-sec"
API_BASE = "/api/v1/network/live-ripe-announced-prefixes-bgp-hijack-fw-sec"

COLS_LIVE_RIPE_ANNOUNCED_PREFIXES_BGP_HIJACK_FW_SEC = [
    ("asn", "Autonomous System Number audited (e.g. AS64512 or AS13335)", "text"),
    ("observed_prefixes", "Number of announced prefixes observed via RIPE Stat or fixture", "int"),
    ("max_prefix_limit", "Configured eBGP firewall max-prefix threshold", "int"),
    ("strict_prefix_list", "Whether strict egress/ingress BGP prefix-list filtering is enforced", "bool"),
    ("more_specific_guard", "Whether unexpected /24 or /48 sub-prefix leak detection is enabled", "bool"),
    ("live_http_status", "HTTP status code from live RIPE Stat lookup (0 when offline)", "int"),
    ("risk_score", "Computed BGP prefix exposure risk score from 0 to 100", "int"),
    ("severity", "Normalized severity bucket (PASS, LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Concise technical finding and BGP firewall remediation summary", "text"),
]

_ASN_RE = re.compile(r"^AS[0-9]{1,10}$", re.IGNORECASE)


def query_live_ripe_announced_prefixes(asn: str, timeout: float = 10.0) -> dict[str, Any]:
    """Query RIPE Stat announced-prefixes API for an ASN (zero-key)."""
    clean = (asn or "").strip().upper()
    if clean.isdigit():
        clean = f"AS{clean}"
    if not _ASN_RE.match(clean):
        return {"ok": False, "status": 0, "asn": clean, "prefix_count": 0, "sample": [], "error": "invalid asn"}
    qs = urllib.parse.urlencode({"resource": clean})
    conn = http.client.HTTPSConnection("stat.ripe.net", 443, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/announced-prefixes/data.json?{qs}",
            headers={"User-Agent": "MMIT-FW-RIPE-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(2097152).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "status": resp.status, "asn": clean, "prefix_count": 0, "sample": [], "error": f"HTTP {resp.status}"}
        data = json.loads(raw)
        prefixes = (data.get("data") or {}).get("prefixes") or []
        sample = [str(p.get("prefix", "")) for p in prefixes[:5] if isinstance(p, dict)]
        return {
            "ok": True,
            "status": resp.status,
            "asn": clean,
            "prefix_count": len(prefixes),
            "sample": sample,
            "error": "",
        }
    except Exception as exc:
        return {"ok": False, "status": 0, "asn": clean, "prefix_count": 0, "sample": [], "error": str(exc)[:160]}
    finally:
        conn.close()


def _default_fixtures() -> list[dict[str, Any]]:
    return [
        {
            "asn": "AS64512",
            "observed_prefixes": 18,
            "max_prefix_limit": 50,
            "strict_prefix_list": True,
            "more_specific_guard": True,
        },
        {
            "asn": "AS64513",
            "observed_prefixes": 140,
            "max_prefix_limit": 100,
            "strict_prefix_list": True,
            "more_specific_guard": False,
        },
        {
            "asn": "AS64514",
            "observed_prefixes": 420,
            "max_prefix_limit": 0,
            "strict_prefix_list": False,
            "more_specific_guard": False,
        },
    ]


def evaluate_live_ripe_announced_prefixes(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    live_mode = bool(body.get("live_lookup", False))
    entries = body.get("asns")
    if not isinstance(entries, list) or not entries:
        entries = _default_fixtures()

    rows: list[dict[str, Any]] = []
    for item in entries[:50]:
        if isinstance(item, str):
            item = {"asn": item}
        if not isinstance(item, dict):
            continue
        asn = str(item.get("asn", "AS64512")).strip().upper()
        observed = int(item.get("observed_prefixes", 0) or 0)
        max_lim = int(item.get("max_prefix_limit", 0) or 0)
        strict_pl = bool(item.get("strict_prefix_list", True))
        ms_guard = bool(item.get("more_specific_guard", True))
        live_status = 0

        if live_mode and observed == 0:
            res = query_live_ripe_announced_prefixes(asn)
            live_status = int(res.get("status") or 0)
            if res.get("ok"):
                observed = int(res.get("prefix_count") or 0)

        risk = 0
        notes: list[str] = []
        if max_lim <= 0:
            risk += 35
            notes.append("No eBGP max-prefix ceiling configured on perimeter firewall")
        elif observed > max_lim:
            risk += 30
            notes.append(f"Observed prefixes ({observed}) exceed configured max-prefix ceiling ({max_lim})")
        if not strict_pl:
            risk += 35
            notes.append("Strict BGP egress/ingress prefix-list filtering disabled")
        if not ms_guard:
            risk += 25
            notes.append("More-specific sub-prefix hijack/leak guard disabled")

        risk = min(100, risk)
        if risk >= 75:
            sev = "CRITICAL"
        elif risk >= 50:
            sev = "HIGH"
        elif risk >= 25:
            sev = "MEDIUM"
        elif risk > 0:
            sev = "LOW"
        else:
            sev = "PASS"

        rows.append(
            {
                "asn": asn,
                "observed_prefixes": observed,
                "max_prefix_limit": max_lim,
                "strict_prefix_list": strict_pl,
                "more_specific_guard": ms_guard,
                "live_http_status": live_status,
                "risk_score": risk,
                "severity": sev,
                "finding": "; ".join(notes) if notes else "BGP announced prefixes within ceiling with strict prefix-list and sub-prefix guard",
            }
        )

    critical_count = sum(1 for r in rows if r["severity"] == "CRITICAL")
    high_count = sum(1 for r in rows if r["severity"] == "HIGH")
    avg_risk = round(sum(r["risk_score"] for r in rows) / max(1, len(rows)), 1)
    return {
        "module": MODULE_KEY,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "live_lookup": live_mode,
        "summary": {
            "total_asns": len(rows),
            "critical": critical_count,
            "high": high_count,
            "average_risk": avg_risk,
        },
        "rows": rows,
    }


def _render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Live RIPE Stat Announced Prefixes & BGP Route-Leak/Hijack Visibility Audit",
        "",
        f"- ASNs Audited: {s['total_asns']} | Critical: {s['critical']} | High: {s['high']} | Avg Risk: {s['average_risk']}",
        "",
        "| ASN | Observed Prefixes | Max-Prefix Limit | Strict Prefix-List | Sub-Prefix Guard | Risk | Severity | Finding |",
        "| --- | ---: | ---: | --- | --- | ---: | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['asn']} | {r['observed_prefixes']} | {r['max_prefix_limit']} | {r['strict_prefix_list']} | "
            f"{r['more_specific_guard']} | {r['risk_score']} | {r['severity']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(ROUTE_BASE, response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    report = evaluate_live_ripe_announced_prefixes({})
    s = report["summary"]
    rows_html = "".join(
        "<tr>"
        f"<td>{html.escape(str(r['asn']))}</td>"
        f"<td>{r['observed_prefixes']}</td>"
        f"<td>{r['max_prefix_limit']}</td>"
        f"<td>{r['strict_prefix_list']}</td>"
        f"<td>{r['more_specific_guard']}</td>"
        f"<td>{r['risk_score']}</td>"
        f"<td>{html.escape(str(r['severity']))}</td>"
        f"<td>{html.escape(str(r['finding']))}</td>"
        "</tr>"
        for r in report["rows"]
    )
    page = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>Live RIPE Stat Announced Prefixes &amp; BGP Hijack Visibility Auditor</title></head><body>"
        "<main><h1>Live RIPE Stat Announced Prefixes &amp; BGP Hijack Visibility Auditor</h1>"
        f"<p>ASNs: {s['total_asns']} | Critical: {s['critical']} | High: {s['high']} | Avg Risk: {s['average_risk']}</p>"
        f"<p><a href=\"{ROUTE_BASE}/report.md\">Export Markdown Report</a></p>"
        "<table><thead><tr>"
        "<th scope=\"col\">ASN</th><th scope=\"col\">Observed</th><th scope=\"col\">Max-Prefix</th>"
        "<th scope=\"col\">Strict Prefix-List</th><th scope=\"col\">Sub-Prefix Guard</th>"
        "<th scope=\"col\">Risk</th><th scope=\"col\">Severity</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{rows_html}</tbody></table></main></body></html>"
    )
    return HTMLResponse(page)


@router.get(f"{ROUTE_BASE}/report.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(_render_markdown(evaluate_live_ripe_announced_prefixes({})), media_type="text/markdown")


@router.post(f"{API_BASE}/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _orgs = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(evaluate_live_ripe_announced_prefixes(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
