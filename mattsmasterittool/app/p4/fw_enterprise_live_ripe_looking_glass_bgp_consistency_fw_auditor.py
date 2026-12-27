"""Live RIPE Stat BGP Looking Glass & Multi-Vantage Route Consistency Firewall Auditor (FWV171A).

Audits BGP route propagation consistency across global Route Collectors (RRCs), detects
split-view hijacks, AS-path prepending anomalies, and missing RPKI/origin consistency.
Supports live zero-key verification against RIPE Stat (`stat.ripe.net/data/looking-glass/data.json`).
"""
from __future__ import annotations

import html
import http.client
import ipaddress
import json
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_KEY = "fw_enterprise_live_ripe_looking_glass_bgp_consistency_fw_auditor"
ROUTE_BASE = "/network/live-ripe-looking-glass-bgp-consistency-fw-sec"
API_BASE = "/api/v1/network/live-ripe-looking-glass-bgp-consistency-fw-sec"

COLS_LIVE_RIPE_LOOKING_GLASS_BGP_CONSISTENCY_FW_SEC = [
    ("prefix", "IPv4 or IPv6 CIDR prefix audited", "text"),
    ("rrc_count", "Number of global RIPE RIS Route Collectors observing the prefix", "int"),
    ("distinct_origins", "Number of distinct originating ASNs seen across collectors", "int"),
    ("as_path_max_len", "Maximum observed AS-path length across vantage points", "int"),
    ("moas_authorized", "Whether Multi-Origin AS (MOAS) is explicitly authorized in policy", "bool"),
    ("live_http_status", "HTTP status code from live RIPE Stat Looking Glass lookup (0 when offline)", "int"),
    ("risk_score", "Computed multi-vantage BGP route risk score from 0 to 100", "int"),
    ("severity", "Normalized severity bucket (PASS, LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Concise technical finding and BGP firewall remediation summary", "text"),
]


def query_live_ripe_looking_glass(prefix: str, timeout: float = 10.0) -> dict[str, Any]:
    """Query RIPE Stat Looking Glass API for a CIDR prefix (zero-key)."""
    clean = (prefix or "").strip()
    try:
        net = ipaddress.ip_network(clean, strict=False)
        clean = str(net)
    except ValueError:
        return {"ok": False, "status": 0, "prefix": clean, "rrc_count": 0, "distinct_origins": 0, "max_as_path": 0, "error": "invalid prefix"}
    qs = urllib.parse.urlencode({"resource": clean})
    conn = http.client.HTTPSConnection("stat.ripe.net", 443, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/looking-glass/data.json?{qs}",
            headers={"User-Agent": "MMIT-FW-LG-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(2097152).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "status": resp.status, "prefix": clean, "rrc_count": 0, "distinct_origins": 0, "max_as_path": 0, "error": f"HTTP {resp.status}"}
        data = json.loads(raw)
        rrcs = (data.get("data") or {}).get("rrcs") or []
        origins: set[str] = set()
        max_len = 0
        for rrc in rrcs:
            for peer in (rrc.get("peers") or []):
                as_path = str(peer.get("as_path", "")).split()
                if as_path:
                    origins.add(as_path[-1])
                    max_len = max(max_len, len(as_path))
        return {
            "ok": True,
            "status": resp.status,
            "prefix": clean,
            "rrc_count": len(rrcs),
            "distinct_origins": len(origins),
            "max_as_path": max_len,
            "error": "",
        }
    except Exception as exc:
        return {"ok": False, "status": 0, "prefix": clean, "rrc_count": 0, "distinct_origins": 0, "max_as_path": 0, "error": str(exc)[:160]}
    finally:
        conn.close()


def _default_fixtures() -> list[dict[str, Any]]:
    return [
        {"prefix": "192.0.2.0/24", "rrc_count": 23, "distinct_origins": 1, "as_path_max_len": 5, "moas_authorized": False},
        {"prefix": "198.51.100.0/24", "rrc_count": 12, "distinct_origins": 2, "as_path_max_len": 7, "moas_authorized": False},
        {"prefix": "203.0.113.0/24", "rrc_count": 3, "distinct_origins": 3, "as_path_max_len": 14, "moas_authorized": False},
    ]


def evaluate_live_ripe_looking_glass(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    live_mode = bool(body.get("live_lookup", False))
    entries = body.get("prefixes")
    if not isinstance(entries, list) or not entries:
        entries = _default_fixtures()

    rows: list[dict[str, Any]] = []
    for item in entries[:50]:
        if isinstance(item, str):
            item = {"prefix": item}
        if not isinstance(item, dict):
            continue
        prefix = str(item.get("prefix", "192.0.2.0/24")).strip()
        rrc_count = int(item.get("rrc_count", 0) or 0)
        distinct_origins = int(item.get("distinct_origins", 0) or 0)
        max_len = int(item.get("as_path_max_len", 0) or 0)
        moas_auth = bool(item.get("moas_authorized", False))
        live_status = 0

        if live_mode and rrc_count == 0:
            res = query_live_ripe_looking_glass(prefix)
            live_status = int(res.get("status") or 0)
            if res.get("ok"):
                rrc_count = int(res.get("rrc_count") or 0)
                distinct_origins = int(res.get("distinct_origins") or 0)
                max_len = int(res.get("max_as_path") or 0)

        risk = 0
        notes: list[str] = []
        if rrc_count < 10:
            risk += 35
            notes.append(f"Low global BGP visibility ({rrc_count} RRCs); possible route blackhole or localized hijack")
        if distinct_origins > 1 and not moas_auth:
            risk += 45
            notes.append(f"Unauthorized MOAS detected ({distinct_origins} distinct origin ASNs)")
        if max_len > 10:
            risk += 20
            notes.append(f"Excessive AS-path length ({max_len} hops) indicates sub-optimal or looped announcement")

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
                "prefix": prefix,
                "rrc_count": rrc_count,
                "distinct_origins": distinct_origins,
                "as_path_max_len": max_len,
                "moas_authorized": moas_auth,
                "live_http_status": live_status,
                "risk_score": risk,
                "severity": sev,
                "finding": "; ".join(notes) if notes else "Single-origin global BGP visibility consistent across route collectors",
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
            "total_prefixes": len(rows),
            "critical": critical_count,
            "high": high_count,
            "average_risk": avg_risk,
        },
        "rows": rows,
    }


def _render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Live RIPE Stat BGP Looking Glass & Multi-Vantage Route Consistency Audit",
        "",
        f"- Prefixes Audited: {s['total_prefixes']} | Critical: {s['critical']} | High: {s['high']} | Avg Risk: {s['average_risk']}",
        "",
        "| Prefix | RRCs | Distinct Origins | Max AS-Path | MOAS Auth | Risk | Severity | Finding |",
        "| --- | ---: | ---: | ---: | --- | ---: | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['prefix']} | {r['rrc_count']} | {r['distinct_origins']} | {r['as_path_max_len']} | "
            f"{r['moas_authorized']} | {r['risk_score']} | {r['severity']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(ROUTE_BASE, response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    report = evaluate_live_ripe_looking_glass({})
    s = report["summary"]
    rows_html = "".join(
        "<tr>"
        f"<td>{html.escape(str(r['prefix']))}</td>"
        f"<td>{r['rrc_count']}</td>"
        f"<td>{r['distinct_origins']}</td>"
        f"<td>{r['as_path_max_len']}</td>"
        f"<td>{r['risk_score']}</td>"
        f"<td>{html.escape(str(r['severity']))}</td>"
        f"<td>{html.escape(str(r['finding']))}</td>"
        "</tr>"
        for r in report["rows"]
    )
    page = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>Live RIPE Stat BGP Looking Glass Consistency Auditor</title></head><body>"
        "<main><h1>Live RIPE Stat BGP Looking Glass &amp; Multi-Vantage Route Consistency Auditor</h1>"
        f"<p>Prefixes: {s['total_prefixes']} | Critical: {s['critical']} | High: {s['high']} | Avg Risk: {s['average_risk']}</p>"
        f"<p><a href=\"{ROUTE_BASE}/report.md\">Export Markdown Report</a></p>"
        "<table><thead><tr>"
        "<th scope=\"col\">Prefix</th><th scope=\"col\">RRCs</th><th scope=\"col\">Origins</th>"
        "<th scope=\"col\">Max AS-Path</th><th scope=\"col\">Risk</th><th scope=\"col\">Severity</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{rows_html}</tbody></table></main></body></html>"
    )
    return HTMLResponse(page)


@router.get(f"{ROUTE_BASE}/report.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(_render_markdown(evaluate_live_ripe_looking_glass({})), media_type="text/markdown")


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
    return JSONResponse(evaluate_live_ripe_looking_glass(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
