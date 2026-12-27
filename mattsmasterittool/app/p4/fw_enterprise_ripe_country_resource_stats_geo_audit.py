"""Live Zero-Key RIPE Stat Country-Resource-Stats Sovereign Footprint Auditor.

Queries RIPE NCC's public zero-key RIPE Stat Country-Resource-Stats API over
HTTPS (stat.ripe.net/data/country-resource-stats/data.json?resource=<CC>) over
a rolling 7-day window to audit a country's active global RIS IPv4 prefixes,
IPv6 prefixes, and routed ASNs — flagging national routing blackouts or
sovereign IPv6 adoption gaps for geo-perimeter planning. Supports deterministic
offline snapshots for air-gapped audits and CI.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import html
import http.client
import json
import re
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV192A"
PAGE_TITLE = "RIPE Stat Country-Resource-Stats Sovereign Footprint Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4, ISO 3166-1 Geo-Perimeter Readiness, OMB M-21-07 IPv6"

COLS_RIPE_COUNTRY_RESOURCE_STATS = [
    ("country_code", "Evaluated ISO 3166-1 Alpha-2 Country Code", "text"),
    ("v4_prefixes_ris", "Active Global RIS IPv4 Prefixes", "int"),
    ("v6_prefixes_ris", "Active Global RIS IPv6 Prefixes", "int"),
    ("asns_ris", "Active Global RIS Routed ASNs", "int"),
    ("ipv6_prefix_ratio_pct", "IPv6 Share of Total RIS Prefixes (%)", "num"),
    ("live_queried", "Live RIPE Stat Country-Resource-Stats API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Country Routing & IPv6 Readiness Findings", "list"),
]

_CC_RE = re.compile(r"^[A-Z]{2}$")

_DEFAULT_SAMPLE = {
    "country_code": "LU",
    "min_asns_ris": 10,
    "min_ipv6_ratio_pct": 5.0,
    "live": False,
    "snapshot": {
        "stats": [
            {"v4_prefixes_ris": 1500, "v6_prefixes_ris": 250, "asns_ris": 95, "stats_date": "2026-12-27T00:00:00"},
        ],
    },
}


def _validate_cc(raw: Any) -> str:
    cc = str(raw or "").strip().upper()
    if not _CC_RE.match(cc):
        raise ValueError(f"Invalid ISO 3166-1 alpha-2 country code: {raw!r}")
    return cc


def fetch_ripe_country_resource_stats(country_code: str, timeout: int = 20) -> dict[str, Any]:
    """Fetch live 7-day country-resource-stats from stat.ripe.net (SSRF-locked)."""
    cc = _validate_cc(country_code)
    start = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT00:00:00")
    qs = urllib.parse.urlencode({"resource": cc, "starttime": start})
    path = f"/data/country-resource-stats/data.json?{qs}"
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Accept": "application/json",
                "User-Agent": "MMIT-FW-Audit/1.0",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(524288)
        if resp.status != 200:
            raise RuntimeError(f"RIPE Stat HTTP {resp.status}")
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(parsed, dict) or parsed.get("status") != "ok":
            raise RuntimeError("RIPE Stat returned non-ok status")
        data = parsed.get("data")
        return data if isinstance(data, dict) else {}
    finally:
        conn.close()


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    raw_cc = cfg.get("country_code", "LU")
    min_asns = int(cfg.get("min_asns_ris") if cfg.get("min_asns_ris") is not None else 1)
    min_v6_pct = float(cfg.get("min_ipv6_ratio_pct") if cfg.get("min_ipv6_ratio_pct") is not None else 5.0)
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        cc = _validate_cc(raw_cc)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "country_code": str(raw_cc or ""),
            "v4_prefixes_ris": 0,
            "v6_prefixes_ris": 0,
            "asns_ris": 0,
            "ipv6_prefix_ratio_pct": 0.0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "CRST-00",
                "severity": "critical",
                "title": "Invalid Country Code Format",
                "detail": str(exc),
                "remediation": "Supply a 2-letter ISO 3166-1 alpha-2 country code (e.g., LU, US, DE).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_country_resource_stats(cc)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "country_code": cc,
                "v4_prefixes_ris": 0,
                "v6_prefixes_ris": 0,
                "asns_ris": 0,
                "ipv6_prefix_ratio_pct": 0.0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "CRST-01",
                    "severity": "high",
                    "title": "Live RIPE Stat Country-Resource-Stats Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {cc}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    stats = snap.get("stats") if isinstance(snap.get("stats"), list) else []
    latest = stats[-1] if stats and isinstance(stats[-1], dict) else {}
    v4_ris = max(0, int(latest.get("v4_prefixes_ris") or 0))
    v6_ris = max(0, int(latest.get("v6_prefixes_ris") or 0))
    asns_ris = max(0, int(latest.get("asns_ris") or 0))
    total_pfx = v4_ris + v6_ris
    v6_pct = round((100.0 * v6_ris / total_pfx), 2) if total_pfx > 0 else 0.0

    if not latest or total_pfx == 0:
        findings.append({
            "check_id": "CRST-02",
            "severity": "critical",
            "title": "Zero Active RIS Prefixes Observed for Country (Routing Blackout)",
            "detail": f"Country {cc} returned 0 active RIS IPv4/IPv6 prefixes.",
            "remediation": "Investigate national transit disruption or verify ISO country code.",
        })

    if asns_ris < min_asns:
        findings.append({
            "check_id": "CRST-03",
            "severity": "high",
            "title": "Active Routed Country ASNs Below Policy Floor",
            "detail": f"Country {cc} has {asns_ris} active RIS ASNs, below minimum {min_asns}.",
            "remediation": "Review geo-IP allowlists and regional carrier failover diversity.",
        })

    if total_pfx > 0 and v6_pct < min_v6_pct:
        findings.append({
            "check_id": "CRST-04",
            "severity": "medium",
            "title": "Country IPv6 Prefix Share Below Readiness Threshold",
            "detail": f"Country {cc} IPv6 share is {v6_pct}% ({v6_ris}/{total_pfx}), below {min_v6_pct}%.",
            "remediation": "Plan IPv4/IPv6 dual-stack edge parity and NAT64 fallback for regional peers.",
        })

    sevs = {f["severity"] for f in findings}
    if "critical" in sevs or "high" in sevs:
        status = "fail"
    elif "medium" in sevs:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "country_code": cc,
        "v4_prefixes_ris": v4_ris,
        "v6_prefixes_ris": v6_ris,
        "asns_ris": asns_ris,
        "ipv6_prefix_ratio_pct": v6_pct,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Country**: `{res.get('country_code')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **Active RIS**: `{res.get('v4_prefixes_ris')}` IPv4 / `{res.get('v6_prefixes_ris')}` IPv6 (`{res.get('ipv6_prefix_ratio_pct')}%` v6) | **ASNs**: `{res.get('asns_ris')}`",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (country resource-stats footprint check passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-country-resource-stats", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>Country resource-stats check passed</td><td>Maintain geo-perimeter IPv6 parity</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Country: <code>{html.escape(sample['country_code'])}</code> | ASNs: <strong>{sample['asns_ris']}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-country-resource-stats.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-country-resource-stats/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
