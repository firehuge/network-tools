"""Live Zero-Key RIPE Stat Prefix-Size-Distribution & BGP Deaggregation Auditor.

Queries RIPE NCC's public zero-key RIPE Stat Prefix-Size-Distribution API over
HTTPS (stat.ripe.net/data/prefix-size-distribution/data.json?resource=AS<n>) to
analyze an ASN's IPv4 and IPv6 announced prefix-length histogram, flagging
excessive /24 or /48 BGP deaggregation (DFZ table bloat & more-specific hijack
surface), missing IPv6 dual-stack origination, and unannounced ASNs. Supports
deterministic offline snapshots for air-gapped CI.
"""
from __future__ import annotations

import html
import http.client
import json
import re
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV196A"
PAGE_TITLE = "RIPE Stat Prefix-Size-Distribution & BGP Deaggregation Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4, RFC 7454 BGP Aggregation Hygiene, BCP 194"

COLS_RIPE_PREFIX_SIZE_DIST = [
    ("asn", "Evaluated Autonomous System Number", "text"),
    ("ipv4_total_prefixes", "Total Announced IPv4 Prefixes", "int"),
    ("ipv4_slash24_count", "Announced IPv4 /24 Prefix Count", "int"),
    ("ipv4_slash24_pct", "IPv4 /24 Deaggregation Share (%)", "num"),
    ("ipv6_total_prefixes", "Total Announced IPv6 Prefixes", "int"),
    ("ipv6_slash48_count", "Announced IPv6 /48 Prefix Count", "int"),
    ("live_queried", "Live RIPE Stat Prefix-Size API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "BGP Deaggregation & Dual-Stack Findings", "list"),
]

_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.I)

_DEFAULT_SAMPLE = {
    "asn": "AS64512",
    "max_v4_slash24_pct": 85.0,
    "require_ipv6": True,
    "live": False,
    "snapshot": {
        "ipv4": [{"size": 20, "count": 4}, {"size": 22, "count": 2}, {"size": 24, "count": 4}],
        "ipv6": [{"size": 32, "count": 1}, {"size": 48, "count": 2}],
    },
}


def _normalize_asn(raw: str) -> str:
    m = _ASN_RE.match(str(raw or "").strip())
    if not m:
        raise ValueError(f"Invalid ASN: {raw!r}")
    num = int(m.group(1))
    if num <= 0 or num > 4294967295:
        raise ValueError(f"ASN out of 32-bit range: {num}")
    return f"AS{num}"


def fetch_ripe_prefix_size_dist(asn: str, timeout: int = 20) -> dict[str, Any]:
    """Fetch live prefix-size-distribution from stat.ripe.net (SSRF-locked)."""
    clean_asn = _normalize_asn(asn)
    path = f"/data/prefix-size-distribution/data.json?{urllib.parse.urlencode({'resource': clean_asn})}"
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
        raw = resp.read(1048576)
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
    raw_asn = str(cfg.get("asn") or "AS64512").strip()
    max_v4_24_pct = float(cfg.get("max_v4_slash24_pct") if cfg.get("max_v4_slash24_pct") is not None else 95.0)
    require_ipv6 = bool(cfg.get("require_ipv6", True))
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        asn = _normalize_asn(raw_asn)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "asn": raw_asn,
            "ipv4_total_prefixes": 0,
            "ipv4_slash24_count": 0,
            "ipv4_slash24_pct": 0.0,
            "ipv6_total_prefixes": 0,
            "ipv6_slash48_count": 0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "PSZD-00",
                "severity": "critical",
                "title": "Invalid ASN Format",
                "detail": str(exc),
                "remediation": "Supply a valid 16-bit or 32-bit ASN (e.g., AS13335).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_prefix_size_dist(asn)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "asn": asn,
                "ipv4_total_prefixes": 0,
                "ipv4_slash24_count": 0,
                "ipv4_slash24_pct": 0.0,
                "ipv6_total_prefixes": 0,
                "ipv6_slash48_count": 0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "PSZD-01",
                    "severity": "high",
                    "title": "Live RIPE Stat Prefix-Size-Distribution Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {asn}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    v4_rows = snap.get("ipv4") if isinstance(snap.get("ipv4"), list) else []
    v6_rows = snap.get("ipv6") if isinstance(snap.get("ipv6"), list) else []

    v4_total = 0
    v4_24 = 0
    for row in v4_rows:
        if not isinstance(row, dict):
            continue
        sz = int(row.get("size") or 0)
        cnt = int(row.get("count") or 0)
        v4_total += cnt
        if sz == 24:
            v4_24 += cnt

    v6_total = 0
    v6_48 = 0
    for row in v6_rows:
        if not isinstance(row, dict):
            continue
        sz = int(row.get("size") or 0)
        cnt = int(row.get("count") or 0)
        v6_total += cnt
        if sz == 48:
            v6_48 += cnt

    v4_24_pct = round((v4_24 / v4_total) * 100.0, 2) if v4_total > 0 else 0.0

    if v4_total == 0 and v6_total == 0:
        findings.append({
            "check_id": "PSZD-02",
            "severity": "critical",
            "title": "ASN Announces Zero IPv4/IPv6 Prefixes in Global DFZ",
            "detail": f"{asn} shows 0 IPv4 and 0 IPv6 prefixes in RIPE RIS prefix-size distribution.",
            "remediation": "Verify eBGP edge sessions and RPKI ROA validity for originated prefixes.",
        })

    if v4_total >= 5 and v4_24_pct > max_v4_24_pct:
        findings.append({
            "check_id": "PSZD-03",
            "severity": "high",
            "title": "Excessive IPv4 /24 BGP Deaggregation Detected",
            "detail": f"{asn} announces {v4_24}/{v4_total} IPv4 prefixes ({v4_24_pct}%) as /24s (threshold {max_v4_24_pct}%).",
            "remediation": "Aggregate contiguous /24 announcements into parent supernets with RPKI maxLength alignment.",
        })

    if require_ipv6 and v4_total > 0 and v6_total == 0:
        findings.append({
            "check_id": "PSZD-04",
            "severity": "medium",
            "title": "Missing IPv6 Dual-Stack BGP Origination (IPv4-Only ASN)",
            "detail": f"{asn} originates {v4_total} IPv4 prefixes but 0 IPv6 prefixes.",
            "remediation": "Deploy dual-stack IPv6 eBGP origination with matching firewall IPv6 security policies.",
        })

    if any(f["severity"] in ("critical", "high") for f in findings):
        status = "fail"
    elif findings:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "asn": asn,
        "ipv4_total_prefixes": v4_total,
        "ipv4_slash24_count": v4_24,
        "ipv4_slash24_pct": v4_24_pct,
        "ipv6_total_prefixes": v6_total,
        "ipv6_slash48_count": v6_48,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **ASN**: `{res.get('asn')}` | **IPv4**: `{res.get('ipv4_total_prefixes')}` (`/24`: `{res.get('ipv4_slash24_count')}`, `{res.get('ipv4_slash24_pct')}%`) | **IPv6**: `{res.get('ipv6_total_prefixes')}` (`/48`: `{res.get('ipv6_slash48_count')}`)",
        f"- **Status**: `{res.get('status')}` | **Live**: `{res.get('live_queried')}` | **Standards**: {STANDARDS}",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (BGP prefix-size distribution and dual-stack posture healthy).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} ({f['remediation']})")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-prefix-size-dist", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>Prefix-size distribution healthy</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>ASN: <code>{html.escape(sample['asn'])}</code> | IPv4: <strong>{sample['ipv4_total_prefixes']}</strong> | IPv6: <strong>{sample['ipv6_total_prefixes']}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-prefix-size-dist.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-prefix-size-dist/audit")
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
