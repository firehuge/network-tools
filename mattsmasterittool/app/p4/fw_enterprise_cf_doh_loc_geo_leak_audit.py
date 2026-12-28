"""FWV242A: Live Cloudflare DoH LOC (RFC 1876) Physical Geolocation Leak Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=LOC``)
with SSRF host lock and checks whether an authoritative zone publishes RFC 1876
``LOC`` GPS coordinates exposing physical data-center or office locations,
alongside DNSSEC ``AD`` validation.
"""
from __future__ import annotations

import http.client
import json
import re
import time
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_CF_DOH_HOST = "cloudflare-dns.com"
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_MAX_BYTES = 262_144

OUTPUT_COLUMNS = [
    ("domain", "Audited domain name", "text"),
    ("loc_count", "Number of LOC records returned", "int"),
    ("precise_geo_leaks", "LOC records publishing physical GPS coordinates", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_loc(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=LOC",
            headers={"Accept": "application/dns-json"},
        )
        resp = conn.getresponse()
        raw = resp.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise ValueError("Cloudflare DoH response exceeded size limit")
        status = resp.status
    finally:
        conn.close()
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    data = json.loads(raw.decode("utf-8", errors="replace")) if status == 200 else {}
    return {"domain": dom, "http_status": status, "elapsed_ms": elapsed_ms, "payload": data}


def evaluate_loc_exposure(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 29
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    precise = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        if rdata:
            precise += 1
            findings.append({
                "code": "LOC_PHYSICAL_GEO_EXPOSED",
                "severity": "medium",
                "detail": f"RFC 1876 LOC record exposes physical coordinates: {rdata[:120]}.",
                "remediation": "Remove public DNS LOC records unless physical site disclosure is intentionally approved.",
            })

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} LOC lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC.",
        })

    if precise > 0:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_loc_geo_leak.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "loc_count": len(answers),
        "precise_geo_leaks": precise,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH LOC Geolocation Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **LOC Records:** {report['loc_count']} (Precise geo leaks: {report['precise_geo_leaks']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean LOC posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-loc-geo-leak/audit")
async def api_audit_cf_doh_loc(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    domain = str(payload.get("domain") or "example.com")
    doh_payload = payload.get("doh_payload")
    try:
        if isinstance(doh_payload, dict):
            result = evaluate_loc_exposure(domain, doh_payload)
        else:
            live = fetch_cf_doh_loc(domain)
            result = evaluate_loc_exposure(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-loc-geo-leak/audit.md")
async def ui_audit_cf_doh_loc_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    domain = str(payload.get("domain") or "example.com")
    doh_payload = payload.get("doh_payload")
    if isinstance(doh_payload, dict):
        result = evaluate_loc_exposure(domain, doh_payload)
    else:
        live = fetch_cf_doh_loc(domain)
        result = evaluate_loc_exposure(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
