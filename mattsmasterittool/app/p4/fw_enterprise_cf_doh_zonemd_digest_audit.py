"""FWV251A: Live Cloudflare DoH ZONEMD (RFC 8976) DNS Zone Digest Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=ZONEMD``)
with SSRF host lock and checks RFC 8976 ``ZONEMD`` records for unauthenticated
DNSSEC (``AD=False`` — required to authenticate zone digests) and unsupported
scheme/hash algorithms (must be scheme 1 SIMPLE and hash 1 SHA-384 or 2 SHA-512).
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
    ("zonemd_count", "Number of ZONEMD answer records returned", "int"),
    ("invalid_records", "ZONEMD records with unsupported scheme/hash or malformed digest", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag (required for RFC 8976)", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_zonemd(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=ZONEMD", headers={"Accept": "application/dns-json"})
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


def evaluate_zonemd_records(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 63
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    invalid = 0

    for ans in answers:
        parts = str(ans.get("data") or "").strip().split()
        if len(parts) < 4 or parts[1] != "1" or parts[2] not in {"1", "2"}:
            invalid += 1
            findings.append({
                "code": "ZONEMD_UNSUPPORTED_SCHEME_OR_HASH",
                "severity": "medium",
                "detail": f"ZONEMD record on {dom} uses unsupported scheme/hash: {' '.join(parts[:3])}.",
                "remediation": "Publish RFC 8976 ZONEMD with scheme 1 (SIMPLE) and hash 1 (SHA-384) or 2 (SHA-512).",
            })

    if answers and not ad_flag:
        findings.append({
            "code": "ZONEMD_UNSIGNED_ZONE",
            "severity": "high",
            "detail": f"ZONEMD records exist on {dom} without DNSSEC AD validation.",
            "remediation": "Sign the authoritative DNS zone with DNSSEC so ZONEMD digests are authenticated.",
        })
    elif not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} ZONEMD lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC.",
        })

    if any(f["severity"] == "high" for f in findings):
        sev = "high"
    elif invalid > 0:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_zonemd_digest.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "zonemd_count": len(answers),
        "invalid_records": invalid,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH ZONEMD Zone Digest Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **ZONEMD Records:** {report['zonemd_count']} (Invalid: {report['invalid_records']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean ZONEMD posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-zonemd-digest/audit")
async def api_audit_cf_doh_zonemd(request: Request) -> JSONResponse:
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
            result = evaluate_zonemd_records(domain, doh_payload)
        else:
            live = fetch_cf_doh_zonemd(domain)
            result = evaluate_zonemd_records(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-zonemd-digest/audit.md")
async def ui_audit_cf_doh_zonemd_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_zonemd_records(domain, doh_payload)
    else:
        live = fetch_cf_doh_zonemd(domain)
        result = evaluate_zonemd_records(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
