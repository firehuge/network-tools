"""FWV245A: Live Cloudflare DoH SVCB (RFC 9460) Edge Service-Binding Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=SVCB``)
with SSRF host lock and checks RFC 9460 ``SVCB`` records for HTTP/1.1-only
ALPN, missing Encrypted Client Hello (``ech``), and DNSSEC ``AD`` status.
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
_DOMAIN_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$")
_MAX_BYTES = 262_144

OUTPUT_COLUMNS = [
    ("domain", "Audited domain or service query name", "text"),
    ("svcb_count", "Number of SVCB answer records returned", "int"),
    ("legacy_alpn_records", "SVCB records advertising HTTP/1.1 without h2/h3", "int"),
    ("missing_ech_records", "SVCB ServiceMode records lacking ech parameter", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_svcb(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=SVCB", headers={"Accept": "application/dns-json"})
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


def evaluate_svcb_records(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 64
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    legacy_alpn = 0
    missing_ech = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        low = rdata.lower()
        parts = low.split()
        prio = parts[0] if parts else "0"
        if prio != "0":
            if "alpn=" in low and ("h2" not in low and "h3" not in low):
                legacy_alpn += 1
                findings.append({
                    "code": "SVCB_LEGACY_ALPN_ONLY",
                    "severity": "medium",
                    "detail": f"SVCB ServiceMode record lacks h2/h3 ALPN: {rdata[:120]}.",
                    "remediation": "Advertise modern HTTP/2 (h2) and HTTP/3 (h3) ALPN tokens in SVCB.",
                })
            if "ech=" not in low:
                missing_ech += 1
                findings.append({
                    "code": "SVCB_ECH_MISSING",
                    "severity": "low",
                    "detail": f"SVCB ServiceMode record does not advertise Encrypted Client Hello (ech): {rdata[:120]}.",
                    "remediation": "Publish ECHConfigList in SVCB records to encrypt TLS SNI.",
                })

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} SVCB lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC.",
        })

    if legacy_alpn > 0:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_svcb_edge.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "svcb_count": len(answers),
        "legacy_alpn_records": legacy_alpn,
        "missing_ech_records": missing_ech,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH SVCB Edge Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **SVCB Records:** {report['svcb_count']} (Legacy ALPN: {report['legacy_alpn_records']} | Missing ECH: {report['missing_ech_records']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean SVCB posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-svcb-edge/audit")
async def api_audit_cf_doh_svcb(request: Request) -> JSONResponse:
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
            result = evaluate_svcb_records(domain, doh_payload)
        else:
            live = fetch_cf_doh_svcb(domain)
            result = evaluate_svcb_records(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-svcb-edge/audit.md")
async def ui_audit_cf_doh_svcb_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_svcb_records(domain, doh_payload)
    else:
        live = fetch_cf_doh_svcb(domain)
        result = evaluate_svcb_records(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
