"""FWV244A: Live Cloudflare DoH CERT (RFC 4398) PKI Record Exposure Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=CERT``)
with SSRF host lock and checks RFC 4398 ``CERT`` records for deprecated
signing algorithms (DSA/RSA-SHA1) and public PKI/PGP exposure, plus DNSSEC
``AD`` validation.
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
_WEAK_ALGS = {"1", "3", "5", "6", "7", "RSAMD5", "DSA", "RSASHA1", "DSA-NSEC3-SHA1", "RSASHA1-NSEC3-SHA1"}

OUTPUT_COLUMNS = [
    ("domain", "Audited domain name", "text"),
    ("cert_count", "Number of CERT answer records returned", "int"),
    ("weak_alg_certs", "CERT records using deprecated RSA-SHA1/DSA algorithms", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_cert(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=CERT", headers={"Accept": "application/dns-json"})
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


def evaluate_cert_records(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 37
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    weak_algs = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        parts = rdata.split()
        alg = parts[2].upper() if len(parts) >= 3 else ""
        if alg in _WEAK_ALGS:
            weak_algs += 1
            findings.append({
                "code": "CERT_WEAK_ALGORITHM",
                "severity": "high",
                "detail": f"RFC 4398 CERT record uses deprecated algorithm {alg}: {rdata[:100]}.",
                "remediation": "Re-issue DNS CERT records using ECDSA P-256 (13) or Ed25519 (15) or remove legacy CERT RRs.",
            })
        elif rdata:
            findings.append({
                "code": "CERT_RECORD_PUBLISHED",
                "severity": "low",
                "detail": f"RFC 4398 CERT record published for {dom}: {rdata[:100]}.",
                "remediation": "Verify public DNS CERT publishing is intentional and covered by DNSSEC.",
            })

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} CERT lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC.",
        })

    if weak_algs > 0:
        sev = "high"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_cert_pki.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "cert_count": len(answers),
        "weak_alg_certs": weak_algs,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH CERT PKI Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **CERT Records:** {report['cert_count']} (Weak algorithms: {report['weak_alg_certs']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean CERT posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-cert-pki/audit")
async def api_audit_cf_doh_cert(request: Request) -> JSONResponse:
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
            result = evaluate_cert_records(domain, doh_payload)
        else:
            live = fetch_cf_doh_cert(domain)
            result = evaluate_cert_records(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-cert-pki/audit.md")
async def ui_audit_cf_doh_cert_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_cert_records(domain, doh_payload)
    else:
        live = fetch_cf_doh_cert(domain)
        result = evaluate_cert_records(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
