"""FWV246A: Live Cloudflare DoH CDS (RFC 7344) DNSSEC Child-DS Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=CDS``)
with SSRF host lock and checks RFC 7344 ``CDS`` records for weak SHA-1 digest
(type 1), deprecated RSA-SHA1/DSA algorithms, and DNSSEC ``AD`` status.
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
_WEAK_ALGS = {"1", "3", "5", "6", "7"}

OUTPUT_COLUMNS = [
    ("domain", "Audited domain name", "text"),
    ("cds_count", "Number of CDS answer records returned", "int"),
    ("weak_digest_records", "CDS records using SHA-1 digest type 1", "int"),
    ("weak_alg_records", "CDS records using legacy RSA-SHA1 or DSA algorithms", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_cds(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=CDS", headers={"Accept": "application/dns-json"})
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


def evaluate_cds_records(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 59
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    weak_dig = 0
    weak_alg = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        parts = rdata.split()
        # RFC 7344 CDS format: <keytag> <algorithm> <digest_type> <digest>
        if len(parts) >= 3:
            alg, dig = parts[1], parts[2]
            if dig == "1":
                weak_dig += 1
                findings.append({
                    "code": "CDS_SHA1_DIGEST",
                    "severity": "high",
                    "detail": f"CDS record uses deprecated SHA-1 digest (type 1): {rdata[:96]}.",
                    "remediation": "Publish SHA-256 (digest type 2) or SHA-384 (type 4) CDS records.",
                })
            if alg in _WEAK_ALGS:
                weak_alg += 1
                findings.append({
                    "code": "CDS_WEAK_ALGORITHM",
                    "severity": "high",
                    "detail": f"CDS record references deprecated DNSSEC algorithm {alg}.",
                    "remediation": "Migrate zone DNSSEC signing to ECDSA P-256 (alg 13) or Ed25519 (alg 15).",
                })

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} CDS lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC.",
        })

    if weak_dig > 0 or weak_alg > 0:
        sev = "high"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_cds_dnssec.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "cds_count": len(answers),
        "weak_digest_records": weak_dig,
        "weak_alg_records": weak_alg,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH CDS DNSSEC Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **CDS Records:** {report['cds_count']} (Weak Digest: {report['weak_digest_records']} | Weak Alg: {report['weak_alg_records']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean CDS posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-cds-dnssec/audit")
async def api_audit_cf_doh_cds(request: Request) -> JSONResponse:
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
            result = evaluate_cds_records(domain, doh_payload)
        else:
            live = fetch_cf_doh_cds(domain)
            result = evaluate_cds_records(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-cds-dnssec/audit.md")
async def ui_audit_cf_doh_cds_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_cds_records(domain, doh_payload)
    else:
        live = fetch_cf_doh_cds(domain)
        result = evaluate_cds_records(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
