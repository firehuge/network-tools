"""FWV247A: Live Cloudflare DoH CDNSKEY (RFC 7344) Child-DNSKEY Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=CDNSKEY``)
with SSRF host lock and checks RFC 7344 ``CDNSKEY`` records for deprecated
signing algorithms, non-KSK flags, and DNSSEC ``AD`` status.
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
    ("cdnskey_count", "Number of CDNSKEY answer records returned", "int"),
    ("weak_alg_records", "CDNSKEY records using legacy RSA-SHA1 or DSA algorithms", "int"),
    ("non_ksk_records", "CDNSKEY records not setting KSK flag 257 (excluding delete 0)", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_cdnskey(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=CDNSKEY", headers={"Accept": "application/dns-json"})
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


def evaluate_cdnskey_records(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 60
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    weak_alg = 0
    non_ksk = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        parts = rdata.split()
        # RFC 7344 CDNSKEY format: <flags> <protocol> <algorithm> <public_key>
        if len(parts) >= 3:
            flags, alg = parts[0], parts[2]
            if alg in _WEAK_ALGS:
                weak_alg += 1
                findings.append({
                    "code": "CDNSKEY_WEAK_ALGORITHM",
                    "severity": "high",
                    "detail": f"CDNSKEY record uses deprecated DNSSEC algorithm {alg}.",
                    "remediation": "Sign zone with ECDSA P-256 (alg 13) or Ed25519 (alg 15).",
                })
            if flags not in {"257", "0"}:
                non_ksk += 1
                findings.append({
                    "code": "CDNSKEY_NON_KSK_FLAG",
                    "severity": "medium",
                    "detail": f"CDNSKEY record uses non-KSK flags={flags} instead of 257.",
                    "remediation": "Publish CDNSKEY with Secure Entry Point (KSK) flag 257.",
                })

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} CDNSKEY lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC.",
        })

    if weak_alg > 0:
        sev = "high"
    elif non_ksk > 0:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_cdnskey_dnssec.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "cdnskey_count": len(answers),
        "weak_alg_records": weak_alg,
        "non_ksk_records": non_ksk,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH CDNSKEY DNSSEC Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **CDNSKEY Records:** {report['cdnskey_count']} (Weak Alg: {report['weak_alg_records']} | Non-KSK: {report['non_ksk_records']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean CDNSKEY posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-cdnskey-dnssec/audit")
async def api_audit_cf_doh_cdnskey(request: Request) -> JSONResponse:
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
            result = evaluate_cdnskey_records(domain, doh_payload)
        else:
            live = fetch_cf_doh_cdnskey(domain)
            result = evaluate_cdnskey_records(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-cdnskey-dnssec/audit.md")
async def ui_audit_cf_doh_cdnskey_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_cdnskey_records(domain, doh_payload)
    else:
        live = fetch_cf_doh_cdnskey(domain)
        result = evaluate_cdnskey_records(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
