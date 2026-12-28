"""FWV252A: Live Cloudflare DoH IPSECKEY (RFC 4025) Opportunistic IPsec Gateway Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=IPSECKEY``)
with SSRF host lock and checks RFC 4025 ``IPSECKEY`` records for unauthenticated
DNSSEC (``AD=False`` — mandatory to prevent MITM key substitution) and deprecated
DSA/RSA-weak algorithm identifiers (algorithm 1 DSA).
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
    ("ipseckey_count", "Number of IPSECKEY answer records returned", "int"),
    ("weak_algorithm_records", "IPSECKEY records using deprecated DSA (alg 1) or malformed fields", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag (required for RFC 4025)", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_ipseckey(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=IPSECKEY", headers={"Accept": "application/dns-json"})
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


def evaluate_ipseckey_records(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 45
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    weak_alg = 0

    for ans in answers:
        parts = str(ans.get("data") or "").strip().split()
        if len(parts) < 4 or parts[2] == "1":
            weak_alg += 1
            findings.append({
                "code": "IPSECKEY_WEAK_OR_MALFORMED_ALG",
                "severity": "medium",
                "detail": f"IPSECKEY record on {dom} uses deprecated DSA (alg 1) or malformed fields.",
                "remediation": "Publish RFC 4025/8005 IPSECKEY using ECDSA (alg 3) or RSA >= 2048-bit (alg 2).",
            })

    if answers and not ad_flag:
        findings.append({
            "code": "IPSECKEY_UNSIGNED_ZONE",
            "severity": "high",
            "detail": f"IPSECKEY records on {dom} are served without DNSSEC AD validation (MITM key-substitution risk).",
            "remediation": "Sign the authoritative DNS zone with DNSSEC before relying on IPSECKEY records.",
        })
    elif not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} IPSECKEY lookup.",
            "remediation": "Enable DNSSEC signing on the authoritative zone.",
        })

    if any(f["severity"] == "high" for f in findings):
        sev = "high"
    elif weak_alg > 0:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_ipseckey.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "ipseckey_count": len(answers),
        "weak_algorithm_records": weak_alg,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH IPSECKEY Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **IPSECKEY Records:** {report['ipseckey_count']} (Weak/Malformed: {report['weak_algorithm_records']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean IPSECKEY posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-ipseckey/audit")
async def api_audit_cf_doh_ipseckey(request: Request) -> JSONResponse:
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
            result = evaluate_ipseckey_records(domain, doh_payload)
        else:
            live = fetch_cf_doh_ipseckey(domain)
            result = evaluate_ipseckey_records(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-ipseckey/audit.md")
async def ui_audit_cf_doh_ipseckey_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_ipseckey_records(domain, doh_payload)
    else:
        live = fetch_cf_doh_ipseckey(domain)
        result = evaluate_ipseckey_records(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
