"""FWV240A: Live Cloudflare DoH HINFO (RFC 1035/8482) OS/Hardware-Info Exposure Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=HINFO``)
with SSRF host lock and audits whether a domain leaks legacy CPU/OS strings in
``HINFO`` records (RFC 1035) or cleanly serves RFC 8482 minimal responses /
negative DNSSEC-signed proofs.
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
_OS_LEAK_TOKENS = (
    "linux", "windows", "ubuntu", "debian", "centos", "rhel", "freebsd",
    "openbsd", "solaris", "macos", "x86", "amd64", "arm64", "intel", "sparc",
)

OUTPUT_COLUMNS = [
    ("domain", "Audited domain name", "text"),
    ("hinfo_count", "Number of HINFO answer records returned", "int"),
    ("leaked_os_records", "HINFO records exposing OS or CPU strings", "int"),
    ("rfc8482_minimal", "Whether response matches RFC 8482 minimal HINFO", "bool"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_hinfo(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=HINFO",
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
    return {
        "domain": dom,
        "http_status": status,
        "elapsed_ms": elapsed_ms,
        "payload": data,
    }


def evaluate_hinfo_exposure(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 13
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    leaked_os = 0
    rfc8482_minimal = False

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        low = rdata.lower()
        if "rfc8482" in low:
            rfc8482_minimal = True
            continue
        if any(tok in low for tok in _OS_LEAK_TOKENS):
            leaked_os += 1
            findings.append({
                "code": "HINFO_OS_HARDWARE_LEAK",
                "severity": "high",
                "detail": f"HINFO record exposes host/OS fingerprint: {rdata[:120]}",
                "remediation": "Remove legacy RFC 1035 HINFO records or return RFC 8482 minimal responses.",
            })
        elif rdata:
            findings.append({
                "code": "HINFO_NONSTANDARD_RECORD",
                "severity": "medium",
                "detail": f"Non-RFC8482 HINFO record published: {rdata[:120]}",
                "remediation": "Audit HINFO record necessity and restrict reconnaissance metadata.",
            })

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} HINFO lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC and publish DS records.",
        })

    if leaked_os > 0:
        sev = "high"
    elif any(f["severity"] == "medium" for f in findings):
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_hinfo_exposure.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "hinfo_count": len(answers),
        "leaked_os_records": leaked_os,
        "rfc8482_minimal": rfc8482_minimal,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH HINFO Exposure Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **HINFO Records:** {report['hinfo_count']} (OS/CPU leaks: {report['leaked_os_records']})",
        f"- **RFC 8482 Minimal:** {report['rfc8482_minimal']}",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean HINFO posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']} — {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-hinfo-exposure/audit")
async def api_audit_cf_doh_hinfo(request: Request) -> JSONResponse:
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
            result = evaluate_hinfo_exposure(domain, doh_payload)
        else:
            live = fetch_cf_doh_hinfo(domain)
            result = evaluate_hinfo_exposure(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-hinfo-exposure/audit.md")
async def ui_audit_cf_doh_hinfo_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_hinfo_exposure(domain, doh_payload)
    else:
        live = fetch_cf_doh_hinfo(domain)
        result = evaluate_hinfo_exposure(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
