"""FWV248A: Live Cloudflare DoH NSEC3PARAM (RFC 5155 / RFC 9276) DNSSEC Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=NSEC3PARAM``)
with SSRF host lock and checks RFC 9276 NSEC3 best practices: iteration count
should be ``0`` (high iterations enable CPU-exhaustion DoS on validating
resolvers), empty salt ``-`` preferred, and DNSSEC ``AD`` status.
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
    ("nsec3param_count", "Number of NSEC3PARAM answer records returned", "int"),
    ("high_iteration_records", "NSEC3PARAM records with iterations > 0 (RFC 9276 DoS risk)", "int"),
    ("non_empty_salt_records", "NSEC3PARAM records using non-empty salt", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_nsec3param(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=NSEC3PARAM", headers={"Accept": "application/dns-json"})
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


def evaluate_nsec3param_records(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 51
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    high_iter = 0
    non_empty_salt = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        parts = rdata.split()
        if len(parts) >= 4:
            try:
                iters = int(parts[2])
            except ValueError:
                iters = 0
            salt = parts[3]
            if iters > 0:
                high_iter += 1
                findings.append({
                    "code": "NSEC3_NONZERO_ITERATIONS",
                    "severity": "medium" if iters <= 100 else "high",
                    "detail": f"NSEC3PARAM sets iterations={iters} (RFC 9276 recommends 0 to prevent resolver CPU exhaustion).",
                    "remediation": "Re-sign zone with NSEC3 iterations=0 and empty salt per RFC 9276.",
                })
            if salt != "-":
                non_empty_salt += 1
                findings.append({
                    "code": "NSEC3_NONEMPTY_SALT",
                    "severity": "low",
                    "detail": f"NSEC3PARAM uses non-empty salt '{salt[:24]}' (RFC 9276 recommends '-').",
                    "remediation": "Use an empty salt ('-') per RFC 9276 Section 3.1.",
                })

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} NSEC3PARAM lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC.",
        })

    if any(f["severity"] == "high" for f in findings):
        sev = "high"
    elif high_iter > 0:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_nsec3param_dnssec.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "nsec3param_count": len(answers),
        "high_iteration_records": high_iter,
        "non_empty_salt_records": non_empty_salt,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH NSEC3PARAM DNSSEC Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **NSEC3PARAM Records:** {report['nsec3param_count']} (High Iterations: {report['high_iteration_records']} | Non-Empty Salt: {report['non_empty_salt_records']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean NSEC3PARAM posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-nsec3param-dnssec/audit")
async def api_audit_cf_doh_nsec3param(request: Request) -> JSONResponse:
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
            result = evaluate_nsec3param_records(domain, doh_payload)
        else:
            live = fetch_cf_doh_nsec3param(domain)
            result = evaluate_nsec3param_records(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-nsec3param-dnssec/audit.md")
async def ui_audit_cf_doh_nsec3param_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_nsec3param_records(domain, doh_payload)
    else:
        live = fetch_cf_doh_nsec3param(domain)
        result = evaluate_nsec3param_records(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
