"""FWV249A: Live Cloudflare DoH SMIMEA (RFC 8162) DANE-for-S/MIME Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=SMIMEA``)
with SSRF host lock and checks RFC 8162 ``SMIMEA`` records for unauthenticated
DNSSEC (``AD=False`` — required by RFC 8162) and invalid usage/selector/matching
fields.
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
    ("qname", "Audited SMIMEA query name or domain", "text"),
    ("smimea_count", "Number of SMIMEA answer records returned", "int"),
    ("malformed_records", "SMIMEA records with invalid usage/selector/matching values", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag (mandatory for DANE)", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_qname(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain or SMIMEA query name")
    return dom


def fetch_cf_doh_smimea(qname: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_qname(qname)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=SMIMEA", headers={"Accept": "application/dns-json"})
        resp = conn.getresponse()
        raw = resp.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise ValueError("Cloudflare DoH response exceeded size limit")
        status = resp.status
    finally:
        conn.close()
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    data = json.loads(raw.decode("utf-8", errors="replace")) if status == 200 else {}
    return {"qname": dom, "http_status": status, "elapsed_ms": elapsed_ms, "payload": data}


def evaluate_smimea_records(qname: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_qname(qname)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 53
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    malformed = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        parts = rdata.split()
        if len(parts) < 4 or parts[0] not in {"0", "1", "2", "3"} or parts[1] not in {"0", "1"} or parts[2] not in {"0", "1", "2"}:
            malformed += 1
            findings.append({
                "code": "SMIMEA_MALFORMED_RECORD",
                "severity": "medium",
                "detail": f"SMIMEA record has invalid usage/selector/matching fields: {rdata[:96]}.",
                "remediation": "Publish RFC 8162 SMIMEA records with usage 0-3, selector 0-1, matching type 0-2.",
            })

    if answers and not ad_flag:
        findings.append({
            "code": "SMIMEA_UNSIGNED_ZONE",
            "severity": "high",
            "detail": f"SMIMEA records exist for {dom} without DNSSEC AD validation (RFC 8162 requires DNSSEC).",
            "remediation": "Sign the authoritative DNS zone with DNSSEC so SMIMEA assertions are cryptographically authenticated.",
        })
    elif not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} SMIMEA lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC.",
        })

    if any(f["severity"] == "high" for f in findings):
        sev = "high"
    elif malformed > 0:
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_smimea_email.v1",
        "verification_tier": "live-public-api",
        "qname": dom,
        "smimea_count": len(answers),
        "malformed_records": malformed,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH SMIMEA Email Security Audit: {report['qname']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **SMIMEA Records:** {report['smimea_count']} (Malformed: {report['malformed_records']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean SMIMEA posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-smimea-email/audit")
async def api_audit_cf_doh_smimea(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    qname = str(payload.get("qname") or payload.get("domain") or "example.com")
    doh_payload = payload.get("doh_payload")
    try:
        if isinstance(doh_payload, dict):
            result = evaluate_smimea_records(qname, doh_payload)
        else:
            live = fetch_cf_doh_smimea(qname)
            result = evaluate_smimea_records(qname, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-smimea-email/audit.md")
async def ui_audit_cf_doh_smimea_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    qname = str(payload.get("qname") or payload.get("domain") or "example.com")
    doh_payload = payload.get("doh_payload")
    if isinstance(doh_payload, dict):
        result = evaluate_smimea_records(qname, doh_payload)
    else:
        live = fetch_cf_doh_smimea(qname)
        result = evaluate_smimea_records(qname, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
