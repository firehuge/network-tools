"""FWV250A: Live Cloudflare DoH OPENPGPKEY (RFC 7929) DANE-for-OpenPGP Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=OPENPGPKEY``)
with SSRF host lock and checks RFC 7929 ``OPENPGPKEY`` records for unauthenticated
DNSSEC (``AD=False`` — mandatory for DANE key binding) and malformed base64 payloads.
"""
from __future__ import annotations

import base64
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
    ("qname", "Audited OPENPGPKEY query name or domain", "text"),
    ("openpgpkey_count", "Number of OPENPGPKEY answer records returned", "int"),
    ("malformed_records", "OPENPGPKEY records with invalid base64 payload", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag (mandatory for RFC 7929)", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_qname(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain or OPENPGPKEY query name")
    return dom


def fetch_cf_doh_openpgpkey(qname: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_qname(qname)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={dom}&type=OPENPGPKEY", headers={"Accept": "application/dns-json"})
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


def evaluate_openpgpkey_records(qname: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_qname(qname)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 61
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    malformed = 0

    for ans in answers:
        rdata = "".join(str(ans.get("data") or "").split())
        try:
            decoded = base64.b64decode(rdata, validate=True)
            if len(decoded) < 16:
                raise ValueError("truncated key packet")
        except Exception:
            malformed += 1
            findings.append({
                "code": "OPENPGPKEY_MALFORMED_PAYLOAD",
                "severity": "medium",
                "detail": f"OPENPGPKEY record for {dom} contains an invalid or truncated base64 public key.",
                "remediation": "Re-export the transferable OpenPGP public key packet and publish valid RFC 7929 base64 data.",
            })

    if answers and not ad_flag:
        findings.append({
            "code": "OPENPGPKEY_UNSIGNED_ZONE",
            "severity": "high",
            "detail": f"OPENPGPKEY records exist for {dom} without DNSSEC AD validation (RFC 7929 requires DNSSEC).",
            "remediation": "Sign the authoritative DNS zone with DNSSEC so OpenPGP key bindings are authenticated.",
        })
    elif not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} OPENPGPKEY lookup.",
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
        "schema": "mmit.fw.cf_doh_openpgpkey_email.v1",
        "verification_tier": "live-public-api",
        "qname": dom,
        "openpgpkey_count": len(answers),
        "malformed_records": malformed,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH OPENPGPKEY Email Security Audit: {report['qname']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **OPENPGPKEY Records:** {report['openpgpkey_count']} (Malformed: {report['malformed_records']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean OPENPGPKEY posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-openpgpkey-email/audit")
async def api_audit_cf_doh_openpgpkey(request: Request) -> JSONResponse:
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
            result = evaluate_openpgpkey_records(qname, doh_payload)
        else:
            live = fetch_cf_doh_openpgpkey(qname)
            result = evaluate_openpgpkey_records(qname, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-openpgpkey-email/audit.md")
async def ui_audit_cf_doh_openpgpkey_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_openpgpkey_records(qname, doh_payload)
    else:
        live = fetch_cf_doh_openpgpkey(qname)
        result = evaluate_openpgpkey_records(qname, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
