"""FWV243A: Live Cloudflare DoH URI (RFC 7553) Edge Service-Discovery Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=URI``)
with SSRF host lock and checks RFC 7553 ``URI`` records for plaintext schemes
(``http://``, ``ftp://``, ``ldap://``, ``telnet://``) and DNSSEC ``AD`` status.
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
_QNAME_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$")
_MAX_BYTES = 262_144
_INSECURE_SCHEMES = ("http://", "ftp://", "ldap://", "telnet://", "ws://")

OUTPUT_COLUMNS = [
    ("qname", "Audited DNS URI query name", "text"),
    ("uri_count", "Number of URI answer records returned", "int"),
    ("insecure_uri_count", "URI records advertising plaintext/insecure schemes", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_qname(raw: str) -> str:
    qn = (raw or "").strip().lower().rstrip(".")
    if not qn or len(qn) > 253 or not _QNAME_RE.match(qn):
        raise ValueError("Invalid DNS URI query name")
    return qn


def fetch_cf_doh_uri(qname: str, timeout: float = 8.0) -> dict[str, Any]:
    qn = _normalize_qname(qname)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?name={qn}&type=URI", headers={"Accept": "application/dns-json"})
        resp = conn.getresponse()
        raw = resp.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise ValueError("Cloudflare DoH response exceeded size limit")
        status = resp.status
    finally:
        conn.close()
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    data = json.loads(raw.decode("utf-8", errors="replace")) if status == 200 else {}
    return {"qname": qn, "http_status": status, "elapsed_ms": elapsed_ms, "payload": data}


def evaluate_uri_records(qname: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    qn = _normalize_qname(qname)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 256
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    insecure = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        low = rdata.lower()
        if any(sch in low for sch in _INSECURE_SCHEMES):
            insecure += 1
            findings.append({
                "code": "URI_PLAINTEXT_SCHEME",
                "severity": "high",
                "detail": f"RFC 7553 URI record advertises plaintext scheme: {rdata[:120]}.",
                "remediation": "Migrate advertised URI endpoints to TLS-protected schemes (https://, ldaps://, wss://).",
            })

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {qn} URI lookup.",
            "remediation": "Sign the authoritative zone with DNSSEC to prevent URI record spoofing.",
        })

    if insecure > 0:
        sev = "high"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_uri_service.v1",
        "verification_tier": "live-public-api",
        "qname": qn,
        "uri_count": len(answers),
        "insecure_uri_count": insecure,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH URI Service Audit: {report['qname']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **URI Records:** {report['uri_count']} (Insecure schemes: {report['insecure_uri_count']})",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean URI service posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-uri-service/audit")
async def api_audit_cf_doh_uri(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    qname = str(payload.get("qname") or "_https._tcp.example.com")
    doh_payload = payload.get("doh_payload")
    try:
        if isinstance(doh_payload, dict):
            result = evaluate_uri_records(qname, doh_payload)
        else:
            live = fetch_cf_doh_uri(qname)
            result = evaluate_uri_records(qname, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-uri-service/audit.md")
async def ui_audit_cf_doh_uri_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    qname = str(payload.get("qname") or "_https._tcp.example.com")
    doh_payload = payload.get("doh_payload")
    if isinstance(doh_payload, dict):
        result = evaluate_uri_records(qname, doh_payload)
    else:
        live = fetch_cf_doh_uri(qname)
        result = evaluate_uri_records(qname, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
