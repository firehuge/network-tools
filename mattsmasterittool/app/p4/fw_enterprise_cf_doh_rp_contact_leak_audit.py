"""FWV241A: Live Cloudflare DoH RP (RFC 1183 Responsible Person) Contact Leak Auditor.

Queries Cloudflare DNS-over-HTTPS (``cloudflare-dns.com/dns-query?type=RP``)
with SSRF host lock and checks whether an authoritative domain leaks personal
mailbox addresses or internal contact TXT references via legacy RFC 1183 ``RP``
records, alongside DNSSEC ``AD`` validation.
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
_ROLE_MBOX_PREFIXES = ("hostmaster.", "dns.", "noc.", "secops.", "security.", "abuse.", "postmaster.", "admin.")

OUTPUT_COLUMNS = [
    ("domain", "Audited domain name", "text"),
    ("rp_count", "Number of RP records returned", "int"),
    ("personal_mbox_leaks", "RP records exposing non-role/personal mailboxes", "int"),
    ("txt_pointer_count", "RP records referencing companion TXT records", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_rp(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, 443, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=RP",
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


def evaluate_rp_exposure(domain: str, doh_payload: dict[str, Any]) -> dict[str, Any]:
    dom = _normalize_domain(domain)
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 17
    ]
    ad_flag = bool(doh_payload.get("AD", False))
    findings: list[dict[str, Any]] = []
    personal_leaks = 0
    txt_ptrs = 0

    for ans in answers:
        rdata = str(ans.get("data") or "").strip()
        parts = rdata.split()
        mbox = parts[0].lower() if parts else ""
        txtd = parts[1].lower() if len(parts) > 1 else "."
        if mbox and mbox != ".":
            if not any(mbox.startswith(p) for p in _ROLE_MBOX_PREFIXES):
                personal_leaks += 1
                findings.append({
                    "code": "RP_PERSONAL_MAILBOX_LEAK",
                    "severity": "high",
                    "detail": f"RP record publishes non-role mailbox {mbox[:120]}.",
                    "remediation": "Remove legacy RFC 1183 RP records or replace with a generic role mailbox.",
                })
            else:
                findings.append({
                    "code": "RP_LEGACY_RECORD_PUBLISHED",
                    "severity": "medium",
                    "detail": f"Legacy RFC 1183 RP record published: {rdata[:120]}.",
                    "remediation": "Deprecate public RP records in favor of RDAP/security.txt contact publishing.",
                })
        if txtd and txtd != ".":
            txt_ptrs += 1

    if not ad_flag:
        findings.append({
            "code": "DNSSEC_AD_MISSING",
            "severity": "low",
            "detail": f"DNSSEC AD flag is false for {dom} RP lookup.",
            "remediation": "Enable DNSSEC signing on the authoritative zone.",
        })

    if personal_leaks > 0:
        sev = "high"
    elif any(f["severity"] == "medium" for f in findings):
        sev = "medium"
    elif findings:
        sev = "low"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.cf_doh_rp_contact_leak.v1",
        "verification_tier": "live-public-api",
        "domain": dom,
        "rp_count": len(answers),
        "personal_mbox_leaks": personal_leaks,
        "txt_pointer_count": txt_ptrs,
        "dnssec_ad": ad_flag,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH RP Contact Leak Audit: {report['domain']}",
        "",
        f"- **Severity:** {report['severity']}",
        f"- **RP Records:** {report['rp_count']} (Personal mailbox leaks: {report['personal_mbox_leaks']})",
        f"- **TXT Pointers:** {report['txt_pointer_count']}",
        f"- **DNSSEC AD:** {report['dnssec_ad']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean RP posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}**: {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-rp-contact-leak/audit")
async def api_audit_cf_doh_rp(request: Request) -> JSONResponse:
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
            result = evaluate_rp_exposure(domain, doh_payload)
        else:
            live = fetch_cf_doh_rp(domain)
            result = evaluate_rp_exposure(domain, live["payload"])
            result["http_status"] = live["http_status"]
            result["elapsed_ms"] = live["elapsed_ms"]
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


@router.post("/network/cf-doh-rp-contact-leak/audit.md")
async def ui_audit_cf_doh_rp_md(request: Request) -> PlainTextResponse:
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
        result = evaluate_rp_exposure(domain, doh_payload)
    else:
        live = fetch_cf_doh_rp(domain)
        result = evaluate_rp_exposure(domain, live["payload"])
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
