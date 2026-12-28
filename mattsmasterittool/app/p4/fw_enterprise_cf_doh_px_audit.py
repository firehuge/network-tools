"""Live Cloudflare DoH RFC 2163 PX (Type 26) Legacy X.400 Pointer & DNSSEC Auditor.

Queries Cloudflare DNS-over-HTTPS (cloudflare-dns.com/dns-query?type=26) for
legacy RFC 2163 PX X.400 mail-mapping records and DNSSEC AD validation status.
"""
from __future__ import annotations

import http.client
import json
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain", "Audited DNS domain name", "text"),
    ("dns_status", "DNS RCODE status integer (0=NOERROR)", "int"),
    ("dnssec_ad", "Whether DNSSEC Authenticated Data (AD) flag is set", "bool"),
    ("px_record_count", "Number of RFC 2163 PX (type 26) records returned", "int"),
    ("risk_level", "Overall legacy PX DNS hygiene risk level", "enum"),
    ("findings", "List of PX record and DNSSEC findings", "list"),
]


def query_cf_doh_px(domain: str, timeout: int = 10) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    qs = urllib.parse.urlencode({"name": clean, "type": "26"})
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request("GET", f"/dns-query?{qs}", headers={"Accept": "application/dns-json"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"Status": -1, "AD": False, "Answer": [], "http_status": resp.status}
        data = json.loads(raw)
        if isinstance(data, dict):
            data["http_status"] = resp.status
            return data
        return {"Status": -1, "AD": False, "Answer": [], "http_status": resp.status}
    finally:
        conn.close()


def evaluate_px_response(domain: str, payload: dict[str, Any]) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    status = int(payload.get("Status", -1))
    ad_flag = bool(payload.get("AD", False))
    answers = payload.get("Answer") if isinstance(payload.get("Answer"), list) else []
    px_answers = [a for a in answers if isinstance(a, dict) and int(a.get("type", 0)) == 26]

    findings: list[str] = []
    if status != 0:
        findings.append(f"DNS query returned non-zero RCODE status {status}")
    if px_answers:
        findings.append(f"Legacy RFC 2163 PX (type 26) X.400 pointer record(s) published ({len(px_answers)} found); retire obsolete X.400 routing metadata")
    if not ad_flag:
        findings.append("DNSSEC Authenticated Data (AD) flag is not set on PX lookup")

    if px_answers:
        risk = "high"
    elif status != 0 or not ad_flag:
        risk = "medium"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "dns_status": status,
        "dnssec_ad": ad_flag,
        "px_record_count": len(px_answers),
        "risk_level": risk,
        "findings": findings,
    }


def audit_domains_px(domains: list[str], fetcher=query_cf_doh_px) -> dict[str, Any]:
    rows = [evaluate_px_response(d, fetcher(d)) for d in domains if (d or "").strip()]
    return {
        "auditor": "fw_enterprise_cf_doh_px_audit",
        "mode": "live-public-api",
        "domain_count": len(rows),
        "px_present_count": sum(1 for r in rows if r["px_record_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-px/audit")
async def api_cf_doh_px_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if isinstance(payload, dict) and isinstance(payload.get("responses"), list):
        rows = [
            evaluate_px_response(str(item.get("domain") or ""), item.get("response") or {})
            for item in payload["responses"]
            if isinstance(item, dict)
        ]
        return JSONResponse({
            "auditor": "fw_enterprise_cf_doh_px_audit",
            "mode": "offline-payload",
            "domain_count": len(rows),
            "px_present_count": sum(1 for r in rows if r["px_record_count"] > 0),
            "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
            "results": rows,
        })
    domains = payload.get("domains") if isinstance(payload, dict) and isinstance(payload.get("domains"), list) else ["cloudflare.com"]
    return JSONResponse(audit_domains_px([str(d) for d in domains[:10]]))


@router.get("/network/cf-doh-px/report.md")
async def ui_cf_doh_px_markdown() -> PlainTextResponse:
    rep = audit_domains_px(["cloudflare.com"])
    lines = ["# Cloudflare DoH RFC 2163 PX Audit", "", "| Domain | Status | DNSSEC AD | PX Records | Risk |", "| --- | ---: | --- | ---: | --- |"]
    for r in rep["results"]:
        lines.append(f"| {r['domain']} | {r['dns_status']} | {r['dnssec_ad']} | {r['px_record_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
