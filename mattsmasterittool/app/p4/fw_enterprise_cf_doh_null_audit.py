"""Live Cloudflare DoH RFC 1035 NULL (Type 10) Legacy Record & DNSSEC Auditor.

Queries Cloudflare DNS-over-HTTPS (cloudflare-dns.com/dns-query?type=10) for
experimental RFC 1035 NULL records, which can hide arbitrary payloads or DNS
tunneling data, and checks DNSSEC AD validation status.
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
    ("null_record_count", "Number of RFC 1035 NULL (type 10) records returned", "int"),
    ("risk_level", "Overall legacy NULL DNS hygiene risk level", "enum"),
    ("findings", "List of NULL record and DNSSEC findings", "list"),
]


def query_cf_doh_null(domain: str, timeout: int = 10) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    qs = urllib.parse.urlencode({"name": clean, "type": "10"})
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


def evaluate_null_response(domain: str, payload: dict[str, Any]) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    status = int(payload.get("Status", -1))
    ad_flag = bool(payload.get("AD", False))
    answers = payload.get("Answer") if isinstance(payload.get("Answer"), list) else []
    null_answers = [a for a in answers if isinstance(a, dict) and int(a.get("type", 0)) == 10]

    findings: list[str] = []
    if status != 0:
        findings.append(f"DNS query returned non-zero RCODE status {status}")
    if null_answers:
        findings.append(f"Experimental RFC 1035 NULL (type 10) record(s) published ({len(null_answers)} found); remove arbitrary-payload records that can carry tunneled data")
    if not ad_flag:
        findings.append("DNSSEC Authenticated Data (AD) flag is not set on NULL lookup")

    if null_answers:
        risk = "high"
    elif status != 0 or not ad_flag:
        risk = "medium"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "dns_status": status,
        "dnssec_ad": ad_flag,
        "null_record_count": len(null_answers),
        "risk_level": risk,
        "findings": findings,
    }


def audit_domains_null(domains: list[str], fetcher=query_cf_doh_null) -> dict[str, Any]:
    rows = [evaluate_null_response(d, fetcher(d)) for d in domains if (d or "").strip()]
    return {
        "auditor": "fw_enterprise_cf_doh_null_audit",
        "mode": "live-public-api",
        "domain_count": len(rows),
        "null_present_count": sum(1 for r in rows if r["null_record_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-null/audit")
async def api_cf_doh_null_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if isinstance(payload, dict) and isinstance(payload.get("responses"), list):
        rows = [
            evaluate_null_response(str(item.get("domain") or ""), item.get("response") or {})
            for item in payload["responses"]
            if isinstance(item, dict)
        ]
        return JSONResponse({
            "auditor": "fw_enterprise_cf_doh_null_audit",
            "mode": "offline-payload",
            "domain_count": len(rows),
            "null_present_count": sum(1 for r in rows if r["null_record_count"] > 0),
            "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
            "results": rows,
        })
    domains = payload.get("domains") if isinstance(payload, dict) and isinstance(payload.get("domains"), list) else ["cloudflare.com"]
    return JSONResponse(audit_domains_null([str(d) for d in domains[:10]]))


@router.get("/network/cf-doh-null/report.md")
async def ui_cf_doh_null_markdown() -> PlainTextResponse:
    rep = audit_domains_null(["cloudflare.com"])
    lines = ["# Cloudflare DoH RFC 1035 NULL Audit", "", "| Domain | Status | DNSSEC AD | NULL Records | Risk |", "| --- | ---: | --- | ---: | --- |"]
    for r in rep["results"]:
        lines.append(f"| {r['domain']} | {r['dns_status']} | {r['dnssec_ad']} | {r['null_record_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
