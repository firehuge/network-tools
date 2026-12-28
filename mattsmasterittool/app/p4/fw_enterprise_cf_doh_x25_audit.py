"""Live Cloudflare DoH RFC 1183 X25 (Type 19) Legacy PSDN Record & DNSSEC Auditor.

Queries Cloudflare DNS-over-HTTPS (cloudflare-dns.com/dns-query?type=19) for
legacy RFC 1183 X25 PSDN address records and DNSSEC AD validation status.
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
    ("x25_record_count", "Number of RFC 1183 X25 (type 19) records returned", "int"),
    ("risk_level", "Overall legacy X25 DNS hygiene risk level", "enum"),
    ("findings", "List of X25 record and DNSSEC findings", "list"),
]


def query_cf_doh_x25(domain: str, timeout: int = 10) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    qs = urllib.parse.urlencode({"name": clean, "type": "19"})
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


def evaluate_x25_response(domain: str, payload: dict[str, Any]) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    status = int(payload.get("Status", -1))
    ad_flag = bool(payload.get("AD", False))
    answers = payload.get("Answer") if isinstance(payload.get("Answer"), list) else []
    x25_answers = [a for a in answers if isinstance(a, dict) and int(a.get("type", 0)) == 19]

    findings: list[str] = []
    if status != 0:
        findings.append(f"DNS query returned non-zero RCODE status {status}")
    if x25_answers:
        findings.append(f"Legacy RFC 1183 X25 (type 19) PSDN record(s) published ({len(x25_answers)} found); retire obsolete X.25 metadata")
    if not ad_flag:
        findings.append("DNSSEC Authenticated Data (AD) flag is not set on X25 lookup")

    if x25_answers:
        risk = "high"
    elif status != 0 or not ad_flag:
        risk = "medium"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "dns_status": status,
        "dnssec_ad": ad_flag,
        "x25_record_count": len(x25_answers),
        "risk_level": risk,
        "findings": findings,
    }


def audit_domains_x25(domains: list[str], fetcher=query_cf_doh_x25) -> dict[str, Any]:
    rows = [evaluate_x25_response(d, fetcher(d)) for d in domains if (d or "").strip()]
    return {
        "auditor": "fw_enterprise_cf_doh_x25_audit",
        "mode": "live-public-api",
        "domain_count": len(rows),
        "x25_present_count": sum(1 for r in rows if r["x25_record_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-x25/audit")
async def api_cf_doh_x25_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if isinstance(payload, dict) and isinstance(payload.get("responses"), list):
        rows = [
            evaluate_x25_response(str(item.get("domain") or ""), item.get("response") or {})
            for item in payload["responses"]
            if isinstance(item, dict)
        ]
        return JSONResponse({
            "auditor": "fw_enterprise_cf_doh_x25_audit",
            "mode": "offline-payload",
            "domain_count": len(rows),
            "x25_present_count": sum(1 for r in rows if r["x25_record_count"] > 0),
            "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
            "results": rows,
        })
    domains = payload.get("domains") if isinstance(payload, dict) and isinstance(payload.get("domains"), list) else ["cloudflare.com"]
    return JSONResponse(audit_domains_x25([str(d) for d in domains[:10]]))


@router.get("/network/cf-doh-x25/report.md")
async def ui_cf_doh_x25_markdown() -> PlainTextResponse:
    rep = audit_domains_x25(["cloudflare.com"])
    lines = ["# Cloudflare DoH RFC 1183 X25 Audit", "", "| Domain | Status | DNSSEC AD | X25 Records | Risk |", "| --- | ---: | --- | ---: | --- |"]
    for r in rep["results"]:
        lines.append(f"| {r['domain']} | {r['dns_status']} | {r['dnssec_ad']} | {r['x25_record_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
