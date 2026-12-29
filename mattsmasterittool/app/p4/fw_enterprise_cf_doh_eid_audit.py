"""Live Cloudflare DoH RFC 6742 EID (Type 31) Endpoint Identifier & DNSSEC Auditor.

Queries Cloudflare DNS-over-HTTPS (cloudflare-dns.com/dns-query?type=EID) for
obsolete RFC 6742 EID endpoint identifier records, and
checks DNSSEC AD validation status.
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
    ("eid_record_count", "Number of RFC 6742 EID (type 31) records returned", "int"),
    ("risk_level", "Overall legacy EID DNS hygiene risk level", "enum"),
    ("findings", "List of EID record and DNSSEC findings", "list"),
]


def query_cf_doh_eid(domain: str, timeout: int = 10) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    qs = urllib.parse.urlencode({"name": clean, "type": "EID"})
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


def evaluate_eid_response(domain: str, payload: dict[str, Any]) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    status = int(payload.get("Status", -1))
    ad_flag = bool(payload.get("AD", False))
    answers = payload.get("Answer") if isinstance(payload.get("Answer"), list) else []
    hits = [a for a in answers if isinstance(a, dict) and int(a.get("type", 0)) == 31]

    findings: list[str] = []
    if status != 0:
        findings.append(f"DNS query returned non-zero RCODE status {status}")
    if hits:
        findings.append(f"Obsolete RFC 6742 EID (type 31) endpoint identifier record(s) published ({len(hits)} found); remove legacy EID records")
    if not ad_flag:
        findings.append("DNSSEC Authenticated Data (AD) flag is not set on EID lookup")

    if hits:
        risk = "high"
    elif status != 0 or not ad_flag:
        risk = "medium"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "dns_status": status,
        "dnssec_ad": ad_flag,
        "eid_record_count": len(hits),
        "risk_level": risk,
        "findings": findings,
    }


def audit_domains_eid(domains: list[str], fetcher=query_cf_doh_eid) -> dict[str, Any]:
    rows = [evaluate_eid_response(d, fetcher(d)) for d in domains if (d or "").strip()]
    return {
        "auditor": "fw_enterprise_cf_doh_eid_audit",
        "mode": "live-public-api",
        "domain_count": len(rows),
        "eid_present_count": sum(1 for r in rows if r["eid_record_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-eid/audit")
async def api_cf_doh_eid_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if isinstance(payload, dict) and isinstance(payload.get("responses"), list):
        rows = [
            evaluate_eid_response(str(item.get("domain") or ""), item.get("response") or {})
            for item in payload["responses"]
            if isinstance(item, dict)
        ]
        return JSONResponse({
            "auditor": "fw_enterprise_cf_doh_eid_audit",
            "mode": "offline-payload",
            "domain_count": len(rows),
            "eid_present_count": sum(1 for r in rows if r["eid_record_count"] > 0),
            "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
            "results": rows,
        })
    domains = payload.get("domains") if isinstance(payload, dict) and isinstance(payload.get("domains"), list) else ["cloudflare.com"]
    return JSONResponse(audit_domains_eid([str(d) for d in domains[:10]]))


@router.get("/network/cf-doh-eid/report.md")
async def ui_cf_doh_eid_markdown() -> PlainTextResponse:
    rep = audit_domains_eid(["cloudflare.com"])
    lines = ["# Cloudflare DoH RFC 6742 EID Audit", "", "| Domain | Status | DNSSEC AD | EID Records | Risk |", "| --- | ---: | --- | ---: | --- |"]
    for r in rep["results"]:
        lines.append(f"| {r['domain']} | {r['dns_status']} | {r['dnssec_ad']} | {r['eid_record_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
