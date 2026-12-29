"""Live Cloudflare DoH A6 (Type 38) Obsolete IPv6 Address & DNSSEC Auditor.

Queries Cloudflare DNS-over-HTTPS (cloudflare-dns.com/dns-query?type=A6) for
obsolete A6 IPv6 address records (moved to experimental by RFC 6563), and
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
    ("a6_record_count", "Number of A6 (type 38) records returned", "int"),
    ("risk_level", "Overall legacy A6 DNS hygiene risk level", "enum"),
    ("findings", "List of A6 record and DNSSEC findings", "list"),
]


def query_cf_doh_a6(domain: str, timeout: int = 10) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    qs = urllib.parse.urlencode({"name": clean, "type": "A6"})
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


def evaluate_a6_response(domain: str, payload: dict[str, Any]) -> dict[str, Any]:
    clean = (domain or "").strip().rstrip(".")
    status = int(payload.get("Status", -1))
    ad_flag = bool(payload.get("AD", False))
    answers = payload.get("Answer") if isinstance(payload.get("Answer"), list) else []
    hits = [a for a in answers if isinstance(a, dict) and int(a.get("type", 0)) == 38]

    findings: list[str] = []
    if status != 0:
        findings.append(f"DNS query returned non-zero RCODE status {status}")
    if hits:
        findings.append(f"Obsolete A6 (type 38) IPv6 address record(s) published ({len(hits)} found); replace legacy A6 records with AAAA")
    if not ad_flag:
        findings.append("DNSSEC Authenticated Data (AD) flag is not set on A6 lookup")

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
        "a6_record_count": len(hits),
        "risk_level": risk,
        "findings": findings,
    }


def _summary(rows: list[dict[str, Any]], mode: str) -> dict[str, Any]:
    return {
        "auditor": "fw_enterprise_cf_doh_a6_audit",
        "mode": mode,
        "domain_count": len(rows),
        "a6_present_count": sum(1 for r in rows if r["a6_record_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_domains_a6(domains: list[str], fetcher=query_cf_doh_a6) -> dict[str, Any]:
    rows = [evaluate_a6_response(d, fetcher(d)) for d in domains if (d or "").strip()]
    return _summary(rows, "live-public-api")


@router.post("/api/v1/network/cf-doh-a6/audit")
async def api_cf_doh_a6_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if isinstance(payload, dict) and isinstance(payload.get("responses"), list):
        rows = [
            evaluate_a6_response(str(item.get("domain") or ""), item.get("response") or {})
            for item in payload["responses"]
            if isinstance(item, dict)
        ]
        return JSONResponse(_summary(rows, "offline-payload"))
    domains = payload.get("domains") if isinstance(payload, dict) and isinstance(payload.get("domains"), list) else ["cloudflare.com"]
    return JSONResponse(audit_domains_a6([str(d) for d in domains[:10]]))


@router.get("/network/cf-doh-a6/report.md")
async def ui_cf_doh_a6_markdown() -> PlainTextResponse:
    rep = audit_domains_a6(["cloudflare.com"])
    lines = ["# Cloudflare DoH A6 Audit", "", "| Domain | Status | DNSSEC AD | A6 Records | Risk |", "| --- | ---: | --- | ---: | --- |"]
    for r in rep["results"]:
        lines.append(f"| {r['domain']} | {r['dns_status']} | {r['dnssec_ad']} | {r['a6_record_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
