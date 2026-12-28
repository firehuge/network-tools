"""Live zero-key Cloudflare DoH RFC 1712 GPOS (Geographical Position) exposure auditor.

Queries https://cloudflare-dns.com/dns-query (type=GPOS, RRTYPE 27) using stdlib
http.client.HTTPSConnection with Accept: application/dns-json. RFC 1712 GPOS
publishes raw physical latitude/longitude/altitude in public DNS (OPSEC/facility risk).
"""
from __future__ import annotations

import http.client
import json
import re
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

DOH_HOST = "cloudflare-dns.com"
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain", "Queried DNS domain name", "text"),
    ("rrtype", "DNS RRTYPE queried (GPOS / 27)", "text"),
    ("http_status", "Cloudflare DoH HTTP status code", "int"),
    ("dns_status", "DNS RCODE (0=NOERROR, 3=NXDOMAIN)", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("exposed_gpos_count", "Number of RFC 1712 GPOS coordinate records published", "int"),
    ("high_precision_count", "GPOS records exposing >=3 decimal places (~111m facility precision)", "int"),
    ("risk_level", "Overall GPOS physical-location OPSEC risk level", "enum"),
    ("findings", "List of GPOS exposure and DNSSEC findings", "list"),
]


def _normalize_domain(domain: str) -> str:
    d = (domain or "").strip().rstrip(".").lower()
    if not d or not _DOMAIN_RE.match(d):
        raise ValueError("Invalid domain name")
    return d


def fetch_doh_gpos(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any]]:
    clean = _normalize_domain(domain)
    path = f"/dns-query?name={quote(clean, safe='')}&type=GPOS"
    conn = http.client.HTTPSConnection(DOH_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-Network-Auditor/1.0"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip().startswith("{") else {}
        return int(resp.status), data if isinstance(data, dict) else {}
    finally:
        conn.close()


def evaluate_gpos_response(domain: str, http_status: int, payload: dict[str, Any]) -> dict[str, Any]:
    clean = _normalize_domain(domain)
    dns_status = int(payload.get("Status", -1))
    dnssec_ad = bool(payload.get("AD", False))
    answers = [a for a in (payload.get("Answer") or []) if isinstance(a, dict) and int(a.get("type", 0)) == 27]
    findings: list[str] = []
    high_prec = 0

    if http_status != 200:
        findings.append(f"DoH endpoint returned HTTP {http_status}")
    if dns_status != 0:
        findings.append(f"DNS RCODE {dns_status} (expected 0/NOERROR)")
    if not dnssec_ad:
        findings.append("DNSSEC AD flag not set on GPOS query response")

    for rec in answers:
        raw_val = str(rec.get("data") or "").replace('"', "").strip()
        parts = raw_val.split()
        findings.append(f"Legacy RFC 1712 GPOS record exposes physical coordinates in public DNS: {raw_val}")
        for coord in parts[:2]:
            if "." in coord and len(coord.split(".", 1)[1]) >= 3:
                high_prec += 1
                findings.append(f"High-precision coordinate leaked in GPOS record ({coord}); remove to protect facility OPSEC")
                break

    if http_status != 200 or high_prec > 0:
        risk = "high"
    elif answers:
        risk = "medium"
    elif not dnssec_ad:
        risk = "low"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "rrtype": "GPOS",
        "http_status": http_status,
        "dns_status": dns_status,
        "dnssec_ad": dnssec_ad,
        "exposed_gpos_count": len(answers),
        "high_precision_count": high_prec,
        "risk_level": risk,
        "findings": findings,
    }


def audit_cf_doh_gpos(domains: list[str], mock_responses: dict[str, tuple[int, dict[str, Any]]] | None = None) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for raw_d in domains[:25]:
        clean = _normalize_domain(raw_d)
        if mock_responses is not None and clean in mock_responses:
            st, body = mock_responses[clean]
        else:
            st, body = fetch_doh_gpos(clean)
        rows.append(evaluate_gpos_response(clean, st, body))
    return {
        "auditor": "fw_enterprise_cf_doh_gpos_audit",
        "source": "cloudflare-doh-live" if mock_responses is None else "mock",
        "domain_count": len(rows),
        "exposed_domains": sum(1 for r in rows if r["exposed_gpos_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-gpos/audit")
async def api_cf_doh_gpos_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    domains = payload.get("domains") or ["cloudflare.com"]
    if isinstance(domains, str):
        domains = [domains]
    return JSONResponse(audit_cf_doh_gpos([str(d) for d in domains]))


@router.get("/network/cf-doh-gpos/export.md")
async def ui_cf_doh_gpos_export(request: Request) -> PlainTextResponse:
    md = (
        "# Cloudflare DoH RFC 1712 GPOS Exposure Auditor\n\n"
        "Audits domains for legacy RFC 1712 GPOS (RRTYPE 27) physical-coordinate DNS leaks and DNSSEC AD.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
