"""Live zero-key Cloudflare DoH RFC 8749 DLV (Deprecated DNSSEC Lookaside Validation) auditor.

Queries https://cloudflare-dns.com/dns-query (type=DLV, RRTYPE 32769) using stdlib
http.client.HTTPSConnection with Accept: application/dns-json. RFC 8749 moved DLV
to Historic status, so any active DLV record indicates legacy DNSSEC debt.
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
    ("rrtype", "DNS RRTYPE queried (DLV / 32769)", "text"),
    ("http_status", "Cloudflare DoH HTTP status code", "int"),
    ("dns_status", "DNS RCODE (0=NOERROR, 3=NXDOMAIN)", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("deprecated_dlv_count", "Number of legacy RFC 8749 DLV records returned", "int"),
    ("weak_digest_count", "DLV records using deprecated SHA-1 digest type (1)", "int"),
    ("risk_level", "Overall DLV retirement risk level", "enum"),
    ("findings", "List of DLV retirement and DNSSEC findings", "list"),
]


def _normalize_domain(domain: str) -> str:
    d = (domain or "").strip().rstrip(".").lower()
    if not d or not _DOMAIN_RE.match(d):
        raise ValueError("Invalid domain name")
    return d


def fetch_doh_dlv(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any]]:
    clean = _normalize_domain(domain)
    path = f"/dns-query?name={quote(clean, safe='')}&type=DLV"
    conn = http.client.HTTPSConnection(DOH_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-Network-Auditor/1.0"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip().startswith("{") else {}
        return int(resp.status), data if isinstance(data, dict) else {}
    finally:
        conn.close()


def evaluate_dlv_response(domain: str, http_status: int, payload: dict[str, Any]) -> dict[str, Any]:
    clean = _normalize_domain(domain)
    dns_status = int(payload.get("Status", -1))
    dnssec_ad = bool(payload.get("AD", False))
    answers = [a for a in (payload.get("Answer") or []) if isinstance(a, dict) and int(a.get("type", 0)) == 32769]
    findings: list[str] = []
    weak_digest = 0

    if http_status != 200:
        findings.append(f"DoH endpoint returned HTTP {http_status}")
    if dns_status != 0:
        findings.append(f"DNS RCODE {dns_status} (expected 0/NOERROR)")
    if not dnssec_ad:
        findings.append("DNSSEC AD flag not set on DLV negative/positive response")

    for rec in answers:
        data = str(rec.get("data") or "").strip()
        parts = data.split()
        findings.append(f"Historic RFC 8749 DLV record still published (migrate to standard DS chain): {data}")
        if len(parts) >= 3 and parts[2] == "1":
            weak_digest += 1
            findings.append(f"Deprecated SHA-1 digest (type 1) inside legacy DLV record: {data}")

    if http_status != 200 or weak_digest > 0:
        risk = "high"
    elif answers:
        risk = "medium"
    elif not dnssec_ad:
        risk = "low"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "rrtype": "DLV",
        "http_status": http_status,
        "dns_status": dns_status,
        "dnssec_ad": dnssec_ad,
        "deprecated_dlv_count": len(answers),
        "weak_digest_count": weak_digest,
        "risk_level": risk,
        "findings": findings,
    }


def audit_cf_doh_dlv(domains: list[str], mock_responses: dict[str, tuple[int, dict[str, Any]]] | None = None) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for raw_d in domains[:25]:
        clean = _normalize_domain(raw_d)
        if mock_responses is not None and clean in mock_responses:
            st, body = mock_responses[clean]
        else:
            st, body = fetch_doh_dlv(clean)
        rows.append(evaluate_dlv_response(clean, st, body))
    return {
        "auditor": "fw_enterprise_cf_doh_dlv_audit",
        "source": "cloudflare-doh-live" if mock_responses is None else "mock",
        "domain_count": len(rows),
        "legacy_dlv_domains": sum(1 for r in rows if r["deprecated_dlv_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-dlv/audit")
async def api_cf_doh_dlv_audit(request: Request) -> JSONResponse:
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
    return JSONResponse(audit_cf_doh_dlv([str(d) for d in domains]))


@router.get("/network/cf-doh-dlv/export.md")
async def ui_cf_doh_dlv_export(request: Request) -> PlainTextResponse:
    md = (
        "# Cloudflare DoH RFC 8749 DLV Retirement Auditor\n\n"
        "Audits domains for historic RFC 8749 DLV (RRTYPE 32769) records and DNSSEC AD validation.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
