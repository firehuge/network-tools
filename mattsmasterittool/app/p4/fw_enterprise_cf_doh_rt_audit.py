"""Live zero-key Cloudflare DoH RFC 1183 RT (Route Through) legacy DNS auditor.

Queries https://cloudflare-dns.com/dns-query (type=RT, RRTYPE 21) using stdlib
http.client.HTTPSConnection with Accept: application/dns-json. RFC 1183 RT
records expose internal intermediate relay hosts in public DNS.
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
    ("rrtype", "DNS RRTYPE queried (RT / 21)", "text"),
    ("http_status", "Cloudflare DoH HTTP status code", "int"),
    ("dns_status", "DNS RCODE (0=NOERROR, 3=NXDOMAIN)", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("legacy_rt_count", "Number of legacy RFC 1183 RT records published", "int"),
    ("malformed_count", "RT records with malformed preference/intermediate-host syntax", "int"),
    ("risk_level", "Overall RT legacy routing exposure risk level", "enum"),
    ("findings", "List of RT exposure and DNSSEC findings", "list"),
]


def _normalize_domain(domain: str) -> str:
    d = (domain or "").strip().rstrip(".").lower()
    if not d or not _DOMAIN_RE.match(d):
        raise ValueError("Invalid domain name")
    return d


def fetch_doh_rt(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any]]:
    clean = _normalize_domain(domain)
    path = f"/dns-query?name={quote(clean, safe='')}&type=RT"
    conn = http.client.HTTPSConnection(DOH_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-Network-Auditor/1.0"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip().startswith("{") else {}
        return int(resp.status), data if isinstance(data, dict) else {}
    finally:
        conn.close()


def evaluate_rt_response(domain: str, http_status: int, payload: dict[str, Any]) -> dict[str, Any]:
    clean = _normalize_domain(domain)
    dns_status = int(payload.get("Status", -1))
    dnssec_ad = bool(payload.get("AD", False))
    answers = [a for a in (payload.get("Answer") or []) if isinstance(a, dict) and int(a.get("type", 0)) == 21]
    findings: list[str] = []
    malformed = 0

    if http_status != 200:
        findings.append(f"DoH endpoint returned HTTP {http_status}")
    if dns_status != 0:
        findings.append(f"DNS RCODE {dns_status} (expected 0/NOERROR)")
    if not dnssec_ad:
        findings.append("DNSSEC AD flag not set on RT query response")

    for rec in answers:
        data = str(rec.get("data") or "").strip()
        parts = data.split()
        findings.append(f"Legacy RFC 1183 RT record exposes intermediate relay topology in public DNS: {data}")
        if len(parts) != 2:
            malformed += 1
            findings.append(f"Malformed RT RDATA (expected '<pref> <intermediate-host>'): {data}")
            continue
        try:
            pref = int(parts[0])
            if not (0 <= pref <= 65535):
                raise ValueError("out of range")
        except ValueError:
            malformed += 1
            findings.append(f"Invalid RT preference value: {parts[0]}")

    if http_status != 200 or malformed > 0:
        risk = "high"
    elif answers:
        risk = "medium"
    elif not dnssec_ad:
        risk = "low"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "rrtype": "RT",
        "http_status": http_status,
        "dns_status": dns_status,
        "dnssec_ad": dnssec_ad,
        "legacy_rt_count": len(answers),
        "malformed_count": malformed,
        "risk_level": risk,
        "findings": findings,
    }


def audit_cf_doh_rt(domains: list[str], mock_responses: dict[str, tuple[int, dict[str, Any]]] | None = None) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for raw_d in domains[:25]:
        clean = _normalize_domain(raw_d)
        if mock_responses is not None and clean in mock_responses:
            st, body = mock_responses[clean]
        else:
            st, body = fetch_doh_rt(clean)
        rows.append(evaluate_rt_response(clean, st, body))
    return {
        "auditor": "fw_enterprise_cf_doh_rt_audit",
        "source": "cloudflare-doh-live" if mock_responses is None else "mock",
        "domain_count": len(rows),
        "legacy_rt_domains": sum(1 for r in rows if r["legacy_rt_count"] > 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-rt/audit")
async def api_cf_doh_rt_audit(request: Request) -> JSONResponse:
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
    return JSONResponse(audit_cf_doh_rt([str(d) for d in domains]))


@router.get("/network/cf-doh-rt/export.md")
async def ui_cf_doh_rt_export(request: Request) -> PlainTextResponse:
    md = (
        "# Cloudflare DoH RFC 1183 RT Legacy Routing Auditor\n\n"
        "Audits domains for legacy RFC 1183 RT (RRTYPE 21) relay-host DNS exposure and DNSSEC AD.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
