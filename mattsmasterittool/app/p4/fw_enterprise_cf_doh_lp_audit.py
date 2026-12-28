"""Live zero-key Cloudflare DoH RFC 6742 LP (ILNP Locator Pointer) auditor.

Queries https://cloudflare-dns.com/dns-query (type=LP, RFC 6742 RRTYPE 107)
using stdlib http.client.HTTPSConnection with Accept: application/dns-json.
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
    ("rrtype", "DNS RRTYPE queried (LP / 107)", "text"),
    ("http_status", "Cloudflare DoH HTTP status code", "int"),
    ("dns_status", "DNS RCODE (0=NOERROR, 3=NXDOMAIN)", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("record_count", "Number of LP answer records returned", "int"),
    ("valid_pointer_count", "LP records with valid preference and FQDN target", "int"),
    ("malformed_count", "LP records with malformed preference/FQDN fields", "int"),
    ("min_preference", "Lowest LP preference value (or -1 if none)", "int"),
    ("risk_level", "Overall LP hygiene risk level", "enum"),
    ("findings", "List of LP and DNSSEC posture findings", "list"),
]


def _normalize_domain(domain: str) -> str:
    d = (domain or "").strip().rstrip(".").lower()
    if not d or not _DOMAIN_RE.match(d):
        raise ValueError("Invalid domain name")
    return d


def fetch_doh_lp(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any]]:
    """Query Cloudflare DoH JSON endpoint for LP (RFC 6742 type 107) records."""
    clean = _normalize_domain(domain)
    path = f"/dns-query?name={quote(clean, safe='')}&type=LP"
    conn = http.client.HTTPSConnection(DOH_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-Network-Auditor/1.0"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip().startswith("{") else {}
        return int(resp.status), data if isinstance(data, dict) else {}
    finally:
        conn.close()


def evaluate_lp_response(domain: str, http_status: int, payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate Cloudflare DoH LP response for RFC 6742 syntax and DNSSEC AD."""
    clean = _normalize_domain(domain)
    dns_status = int(payload.get("Status", -1))
    dnssec_ad = bool(payload.get("AD", False))
    answers = [a for a in (payload.get("Answer") or []) if isinstance(a, dict) and int(a.get("type", 0)) == 107]
    findings: list[str] = []
    valid_count = 0
    malformed = 0
    prefs: list[int] = []

    if http_status != 200:
        findings.append(f"DoH endpoint returned HTTP {http_status}")
    if dns_status != 0:
        findings.append(f"DNS RCODE {dns_status} (expected 0/NOERROR)")
    if not dnssec_ad:
        findings.append("DNSSEC AD flag not set; LP ILNP locator pointers are unauthenticated")

    for rec in answers:
        data = str(rec.get("data") or "").strip()
        parts = data.split()
        if len(parts) != 2:
            malformed += 1
            findings.append(f"Malformed LP RDATA (expected '<pref> <fqdn>'): {data}")
            continue
        pref_str, target = parts
        try:
            pref = int(pref_str)
            if not (0 <= pref <= 65535):
                raise ValueError("pref out of range")
        except ValueError:
            malformed += 1
            findings.append(f"Invalid LP preference value: {pref_str}")
            continue
        t_clean = target.rstrip(".").lower()
        if not t_clean or not _DOMAIN_RE.match(t_clean):
            malformed += 1
            findings.append(f"Invalid LP target FQDN: {target}")
            continue
        if t_clean == clean:
            findings.append(f"Self-referential LP pointer loop detected: {target}")
        prefs.append(pref)
        valid_count += 1

    if len(answers) == 1:
        findings.append("Single LP pointer published without multi-homed failover target")

    if http_status != 200 or malformed > 0 or any("loop detected" in f for f in findings):
        risk = "high"
    elif not dnssec_ad:
        risk = "medium"
    elif len(answers) == 1:
        risk = "low"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "rrtype": "LP",
        "http_status": http_status,
        "dns_status": dns_status,
        "dnssec_ad": dnssec_ad,
        "record_count": len(answers),
        "valid_pointer_count": valid_count,
        "malformed_count": malformed,
        "min_preference": min(prefs) if prefs else -1,
        "risk_level": risk,
        "findings": findings,
    }


def audit_cf_doh_lp(domains: list[str], mock_responses: dict[str, tuple[int, dict[str, Any]]] | None = None) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for raw_d in domains[:25]:
        clean = _normalize_domain(raw_d)
        if mock_responses is not None and clean in mock_responses:
            st, body = mock_responses[clean]
        else:
            st, body = fetch_doh_lp(clean)
        rows.append(evaluate_lp_response(clean, st, body))
    return {
        "auditor": "fw_enterprise_cf_doh_lp_audit",
        "source": "cloudflare-doh-live" if mock_responses is None else "mock",
        "domain_count": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "medium_risk_count": sum(1 for r in rows if r["risk_level"] == "medium"),
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-lp/audit")
async def api_cf_doh_lp_audit(request: Request) -> JSONResponse:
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
    return JSONResponse(audit_cf_doh_lp([str(d) for d in domains]))


@router.get("/network/cf-doh-lp/export.md")
async def ui_cf_doh_lp_export(request: Request) -> PlainTextResponse:
    md = (
        "# Cloudflare DoH RFC 6742 LP Auditor\n\n"
        "Audits DNS LP (RRTYPE 107, ILNP Locator Pointer) records and DNSSEC AD flags via Cloudflare DoH.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
