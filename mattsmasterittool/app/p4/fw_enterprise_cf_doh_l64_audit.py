"""Live zero-key Cloudflare DoH RFC 6742 L64 (ILNP 64-bit Locator) auditor.

Queries https://cloudflare-dns.com/dns-query (type=L64, RFC 6742 RRTYPE 106)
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
_HEX16_RE = re.compile(r"^[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){3}$")

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain", "Queried DNS domain name", "text"),
    ("rrtype", "DNS RRTYPE queried (L64 / 106)", "text"),
    ("http_status", "Cloudflare DoH HTTP status code", "int"),
    ("dns_status", "DNS RCODE (0=NOERROR, 3=NXDOMAIN)", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("record_count", "Number of L64 answer records returned", "int"),
    ("valid_locator_count", "L64 records with valid 64-bit ILNP locator syntax", "int"),
    ("malformed_count", "L64 records with malformed preference/locator fields", "int"),
    ("min_preference", "Lowest L64 preference value (or -1 if none)", "int"),
    ("risk_level", "Overall L64 hygiene risk level", "enum"),
    ("findings", "List of L64 and DNSSEC posture findings", "list"),
]


def _normalize_domain(domain: str) -> str:
    d = (domain or "").strip().rstrip(".").lower()
    if not d or not _DOMAIN_RE.match(d):
        raise ValueError("Invalid domain name")
    return d


def fetch_doh_l64(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any]]:
    """Query Cloudflare DoH JSON endpoint for L64 (RFC 6742 type 106) records."""
    clean = _normalize_domain(domain)
    path = f"/dns-query?name={quote(clean, safe='')}&type=L64"
    conn = http.client.HTTPSConnection(DOH_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-Network-Auditor/1.0"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip().startswith("{") else {}
        return int(resp.status), data if isinstance(data, dict) else {}
    finally:
        conn.close()


def evaluate_l64_response(domain: str, http_status: int, payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate Cloudflare DoH L64 response for RFC 6742 syntax and DNSSEC AD."""
    clean = _normalize_domain(domain)
    dns_status = int(payload.get("Status", -1))
    dnssec_ad = bool(payload.get("AD", False))
    answers = [a for a in (payload.get("Answer") or []) if isinstance(a, dict) and int(a.get("type", 0)) == 106]
    findings: list[str] = []
    valid_count = 0
    malformed = 0
    prefs: list[int] = []

    if http_status != 200:
        findings.append(f"DoH endpoint returned HTTP {http_status}")
    if dns_status not in (0,):
        findings.append(f"DNS RCODE {dns_status} (expected 0/NOERROR)")
    if not dnssec_ad:
        findings.append("DNSSEC AD flag not set; L64 ILNP locator answers are unauthenticated")

    for rec in answers:
        data = str(rec.get("data") or "").strip()
        parts = data.split()
        if len(parts) != 2:
            malformed += 1
            findings.append(f"Malformed L64 RDATA (expected '<pref> <16:16:16:16>'): {data}")
            continue
        pref_str, loc = parts
        try:
            pref = int(pref_str)
            if not (0 <= pref <= 65535):
                raise ValueError("pref out of range")
        except ValueError:
            malformed += 1
            findings.append(f"Invalid L64 preference value: {pref_str}")
            continue
        if not _HEX16_RE.match(loc):
            malformed += 1
            findings.append(f"Invalid L64 64-bit locator format: {loc}")
            continue
        prefs.append(pref)
        valid_count += 1
        if loc.lower().startswith("fe80:") or loc.lower().startswith("0000:0000:0000:0000"):
            findings.append(f"Non-routable or link-local L64 locator published: {loc}")

    if len(answers) == 1:
        findings.append("Single L64 locator published without multi-homed failover preference")

    if http_status != 200 or malformed > 0:
        risk = "high"
    elif not dnssec_ad or any("Non-routable" in f for f in findings):
        risk = "medium"
    elif len(answers) == 1:
        risk = "low"
    else:
        risk = "pass"

    return {
        "domain": clean,
        "rrtype": "L64",
        "http_status": http_status,
        "dns_status": dns_status,
        "dnssec_ad": dnssec_ad,
        "record_count": len(answers),
        "valid_locator_count": valid_count,
        "malformed_count": malformed,
        "min_preference": min(prefs) if prefs else -1,
        "risk_level": risk,
        "findings": findings,
    }


def audit_cf_doh_l64(domains: list[str], mock_responses: dict[str, tuple[int, dict[str, Any]]] | None = None) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for raw_d in domains[:25]:
        clean = _normalize_domain(raw_d)
        if mock_responses is not None and clean in mock_responses:
            st, body = mock_responses[clean]
        else:
            st, body = fetch_doh_l64(clean)
        rows.append(evaluate_l64_response(clean, st, body))
    high_ct = sum(1 for r in rows if r["risk_level"] == "high")
    med_ct = sum(1 for r in rows if r["risk_level"] == "medium")
    return {
        "auditor": "fw_enterprise_cf_doh_l64_audit",
        "source": "cloudflare-doh-live" if mock_responses is None else "mock",
        "domain_count": len(rows),
        "high_risk_count": high_ct,
        "medium_risk_count": med_ct,
        "results": rows,
    }


@router.post("/api/v1/network/cf-doh-l64/audit")
async def api_cf_doh_l64_audit(request: Request) -> JSONResponse:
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
    report = audit_cf_doh_l64([str(d) for d in domains])
    return JSONResponse(report)


@router.get("/network/cf-doh-l64/export.md")
async def ui_cf_doh_l64_export(request: Request) -> PlainTextResponse:
    md = (
        "# Cloudflare DoH RFC 6742 L64 Auditor\n\n"
        "Audits DNS L64 (RRTYPE 106, ILNP 64-bit Locator) records and DNSSEC AD flags via Cloudflare DoH.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
