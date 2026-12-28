"""Live Cloudflare DoH AAAA IPv6 Dual-Stack & OMB M-21-07 DNSSEC FW Auditor (FWV231A).

Queries Cloudflare's zero-key DNS-over-HTTPS JSON endpoint
(``https://cloudflare-dns.com/dns-query?name=<domain>&type=AAAA``) and audits
IPv6 dual-stack edge posture: DNSSEC AD flag, global unicast IPv6 AAAA records
(OMB M-21-07), redundant multi-IPv6 edge availability, and zero leaked private
ULA (fc00::/7) or loopback addresses.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")

OUTPUT_COLUMNS = [
    ("domain", "Queried DNS zone domain", "text"),
    ("dnssec_ad", "Cloudflare DoH authenticated data (AD) flag", "bool"),
    ("aaaa_records", "Published IPv6 AAAA addresses", "list"),
    ("private_ipv6_leaked", "True when ULA/link-local/loopback IPv6 is published", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _validate_domain(raw: str) -> str:
    dom = (raw or "").strip().rstrip(".").lower()
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("invalid domain name")
    return dom


def fetch_cf_doh_aaaa(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Fetch live AAAA RRset from Cloudflare DoH JSON API (zero-key)."""
    dom = _validate_domain(domain)
    path = f"/dns-query?name={urllib.parse.quote(dom, safe='')}&type=AAAA"
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Accept": "application/dns-json",
                "User-Agent": "MMIT-FW-Auditor/1.0",
            },
        )
        resp = conn.getresponse()
        body = resp.read(262144)
        if resp.status != 200:
            raise RuntimeError(f"cf doh status {resp.status}")
        data = json.loads(body.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    addrs: list[str] = []
    for ans in data.get("Answer") or []:
        if int(ans.get("type", 0)) == 28:
            val = str(ans.get("data", "")).strip()
            if val:
                addrs.append(val)
    return {
        "domain": dom,
        "status": int(data.get("Status", -1)),
        "dnssec_ad": bool(data.get("AD", False)),
        "aaaa_records": addrs,
    }


def _evaluate_aaaa(payload: dict[str, Any]) -> dict[str, Any]:
    dom = _validate_domain(str(payload.get("domain") or "example.com"))
    if payload.get("live_fetch"):
        fetched = fetch_cf_doh_aaaa(dom)
        dnssec_ad = bool(fetched.get("dnssec_ad", False))
        addrs = list(fetched.get("aaaa_records") or [])
    else:
        dnssec_ad = bool(payload.get("dnssec_ad", False))
        addrs = [str(a).strip() for a in (payload.get("aaaa_records") or []) if str(a).strip()]

    leaked = False
    valid_addrs: list[str] = []
    for raw_ip in addrs:
        try:
            ip = ipaddress.IPv6Address(raw_ip)
            valid_addrs.append(str(ip))
            if ip in ipaddress.IPv6Network("fc00::/7") or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                leaked = True
        except Exception:
            continue

    findings: list[str] = []
    if not dnssec_ad:
        findings.append("ipv6_aaaa_dnssec_ad_bit_missing")
    if len(valid_addrs) == 0:
        findings.append("ipv6_aaaa_record_missing_omb_m21_07_gap")
    elif len(valid_addrs) == 1:
        findings.append("ipv6_aaaa_single_point_of_failure")
    if leaked:
        findings.append("ipv6_private_ula_or_loopback_address_leaked_in_dns")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "domain": dom,
        "dnssec_ad": dnssec_ad,
        "aaaa_records": valid_addrs,
        "private_ipv6_leaked": leaked,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-aaaa-ipv6-dualstack/audit")
async def api_audit_cf_doh_aaaa(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    try:
        result = _evaluate_aaaa(payload)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
