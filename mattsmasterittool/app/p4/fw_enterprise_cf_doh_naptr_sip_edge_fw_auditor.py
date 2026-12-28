"""Live Cloudflare DoH NAPTR (RFC 3403/3263) SIP/VoIP Edge Discovery & Transport Auditor (FWV238A)."""

from __future__ import annotations

import http.client
import json
import re
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Request

router = APIRouter()

_DOM_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

OUTPUT_COLUMNS = [
    ("domain", "Target domain queried for NAPTR (type 35) records", "text"),
    ("ad_dnssec", "Cloudflare DoH DNSSEC Authenticated Data (AD) flag", "bool"),
    ("record_count", "Number of NAPTR records returned", "int"),
    ("sips_tls_present", "True when SIPS+D2T (TLS) NAPTR binding exists", "bool"),
    ("cleartext_sip_count", "Count of unencrypted SIP+D2U / SIP+D2T / E2U+sip bindings", "int"),
    ("finding_count", "Total NAPTR SIP/VoIP edge findings", "int"),
    ("posture_score", "NAPTR VoIP edge posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("source_mode", "Verification source mode (live_public_api or offline_fixture)", "text"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().rstrip(".").lower()
    if not dom or not _DOM_RE.match(dom):
        raise ValueError("Invalid domain for NAPTR DoH lookup")
    return dom


def fetch_cloudflare_doh_naptr(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query Cloudflare DoH (application/dns-json) for NAPTR (RRtype 35)."""
    dom = _normalize_domain(domain)
    qs = urlencode({"name": dom, "type": "NAPTR"})
    conn = http.client.HTTPSConnection("cloudflare-dns.com", 443, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?{qs}",
            headers={"Accept": "application/dns-json", "User-Agent": "MMIT-FW-Audit/1.0"},
        )
        resp = conn.getresponse()
        raw = resp.read(262144)
        if resp.status != 200:
            raise RuntimeError(f"Cloudflare DoH returned HTTP {resp.status}")
        return json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()


def audit_cf_doh_naptr(
    domain: str,
    doh_payload: dict[str, Any] | None = None,
    live: bool = False,
) -> dict[str, Any]:
    """Audit NAPTR records for cleartext SIP transport exposure and DNSSEC authentication."""
    dom = _normalize_domain(domain)
    source_mode = "offline_fixture"
    if doh_payload is None:
        if live:
            doh_payload = fetch_cloudflare_doh_naptr(dom)
            source_mode = "live_public_api"
        else:
            doh_payload = {"Status": 0, "AD": False, "Answer": []}

    ad_flag = bool(doh_payload.get("AD", False))
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 35
    ]

    findings: list[dict[str, str]] = []
    sips_tls = False
    cleartext_cnt = 0

    for ans in answers:
        data = str(ans.get("data", "")).upper()
        if "SIPS+D2T" in data or "E2U+SIPS" in data:
            sips_tls = True
        if "SIP+D2U" in data or "SIP+D2T" in data or ("E2U+SIP" in data and "E2U+SIPS" not in data):
            cleartext_cnt += 1
            findings.append({
                "severity": "high",
                "control": "RFC-3263-CLEARTEXT-SIP-NAPTR",
                "detail": f"{dom} advertises unencrypted SIP NAPTR transport ({data[:80]}).",
                "remediation": "Replace SIP+D2U / SIP+D2T NAPTR records with SIPS+D2T (TLS 1.2+/1.3) on SBC edge.",
            })

    if answers and not ad_flag:
        findings.append({
            "severity": "medium",
            "control": "RFC-3403-NAPTR-DNSSEC-MISSING",
            "detail": f"{dom} publishes NAPTR records without DNSSEC AD=True validation.",
            "remediation": "Sign the zone with DNSSEC to protect SIP/VoIP service discovery from DNS spoofing.",
        })
    if answers and not sips_tls:
        findings.append({
            "severity": "medium",
            "control": "RFC-3263-SIPS-TLS-MISSING",
            "detail": f"{dom} publishes NAPTR records without a SIPS+D2T TLS transport binding.",
            "remediation": "Publish a SIPS+D2T NAPTR record pointing to TLS-enabled SBC SRV targets.",
        })

    deduction = sum(25 if f["severity"] == "high" else 12 for f in findings)
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "domain": dom,
        "ad_dnssec": ad_flag,
        "record_count": len(answers),
        "sips_tls_present": sips_tls,
        "cleartext_sip_count": cleartext_cnt,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "source_mode": source_mode,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-naptr-sip-edge/audit")
async def api_audit_cf_doh_naptr(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    domain = str(payload.get("domain") or "example.com")
    doh_payload = payload.get("doh_payload") if isinstance(payload.get("doh_payload"), dict) else None
    live = bool(payload.get("live", False))
    return audit_cf_doh_naptr(domain, doh_payload=doh_payload, live=live)


def register(app, T=None):
    app.include_router(router)
