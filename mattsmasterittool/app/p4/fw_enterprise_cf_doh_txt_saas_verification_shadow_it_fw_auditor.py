"""Live Cloudflare DoH TXT SaaS Domain-Verification & Shadow-IT Perimeter Exposure Auditor (FWV239A)."""

from __future__ import annotations

import http.client
import json
import re
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Request

router = APIRouter()

_DOM_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_SAAS_PREFIXES = (
    "google-site-verification=",
    "ms=",
    "atlassian-domain-verification=",
    "docusign=",
    "facebook-domain-verification=",
    "stripe-verification=",
    "apple-domain-verification=",
    "adobe-idp-site-verification=",
    "slack-domain-verification=",
    "miro-verification=",
    "openai-domain-verification=",
    "anthropic-domain-verification=",
    "dropbox-domain-verification=",
    "cisco-ci-domain-verification=",
    "zoom_verify_",
)

OUTPUT_COLUMNS = [
    ("domain", "Target apex domain queried for TXT (type 16) records", "text"),
    ("ad_dnssec", "Cloudflare DoH DNSSEC Authenticated Data (AD) flag", "bool"),
    ("txt_record_count", "Total apex TXT records returned", "int"),
    ("saas_verification_count", "Detected SaaS domain-verification TXT tokens", "int"),
    ("duplicate_vendor_tokens", "Duplicate verification tokens for the same SaaS prefix", "int"),
    ("finding_count", "Total TXT shadow-IT/bloat findings", "int"),
    ("posture_score", "Apex TXT hygiene posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("source_mode", "Verification source mode (live_public_api or offline_fixture)", "text"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().rstrip(".").lower()
    if not dom or not _DOM_RE.match(dom):
        raise ValueError("Invalid domain for TXT DoH lookup")
    return dom


def fetch_cloudflare_doh_txt(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query Cloudflare DoH (application/dns-json) for TXT (RRtype 16)."""
    dom = _normalize_domain(domain)
    qs = urlencode({"name": dom, "type": "TXT"})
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


def audit_cf_doh_txt_saas_exposure(
    domain: str,
    doh_payload: dict[str, Any] | None = None,
    live: bool = False,
) -> dict[str, Any]:
    """Audit apex TXT records for shadow-IT SaaS verification sprawl and DNS UDP response bloat."""
    dom = _normalize_domain(domain)
    source_mode = "offline_fixture"
    if doh_payload is None:
        if live:
            doh_payload = fetch_cloudflare_doh_txt(dom)
            source_mode = "live_public_api"
        else:
            doh_payload = {"Status": 0, "AD": False, "Answer": []}

    ad_flag = bool(doh_payload.get("AD", False))
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 16
    ]

    vendor_counts: dict[str, int] = {}
    saas_total = 0
    for ans in answers:
        val = str(ans.get("data", "")).strip().strip('"').lower()
        for pref in _SAAS_PREFIXES:
            if val.startswith(pref):
                saas_total += 1
                vendor_counts[pref] = vendor_counts.get(pref, 0) + 1
                break

    dup_tokens = sum(c - 1 for c in vendor_counts.values() if c > 1)
    findings: list[dict[str, str]] = []

    if len(answers) > 10:
        findings.append({
            "severity": "medium",
            "control": "DNS-TXT-RESPONSE-BLOAT",
            "detail": f"{dom} publishes {len(answers)} apex TXT records (>10), increasing UDP/EDNS0 fragmentation risk.",
            "remediation": "Prune stale one-time SaaS domain-verification TXT records after verification completes.",
        })
    if dup_tokens > 0:
        findings.append({
            "severity": "high",
            "control": "SHADOW-IT-DUPLICATE-SAAS-TOKENS",
            "detail": f"{dom} has {dup_tokens} duplicate SaaS verification TXT token(s), indicating orphaned or shadow-IT tenants.",
            "remediation": "Audit and remove unowned SaaS domain-verification tokens to prevent unauthorized tenant claims.",
        })
    if answers and not ad_flag:
        findings.append({
            "severity": "low",
            "control": "DNSSEC-TXT-AD-MISSING",
            "detail": f"{dom} apex TXT records are not DNSSEC-authenticated (AD=False).",
            "remediation": "Enable DNSSEC signing on the apex zone to authenticate SPF and verification TXT records.",
        })

    deduction = sum(
        25 if f["severity"] == "high" else 12 if f["severity"] == "medium" else 5
        for f in findings
    )
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "domain": dom,
        "ad_dnssec": ad_flag,
        "txt_record_count": len(answers),
        "saas_verification_count": saas_total,
        "duplicate_vendor_tokens": dup_tokens,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "source_mode": source_mode,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-txt-saas-verification-shadow-it/audit")
async def api_audit_cf_doh_txt_saas_exposure(request: Request):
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
    return audit_cf_doh_txt_saas_exposure(domain, doh_payload=doh_payload, live=live)


def register(app, T=None):
    app.include_router(router)
