"""Live Cloudflare DoH CAA RFC 8659 & iodef Reporting FW Auditor (FWV229A).

Queries Cloudflare's zero-key DNS-over-HTTPS JSON endpoint
(``https://cloudflare-dns.com/dns-query?name=<domain>&type=CAA``) and audits
Certificate Authority Authorization posture: DNSSEC AD bit, explicit ``issue``
CA allowlist, explicit ``issuewild`` wildcard control, ``iodef`` violation
reporting URI, and bounded CA sprawl.
"""
from __future__ import annotations

import http.client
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
    ("issue_cas", "Authorized issue Certificate Authorities", "list"),
    ("issuewild_present", "Explicit issuewild wildcard CA policy published", "bool"),
    ("iodef_present", "RFC 8659 iodef incident reporting URI published", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _validate_domain(raw: str) -> str:
    dom = (raw or "").strip().rstrip(".").lower()
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("invalid domain name")
    return dom


def fetch_cf_doh_caa(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Fetch live CAA RRset from Cloudflare DoH JSON API (zero-key)."""
    dom = _validate_domain(domain)
    path = f"/dns-query?name={urllib.parse.quote(dom, safe='')}&type=CAA"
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

    records: list[dict[str, str]] = []
    for ans in data.get("Answer") or []:
        if int(ans.get("type", 0)) != 257:
            continue
        raw = str(ans.get("data", "")).strip()
        parts = raw.split(None, 2)
        if len(parts) == 3:
            records.append({
                "flag": parts[0],
                "tag": parts[1].lower(),
                "value": parts[2].strip().strip('"'),
            })
    return {
        "domain": dom,
        "status": int(data.get("Status", -1)),
        "dnssec_ad": bool(data.get("AD", False)),
        "records": records,
    }


def _evaluate_caa(payload: dict[str, Any]) -> dict[str, Any]:
    dom = _validate_domain(str(payload.get("domain") or "example.com"))
    if payload.get("live_fetch"):
        fetched = fetch_cf_doh_caa(dom)
        dnssec_ad = bool(fetched.get("dnssec_ad", False))
        records = list(fetched.get("records") or [])
    else:
        dnssec_ad = bool(payload.get("dnssec_ad", False))
        records = list(payload.get("records") or [])

    issue_cas = sorted({str(r.get("value", "")).split(";")[0].strip() for r in records if str(r.get("tag", "")).lower() == "issue" and str(r.get("value", "")).strip()})
    issuewild_present = any(str(r.get("tag", "")).lower() == "issuewild" for r in records)
    iodef_present = any(str(r.get("tag", "")).lower() == "iodef" for r in records)

    findings: list[str] = []
    if not dnssec_ad:
        findings.append("caa_dnssec_ad_bit_missing_or_unvalidated")
    if not issue_cas:
        findings.append("caa_issue_ca_allowlist_missing")
    if not issuewild_present:
        findings.append("caa_issuewild_wildcard_policy_missing")
    if not iodef_present:
        findings.append("caa_iodef_violation_reporting_missing")
    if len(issue_cas) > 8:
        findings.append("caa_excessive_authorized_ca_sprawl")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "domain": dom,
        "dnssec_ad": dnssec_ad,
        "issue_cas": issue_cas,
        "issuewild_present": issuewild_present,
        "iodef_present": iodef_present,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-caa-rfc8659-iodef/audit")
async def api_audit_cf_doh_caa(request: Request) -> JSONResponse:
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
        result = _evaluate_caa(payload)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
