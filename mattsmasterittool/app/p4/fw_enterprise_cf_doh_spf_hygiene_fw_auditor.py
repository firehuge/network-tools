"""Firewall Enterprise Auditor FWV217A: Live Zero-Key Cloudflare DoH SPF & RFC 7208 Lookup-Budget Hygiene."""
from __future__ import annotations

import http.client
import json
import re
import time
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_LOOKUP_MECH_RE = re.compile(r"^(?:[+\-~?])?(?:include:|a(?:[:/]|$)|mx(?:[:/]|$)|ptr(?:[:/]|$)|exists:|redirect=)", re.IGNORECASE)

COLS = [
    ("domain", "Audited mail domain", "text"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("spf_count", "Number of v=spf1 TXT records", "int"),
    ("all_qualifier", "Terminal all qualifier (-all, ~all, ?all, +all, none)", "text"),
    ("dns_lookups", "Estimated top-level RFC 7208 DNS lookup mechanisms", "int"),
    ("source_mode", "Live API or offline payload", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("findings", "Audit findings", "list"),
]


def fetch_cf_doh_spf(domain: str = "cloudflare.com", timeout: int = 10) -> dict[str, Any]:
    """Query Cloudflare DNS-over-HTTPS JSON API for TXT records to inspect SPF (zero-key, bounded)."""
    dom = str(domain or "").strip().rstrip(".").lower()
    if not _DOMAIN_RE.match(dom) or len(dom) > 253:
        raise ValueError("Invalid domain name")
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=TXT",
            headers={"Accept": "application/dns-json", "User-Agent": "MMIT-FW-Auditor/1.0"},
        )
        resp = conn.getresponse()
        raw = resp.read(65536)
        status_code = resp.status
    finally:
        conn.close()
    elapsed = round(time.monotonic() - t0, 3)
    if status_code != 200:
        return {"ok": False, "http_status": status_code, "elapsed_s": elapsed, "dns": {}}
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    return {"ok": True, "http_status": status_code, "elapsed_s": elapsed, "dns": parsed}


def audit_cf_doh_spf(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate RFC 7208 SPF record syntax, qualifier strength, and 10-lookup budget."""
    domain = str(payload.get("domain") or "cloudflare.com").strip().rstrip(".").lower()
    live = bool(payload.get("live", False))
    dns_data = payload.get("dns") if isinstance(payload.get("dns"), dict) else None
    source_mode = "offline"
    elapsed_s = 0.0
    http_status = 200

    if dns_data is None and live:
        fetched = fetch_cf_doh_spf(domain=domain, timeout=int(payload.get("timeout", 10)))
        source_mode = "live"
        elapsed_s = fetched.get("elapsed_s", 0.0)
        http_status = fetched.get("http_status", 0)
        dns_data = fetched.get("dns") or {}
    elif dns_data is None:
        dns_data = {
            "Status": 0,
            "AD": True,
            "Answer": [
                {"type": 16, "data": '"v=spf1 ip4:198.51.100.0/24 include:_spf.example.org -all"'}
            ],
        }

    findings: list[dict[str, Any]] = []
    score = 100

    rcode = int(dns_data.get("Status", -1))
    dnssec_ad = bool(dns_data.get("AD", False))
    spf_records: list[str] = []
    for a in (dns_data.get("Answer") or []):
        if int(a.get("type", 0)) == 16:
            txt = str(a.get("data") or "").replace('"', "").strip()
            if txt.lower().startswith("v=spf1"):
                spf_records.append(txt)

    all_qualifier = "none"
    dns_lookups = 0
    has_ptr = False
    if spf_records:
        tokens = spf_records[0].split()
        for tok in tokens[1:]:
            tl = tok.lower()
            if tl in ("-all", "~all", "?all", "+all", "all"):
                all_qualifier = "+all" if tl == "all" else tl
            if _LOOKUP_MECH_RE.match(tl):
                dns_lookups += 1
            if tl.startswith(("ptr", "+ptr", "-ptr", "~ptr", "?ptr")):
                has_ptr = True

    if rcode != 0:
        score -= 40
        findings.append({"id": "FWV217A-01", "severity": "high", "title": f"DNS TXT lookup returned non-zero RCODE ({rcode})", "remediation": "Verify authoritative DNS delegation and zone health."})
    if not spf_records:
        score -= 40
        findings.append({"id": "FWV217A-02", "severity": "high", "title": "No v=spf1 TXT record published", "remediation": "Publish an RFC 7208 SPF record ending in -all for authorized mail relays."})
    elif len(spf_records) > 1:
        score -= 30
        findings.append({"id": "FWV217A-03", "severity": "high", "title": f"Multiple v=spf1 records published ({len(spf_records)}) causing RFC 7208 PermError", "remediation": "Merge into a single v=spf1 TXT record."})
    if spf_records and all_qualifier not in ("-all", "~all"):
        score -= 25
        findings.append({"id": "FWV217A-04", "severity": "high", "title": f"Weak or missing SPF terminal qualifier ('{all_qualifier}')", "remediation": "End the SPF policy with '-all' (hardfail) or '~all' (softfail with DMARC p=reject)."})
    if dns_lookups > 10:
        score -= 20
        findings.append({"id": "FWV217A-05", "severity": "high", "title": f"SPF top-level DNS lookup count ({dns_lookups}) exceeds RFC 7208 limit of 10", "remediation": "Flatten SPF includes or remove unused third-party senders to stay within 10 DNS lookups."})
    if has_ptr:
        score -= 10
        findings.append({"id": "FWV217A-06", "severity": "medium", "title": "Deprecated 'ptr' mechanism used in SPF record (RFC 7208 Sec 5.5)", "remediation": "Replace 'ptr' with explicit ip4/ip6 CIDRs or include mechanisms."})
    if not dnssec_ad:
        score -= 15
        findings.append({"id": "FWV217A-07", "severity": "medium", "title": "SPF TXT response is not DNSSEC-authenticated (AD=false)", "remediation": "Enable DNSSEC signing on the mail domain."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.cf_doh_spf_hygiene.v1",
        "domain": domain,
        "rcode": rcode,
        "dnssec_ad": dnssec_ad,
        "spf_count": len(spf_records),
        "all_qualifier": all_qualifier,
        "dns_lookups": dns_lookups,
        "source_mode": source_mode,
        "http_status": http_status,
        "elapsed_s": elapsed_s,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-cf-doh-spf-hygiene/audit")
async def api_audit_cf_doh_spf(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_cf_doh_spf(payload))


@router.get("/network/fw-cf-doh-spf-hygiene/report.md")
async def md_cf_doh_spf_report():
    res = audit_cf_doh_spf({})
    lines = [
        "# Cloudflare DoH SPF & Lookup-Budget Audit (FWV217A)",
        f"- Domain: {res['domain']} | Qualifier: {res['all_qualifier']} | Lookups: {res['dns_lookups']}/10",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
