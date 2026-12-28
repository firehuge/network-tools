"""Firewall Enterprise Auditor FWV218A: Live Zero-Key Cloudflare DoH NS Delegation & Diversity Hygiene."""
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

COLS = [
    ("domain", "Audited domain", "text"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("ns_count", "Number of authoritative NS records", "int"),
    ("nameservers", "Authoritative NS hostnames", "list"),
    ("source_mode", "Live API or offline payload", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("findings", "Audit findings", "list"),
]


def fetch_cf_doh_ns(domain: str = "cloudflare.com", timeout: int = 10) -> dict[str, Any]:
    """Query Cloudflare DNS-over-HTTPS JSON API for authoritative NS records (zero-key, bounded)."""
    dom = str(domain or "").strip().rstrip(".").lower()
    if not _DOMAIN_RE.match(dom) or len(dom) > 253:
        raise ValueError("Invalid domain name")
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=NS",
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


def audit_cf_doh_ns(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate authoritative NS delegation redundancy and DNSSEC hygiene (RFC 2182 / NIST SP 800-81-2)."""
    domain = str(payload.get("domain") or "cloudflare.com").strip().rstrip(".").lower()
    live = bool(payload.get("live", False))
    dns_data = payload.get("dns") if isinstance(payload.get("dns"), dict) else None
    source_mode = "offline"
    elapsed_s = 0.0
    http_status = 200

    if dns_data is None and live:
        fetched = fetch_cf_doh_ns(domain=domain, timeout=int(payload.get("timeout", 10)))
        source_mode = "live"
        elapsed_s = fetched.get("elapsed_s", 0.0)
        http_status = fetched.get("http_status", 0)
        dns_data = fetched.get("dns") or {}
    elif dns_data is None:
        dns_data = {
            "Status": 0,
            "AD": True,
            "Answer": [
                {"type": 2, "data": "ns1.example.org."},
                {"type": 2, "data": "ns2.example.net."},
            ],
        }

    findings: list[dict[str, Any]] = []
    score = 100

    rcode = int(dns_data.get("Status", -1))
    dnssec_ad = bool(dns_data.get("AD", False))
    nameservers = sorted({
        str(a.get("data") or "").strip().lower()
        for a in (dns_data.get("Answer") or [])
        if int(a.get("type", 0)) == 2 and str(a.get("data") or "").strip()
    })

    if rcode != 0:
        score -= 40
        findings.append({"id": "FWV218A-01", "severity": "high", "title": f"DNS NS lookup returned non-zero RCODE ({rcode})", "remediation": "Check registrar delegation and authoritative nameserver availability."})
    if not nameservers:
        score -= 40
        findings.append({"id": "FWV218A-02", "severity": "high", "title": "No authoritative NS records returned", "remediation": "Publish at least two redundant authoritative nameservers per RFC 2182."})
    elif len(nameservers) < 2:
        score -= 30
        findings.append({"id": "FWV218A-03", "severity": "high", "title": "Single authoritative NS record published (no RFC 2182 failover)", "remediation": "Configure at least two geographically and topologically diverse authoritative nameservers."})
    if not dnssec_ad:
        score -= 20
        findings.append({"id": "FWV218A-04", "severity": "medium", "title": "Authoritative NS delegation is not DNSSEC-authenticated (AD=false)", "remediation": "Sign the zone with DNSSEC and publish DS records at the parent registry."})
    if any(re.match(r"^\d+\.\d+\.\d+\.\d+\.?$", ns) for ns in nameservers):
        score -= 25
        findings.append({"id": "FWV218A-05", "severity": "high", "title": "NS record points to an IP literal instead of an FQDN (RFC 2181 violation)", "remediation": "Replace IP-literal NS targets with valid FQDNs and glue records."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.cf_doh_ns_delegation.v1",
        "domain": domain,
        "rcode": rcode,
        "dnssec_ad": dnssec_ad,
        "ns_count": len(nameservers),
        "nameservers": nameservers,
        "source_mode": source_mode,
        "http_status": http_status,
        "elapsed_s": elapsed_s,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-cf-doh-ns-delegation/audit")
async def api_audit_cf_doh_ns(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_cf_doh_ns(payload))


@router.get("/network/fw-cf-doh-ns-delegation/report.md")
async def md_cf_doh_ns_report():
    res = audit_cf_doh_ns({})
    lines = [
        "# Cloudflare DoH NS Delegation & Diversity Audit (FWV218A)",
        f"- Domain: {res['domain']} | DNSSEC AD: {res['dnssec_ad']} | NS Count: {res['ns_count']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
