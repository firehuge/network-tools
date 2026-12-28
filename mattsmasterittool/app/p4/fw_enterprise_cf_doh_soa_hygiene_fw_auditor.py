"""Firewall Enterprise Auditor FWV219A: Live Zero-Key Cloudflare DoH SOA Zone-Timer & DNSSEC Hygiene."""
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
    ("mname", "Primary authoritative nameserver (MNAME)", "text"),
    ("serial", "Zone SOA serial number", "int"),
    ("refresh", "SOA refresh interval seconds", "int"),
    ("retry", "SOA retry interval seconds", "int"),
    ("expire", "SOA expire interval seconds", "int"),
    ("minimum_ttl", "SOA negative-caching TTL seconds", "int"),
    ("source_mode", "Live API or offline payload", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("findings", "Audit findings", "list"),
]


def fetch_cf_doh_soa(domain: str = "cloudflare.com", timeout: int = 10) -> dict[str, Any]:
    """Query Cloudflare DNS-over-HTTPS JSON API for SOA record (zero-key, bounded)."""
    dom = str(domain or "").strip().rstrip(".").lower()
    if not _DOMAIN_RE.match(dom) or len(dom) > 253:
        raise ValueError("Invalid domain name")
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=SOA",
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


def audit_cf_doh_soa(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate DNS SOA zone-timer resilience and DNSSEC posture (RFC 1912 / RFC 2308)."""
    domain = str(payload.get("domain") or "cloudflare.com").strip().rstrip(".").lower()
    live = bool(payload.get("live", False))
    dns_data = payload.get("dns") if isinstance(payload.get("dns"), dict) else None
    source_mode = "offline"
    elapsed_s = 0.0
    http_status = 200

    if dns_data is None and live:
        fetched = fetch_cf_doh_soa(domain=domain, timeout=int(payload.get("timeout", 10)))
        source_mode = "live"
        elapsed_s = fetched.get("elapsed_s", 0.0)
        http_status = fetched.get("http_status", 0)
        dns_data = fetched.get("dns") or {}
    elif dns_data is None:
        dns_data = {
            "Status": 0,
            "AD": True,
            "Answer": [
                {"type": 6, "data": "ns1.example.org. hostmaster.example.org. 2026122701 7200 1800 604800 300"}
            ],
        }

    findings: list[dict[str, Any]] = []
    score = 100

    rcode = int(dns_data.get("Status", -1))
    dnssec_ad = bool(dns_data.get("AD", False))
    soa_rows = [str(a.get("data") or "").strip() for a in (dns_data.get("Answer") or []) if int(a.get("type", 0)) == 6]

    mname = ""
    serial = refresh = retry = expire = minimum_ttl = 0
    parsed_ok = False
    if soa_rows:
        parts = soa_rows[0].split()
        if len(parts) == 7 and all(p.isdigit() for p in parts[2:]):
            mname = parts[0].lower()
            serial, refresh, retry, expire, minimum_ttl = (int(p) for p in parts[2:])
            parsed_ok = True

    if rcode != 0:
        score -= 40
        findings.append({"id": "FWV219A-01", "severity": "high", "title": f"DNS SOA lookup returned non-zero RCODE ({rcode})", "remediation": "Verify authoritative DNS zone delegation and primary server reachability."})
    if not parsed_ok:
        score -= 40
        findings.append({"id": "FWV219A-02", "severity": "high", "title": "Missing or malformed SOA record", "remediation": "Publish a valid RFC 1035 SOA record at the zone apex."})
    else:
        if retry >= refresh:
            score -= 20
            findings.append({"id": "FWV219A-03", "severity": "medium", "title": f"SOA retry ({retry}s) is >= refresh ({refresh}s)", "remediation": "Set SOA retry strictly lower than refresh (RFC 1912) for timely secondary recovery."})
        if expire < 86400:
            score -= 20
            findings.append({"id": "FWV219A-04", "severity": "high", "title": f"SOA expire ({expire}s) is under 24 hours, risking premature zone outage", "remediation": "Set SOA expire to at least 604800s (7 days) per RFC 1912."})
        if minimum_ttl > 86400:
            score -= 10
            findings.append({"id": "FWV219A-05", "severity": "low", "title": f"SOA negative-cache TTL ({minimum_ttl}s) exceeds 24 hours", "remediation": "Keep SOA minimum TTL between 300s and 3600s per RFC 2308."})
    if not dnssec_ad:
        score -= 20
        findings.append({"id": "FWV219A-06", "severity": "medium", "title": "SOA response is not DNSSEC-authenticated (AD=false)", "remediation": "Enable DNSSEC signing on the authoritative zone."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.cf_doh_soa_hygiene.v1",
        "domain": domain,
        "rcode": rcode,
        "dnssec_ad": dnssec_ad,
        "mname": mname,
        "serial": serial,
        "refresh": refresh,
        "retry": retry,
        "expire": expire,
        "minimum_ttl": minimum_ttl,
        "source_mode": source_mode,
        "http_status": http_status,
        "elapsed_s": elapsed_s,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-cf-doh-soa-hygiene/audit")
async def api_audit_cf_doh_soa(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_cf_doh_soa(payload))


@router.get("/network/fw-cf-doh-soa-hygiene/report.md")
async def md_cf_doh_soa_report():
    res = audit_cf_doh_soa({})
    lines = [
        "# Cloudflare DoH SOA Zone-Timer & DNSSEC Audit (FWV219A)",
        f"- Domain: {res['domain']} | MNAME: {res['mname']} | Serial: {res['serial']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
