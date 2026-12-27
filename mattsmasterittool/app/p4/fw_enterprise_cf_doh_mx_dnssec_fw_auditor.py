"""Firewall Enterprise Auditor FWV215A: Live Zero-Key Cloudflare DoH MX & DNSSEC Hygiene."""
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
    ("domain", "Audited mail domain", "text"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("mx_count", "Number of MX records", "int"),
    ("null_mx", "RFC 7505 Null MX (0 .) published", "bool"),
    ("primary_mx", "Lowest-priority MX target", "text"),
    ("source_mode", "Live API or offline payload", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("findings", "Audit findings", "list"),
]


def fetch_cf_doh_mx(domain: str = "cloudflare.com", timeout: int = 10) -> dict[str, Any]:
    """Query Cloudflare DNS-over-HTTPS JSON API for MX records (zero-key, bounded)."""
    dom = str(domain or "").strip().rstrip(".").lower()
    if not _DOMAIN_RE.match(dom) or len(dom) > 253:
        raise ValueError("Invalid domain name")
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=MX",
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


def audit_cf_doh_mx(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate DNSSEC-validated MX routing posture for mail-perimeter firewall policies."""
    domain = str(payload.get("domain") or "cloudflare.com").strip().rstrip(".").lower()
    live = bool(payload.get("live", False))
    dns_data = payload.get("dns") if isinstance(payload.get("dns"), dict) else None
    source_mode = "offline"
    elapsed_s = 0.0
    http_status = 200

    if dns_data is None and live:
        fetched = fetch_cf_doh_mx(domain=domain, timeout=int(payload.get("timeout", 10)))
        source_mode = "live"
        elapsed_s = fetched.get("elapsed_s", 0.0)
        http_status = fetched.get("http_status", 0)
        dns_data = fetched.get("dns") or {}
    elif dns_data is None:
        dns_data = {
            "Status": 0,
            "AD": True,
            "Answer": [
                {"type": 15, "data": "10 mx1.example.org."},
                {"type": 15, "data": "20 mx2.example.org."},
            ],
        }

    findings: list[dict[str, Any]] = []
    score = 100

    rcode = int(dns_data.get("Status", -1))
    dnssec_ad = bool(dns_data.get("AD", False))
    answers = [a for a in (dns_data.get("Answer") or []) if int(a.get("type", 0)) == 15]
    mx_entries: list[tuple[int, str]] = []
    for a in answers:
        parts = str(a.get("data") or "").strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            mx_entries.append((int(parts[0]), parts[1].strip()))
    mx_entries.sort(key=lambda x: x[0])

    null_mx = len(mx_entries) == 1 and mx_entries[0] == (0, ".")
    primary_mx = mx_entries[0][1] if mx_entries else ""

    if rcode != 0:
        score -= 40
        findings.append({"id": "FWV215A-01", "severity": "high", "title": f"DNS MX lookup returned non-zero RCODE ({rcode})", "remediation": "Verify authoritative DNS delegation and zone health for the mail domain."})
    if not dnssec_ad:
        score -= 25
        findings.append({"id": "FWV215A-02", "severity": "high", "title": "MX response is not DNSSEC-authenticated (AD=false)", "remediation": "Sign the mail domain with DNSSEC and publish DS records at the parent registry to prevent MX hijacking."})
    if not mx_entries:
        score -= 35
        findings.append({"id": "FWV215A-03", "severity": "high", "title": "No MX records published (falls back to implicit A/AAAA or drops mail)", "remediation": "Publish redundant SEG MX records or an RFC 7505 Null MX ('0 .') for non-mail domains."})
    elif not null_mx and len(mx_entries) < 2:
        score -= 15
        findings.append({"id": "FWV215A-04", "severity": "medium", "title": "Single MX record published without secondary mail-exchanger redundancy", "remediation": "Publish at least two geographically redundant MX records for resilient inbound SMTP."})
    if primary_mx and re.match(r"^\d+\.\d+\.\d+\.\d+\.?$", primary_mx):
        score -= 20
        findings.append({"id": "FWV215A-05", "severity": "high", "title": "MX record points directly to an IP literal (RFC 2181 violation)", "remediation": "Point MX records strictly to valid FQDNs with matching forward/reverse DNS and TLS certificates."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.cf_doh_mx_dnssec.v1",
        "domain": domain,
        "rcode": rcode,
        "dnssec_ad": dnssec_ad,
        "mx_count": len(mx_entries),
        "null_mx": null_mx,
        "primary_mx": primary_mx,
        "source_mode": source_mode,
        "http_status": http_status,
        "elapsed_s": elapsed_s,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-cf-doh-mx-dnssec/audit")
async def api_audit_cf_doh_mx(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_cf_doh_mx(payload))


@router.get("/network/fw-cf-doh-mx-dnssec/report.md")
async def md_cf_doh_mx_report():
    res = audit_cf_doh_mx({})
    lines = [
        "# Cloudflare DoH MX & DNSSEC Hygiene Audit (FWV215A)",
        f"- Domain: {res['domain']} | DNSSEC AD: {res['dnssec_ad']} | MX Count: {res['mx_count']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
