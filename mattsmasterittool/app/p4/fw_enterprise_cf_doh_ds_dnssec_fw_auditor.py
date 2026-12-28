"""Firewall Enterprise Auditor FWV216A: Live Zero-Key Cloudflare DoH DNSSEC DS Algorithm & Digest Hygiene."""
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
_MODERN_ALGS = {8, 10, 13, 14, 15, 16}  # RSA/SHA-256+, ECDSA P-256/P-384, Ed25519/Ed448
_STRONG_DIGESTS = {2, 4}  # SHA-256, SHA-384

COLS = [
    ("domain", "Audited domain", "text"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag", "bool"),
    ("ds_count", "Number of DS records", "int"),
    ("algorithms", "DNSSEC algorithm IDs found", "list"),
    ("digests", "DS digest type IDs found", "list"),
    ("source_mode", "Live API or offline payload", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("findings", "Audit findings", "list"),
]


def fetch_cf_doh_ds(domain: str = "cloudflare.com", timeout: int = 10) -> dict[str, Any]:
    """Query Cloudflare DNS-over-HTTPS JSON API for DS records (zero-key, bounded)."""
    dom = str(domain or "").strip().rstrip(".").lower()
    if not _DOMAIN_RE.match(dom) or len(dom) > 253:
        raise ValueError("Invalid domain name")
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=DS",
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


def audit_cf_doh_ds(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate DNSSEC Delegation Signer (DS) cryptographic posture (NIST SP 800-81-2 / RFC 8624)."""
    domain = str(payload.get("domain") or "cloudflare.com").strip().rstrip(".").lower()
    live = bool(payload.get("live", False))
    dns_data = payload.get("dns") if isinstance(payload.get("dns"), dict) else None
    source_mode = "offline"
    elapsed_s = 0.0
    http_status = 200

    if dns_data is None and live:
        fetched = fetch_cf_doh_ds(domain=domain, timeout=int(payload.get("timeout", 10)))
        source_mode = "live"
        elapsed_s = fetched.get("elapsed_s", 0.0)
        http_status = fetched.get("http_status", 0)
        dns_data = fetched.get("dns") or {}
    elif dns_data is None:
        dns_data = {
            "Status": 0,
            "AD": True,
            "Answer": [
                {"type": 43, "data": "2371 13 2 32996839a6d808afe3eb4a795a0e6a7a39a76fc52ff228b22b76f6d63826f2b9"}
            ],
        }

    findings: list[dict[str, Any]] = []
    score = 100

    rcode = int(dns_data.get("Status", -1))
    dnssec_ad = bool(dns_data.get("AD", False))
    answers = [a for a in (dns_data.get("Answer") or []) if int(a.get("type", 0)) == 43]

    algorithms: list[int] = []
    digests: list[int] = []
    for a in answers:
        parts = str(a.get("data") or "").strip().split()
        if len(parts) >= 4 and parts[1].isdigit() and parts[2].isdigit():
            algorithms.append(int(parts[1]))
            digests.append(int(parts[2]))

    if rcode != 0:
        score -= 40
        findings.append({"id": "FWV216A-01", "severity": "high", "title": f"DNS DS lookup returned non-zero RCODE ({rcode})", "remediation": "Check parent-zone delegation and authoritative DNS health."})
    if not dnssec_ad:
        score -= 30
        findings.append({"id": "FWV216A-02", "severity": "high", "title": "Parent DS response is not DNSSEC-authenticated (AD=false)", "remediation": "Verify parent-zone DNSSEC chain of trust and validating resolver configuration."})
    if not algorithms:
        score -= 40
        findings.append({"id": "FWV216A-03", "severity": "high", "title": "No DNSSEC DS records published at parent registry", "remediation": "Enable DNSSEC signing (ECDSA P-256 alg 13 or Ed25519 alg 15) and publish SHA-256 DS at registrar."})
    else:
        weak_algs = sorted({a for a in algorithms if a not in _MODERN_ALGS})
        if weak_algs:
            score -= 25
            findings.append({"id": "FWV216A-04", "severity": "high", "title": f"Deprecated/weak DNSSEC algorithm(s) in DS record: {weak_algs}", "remediation": "Migrate DNSSEC KSK/ZSK to ECDSAP256SHA256 (13) or ED25519 (15) per RFC 8624."})
        weak_digs = sorted({d for d in digests if d not in _STRONG_DIGESTS})
        if weak_digs:
            score -= 20
            findings.append({"id": "FWV216A-05", "severity": "medium", "title": f"Deprecated DS digest type(s) published: {weak_digs} (e.g., SHA-1 type 1)", "remediation": "Remove SHA-1 (digest 1) DS records and publish SHA-256 (digest 2) or SHA-384 (digest 4)."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.cf_doh_ds_dnssec.v1",
        "domain": domain,
        "rcode": rcode,
        "dnssec_ad": dnssec_ad,
        "ds_count": len(algorithms),
        "algorithms": sorted(set(algorithms)),
        "digests": sorted(set(digests)),
        "source_mode": source_mode,
        "http_status": http_status,
        "elapsed_s": elapsed_s,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-cf-doh-ds-dnssec/audit")
async def api_audit_cf_doh_ds(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_cf_doh_ds(payload))


@router.get("/network/fw-cf-doh-ds-dnssec/report.md")
async def md_cf_doh_ds_report():
    res = audit_cf_doh_ds({})
    lines = [
        "# Cloudflare DoH DNSSEC DS Algorithm & Digest Audit (FWV216A)",
        f"- Domain: {res['domain']} | DNSSEC AD: {res['dnssec_ad']} | DS Count: {res['ds_count']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
