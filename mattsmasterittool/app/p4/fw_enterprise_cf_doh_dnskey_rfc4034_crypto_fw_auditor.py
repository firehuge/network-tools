"""Live Cloudflare DoH DNSKEY RFC 4034 / RFC 8624 Cryptographic Hygiene FW Auditor (FWV227A).

Queries Cloudflare's zero-key DNS-over-HTTPS JSON endpoint
(``https://cloudflare-dns.com/dns-query?name=<domain>&type=DNSKEY``) and
audits DNSSEC zone signing posture: authenticated data (AD) flag, presence of
both Key Signing Key (flag 257) and Zone Signing Key (flag 256), RFC 4034
protocol=3, and modern RFC 8624 algorithms (13 ECDSAP256SHA256, 14
ECDSAP384SHA384, 15 ED25519, 16 ED448) with zero deprecated SHA-1/MD5 keys.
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
_MODERN_ALGS = {13, 14, 15, 16}
_DEPRECATED_ALGS = {1, 3, 5, 6, 7}

OUTPUT_COLUMNS = [
    ("domain", "Queried DNS zone domain", "text"),
    ("dnssec_ad", "Cloudflare DoH authenticated data (AD) flag", "bool"),
    ("ksk_present", "Key Signing Key (flag 257) published", "bool"),
    ("zsk_present", "Zone Signing Key (flag 256) published", "bool"),
    ("algorithms", "Published DNSKEY RFC 8624 algorithm numbers", "list_int"),
    ("deprecated_alg_present", "Deprecated SHA-1 or MD5 DNSKEY algorithm present", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _validate_domain(raw: str) -> str:
    dom = (raw or "").strip().rstrip(".").lower()
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError("invalid domain name")
    return dom


def fetch_cf_doh_dnskey(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Fetch live DNSKEY RRset from Cloudflare DoH JSON API (zero-key)."""
    dom = _validate_domain(domain)
    path = f"/dns-query?name={urllib.parse.quote(dom, safe='')}&type=DNSKEY"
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

    answers = data.get("Answer") or []
    keys: list[dict[str, int]] = []
    for ans in answers:
        if int(ans.get("type", 0)) != 48:
            continue
        parts = str(ans.get("data", "")).split()
        if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit():
            keys.append({
                "flags": int(parts[0]),
                "protocol": int(parts[1]),
                "algorithm": int(parts[2]),
            })
    return {
        "domain": dom,
        "status": int(data.get("Status", -1)),
        "dnssec_ad": bool(data.get("AD", False)),
        "keys": keys,
    }


def _evaluate_dnskey(payload: dict[str, Any]) -> dict[str, Any]:
    dom = _validate_domain(str(payload.get("domain") or "example.com"))
    if payload.get("live_fetch"):
        fetched = fetch_cf_doh_dnskey(dom)
        dnssec_ad = bool(fetched.get("dnssec_ad", False))
        keys = list(fetched.get("keys") or [])
    else:
        dnssec_ad = bool(payload.get("dnssec_ad", False))
        keys = list(payload.get("keys") or [])

    flags = {int(k.get("flags", 0)) for k in keys if isinstance(k, dict)}
    protocols = {int(k.get("protocol", 0)) for k in keys if isinstance(k, dict)}
    algs = sorted({int(k.get("algorithm", 0)) for k in keys if isinstance(k, dict)})

    ksk_present = 257 in flags
    zsk_present = 256 in flags
    deprecated_present = any(a in _DEPRECATED_ALGS for a in algs)
    modern_present = any(a in _MODERN_ALGS for a in algs)

    findings: list[str] = []
    if not dnssec_ad:
        findings.append("dnssec_ad_bit_missing_or_unvalidated")
    if not ksk_present:
        findings.append("dnskey_ksk_flag_257_missing")
    if not zsk_present:
        findings.append("dnskey_zsk_flag_256_missing")
    if keys and any(p != 3 for p in protocols):
        findings.append("dnskey_non_rfc4034_protocol_field")
    if deprecated_present:
        findings.append("dnskey_deprecated_sha1_or_md5_algorithm_published")
    if not modern_present:
        findings.append("dnskey_modern_ecdsa_or_eddsa_algorithm_missing")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "domain": dom,
        "dnssec_ad": dnssec_ad,
        "ksk_present": ksk_present,
        "zsk_present": zsk_present,
        "algorithms": algs,
        "deprecated_alg_present": deprecated_present,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-dnskey-rfc4034-crypto/audit")
async def api_audit_cf_doh_dnskey(request: Request) -> JSONResponse:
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
        result = _evaluate_dnskey(payload)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
