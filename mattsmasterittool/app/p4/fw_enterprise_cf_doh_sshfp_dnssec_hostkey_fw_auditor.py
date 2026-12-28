"""Live Cloudflare DoH SSHFP (RFC 4255/6594/7479) DNSSEC SSH Host-Key Fingerprint Auditor (FWV237A)."""

from __future__ import annotations

import http.client
import json
import re
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Request

router = APIRouter()

_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_SSHFP_RE = re.compile(r"^\s*(\d+)\s+(\d+)\s+([0-9A-Fa-f]{32,128})\s*$")

OUTPUT_COLUMNS = [
    ("hostname", "Target FQDN queried for SSHFP (type 44) records", "text"),
    ("ad_dnssec", "Cloudflare DoH DNSSEC Authenticated Data (AD) flag", "bool"),
    ("record_count", "Number of SSHFP records returned", "int"),
    ("ed25519_sha256_present", "True when Ed25519 (alg 4) + SHA-256 (type 2) SSHFP exists", "bool"),
    ("weak_records", "Count of SHA-1 (type 1) or legacy DSA/RSA (alg 1/2) records", "int"),
    ("finding_count", "Total SSHFP security posture findings", "int"),
    ("posture_score", "SSHFP DNSSEC verification posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("source_mode", "Verification source mode (live_public_api or offline_fixture)", "text"),
]


def _normalize_host(raw: str) -> str:
    host = (raw or "").strip().rstrip(".").lower()
    if not host or not _HOST_RE.match(host):
        raise ValueError("Invalid hostname for SSHFP DoH lookup")
    return host


def fetch_cloudflare_doh_sshfp(hostname: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query Cloudflare DoH (application/dns-json) for SSHFP (RRtype 44)."""
    host = _normalize_host(hostname)
    qs = urlencode({"name": host, "type": "SSHFP"})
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


def audit_cf_doh_sshfp(
    hostname: str,
    doh_payload: dict[str, Any] | None = None,
    live: bool = False,
) -> dict[str, Any]:
    """Audit SSHFP records and DNSSEC AD validation for jump-host/bastion SSH verification."""
    host = _normalize_host(hostname)
    source_mode = "offline_fixture"
    if doh_payload is None:
        if live:
            doh_payload = fetch_cloudflare_doh_sshfp(host)
            source_mode = "live_public_api"
        else:
            doh_payload = {"Status": 0, "AD": False, "Answer": []}

    ad_flag = bool(doh_payload.get("AD", False))
    answers = [
        a for a in (doh_payload.get("Answer") or [])
        if isinstance(a, dict) and int(a.get("type", 0)) == 44
    ]

    findings: list[dict[str, str]] = []
    ed25519_sha256 = False
    weak_records = 0

    if not answers:
        findings.append({
            "severity": "medium",
            "control": "RFC-4255-SSHFP-MISSING",
            "detail": f"{host} publishes no SSHFP records for DNSSEC-backed SSH host-key verification.",
            "remediation": "Publish SSHFP Ed25519 (alg 4) + SHA-256 (fptype 2) records and sign the zone with DNSSEC.",
        })
    else:
        if not ad_flag:
            findings.append({
                "severity": "high",
                "control": "RFC-4255-DNSSEC-AD-MISSING",
                "detail": f"{host} has SSHFP records without DNSSEC AD=True; SSH clients cannot trust unauthenticated SSHFP.",
                "remediation": "Enable DNSSEC signing and DS delegation so resolvers validate SSHFP with AD=True.",
            })
        for ans in answers:
            data = str(ans.get("data", "")).strip()
            m = _SSHFP_RE.match(data)
            if not m:
                findings.append({
                    "severity": "low",
                    "control": "RFC-4255-SSHFP-MALFORMED",
                    "detail": f"Unparseable SSHFP RDATA on {host}: {data[:64]}",
                    "remediation": "Re-generate SSHFP records using ssh-keygen -r with valid algorithm and digest fields.",
                })
                continue
            alg, fptype = int(m.group(1)), int(m.group(2))
            if fptype == 1:
                weak_records += 1
                findings.append({
                    "severity": "high",
                    "control": "RFC-6594-SHA1-DEPRECATED",
                    "detail": f"SSHFP on {host} uses deprecated SHA-1 fingerprint (fptype=1, alg={alg}).",
                    "remediation": "Remove SHA-1 (fptype=1) SSHFP records and retain only SHA-256 (fptype=2).",
                })
            if alg == 2:
                weak_records += 1
                findings.append({
                    "severity": "high",
                    "control": "NIST-800-131A-DSA-DEPRECATED",
                    "detail": f"SSHFP on {host} advertises deprecated DSA host key (alg=2).",
                    "remediation": "Disable ssh-dss host keys and migrate to Ed25519 (alg=4) or ECDSA (alg=3).",
                })
            if alg == 4 and fptype == 2:
                ed25519_sha256 = True

        if not ed25519_sha256:
            findings.append({
                "severity": "medium",
                "control": "RFC-7479-ED25519-SHA256-RECOMMENDED",
                "detail": f"{host} does not publish an Ed25519 + SHA-256 (4 2) SSHFP record.",
                "remediation": "Publish an Ed25519 SHA-256 SSHFP record for modern bastion SSH VerifyHostKeyDNS.",
            })

    deduction = sum(
        25 if f["severity"] == "high" else 12 if f["severity"] == "medium" else 5
        for f in findings
    )
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "hostname": host,
        "ad_dnssec": ad_flag,
        "record_count": len(answers),
        "ed25519_sha256_present": ed25519_sha256,
        "weak_records": weak_records,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "source_mode": source_mode,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-sshfp-dnssec-hostkey/audit")
async def api_audit_cf_doh_sshfp(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    hostname = str(payload.get("hostname") or "example.com")
    doh_payload = payload.get("doh_payload") if isinstance(payload.get("doh_payload"), dict) else None
    live = bool(payload.get("live", False))
    return audit_cf_doh_sshfp(hostname, doh_payload=doh_payload, live=live)


def register(app, T=None):
    app.include_router(router)
