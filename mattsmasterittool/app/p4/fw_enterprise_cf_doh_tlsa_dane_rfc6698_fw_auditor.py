"""Live Cloudflare DoH TLSA DANE (RFC 6698 / RFC 7671) TLS Pinning Auditor (FWV232A).

Queries Cloudflare DNS-over-HTTPS (``https://cloudflare-dns.com/dns-query``)
with ``Accept: application/dns-json`` for ``TLSA`` (Type 52) records on
``_<port>._<proto>.<host>`` targets, enforcing DNSSEC ``AD=true`` validation,
RFC 7671 DANE-EE (3) / DANE-TA (2) usage hygiene, and SHA-256/SHA-512 matching
types. Offline fixture mode is also supported for deterministic CI/airgapped runs.
"""
from __future__ import annotations

import http.client
import json
import re
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_HOST_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9])?$")
_USAGE_MAP = {0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE"}
_SELECTOR_MAP = {0: "Cert", 1: "SPKI"}
_MATCHING_MAP = {0: "Exact", 1: "SHA-256", 2: "SHA-512"}

OUTPUT_COLUMNS = [
    ("qname", "Queried TLSA owner name (_port._proto.host)", "text"),
    ("dnssec_ad", "DNSSEC Authenticated Data (AD) flag from Cloudflare DoH", "bool"),
    ("tlsa_count", "Number of TLSA records returned", "int"),
    ("usages", "Observed DANE usage modes (DANE-EE/DANE-TA/PKIX-EE/PKIX-TA)", "text"),
    ("finding_count", "Number of DANE/TLSA findings raised", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def _normalize_qname(raw: str) -> str:
    q = (raw or "").strip().lower().rstrip(".")
    if not q or not _HOST_RE.match(q):
        raise ValueError("Invalid TLSA owner name")
    return q


def fetch_cf_doh_tlsa(qname: str, timeout: float = 10.0) -> Dict[str, Any]:
    """Fetch live TLSA records from Cloudflare DoH over HTTPS (SSRF-locked)."""
    clean = _normalize_qname(qname)
    qs = urllib.parse.urlencode({"name": clean, "type": "TLSA"})
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?{qs}",
            headers={"Accept": "application/dns-json", "User-Agent": "MMIT-FW-Auditor/1.0"},
        )
        resp = conn.getresponse()
        raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
        if resp.status != 200:
            raise RuntimeError(f"Cloudflare DoH HTTP {resp.status}")
        return json.loads(raw)
    finally:
        conn.close()


def _parse_tlsa_rdata(rdata: str) -> Dict[str, Any]:
    cleaned = (rdata or "").replace("(", " ").replace(")", " ").strip()
    parts = cleaned.split()
    if len(parts) < 4:
        return {"valid": False, "raw": rdata}
    try:
        usage = int(parts[0])
        selector = int(parts[1])
        matching = int(parts[2])
    except ValueError:
        return {"valid": False, "raw": rdata}
    assoc = "".join(parts[3:])
    return {
        "valid": True,
        "usage": usage,
        "usage_name": _USAGE_MAP.get(usage, f"Unknown({usage})"),
        "selector": selector,
        "selector_name": _SELECTOR_MAP.get(selector, f"Unknown({selector})"),
        "matching": matching,
        "matching_name": _MATCHING_MAP.get(matching, f"Unknown({matching})"),
        "assoc_hex_len": len(assoc),
    }


def audit_cf_doh_tlsa_dane(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Audit TLSA DANE records from live Cloudflare DoH or offline JSON fixture."""
    qname = _normalize_qname(str(payload.get("qname") or "_443._tcp.www.huque.com"))
    live = bool(payload.get("live", False))
    doh_json = payload.get("doh_response")
    if doh_json is None:
        if live:
            doh_json = fetch_cf_doh_tlsa(qname, timeout=float(payload.get("timeout", 10.0)))
        else:
            doh_json = {"Status": 0, "AD": True, "Answer": []}

    ad_flag = bool(doh_json.get("AD", False))
    status = int(doh_json.get("Status", 0))
    answers = [a for a in (doh_json.get("Answer") or []) if int(a.get("type", 52)) == 52]

    findings: List[Dict[str, Any]] = []
    usages: List[str] = []
    if status != 0:
        findings.append({
            "code": "TLSA-DNS-RCODE-NONZERO",
            "severity": "high",
            "detail": f"Cloudflare DoH returned non-zero RCODE {status} for {qname}.",
            "remediation": "Verify authoritative DNS zone delegation and TLSA owner name (_port._proto.host).",
        })
    if not answers:
        findings.append({
            "code": "TLSA-RECORD-MISSING",
            "severity": "medium",
            "detail": f"No TLSA (RFC 6698) records published at {qname}.",
            "remediation": "Publish DANE-EE (3 1 1) SPKI SHA-256 TLSA records signed with DNSSEC.",
        })
    if answers and not ad_flag:
        findings.append({
            "code": "TLSA-DNSSEC-AD-MISSING",
            "severity": "critical",
            "detail": f"TLSA records exist at {qname} without DNSSEC AD=true validation (RFC 6698 requires DNSSEC).",
            "remediation": "Sign the parent zone with DNSSEC and publish DS records at the registrar.",
        })

    for ans in answers:
        parsed = _parse_tlsa_rdata(str(ans.get("data") or ""))
        if not parsed.get("valid"):
            findings.append({
                "code": "TLSA-RDATA-MALFORMED",
                "severity": "high",
                "detail": f"Malformed TLSA RDATA at {qname}: {str(ans.get('data') or '')[:64]}",
                "remediation": "Publish valid '<usage> <selector> <matching> <hex>' TLSA RDATA.",
            })
            continue
        usages.append(parsed["usage_name"])
        if parsed["matching"] == 0:
            findings.append({
                "code": "TLSA-EXACT-MATCH-BLOAT",
                "severity": "low",
                "detail": f"TLSA record uses matching-type 0 (full cert/SPKI) instead of SHA-256 (1) or SHA-512 (2).",
                "remediation": "Switch to matching-type 1 (SHA-256) with selector 1 (SPKI) per RFC 7671.",
            })
        if parsed["usage"] in (0, 1):
            findings.append({
                "code": "TLSA-PKIX-USAGE-FRAGILE",
                "severity": "low",
                "detail": f"TLSA record uses {parsed['usage_name']} (usage {parsed['usage']}); RFC 7671 recommends DANE-EE (3) or DANE-TA (2).",
                "remediation": "Prefer DANE-EE (3 1 1) for operational resilience during CA renewals.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.cf_doh_tlsa_dane.v1",
        "qname": qname,
        "dnssec_ad": ad_flag,
        "tlsa_count": len(answers),
        "usages": ",".join(sorted(set(usages))) if usages else "none",
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-tlsa-dane/audit")
async def api_cf_doh_tlsa_dane_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_cf_doh_tlsa_dane(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
