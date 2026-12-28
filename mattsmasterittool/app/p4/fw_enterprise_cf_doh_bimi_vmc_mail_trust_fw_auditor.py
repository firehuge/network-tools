"""Live Cloudflare DoH BIMI (Brand Indicators for Message Identification) & VMC Trust Auditor (FWV233A).

Queries Cloudflare DNS-over-HTTPS (``https://cloudflare-dns.com/dns-query``)
with ``Accept: application/dns-json`` for ``<selector>._bimi.<domain>`` TXT
records. Validates ``v=BIMI1`` syntax, enforces HTTPS-only SVG logo (``l=``)
and Verified Mark Certificate (``a=``) URLs, flags missing VMC authority
evidence, and supports offline JSON fixtures for deterministic CI runs.
"""
from __future__ import annotations

import http.client
import json
import re
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_DOM_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_SEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")

OUTPUT_COLUMNS = [
    ("qname", "Queried BIMI TXT owner name (selector._bimi.domain)", "text"),
    ("bimi_present", "Whether a valid v=BIMI1 TXT record was found", "bool"),
    ("has_logo_https", "Whether l= logo URL uses HTTPS", "bool"),
    ("has_vmc_https", "Whether a= VMC/CMC authority URL uses HTTPS", "bool"),
    ("finding_count", "Number of BIMI/VMC findings raised", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def _build_bimi_qname(domain: str, selector: str = "default") -> str:
    dom = (domain or "").strip().lower().rstrip(".")
    sel = (selector or "default").strip().lower()
    if not dom or not _DOM_RE.match(dom):
        raise ValueError("Invalid BIMI domain")
    if not sel or not _SEL_RE.match(sel):
        raise ValueError("Invalid BIMI selector")
    return f"{sel}._bimi.{dom}"


def fetch_cf_doh_bimi(domain: str, selector: str = "default", timeout: float = 10.0) -> Dict[str, Any]:
    """Fetch live BIMI TXT record from Cloudflare DoH over HTTPS (SSRF-locked)."""
    qname = _build_bimi_qname(domain, selector)
    qs = urllib.parse.urlencode({"name": qname, "type": "TXT"})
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


def _parse_bimi_tags(txt: str) -> Dict[str, str]:
    cleaned = (txt or "").replace('"', "").strip()
    out: Dict[str, str] = {}
    for part in cleaned.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def audit_cf_doh_bimi_vmc(payload: Dict[str, Any]) -> Dict[str, Any]:
    domain = str(payload.get("domain") or "example.org")
    selector = str(payload.get("selector") or "default")
    qname = _build_bimi_qname(domain, selector)
    live = bool(payload.get("live", False))
    doh_json = payload.get("doh_response")
    if doh_json is None:
        if live:
            doh_json = fetch_cf_doh_bimi(domain, selector, timeout=float(payload.get("timeout", 10.0)))
        else:
            doh_json = {"Status": 0, "Answer": []}

    answers = [a for a in (doh_json.get("Answer") or []) if int(a.get("type", 16)) == 16]
    bimi_recs = [a for a in answers if "v=bimi1" in str(a.get("data") or "").lower()]

    findings: List[Dict[str, Any]] = []
    has_logo_https = False
    has_vmc_https = False

    if not bimi_recs:
        findings.append({
            "code": "BIMI-RECORD-MISSING",
            "severity": "medium",
            "detail": f"No v=BIMI1 TXT record found at {qname}.",
            "remediation": "Publish a v=BIMI1 TXT record with HTTPS SVG Tiny PS logo (l=) and VMC certificate (a=).",
        })
    else:
        if len(bimi_recs) > 1:
            findings.append({
                "code": "BIMI-DUPLICATE-RECORDS",
                "severity": "medium",
                "detail": f"Multiple ({len(bimi_recs)}) v=BIMI1 TXT records published at {qname}.",
                "remediation": "Consolidate to a single authoritative v=BIMI1 TXT record per selector.",
            })
        tags = _parse_bimi_tags(str(bimi_recs[0].get("data") or ""))
        logo_url = tags.get("l", "")
        vmc_url = tags.get("a", "")
        if not logo_url:
            findings.append({
                "code": "BIMI-LOGO-URL-MISSING",
                "severity": "low",
                "detail": f"BIMI record at {qname} omits l= logo URL (explicit opt-out or incomplete record).",
                "remediation": "Provide an HTTPS SVG Tiny PS logo URL in l= if brand indicators are desired.",
            })
        elif not logo_url.lower().startswith("https://"):
            findings.append({
                "code": "BIMI-LOGO-INSECURE-SCHEME",
                "severity": "high",
                "detail": f"BIMI logo URL at {qname} does not use HTTPS: {logo_url[:64]}",
                "remediation": "Host the BIMI SVG logo exclusively over HTTPS with TLS 1.2+.",
            })
        else:
            has_logo_https = True

        if not vmc_url:
            findings.append({
                "code": "BIMI-VMC-AUTHORITY-MISSING",
                "severity": "low",
                "detail": f"BIMI record at {qname} omits a= VMC/CMC authority certificate URL.",
                "remediation": "Publish a CA-issued Verified Mark Certificate (VMC) PEM URL in a= for Gmail/Apple Mail trust.",
            })
        elif not vmc_url.lower().startswith("https://"):
            findings.append({
                "code": "BIMI-VMC-INSECURE-SCHEME",
                "severity": "high",
                "detail": f"BIMI VMC URL at {qname} does not use HTTPS: {vmc_url[:64]}",
                "remediation": "Serve the VMC PEM bundle exclusively over HTTPS.",
            })
        else:
            has_vmc_https = True

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.cf_doh_bimi_vmc.v1",
        "qname": qname,
        "bimi_present": bool(bimi_recs),
        "has_logo_https": has_logo_https,
        "has_vmc_https": has_vmc_https,
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-bimi-vmc/audit")
async def api_cf_doh_bimi_vmc_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_cf_doh_bimi_vmc(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
