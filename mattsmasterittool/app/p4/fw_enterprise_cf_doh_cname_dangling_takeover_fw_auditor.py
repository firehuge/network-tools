"""Live Cloudflare DoH CNAME Dangling Subdomain-Takeover & Chain Auditor (FWV236A).

Queries Cloudflare DNS-over-HTTPS (``https://cloudflare-dns.com/dns-query``)
with ``Accept: application/dns-json`` for ``CNAME`` (Type 5) records. Detects
dangling CNAMEs (RCODE 3 NXDOMAIN / RCODE 2 SERVFAIL) pointing at takeover-prone
cloud/SaaS suffixes (``s3.amazonaws.com``, ``azurewebsites.net``, ``github.io``,
``herokuapp.com``, ``cloudfront.net``, ``fastly.net``) and deep CNAME chains
(>3 hops), with full offline fixture support.
"""
from __future__ import annotations

import http.client
import json
import re
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])$")
_TAKEOVER_SUFFIXES = (
    ".s3.amazonaws.com",
    ".s3-website-us-east-1.amazonaws.com",
    ".azurewebsites.net",
    ".cloudapp.azure.com",
    ".github.io",
    ".herokuapp.com",
    ".cloudfront.net",
    ".fastly.net",
    ".pantheonsite.io",
    ".myshopify.com",
)

OUTPUT_COLUMNS = [
    ("qname", "Queried hostname", "text"),
    ("rcode", "DNS response status code (0=NOERROR, 3=NXDOMAIN)", "int"),
    ("cname_hops", "Number of CNAME hops observed", "int"),
    ("cname_targets", "Comma-separated CNAME targets", "text"),
    ("finding_count", "Number of dangling/chain CNAME findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def _normalize_host(raw: str) -> str:
    h = (raw or "").strip().lower().rstrip(".")
    if not h or not _HOST_RE.match(h):
        raise ValueError("Invalid hostname")
    return h


def fetch_cf_doh_cname(hostname: str, timeout: float = 10.0) -> Dict[str, Any]:
    clean = _normalize_host(hostname)
    qs = urllib.parse.urlencode({"name": clean, "type": "CNAME"})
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


def audit_cf_doh_cname_takeover(payload: Dict[str, Any]) -> Dict[str, Any]:
    qname = _normalize_host(str(payload.get("hostname") or "www.example.org"))
    live = bool(payload.get("live", False))
    doh_json = payload.get("doh_response")
    if doh_json is None:
        if live:
            doh_json = fetch_cf_doh_cname(qname, timeout=float(payload.get("timeout", 10.0)))
        else:
            doh_json = {"Status": 0, "Answer": []}

    rcode = int(doh_json.get("Status", 0))
    answers = [a for a in (doh_json.get("Answer") or []) if int(a.get("type", 5)) == 5]
    targets = [str(a.get("data") or "").strip().lower().rstrip(".") for a in answers if a.get("data")]

    findings: List[Dict[str, Any]] = []
    if len(targets) > 3:
        findings.append({
            "code": "CNAME-EXCESSIVE-CHAIN-DEPTH",
            "severity": "low",
            "qname": qname,
            "hops": len(targets),
            "detail": f"Hostname {qname} resolves through {len(targets)} CNAME hops (>3), increasing latency and fragility.",
            "remediation": "Flatten redundant CNAME aliases to <=2 hops.",
        })

    for tgt in targets:
        risky_provider = any(tgt.endswith(sfx) for sfx in _TAKEOVER_SUFFIXES)
        if risky_provider and rcode in (2, 3):
            findings.append({
                "code": "CNAME-DANGLING-SUBDOMAIN-TAKEOVER",
                "severity": "critical",
                "qname": qname,
                "target": tgt,
                "rcode": rcode,
                "detail": f"Dangling CNAME {qname} -> {tgt} returns RCODE {rcode}; third party can claim the cloud target.",
                "remediation": "Delete the stale CNAME record immediately or reprovision the decommissioned cloud resource.",
            })
        elif rcode in (2, 3):
            findings.append({
                "code": "CNAME-UNRESOLVABLE-TARGET",
                "severity": "high",
                "qname": qname,
                "target": tgt,
                "rcode": rcode,
                "detail": f"CNAME {qname} -> {tgt} failed resolution with RCODE {rcode}.",
                "remediation": "Remove or update the broken CNAME alias.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.cf_doh_cname_takeover.v1",
        "qname": qname,
        "rcode": rcode,
        "cname_hops": len(targets),
        "cname_targets": ",".join(targets) if targets else "none",
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-cname-takeover/audit")
async def api_cf_doh_cname_takeover_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_cf_doh_cname_takeover(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
