"""Live zero-key Cloudflare DoH RFC 7043 EUI64 (type 109) 64-bit hardware identifier exposure auditor."""
from __future__ import annotations

import http.client
import json
import re
import time
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain", "Queried DNS domain", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("http_status", "Cloudflare DoH HTTP status", "int"),
    ("dns_status", "DNS RCODE status", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data flag", "bool"),
    ("eui64_count", "Number of RFC 7043 EUI64 records", "int"),
    ("global_oui_count", "Globally unique (U/L=0) EUI-64 records", "int"),
    ("latency_ms", "DoH query latency in milliseconds", "num"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9._-]{1,253}$")
_EUI64_RE = re.compile(r"^([0-9a-fA-F]{2})(?:[-:][0-9a-fA-F]{2}){7}$")


def _fetch_cf_doh_eui64(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any], float]:
    t0 = time.perf_counter()
    conn = http.client.HTTPSConnection("1.1.1.1", 443, timeout=timeout)
    try:
        path = f"/dns-query?name={quote(domain, safe='')}&type=EUI64"
        conn.request("GET", path, headers={"Accept": "application/dns-json"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        dt = round((time.perf_counter() - t0) * 1000.0, 2)
        try:
            data = json.loads(raw)
        except Exception:
            data = {}
        return resp.status, data, dt
    finally:
        conn.close()


def audit_cf_doh_eui64(
    domains: list[str] | None = None,
    fixture_responses: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    targets = [d.strip().lower().rstrip(".") for d in (domains or ["cloudflare.com"]) if isinstance(d, str) and d.strip()]
    rows: list[dict[str, Any]] = []
    for dom in targets[:25]:
        if not _DOMAIN_RE.match(dom):
            rows.append({
                "domain": dom,
                "verification_tier": "Live-tested (public / dev API)",
                "http_status": 0,
                "dns_status": -1,
                "dnssec_ad": False,
                "eui64_count": 0,
                "global_oui_count": 0,
                "latency_ms": 0.0,
                "risk_level": "medium",
                "findings": ["Invalid domain syntax rejected before DoH lookup"],
            })
            continue
        if fixture_responses is not None and dom in fixture_responses:
            status = 200
            data = fixture_responses[dom]
            dt = 0.5
            tier = "Simulated / automated tests"
        else:
            status, data, dt = _fetch_cf_doh_eui64(dom)
            tier = "Live-tested (public / dev API)"
        dns_status = int(data.get("Status", -1))
        ad_flag = bool(data.get("AD", False))
        answers = [str(a.get("data", "")).strip() for a in (data.get("Answer") or []) if int(a.get("type", 0)) == 109]
        global_oui = 0
        findings: list[str] = []
        for eui in answers:
            m = _EUI64_RE.match(eui)
            if m:
                first_octet = int(m.group(1), 16)
                if (first_octet & 0x02) == 0:
                    global_oui += 1
                    findings.append(f"Globally unique 64-bit hardware EUI-64 exposed in public DNS: {eui}")
                else:
                    findings.append(f"Locally administered EUI-64 exposed in public DNS: {eui}")
            else:
                findings.append(f"Non-standard EUI64 record value published: {eui}")
        if not ad_flag:
            findings.append("DNSSEC AD flag is false; EUI64 response not cryptographically validated")
        if global_oui > 0:
            risk = "high"
        elif answers or not ad_flag:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "domain": dom,
            "verification_tier": tier,
            "http_status": status,
            "dns_status": dns_status,
            "dnssec_ad": ad_flag,
            "eui64_count": len(answers),
            "global_oui_count": global_oui,
            "latency_ms": dt,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_cf_doh_eui64_audit",
        "total_domains": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/cf-doh-eui64/audit")
async def api_audit_cf_doh_eui64(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    domains = payload.get("domains") if isinstance(payload, dict) else None
    fixtures = payload.get("fixture_responses") if isinstance(payload, dict) else None
    return audit_cf_doh_eui64(domains=domains, fixture_responses=fixtures)


def register(app, T=None):
    app.include_router(router)
