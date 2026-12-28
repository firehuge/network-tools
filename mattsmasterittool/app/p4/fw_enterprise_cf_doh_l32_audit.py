"""Live zero-key Cloudflare DoH RFC 6742 L32 (32-bit ILNP Locator, type 105) DNS auditor."""
from __future__ import annotations

import http.client
import ipaddress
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
    ("l32_count", "Number of RFC 6742 L32 records", "int"),
    ("rfc1918_locator_count", "L32 locators leaking RFC 1918 prefixes", "int"),
    ("latency_ms", "DoH query latency in milliseconds", "num"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9._-]{1,253}$")
_L32_RE = re.compile(r"^\s*(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s*$")
_RFC1918_NETS = (
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
)


def _fetch_cf_doh_l32(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any], float]:
    t0 = time.perf_counter()
    conn = http.client.HTTPSConnection("1.1.1.1", 443, timeout=timeout)
    try:
        path = f"/dns-query?name={quote(domain, safe='')}&type=L32"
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


def audit_cf_doh_l32(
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
                "l32_count": 0,
                "rfc1918_locator_count": 0,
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
            status, data, dt = _fetch_cf_doh_l32(dom)
            tier = "Live-tested (public / dev API)"
        dns_status = int(data.get("Status", -1))
        ad_flag = bool(data.get("AD", False))
        answers = [str(a.get("data", "")).strip() for a in (data.get("Answer") or []) if int(a.get("type", 0)) == 105]
        rfc1918_cnt = 0
        findings: list[str] = []
        for rec in answers:
            m = _L32_RE.match(rec)
            if m:
                ip_str = m.group(2)
                try:
                    addr = ipaddress.IPv4Address(ip_str)
                    if any(addr in net for net in _RFC1918_NETS):
                        rfc1918_cnt += 1
                        findings.append(f"Public L32 locator leaks RFC 1918 internal IP: {ip_str}")
                    else:
                        findings.append(f"Experimental RFC 6742 L32 locator published: {rec}")
                except ValueError:
                    findings.append(f"Malformed IPv4 in L32 record: {rec}")
            else:
                findings.append(f"Unparseable L32 record published: {rec}")
        if not ad_flag:
            findings.append("DNSSEC AD flag is false; L32 response not cryptographically validated")
        if rfc1918_cnt > 0:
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
            "l32_count": len(answers),
            "rfc1918_locator_count": rfc1918_cnt,
            "latency_ms": dt,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_cf_doh_l32_audit",
        "total_domains": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/cf-doh-l32/audit")
async def api_audit_cf_doh_l32(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    domains = payload.get("domains") if isinstance(payload, dict) else None
    fixtures = payload.get("fixture_responses") if isinstance(payload, dict) else None
    return audit_cf_doh_l32(domains=domains, fixture_responses=fixtures)


def register(app, T=None):
    app.include_router(router)
