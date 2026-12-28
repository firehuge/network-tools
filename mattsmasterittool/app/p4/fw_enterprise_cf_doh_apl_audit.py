"""Live zero-key Cloudflare DoH RFC 3123 APL (Address Prefix List, type 42) DNS auditor."""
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
    ("apl_count", "Number of RFC 3123 APL records", "int"),
    ("broad_prefix_count", "Count of overly broad /0 or /8 prefix entries", "int"),
    ("rfc1918_leak_count", "Count of RFC 1918 private prefix leaks", "int"),
    ("latency_ms", "DoH query latency in milliseconds", "num"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9._-]{1,253}$")
_APL_ITEM_RE = re.compile(r"(!)?([12]):([^/\s]+)/(\d{1,3})")
_RFC1918_NETS = (
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
)


def _fetch_cf_doh_apl(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any], float]:
    t0 = time.perf_counter()
    conn = http.client.HTTPSConnection("1.1.1.1", 443, timeout=timeout)
    try:
        path = f"/dns-query?name={quote(domain, safe='')}&type=APL"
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


def _analyze_apl_data(records: list[str]) -> tuple[int, int, list[str]]:
    broad = 0
    rfc1918 = 0
    notes: list[str] = []
    for rec in records:
        for neg, afi, addr, plen_str in _APL_ITEM_RE.findall(rec):
            plen = int(plen_str)
            if afi == "1":
                if plen <= 8:
                    broad += 1
                    notes.append(f"Overly broad IPv4 APL prefix {neg}{afi}:{addr}/{plen}")
                try:
                    net = ipaddress.IPv4Network(f"{addr}/{plen}", strict=False)
                    if any(net.overlaps(priv) for priv in _RFC1918_NETS):
                        rfc1918 += 1
                        notes.append(f"Private RFC 1918 prefix leaked in public APL: {addr}/{plen}")
                except ValueError:
                    notes.append(f"Malformed IPv4 APL prefix: {addr}/{plen}")
            elif afi == "2":
                if plen <= 16:
                    broad += 1
                    notes.append(f"Overly broad IPv6 APL prefix {neg}{afi}:{addr}/{plen}")
    return broad, rfc1918, notes


def audit_cf_doh_apl(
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
                "apl_count": 0,
                "broad_prefix_count": 0,
                "rfc1918_leak_count": 0,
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
            status, data, dt = _fetch_cf_doh_apl(dom)
            tier = "Live-tested (public / dev API)"
        dns_status = int(data.get("Status", -1))
        ad_flag = bool(data.get("AD", False))
        answers = [str(a.get("data", "")) for a in (data.get("Answer") or []) if int(a.get("type", 0)) == 42]
        broad, rfc1918, notes = _analyze_apl_data(answers)
        findings: list[str] = list(notes)
        if not ad_flag:
            findings.append("DNSSEC AD flag is false; APL response not cryptographically validated")
        if answers:
            findings.append(f"Experimental RFC 3123 APL RRset published ({len(answers)} record(s))")
        if broad > 0 or rfc1918 > 0:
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
            "apl_count": len(answers),
            "broad_prefix_count": broad,
            "rfc1918_leak_count": rfc1918,
            "latency_ms": dt,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_cf_doh_apl_audit",
        "total_domains": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/cf-doh-apl/audit")
async def api_audit_cf_doh_apl(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    domains = payload.get("domains") if isinstance(payload, dict) else None
    fixtures = payload.get("fixture_responses") if isinstance(payload, dict) else None
    return audit_cf_doh_apl(domains=domains, fixture_responses=fixtures)


def register(app, T=None):
    app.include_router(router)
