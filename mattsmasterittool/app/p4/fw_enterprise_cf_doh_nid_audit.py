"""Live zero-key Cloudflare DoH RFC 6742 NID (ILNP Node Identifier, type 104) DNS auditor."""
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
    ("nid_count", "Number of RFC 6742 NID records", "int"),
    ("global_scope_nid_count", "NIDs with global U/L=0 hardware bit", "int"),
    ("latency_ms", "DoH query latency in milliseconds", "num"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9._-]{1,253}$")
_NID_RE = re.compile(r"^\s*(\d+)\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4}):([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s*$")


def _fetch_cf_doh_nid(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any], float]:
    t0 = time.perf_counter()
    conn = http.client.HTTPSConnection("1.1.1.1", 443, timeout=timeout)
    try:
        path = f"/dns-query?name={quote(domain, safe='')}&type=NID"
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


def audit_cf_doh_nid(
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
                "nid_count": 0,
                "global_scope_nid_count": 0,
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
            status, data, dt = _fetch_cf_doh_nid(dom)
            tier = "Live-tested (public / dev API)"
        dns_status = int(data.get("Status", -1))
        ad_flag = bool(data.get("AD", False))
        answers = [str(a.get("data", "")).strip() for a in (data.get("Answer") or []) if int(a.get("type", 0)) == 104]
        global_nid = 0
        findings: list[str] = []
        for rec in answers:
            m = _NID_RE.match(rec)
            if m:
                first_hex = int(m.group(2)[:2], 16)
                if (first_hex & 0x02) == 0:
                    global_nid += 1
                    findings.append(f"Global-scope ILNP NID hardware identifier published in DNS: {rec}")
                else:
                    findings.append(f"Experimental RFC 6742 NID record published in DNS: {rec}")
            else:
                findings.append(f"Unparseable NID record published: {rec}")
        if not ad_flag:
            findings.append("DNSSEC AD flag is false; NID response not cryptographically validated")
        if global_nid > 0:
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
            "nid_count": len(answers),
            "global_scope_nid_count": global_nid,
            "latency_ms": dt,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_cf_doh_nid_audit",
        "total_domains": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/cf-doh-nid/audit")
async def api_audit_cf_doh_nid(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    domains = payload.get("domains") if isinstance(payload, dict) else None
    fixtures = payload.get("fixture_responses") if isinstance(payload, dict) else None
    return audit_cf_doh_nid(domains=domains, fixture_responses=fixtures)


def register(app, T=None):
    app.include_router(router)
