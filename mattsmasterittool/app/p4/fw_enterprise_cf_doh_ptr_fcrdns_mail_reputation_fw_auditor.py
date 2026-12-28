"""Live Cloudflare DoH PTR Reverse-DNS (RFC 1912) Egress & Mail Reputation Auditor (FWV235A).

Queries Cloudflare DNS-over-HTTPS (``https://cloudflare-dns.com/dns-query``)
with ``Accept: application/dns-json`` for ``PTR`` (Type 12) records derived
from IPv4/IPv6 reverse pointers (``ipaddress.ip_address(ip).reverse_pointer``).
Detects missing PTR records (causing SMTP rejection), generic ISP/residential
reverse hostnames, and multi-PTR ambiguity, with full offline fixture support.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_GENERIC_RE = re.compile(r"(?:^|[.-])(dynamic|dhcp|dsl|cable|pool|broadband|static-\d+-\d+)(?:[.-]|$)")

OUTPUT_COLUMNS = [
    ("ip", "IPv4 or IPv6 address audited", "text"),
    ("reverse_pointer", "Derived in-addr.arpa or ip6.arpa PTR qname", "text"),
    ("ptr_count", "Number of PTR hostnames returned", "int"),
    ("ptr_hosts", "Comma-separated PTR hostnames", "text"),
    ("finding_count", "Number of rDNS/PTR findings raised", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def _ip_to_reverse_pointer(raw_ip: str) -> str:
    ip_obj = ipaddress.ip_address((raw_ip or "").strip())
    return ip_obj.reverse_pointer


def fetch_cf_doh_ptr(raw_ip: str, timeout: float = 10.0) -> Dict[str, Any]:
    qname = _ip_to_reverse_pointer(raw_ip)
    qs = urllib.parse.urlencode({"name": qname, "type": "PTR"})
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


def audit_cf_doh_ptr_rdns(payload: Dict[str, Any]) -> Dict[str, Any]:
    raw_ip = str(payload.get("ip") or "198.51.100.10").strip()
    rev = _ip_to_reverse_pointer(raw_ip)
    live = bool(payload.get("live", False))
    doh_json = payload.get("doh_response")
    if doh_json is None:
        if live:
            doh_json = fetch_cf_doh_ptr(raw_ip, timeout=float(payload.get("timeout", 10.0)))
        else:
            doh_json = {"Status": 0, "Answer": []}

    answers = [a for a in (doh_json.get("Answer") or []) if int(a.get("type", 12)) == 12]
    hosts = [str(a.get("data") or "").strip().lower().rstrip(".") for a in answers if a.get("data")]

    findings: List[Dict[str, Any]] = []
    if not hosts:
        findings.append({
            "code": "PTR-RECORD-MISSING",
            "severity": "medium",
            "ip": raw_ip,
            "detail": f"No PTR reverse-DNS record published for {raw_ip} ({rev}).",
            "remediation": "Publish a matching PTR record with your ISP/cloud provider for mail and egress gateways.",
        })
    elif len(hosts) > 1:
        findings.append({
            "code": "PTR-MULTIPLE-RECORDS",
            "severity": "low",
            "ip": raw_ip,
            "detail": f"Multiple ({len(hosts)}) PTR records returned for {raw_ip}, which can break FCrDNS verification.",
            "remediation": "Publish a single canonical PTR hostname matching the forward A/AAAA record.",
        })

    for h in hosts:
        if _GENERIC_RE.search(h):
            findings.append({
                "code": "PTR-GENERIC-ISP-HOSTNAME",
                "severity": "medium",
                "ip": raw_ip,
                "ptr": h,
                "detail": f"PTR hostname '{h}' for {raw_ip} matches a generic/dynamic ISP naming pattern.",
                "remediation": "Assign an organization-owned FQDN PTR matching your mail/gateway HELO identity.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.cf_doh_ptr_rdns.v1",
        "ip": raw_ip,
        "reverse_pointer": rev,
        "ptr_count": len(hosts),
        "ptr_hosts": ",".join(hosts) if hosts else "none",
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-ptr-rdns/audit")
async def api_cf_doh_ptr_rdns_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_cf_doh_ptr_rdns(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
