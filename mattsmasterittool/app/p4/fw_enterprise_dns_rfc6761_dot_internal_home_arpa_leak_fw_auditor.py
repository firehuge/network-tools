"""Enterprise DNS Special-Use Domain (RFC 6761 / .internal / .home.arpa) Query-Leak Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DNS_RFC6761_INTERNAL_LEAK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6761 (Special-Use Domain Names - .local, .localhost, .invalid, .test)', "RFC 8375 (Special-Use Domain 'home.arpa.')", "ICANN SSAC SAC113 / 2024 Reservation of '.internal' for Private-Use", 'RFC 6303 (Locally Served DNS Zones - AS112 Reverse-DNS Sinkhole)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('private_and_special_use_tlds_answered_locally_never_forwarded_to_root', 'Recursive DNS resolvers answer `.internal`, `.home.arpa` (`RFC 8375`), `.local`, `.corp`, `.lan`, and RFC 6303 reverse zones locally (`NXDOMAIN`/authoritative) so internal hostnames never leak to public root servers', 'CRITICAL', 25, 'Configure local authoritative/empty-zone stubs for `.internal`, `.home.arpa`, `.local`, and RFC 6303 private reverse zones.'), ('as112_rfc6303_rfc1918_reverse_zones_served_locally_without_egress', 'All RFC 1918 (`10.in-addr.arpa`, `16-31.172.in-addr.arpa`, `168.192.in-addr.arpa`) and IPv6 ULA (`d.f.ip6.arpa`) PTR queries terminate locally rather than leaking internal topology to AS112', 'CRITICAL', 25, 'Enable `empty-zones-enable yes;` / RFC 6303 local zones on all internal recursive DNS resolvers.'), ('ad_internal_domains_avoid_unreserved_gTLDs_and_name_collision', 'Internal Active Directory and Kubernetes cluster zones use ICANN-reserved `.internal` or owned public subdomains (never unreserved gTLDs vulnerable to `Name Collision` hijacking)', 'HIGH', 20, 'Migrate or isolate legacy non-reserved internal TLDs onto owned subdomains or ICANN-reserved `.internal`.'), ('perimeter_fw_dns_policy_blocks_outbound_private_tld_queries', 'Perimeter firewall DNS-Security profiles drop and log any outbound UDP/TCP 53 queries targeting `.internal`, `.local`, `.home.arpa`, or RFC 1918 PTR zones', 'HIGH', 15, 'Add a perimeter firewall DNS filter blocking outbound queries for private/special-use TLDs.'), ('outbound_internal_zone_leak_attempts_alerted_in_siem', 'Blocked outbound queries for internal/private TLDs or RFC 6303 reverse zones trigger SIEM alerts identifying misconfigured hosts/resolvers', 'MEDIUM', 15, 'Export perimeter DNS special-use TLD drop logs to SIEM to remediate leaking hosts.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-dns-rfc6761-01', 'platform': 'bind9-unbound-infoblox-windows-dns-panos-fortios', 'cidr': '198.51.100.292/32', 'private_and_special_use_tlds_answered_locally_never_forwarded_to_root': True, 'as112_rfc6303_rfc1918_reverse_zones_served_locally_without_egress': True, 'ad_internal_domains_avoid_unreserved_gTLDs_and_name_collision': True, 'perimeter_fw_dns_policy_blocks_outbound_private_tld_queries': True, 'outbound_internal_zone_leak_attempts_alerted_in_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dns-rfc6761-internal-leak-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('enterprise_dns_boundaries') or data.get("items") or [_DEFAULT_ITEM]
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [_DEFAULT_ITEM]

    results: List[Dict[str, Any]] = []
    passing = 0
    total_score = 0

    for idx, entry in enumerate(raw_items):
        item = entry if isinstance(entry, dict) else {}
        name = str(item.get("name") or f"node-{idx + 1}")
        platform = str(item.get("platform") or _DEFAULT_ITEM["platform"])
        cidr = str(item.get("cidr") or _DEFAULT_ITEM["cidr"])

        score = 0
        failed: List[Dict[str, Any]] = []
        for key, label, severity, weight, remediation in _CHECKS:
            if bool(item.get(key, False)):
                score += weight
            else:
                failed.append(
                    {
                        "check": key,
                        "label": label,
                        "severity": severity,
                        "weight": weight,
                        "remediation": remediation,
                    }
                )

        compliant = score >= 85
        if compliant:
            passing += 1
        total_score += score
        results.append(
            {
                "name": name,
                "platform": platform,
                "cidr": cidr,
                "score": score,
                "compliant": compliant,
                "failed_controls": failed,
            }
        )

    count = len(results)
    avg = round(total_score / count, 2) if count else 0.0
    return {
        "status": "ok",
        "module": 'fw_enterprise_dns_rfc6761_dot_internal_home_arpa_leak_fw_auditor',
        "title": 'Enterprise DNS Special-Use Domain (RFC 6761 / .internal / .home.arpa) Query-Leak Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dns-rfc6761-internal-leak-sec/audit")
async def api_audit_fwv119b(request: Request) -> Dict[str, Any]:
    """Run Enterprise DNS Special-Use Domain (RFC 6761 / .internal / .home.arpa) Query-Leak Guard audit."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router on FastAPI app."""
    app.include_router(router)
