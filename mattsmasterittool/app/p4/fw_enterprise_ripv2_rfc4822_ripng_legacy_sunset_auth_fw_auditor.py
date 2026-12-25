"""Enterprise Legacy RIPv2 (RFC 4822) & RIPng Sunset, Poison-Route Block & Cryptographic Auth Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_RIPV2_RIPNG_LEGACY_SUNSET_AUTH_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('ripv1_disabled_and_udp_520_521_blocked_at_edge', 'Unauthenticated RIPv1 is completely disabled and UDP/520 (RIPv2) + UDP/521 (RIPng) are dropped at all untrusted perimeter and access VLANs', 'CRITICAL', 25, 'Disable RIPv1 globally (`version 2`) and block UDP/520 and UDP/521 at all access, DMZ, and internet boundaries unless explicitly needed.'), ('rfc4822_hmac_sha256_or_ipsec_auth_required', 'Any transitional RIPv2/RIPng adjacency enforces RFC 4822 HMAC-SHA-256 keychain authentication (RIPv2) or IPsec ESP/AH (RIPng)', 'CRITICAL', 25, 'Remove cleartext RIPv2 passwords immediately and enforce RFC 4822 HMAC-SHA-256 keychains or IPsec until RIP is decommissioned.'), ('passive_interface_default_and_prefix_distribute_list', 'RIP processes set `passive-interface default` with strict inbound/outbound prefix-lists blocking 0.0.0.0/0 and internal management hijacks', 'HIGH', 20, 'Configure `passive-interface default` under RIP and bind strict distribute-list/prefix-list filters on every remaining active neighbor.'), ('sunset_migration_plan_and_no_unfiltered_redistribution', 'Legacy RIP routes are never redistributed unfiltered into OSPF/BGP and carry a tracked decommission target toward OSPF/BGP', 'HIGH', 15, 'Gate any RIP-to-OSPF/BGP redistribution with explicit route-maps + route-tags and schedule full RIP sunset.'), ('unauthorized_rip_packet_siem_alerts', 'Rogue UDP/520 or UDP/521 routing updates, RIP auth failures, and unexpected default-route injections stream alerts to central SIEM', 'MEDIUM', 15, 'Log and alert on any unexpected UDP/520-521 traffic or RIP authentication failure in SIEM to catch rogue-router poisoning attacks.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'branch-legacy-rip-sunset-01', 'platform': 'iosxe-junos-frr-rip-sunset', 'cidr': '192.0.2.188/32', 'ripv1_disabled_and_udp_520_521_blocked_at_edge': True, 'rfc4822_hmac_sha256_or_ipsec_auth_required': True, 'passive_interface_default_and_prefix_distribute_list': True, 'sunset_migration_plan_and_no_unfiltered_redistribution': True, 'unauthorized_rip_packet_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 4822 (RIPv2 Cryptographic Auth)', 'RFC 2453 (RIPv2)', 'RFC 2080 (RIPng)', 'NIST SP 800-53 CM-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("legacy_routers")
    items = [x for x in raw_items if isinstance(x, dict)] if isinstance(raw_items, list) and raw_items else [_DEFAULT_ITEM]

    findings: list[dict[str, Any]] = []
    total_possible = 0
    total_earned = 0

    for item in items:
        target = str(item.get("name") or item.get("host") or "unnamed-target")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        for key, desc, severity, weight, remediation in _CHECKS:
            total_possible += weight
            if bool(item.get(key, False)):
                total_earned += weight
            else:
                findings.append(
                    {
                        "target": target,
                        "platform": platform,
                        "cidr": cidr,
                        "control": key,
                        "severity": severity,
                        "description": desc,
                        "remediation": remediation,
                    }
                )

    score = int(round((total_earned / total_possible) * 100)) if total_possible else 0
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    if crit > 0 or score < 70:
        status = "FAIL"
    elif high > 0 or score < 90:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "status": status,
        "score": score,
        "audited_count": len(items),
        "critical_findings": crit,
        "high_findings": high,
        "findings": findings,
        "standards": list(_STANDARDS),
    }


@router.post("/api/v1/network/ripv2-ripng-legacy-sunset-auth-sec/audit")
async def audit_endpoint(request: Request) -> dict[str, Any]:
    """Authenticated audit endpoint."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router with FastAPI app."""
    app.include_router(router)
