"""Enterprise IPv6 SAVI (RFC 7039 / RFC 6620 FCFS-SAVI) First-Hop Source-Address Validation & ND Binding-Table Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_SAVI_FCFS_SOURCE_VALIDATION_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7039 (SAVI)', 'RFC 6620 (FCFS-SAVI)', 'RFC 7513 (SAVI-DHCP)', 'NIST SP 800-119']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('savi_binding_table_enforced_on_access_ports', 'First-hop L2 access switches enforce RFC 7039 SAVI IPv6-to-MAC-to-port binding tables and drop spoofed IPv6 source addresses', 'CRITICAL', 25, 'Enable IPv6 Source Guard / SAVI binding enforcement on all untrusted access switchports to block on-link IPv6 spoofing.'), ('fcfs_savi_and_dhcpv6_snooping_coupled', 'SLAAC (RFC 6620 FCFS-SAVI) and DHCPv6 snooping (RFC 7513) populate a unified anchor-binding table with strict trust-port scoping', 'CRITICAL', 25, 'Couple ND inspection / FCFS-SAVI with DHCPv6 snooping and mark only verified uplink trunks as SAVI-trusted.'), ('per_port_ipv6_binding_quota_and_dad_rate_limit', 'Access ports cap maximum IPv6 addresses per MAC/port and rate-limit DAD NS messages to prevent binding-table exhaustion', 'HIGH', 20, 'Enforce per-port IPv6 binding limits (e.g., 4-8 addresses per host port) and DAD/ND snooping rate limits.'), ('ra_guard_and_dhcpv6_server_guard_active', 'IPv6 RA-Guard and DHCPv6-Shield drop rogue Router Advertisements and unauthorized DHCPv6 Advertise/Reply frames on host ports', 'HIGH', 15, 'Apply IPv6 RA-Guard and DHCPv6-Guard policies to all access VLANs alongside SAVI source-address filtering.'), ('savi_spoof_drop_and_table_overflow_siem_alerts', 'SAVI source-spoof drops, DAD collisions, and binding-table high-water alerts stream to central SIEM', 'MEDIUM', 15, 'Export SAVI violation and binding-table exhaustion syslogs to SIEM for immediate L2 host-spoofing triage.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-access-savi-01', 'platform': 'iosxe-nxos-eos-junos-savi', 'cidr': '2001:db8:89::/64', 'savi_binding_table_enforced_on_access_ports': True, 'fcfs_savi_and_dhcpv6_snooping_coupled': True, 'per_port_ipv6_binding_quota_and_dad_rate_limit': True, 'ra_guard_and_dhcpv6_server_guard_active': True, 'savi_spoof_drop_and_table_overflow_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-savi-fcfs-source-validation-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("savi_switches") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_ipv6_savi_rfc7039_fcfs_source_validation_fw_auditor",
        "title": "Enterprise IPv6 SAVI (RFC 7039 / RFC 6620 FCFS-SAVI) First-Hop Source-Address Validation & ND Binding-Table Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-savi-fcfs-source-validation-sec/audit")
async def api_audit_fwv89b(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 SAVI (RFC 7039 / RFC 6620 FCFS-SAVI) First-Hop Source-Address Validation & ND Binding-Table Guard audit."""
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
