"""Enterprise L2 VTPv3 / DTP Dynamic-Trunking Disable & Rogue-VLAN-Database Hijack Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_VTPV3_DTP_DYNAMIC_TRUNK_HIJACK_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('dtp_nonegotiate_enforced_on_all_access_and_trunk_ports', 'Dynamic Trunking Protocol (DTP) is disabled (`switchport nonegotiate`) on 100% of access and trunk ports; dynamic desirable/auto banned', 'CRITICAL', 25, 'Set every user port explicitly to `switchport mode access` + `switchport nonegotiate` so attackers cannot negotiate a rogue 802.1Q trunk.'), ('vtp_mode_off_transparent_or_vtpv3_hidden_auth', 'Legacy VTPv1/v2 is disabled across the campus (VTP mode Off/Transparent, or VTPv3 Primary-Server with hidden SHA-256 password)', 'CRITICAL', 25, 'Set `vtp mode off` (or transparent) on all switches, or migrate strictly to VTPv3 with hidden password and primary-server election.'), ('explicit_trunk_allowed_vlan_list_no_vlan_1', 'Every inter-switch trunk enforces an explicit `switchport trunk allowed vlan` allowlist excluding VLAN 1 and unused/parking VLANs', 'HIGH', 20, 'Prune every trunk manually to only required VLAN IDs and move unused access ports to a shut-down dead/parking VLAN.'), ('unused_access_ports_admin_down_and_parking_vlan', 'All unpatched/unused switchports are administratively `shutdown`, assigned to a blackhole parking VLAN, and locked with Port-Security', 'HIGH', 15, 'Shut down unused switchports, assign them to an unrouted parking VLAN, and enforce 802.1X/Port-Security on active access ports.'), ('dtp_vtp_revision_change_siem_alerts', 'Unexpected VLAN-database edits, VTP revision changes, and DTP frame receipts on access ports stream alerts to central SIEM', 'MEDIUM', 15, 'Export switch VLAN-database change traps and VTP/DTP anomaly syslogs to SIEM for immediate L2 topology-hijack alerting.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'campus-access-l2-sw-01', 'platform': 'iosxe-nxos-campus-l2', 'cidr': '203.0.113.195/32', 'dtp_nonegotiate_enforced_on_all_access_and_trunk_ports': True, 'vtp_mode_off_transparent_or_vtpv3_hidden_auth': True, 'explicit_trunk_allowed_vlan_list_no_vlan_1': True, 'unused_access_ports_admin_down_and_parking_vlan': True, 'dtp_vtp_revision_change_siem_alerts': True}

_STANDARDS: list[str] = ['IEEE 802.1Q', 'DISA L2 Switch STIG', 'CIS Network Device Benchmark', 'NIST SP 800-53 CM-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("campus_switches")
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


@router.post("/api/v1/network/vtpv3-dtp-dynamic-trunk-hijack-sec/audit")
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
