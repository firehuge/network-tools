"""Enterprise IEEE 802.1ad Q-in-Q Double-Tagging VLAN-Hopping & Service-Provider L2TP/Ethertype Boundary Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DOT1AD_QINQ_DOUBLE_TAG_VLAN_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('strict_0x88a8_stag_ethertype_and_uni_strip_guard', 'Customer-facing UNI ports enforce explicit S-Tag EtherType (0x88a8) separation and block untrusted nested 802.1Q double-tag injection', 'CRITICAL', 25, 'Configure IEEE 802.1ad 0x88a8 S-Tag TPID separation on NNI trunks and enforce strict C-VLAN allowlists on every UNI port.'), ('native_vlan_unused_and_tagged_only_on_trunks', 'Trunk and NNI links never place user traffic or management on VLAN 1 and enforce explicit native-VLAN tagging (dot1q tag native)', 'CRITICAL', 25, 'Disable VLAN 1 on all trunks, assign a dedicated unused blackhole native VLAN, and enable global dot1q native-VLAN tagging.'), ('l2pt_stp_cdp_lldp_mac_rewrite_isolation', 'Layer-2 Protocol Tunneling (L2PT) rewrites customer STP/CDP/LLDP/LACP BPDUs with drop-thresholds so customer loops never impact provider core', 'HIGH', 20, 'Enable L2PT with explicit drop-thresholds on Q-in-Q UNI interfaces and enable BPDU-Guard on non-tunneled access ports.'), ('per_svlan_mac_limit_and_storm_control', 'Every S-VLAN / EVC enforces strict MAC-address learning ceilings and broadcast/unknown-unicast/multicast (BUM) storm policers', 'HIGH', 15, 'Apply per-EVC/S-VLAN MAC learning limits and BUM storm-control policers to block MAC-table exhaustion across tenants.'), ('qinq_double_tag_drop_and_l2pt_threshold_siem', 'Invalid double-tag drops, L2PT threshold breaches, and per-S-VLAN MAC-limit violations stream alerts to central SIEM', 'MEDIUM', 15, 'Export switchport Q-in-Q violation, L2PT drop, and MAC-limit traps to SIEM to detect L2 VLAN-hopping attempts.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'metro-qinq-pe-switch-01', 'platform': 'eos-nxos-junos-dot1ad-qinq', 'cidr': '192.0.2.253/32', 'strict_0x88a8_stag_ethertype_and_uni_strip_guard': True, 'native_vlan_unused_and_tagged_only_on_trunks': True, 'l2pt_stp_cdp_lldp_mac_rewrite_isolation': True, 'per_svlan_mac_limit_and_storm_control': True, 'qinq_double_tag_drop_and_l2pt_threshold_siem': True}

_STANDARDS: list[str] = ['IEEE 802.1ad (Q-in-Q)', 'IEEE 802.1Q (VLAN Tagging)', 'MEF 10.4 (E-Line/E-LAN)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("qinq_switches")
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


@router.post("/api/v1/network/dot1ad-qinq-double-tag-vlan-sec/audit")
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
