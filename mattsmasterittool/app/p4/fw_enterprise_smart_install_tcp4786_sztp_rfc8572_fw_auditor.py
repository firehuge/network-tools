"""Enterprise Legacy Smart-Install (TCP 4786) Sunset & Secure Zero-Touch Provisioning (SZTP, RFC 8572) Bootstrap Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_SMART_INSTALL_TCP4786_SZTP_RFC8572_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8572 (Secure Zero Touch Provisioning - SZTP)', 'CISA Smart-Install TCP 4786 Advisory', 'IEEE 802.1AR (IDevID Hardware Identity)', 'NIST SP 800-53 CM-7 / IA-3']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('legacy_smart_install_tcp_4786_disabled_and_blocked_perimeter', 'Legacy Cisco Smart-Install (`no vstack`) is disabled across all switches and TCP 4786 is unconditionally blocked at management and perimeter firewalls', 'CRITICAL', 25, 'Run `no vstack` on every legacy IOS/IOS-XE switch and block TCP 4786 across all management, campus, and WAN ACLs.'), ('sztp_rfc8572_enforces_idevid_mtls_and_signed_ownership_vouchers', 'Device onboarding uses RFC 8572 SZTP over HTTPS/TLS 1.3 with IEEE 802.1AR IDevID client certificates and cryptographically signed Ownership Vouchers', 'CRITICAL', 25, 'Migrate unauthenticated TFTP/DHCP ZTP scripts to RFC 8572 SZTP with IDevID mTLS and signed Ownership Vouchers.'), ('unauthenticated_tftp_http_dhcp_option67_bootstrap_disabled', 'Unauthenticated DHCP Option 66/67/150 TFTP/HTTP auto-install and Auto-Smartports are disabled on production switches', 'HIGH', 20, 'Disable legacy Auto-Install, TFTP config pulls, and unauthenticated DHCP bootstrap options on operational devices.'), ('ztp_bootstrap_vlan_isolated_with_post_onboard_quarantine_exit', 'Zero-Touch Provisioning runs in a strictly firewalled onboarding VLAN that can reach only the SZTP bootstrap server before moving to production', 'HIGH', 15, 'Confine ZTP/SZTP onboarding to an isolated staging VLAN with allowlisted access strictly to signed bootstrap servers.'), ('tcp4786_probes_and_rogue_ztp_bootstrap_attempts_logged_to_siem', 'Any TCP 4786 Smart-Install scan, failed IDevID voucher check, or unexpected ZTP DHCP request streams real-time alerts to SIEM', 'MEDIUM', 15, 'Alert SIEM immediately on any TCP 4786 connection attempt or failed SZTP voucher verification.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-sztp-bootstrap-guard-01', 'platform': 'iosxe-nxos-junos-arista-sztp', 'cidr': '198.51.100.251/32', 'legacy_smart_install_tcp_4786_disabled_and_blocked_perimeter': True, 'sztp_rfc8572_enforces_idevid_mtls_and_signed_ownership_vouchers': True, 'unauthenticated_tftp_http_dhcp_option67_bootstrap_disabled': True, 'ztp_bootstrap_vlan_isolated_with_post_onboard_quarantine_exit': True, 'tcp4786_probes_and_rogue_ztp_bootstrap_attempts_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for smart-install-tcp4786-sztp-rfc8572-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bootstrap_devices') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_smart_install_tcp4786_sztp_rfc8572_fw_auditor',
        "title": 'Enterprise Legacy Smart-Install (TCP 4786) Sunset & Secure Zero-Touch Provisioning (SZTP, RFC 8572) Bootstrap Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/smart-install-tcp4786-sztp-rfc8572-sec/audit")
async def api_audit_fwv100b(request: Request) -> Dict[str, Any]:
    """Run Enterprise Legacy Smart-Install (TCP 4786) Sunset & Secure Zero-Touch Provisioning (SZTP, RFC 8572) Bootstrap Guard audit."""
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
