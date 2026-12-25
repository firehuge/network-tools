"""Enterprise PPTP (RFC 2637 / TCP 1723) & MS-CHAPv2 Legacy Cleartext VPN Sunset & Perimeter Block Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_PPTP_MSCHAPV2_LEGACY_VPN_SUNSET_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 2637 (PPTP)', 'RFC 2759 (MS-CHAPv2)', 'NIST SP 800-77 Rev. 1', 'CNSA 2.0']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tcp_1723_and_pptp_gre_blocked_at_perimeter', 'Internet and WAN perimeter firewall zones deny TCP port 1723 (PPTP control) and unencrypted PPTP GRE sessions', 'CRITICAL', 25, 'Block TCP/1723 and raw PPTP GRE at all edge firewalls so broken MS-CHAPv2 VPN handshakes cannot traverse the perimeter.'), ('pptp_server_and_mschapv2_disabled_on_vpn_concentrators', 'Remote-access VPN concentrators and RADIUS/NPS policies disable PPTP listeners and MS-CHAPv2 / MPPE RC4 cipher suites', 'CRITICAL', 25, 'Disable PPTP server daemons and remove MS-CHAPv2 / MPPE from RADIUS/VPN profiles in favor of IKEv2 EAP-TLS or WireGuard.'), ('pptp_alg_and_passthrough_helpers_disabled', 'Firewall session helpers and NAT/ALG modules for PPTP passthrough are globally disabled across all security zones', 'HIGH', 20, 'Disable PPTP ALG/passthrough helpers on all firewalls to prevent unauthorized outbound or lateral PPTP tunneling.'), ('legacy_vpn_migrated_to_ikev2_eap_tls_mfa', 'All legacy remote-access and site-to-site users are migrated to IKEv2 (AES-256-GCM / SHA-384) with certificate or phishing-resistant MFA', 'HIGH', 15, 'Complete migration off PPTP/L2TP-PSK to IKEv2 with X.509 device certificates and hardware-backed MFA.'), ('pptp_connection_attempt_siem_alerts_enabled', 'Any TCP/1723 or PPTP handshake attempt triggers real-time SIEM alerts to detect legacy clients or credential-harvesting attempts', 'MEDIUM', 15, 'Stream perimeter and RADIUS denials for PPTP/MS-CHAPv2 into SIEM with automated host quarantine playbooks.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-vpn-gw-01', 'platform': 'panos-fortios-iosxe-vpn', 'cidr': '192.0.2.210/32', 'tcp_1723_and_pptp_gre_blocked_at_perimeter': True, 'pptp_server_and_mschapv2_disabled_on_vpn_concentrators': True, 'pptp_alg_and_passthrough_helpers_disabled': True, 'legacy_vpn_migrated_to_ikev2_eap_tls_mfa': True, 'pptp_connection_attempt_siem_alerts_enabled': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for pptp-mschapv2-legacy-vpn-sunset-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("vpn_gateways") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_pptp_rfc2637_mschapv2_legacy_vpn_sunset_fw_auditor",
        "title": "Enterprise PPTP (RFC 2637 / TCP 1723) & MS-CHAPv2 Legacy Cleartext VPN Sunset & Perimeter Block Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/pptp-mschapv2-legacy-vpn-sunset-sec/audit")
async def api_audit_fwv89a(request: Request) -> Dict[str, Any]:
    """Run Enterprise PPTP (RFC 2637 / TCP 1723) & MS-CHAPv2 Legacy Cleartext VPN Sunset & Perimeter Block Guard audit."""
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
