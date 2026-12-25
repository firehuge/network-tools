"""Enterprise WAN-MACsec 64-Bit Extended Packet Number (GCM-AES-XPN-256) & MKA Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_WAN_MACSEC_XPN_256_MKA_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['IEEE 802.1AEbw-2013 (MACsec Extended Packet Numbering - GCM-AES-XPN-256)', 'IEEE 802.1X-2020 (MACsec Key Agreement - MKA Protocol)', 'NSA CNSA 2.0 / NIST SP 800-38D (AES-256-GCM Layer-2 Line-Rate Encryption)', 'NIST SP 800-53 SC-8 / SC-13']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('gcm_aes_xpn_256_enforced_on_high_speed_10g_100g_400g_wan_links', 'High-speed 10G/100G/400G DCI and WAN-MACsec links enforce `GCM-AES-XPN-256` (64-bit Extended Packet Number) so 32-bit PN wrap never triggers high-frequency SAK exhaustion', 'CRITICAL', 25, 'Configure `cipher-suite gcm-aes-xpn-256` on all 10G/100G/400G DCI and WAN-MACsec links.'), ('macsec_must_secure_policy_blocks_cleartext_fallback_on_mka_fail', 'WAN-MACsec interfaces enforce `should-secure` disabled (`must-secure` / `security-policy must-secure`) so an MKA failure or carrier tamper never falls back to unencrypted cleartext', 'CRITICAL', 25, 'Set `macsec security-policy must-secure` on every WAN/DCI MACsec interface to eliminate cleartext fallback.'), ('hitless_cak_keychain_rotation_and_deterministic_mka_priority_set', 'MKA keychains schedule overlapping CAK lifetimes for hitless rotation with deterministic Key-Server priorities and unique 256-bit CKN/CAK per link', 'HIGH', 20, 'Deploy per-link 256-bit MKA keychains with overlapping rotation windows and deterministic key-server priorities.'), ('replay_protection_window_and_eapol_ethertype_carrier_passthrough_verified', 'MACsec replay-protection window is explicitly bounded for carrier path jitter and EAPOL/MKA destination MAC (`0180.c200.0003` / custom carrier E-LINE MAC) is locked down', 'HIGH', 15, 'Enable MACsec replay-protection with a tight jitter-appropriate window and lock down MKA EAPOL destination MACs.'), ('mka_session_drops_sak_rekeys_and_icv_failures_streamed_siem', 'MACsec Integrity Check Value (`ICV`) errors, replay drops, and MKA session-down events stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Stream MACsec `ICV` validation failures, replay-window drops, and MKA state transitions into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'dci-wan-macsec-01', 'platform': 'iosxe-xr-junos-arista-nxos-panos-fortios', 'cidr': '198.51.100.222/32', 'gcm_aes_xpn_256_enforced_on_high_speed_10g_100g_400g_wan_links': True, 'macsec_must_secure_policy_blocks_cleartext_fallback_on_mka_fail': True, 'hitless_cak_keychain_rotation_and_deterministic_mka_priority_set': True, 'replay_protection_window_and_eapol_ethertype_carrier_passthrough_verified': True, 'mka_session_drops_sak_rekeys_and_icv_failures_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for wan-macsec-xpn-256-mka-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('wan_macsec_links') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_wan_macsec_gcm_aes_xpn_256_mka_fw_auditor',
        "title": 'Enterprise WAN-MACsec 64-Bit Extended Packet Number (GCM-AES-XPN-256) & MKA Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/wan-macsec-xpn-256-mka-sec/audit")
async def api_audit_fwv112b(request: Request) -> Dict[str, Any]:
    """Run Enterprise WAN-MACsec 64-Bit Extended Packet Number (GCM-AES-XPN-256) & MKA Guard audit."""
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
