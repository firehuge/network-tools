"""Enterprise Blast-RADIUS (CVE-2024-3596) UDP/1812 Message-Authenticator & Proxy-State Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BLAST_RADIUS_CVE20243596_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['CVE-2024-3596 (Blast-RADIUS MD5 Chosen-Prefix Forgery)', 'draft-ietf-radext-deprecating-radius / RFC 6614 (RadSec TLS)', 'RFC 3579 (RADIUS Message-Authenticator Attribute 80)', 'CISA / NIST AAA Network Infrastructure Security Guidance']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('require_message_authenticator_enforced_on_all_udp_radius_peers', 'All RADIUS servers (ISE, ClearPass, FreeRADIUS, NPS) and network NAS clients require `Message-Authenticator` (Attr 80) as the first attribute on every Access-Request/Accept/Reject/Challenge', 'CRITICAL', 25, 'Patch RADIUS servers and NAS devices for CVE-2024-3596 and enable `require_message_authenticator = yes` across all UDP/1812 peers.'), ('limit_proxy_state_enabled_to_block_chosen_prefix_forgeries', 'RADIUS servers enforce `limit_proxy_state = yes` rejecting unauthenticated `Proxy-State` attributes from non-proxy NAS clients', 'CRITICAL', 25, 'Enable `limit_proxy_state` on RADIUS servers so forged `Proxy-State` blocks cannot be used in MD5 chosen-prefix attacks.'), ('radsec_tls_tcp2083_or_ipsec_wraps_cross_subnet_radius_traffic', 'RADIUS traffic traversing untrusted or routed WAN segments is migrated to RadSec (TLS/DTLS over TCP 2083, RFC 6614) or wrapped inside IPsec ESP', 'HIGH', 20, 'Migrate cross-site RADIUS authentication to RadSec (TLS 1.3 TCP/2083) or enforce IPsec transport mode for legacy UDP/1812.'), ('udp_1812_radius_restricted_to_isolated_oob_mgmt_vrf_acls', 'Legacy UDP/1812-1813 RADIUS packets are isolated inside a dedicated management VRF with strict NAS-to-AAA host ACLs blocking on-path MITM', 'HIGH', 15, 'Restrict UDP 1812/1813 to dedicated management VRFs and host-to-host ACLs between verified NAS devices and AAA servers.'), ('missing_message_authenticator_drops_and_auth_anomalies_logged_siem', 'Rejected RADIUS packets missing `Message-Authenticator`, invalid HMACs, and unexpected `Proxy-State` drops stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Forward RADIUS `Message-Authenticator` verification failures and Blast-RADIUS policy drops into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'aaa-radius-edge-01', 'platform': 'ise-clearpass-freeradius-nps-panos-fortios-iosxe-junos', 'cidr': '192.0.2.194/32', 'require_message_authenticator_enforced_on_all_udp_radius_peers': True, 'limit_proxy_state_enabled_to_block_chosen_prefix_forgeries': True, 'radsec_tls_tcp2083_or_ipsec_wraps_cross_subnet_radius_traffic': True, 'udp_1812_radius_restricted_to_isolated_oob_mgmt_vrf_acls': True, 'missing_message_authenticator_drops_and_auth_anomalies_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for blast-radius-cve20243596-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('radius_clients_and_servers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_blast_radius_cve20243596_msg_auth_fw_auditor',
        "title": 'Enterprise Blast-RADIUS (CVE-2024-3596) UDP/1812 Message-Authenticator & Proxy-State Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/blast-radius-cve20243596-sec/audit")
async def api_audit_fwv109d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Blast-RADIUS (CVE-2024-3596) UDP/1812 Message-Authenticator & Proxy-State Guard audit."""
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
