"""Enterprise RPL (RFC 6550 / 6LoWPAN IoT/OT) DODAG Rank-Attack, Sinkhole & Authenticated-Mode Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_RPL_RFC6550_6LOWPAN_DODAG_RANK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6550 (RPL)', 'RFC 6553 (RPL Option)', 'RFC 7416 (RPL Security)', 'NIST SP 800-82 Rev. 3']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rpl_authenticated_or_preinstalled_aes_ccm_mode_enforced', 'All RPL (ICMPv6 type 155) DIO/DAO/DIS control frames enforce RFC 6550 Preinstalled or Authenticated AES-128-CCM security mode', 'CRITICAL', 25, 'Disable RPL Unsecured Mode and enforce AES-CCM cryptographic MAC/encryption with per-device X.509/PSK provisioning.'), ('dodag_rank_decrease_and_version_number_bounds_verified', '6LBR border routers and parent nodes validate monotonic DODAG Version numbers and reject spoofed low-rank sinkhole DIOs', 'CRITICAL', 25, 'Enable DODAG version-number pinning at the 6LBR root and enforce strict min-hop-rank-increase validation to block sinkhole/blackhole attacks.'), ('icmpv6_type_155_and_rpl_hbh_option_blocked_at_wan_edge', 'Enterprise firewalls and 6LBR gateways strip/drop ICMPv6 type 155 (RPL) and RFC 6553 Hop-by-Hop options at the IT/OT boundary', 'HIGH', 20, 'Block ICMPv6 type 155 and RPL routing headers at the 6LBR/IT firewall boundary so external hosts cannot inject LLN topology packets.'), ('trickle_timer_dis_flood_rate_limit_and_node_allowlist_active', '6LBR/LLN gateways rate-limit DIS multicast probes and enforce IEEE 802.15.4 / Wi-SUN link-layer EUI-64 device allowlists', 'HIGH', 15, 'Apply DIS rate limits and 802.1X/Wi-SUN EAP-TLS join authentication to stop battery-drain Trickle-reset floods.'), ('rpl_rank_anomaly_and_rogue_dodag_siem_alerts', 'Unexpected DODAG version bumps, RPL MAC-verify failures, and parent-switching loops stream alerts to central SIEM/OT-SOC', 'MEDIUM', 15, 'Forward 6LBR RPL security-violation and DODAG-churn logs into SIEM to catch IoT/OT mesh hijacking early.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'ot-6lbr-rpl-gw-01', 'platform': 'cisco-ir-wisun-6lowpan', 'cidr': '2001:db8:94::/64', 'rpl_authenticated_or_preinstalled_aes_ccm_mode_enforced': True, 'dodag_rank_decrease_and_version_number_bounds_verified': True, 'icmpv6_type_155_and_rpl_hbh_option_blocked_at_wan_edge': True, 'trickle_timer_dis_flood_rate_limit_and_node_allowlist_active': True, 'rpl_rank_anomaly_and_rogue_dodag_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for rpl-rfc6550-6lowpan-dodag-rank-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("rpl_border_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_rpl_rfc6550_6lowpan_dodag_rank_auth_fw_auditor",
        "title": "Enterprise RPL (RFC 6550 / 6LoWPAN IoT/OT) DODAG Rank-Attack, Sinkhole & Authenticated-Mode Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/rpl-rfc6550-6lowpan-dodag-rank-sec/audit")
async def api_audit_fwv94c(request: Request) -> Dict[str, Any]:
    """Run Enterprise RPL (RFC 6550 / 6LoWPAN IoT/OT) DODAG Rank-Attack, Sinkhole & Authenticated-Mode Guard audit."""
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
