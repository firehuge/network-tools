"""Enterprise Mobile IPv4 (RFC 5944 / UDP 434) Foreign/Home-Agent Registration Spoof & Legacy Sunset Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MIPV4_RFC5944_UDP434_AGENT_SUNSET_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/CIS/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5944 (Mobile IPv4)', 'RFC 3957 (MIPv4 AAA)', 'NIST SP 800-53 CM-7', 'CIS Router Benchmark']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('udp_434_mobile_ip_blocked_at_all_perimeter_zones', 'Internet and WAN perimeter firewalls deny UDP port 434 (Mobile IPv4 registration) across all untrusted security zones', 'CRITICAL', 25, 'Block UDP/434 at all edge firewalls so external attackers cannot forge Mobile IPv4 Home/Foreign Agent binding updates.'), ('legacy_home_and_foreign_agent_daemons_disabled', 'Routers and wireless controllers disable legacy ip mobile home-agent / foreign-agent listeners unless an approved tactical exception exists', 'CRITICAL', 25, 'Disable unused Mobile IPv4 Home Agent and Foreign Agent services and migrate roaming workloads to IKEv2 MOBIKE (RFC 4555).'), ('icmp_router_discovery_irdp_mobility_ads_disabled', 'Access and WAN interfaces disable legacy ICMP Router Discovery Protocol (IRDP Type 9/10) Mobile-IP agent advertisements', 'HIGH', 20, 'Disable no ip irdp on all routed interfaces to block rogue foreign-agent advertisement spoofing.'), ('exception_mipv4_uses_hmac_sha256_and_reverse_tunneling', 'Any documented legacy Mobile IPv4 exception enforces HMAC-SHA256 MN-HA/FA-HA authentication (no HMAC-MD5) and RFC 3024 reverse tunneling', 'HIGH', 15, 'Require strong SHA-256 authentication extensions and reverse tunneling on any legacy MIPv4 exception so triangular routing cannot bypass uRPF.'), ('udp_434_registration_probe_siem_alerts_enabled', 'Any UDP/434 Mobile IPv4 registration attempt or legacy IRDP probe triggers a SIEM security alert', 'MEDIUM', 15, 'Stream perimeter UDP/434 denies and unexpected mobile-agent registration attempts to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-edge-mipv4-01', 'platform': 'iosxe-panos-fortios-edge', 'cidr': '192.0.2.255/32', 'udp_434_mobile_ip_blocked_at_all_perimeter_zones': True, 'legacy_home_and_foreign_agent_daemons_disabled': True, 'icmp_router_discovery_irdp_mobility_ads_disabled': True, 'exception_mipv4_uses_hmac_sha256_and_reverse_tunneling': True, 'udp_434_registration_probe_siem_alerts_enabled': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for mipv4-rfc5944-udp434-agent-sunset-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("edge_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_mipv4_rfc5944_udp434_agent_sunset_fw_auditor",
        "title": "Enterprise Mobile IPv4 (RFC 5944 / UDP 434) Foreign/Home-Agent Registration Spoof & Legacy Sunset Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/mipv4-rfc5944-udp434-agent-sunset-sec/audit")
async def api_audit_fwv95d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Mobile IPv4 (RFC 5944 / UDP 434) Foreign/Home-Agent Registration Spoof & Legacy Sunset Guard audit."""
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
