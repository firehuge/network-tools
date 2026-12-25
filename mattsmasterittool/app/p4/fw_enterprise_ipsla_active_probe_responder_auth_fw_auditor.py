"""Enterprise IP-SLA / Active-Probe Responder (UDP 1967) Cryptographic Auth & Reflection/Amplification Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPSLA_ACTIVE_PROBE_RESPONDER_AUTH_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/T11/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['NIST SP 800-53 SC-5', 'NIST SP 800-53 IA-3', 'CIS Router Benchmark', 'RFC 5357']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('udp_1967_ipsla_control_blocked_from_untrusted_zones', 'Perimeter and untrusted edge ACLs drop UDP port 1967 (IP-SLA control protocol) from all external and unapproved subnets', 'CRITICAL', 25, 'Block UDP/1967 at perimeter firewalls and restrict IP-SLA responder ingress strictly to management/probe-initiator IPs.'), ('ipsla_responder_md5_or_hmac_keychain_mandatory', 'Every active IP-SLA responder mandates authenticated key-chain validation so unauthenticated peers cannot open dynamic echo ports', 'CRITICAL', 25, 'Bind an ip sla key-chain to all IP-SLA responders and disable unauthenticated global responder listeners.'), ('legacy_udp_tcp_small_servers_and_chargen_disabled', 'Legacy UDP/TCP echo, discard, daytime, and chargen small-servers are globally disabled to eliminate reflection/amplification vectors', 'HIGH', 20, 'Enforce no service udp-small-servers and no service tcp-small-servers across all routers and L3 switches.'), ('ipsla_probe_rate_limited_and_vrf_scoped', 'Active SLA probes run inside a dedicated management/OAM VRF with CoPP rate-limiting on responder control and echo ports', 'HIGH', 15, 'Isolate IP-SLA responders to an OAM VRF and cap responder PPS in CoPP to prevent control-plane exhaustion.'), ('unauth_ipsla_control_and_probe_fail_siem_alerts', 'Unauthorized UDP/1967 responder connection attempts and key-chain auth failures stream alerts to central SIEM', 'MEDIUM', 15, 'Log and alert on denied IP-SLA control packets and key-chain mismatches in SIEM to catch probe-hijack scans.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-sla-responder-01', 'platform': 'iosxe-iosxr-nxos-ipsla', 'cidr': '203.0.113.230/32', 'udp_1967_ipsla_control_blocked_from_untrusted_zones': True, 'ipsla_responder_md5_or_hmac_keychain_mandatory': True, 'legacy_udp_tcp_small_servers_and_chargen_disabled': True, 'ipsla_probe_rate_limited_and_vrf_scoped': True, 'unauth_ipsla_control_and_probe_fail_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipsla-active-probe-responder-auth-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("sla_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_ipsla_active_probe_responder_auth_fw_auditor",
        "title": "Enterprise IP-SLA / Active-Probe Responder (UDP 1967) Cryptographic Auth & Reflection/Amplification Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipsla-active-probe-responder-auth-sec/audit")
async def api_audit_fwv91c(request: Request) -> Dict[str, Any]:
    """Run Enterprise IP-SLA / Active-Probe Responder (UDP 1967) Cryptographic Auth & Reflection/Amplification Guard audit."""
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
