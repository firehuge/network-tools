"""Enterprise NAT Port-Randomization (RFC 6056), Hairpinning Isolation & Legacy ALG Hardening Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_NAT_PORT_RANDOMIZATION_RFC6056_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6056 (Transport Protocol Port Randomization)', 'RFC 4787 (Network Address Translation Behavioral Requirements for UDP)', 'RFC 5382 (NAT Behavioral Requirements for TCP)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ephemeral_source_port_randomization_enabled_on_egress_nat', 'Outbound PAT/NAT pools use cryptographic/pseudo-random ephemeral source-port selection (RFC 6056) rather than predictable sequential allocation', 'CRITICAL', 25, 'Enable randomized source-port translation on all egress NAT/PAT pools to block blind off-path TCP/DNS injection.'), ('unnecessary_legacy_algs_sip_ftp_h323_tftp_disabled', 'Risky legacy Application-Layer Gateways (FTP, TFTP, H.323, RSH, PPTP, unused SIP ALG) are disabled so untrusted payloads cannot punch dynamic NAT pinholes', 'CRITICAL', 25, 'Disable unused NAT ALGs globally (`no fixup` / `disable alg`) and inspect only explicitly required protocols via hardened SBC/proxy.'), ('nat_hairpinning_restricted_to_explicit_dmz_vip_policies', 'U-turn / hairpin NAT is disabled by default and permitted only on explicitly scoped DMZ VIP rules with full east-west L7 inspection', 'HIGH', 20, 'Audit U-turn/hairpin NAT rules and restrict them to approved VIPs with mandatory threat-prevention inspection.'), ('per_subscriber_nat_session_and_port_block_quotas_enforced', 'Deterministic port-block allocation or per-source NAT session quotas prevent one compromised host from exhausting the shared egress NAT pool', 'HIGH', 15, 'Configure per-source IP NAT session limits and deterministic port-block quotas on shared egress NAT gateways.'), ('nat_pool_exhaustion_and_alg_pinhole_events_logged_siem', 'NAT port-allocation failures, pool-utilization > 80% alarms, and dynamic ALG pinhole opens stream to SIEM', 'MEDIUM', 15, 'Stream NAT translation logs (RFC 6888 / syslog) and pool-exhaustion alerts to SIEM for attribution and DoS response.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'egress-nat-fw-01', 'platform': 'panos-fortios-asa-ftd-junos-pfsense', 'cidr': '203.0.113.104/32', 'ephemeral_source_port_randomization_enabled_on_egress_nat': True, 'unnecessary_legacy_algs_sip_ftp_h323_tftp_disabled': True, 'nat_hairpinning_restricted_to_explicit_dmz_vip_policies': True, 'per_subscriber_nat_session_and_port_block_quotas_enforced': True, 'nat_pool_exhaustion_and_alg_pinhole_events_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for nat-port-randomization-rfc6056-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('nat_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_nat_port_randomization_rfc6056_alg_fw_auditor',
        "title": 'Enterprise NAT Port-Randomization (RFC 6056), Hairpinning Isolation & Legacy ALG Hardening Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/nat-port-randomization-rfc6056-sec/audit")
async def api_audit_fwv104c(request: Request) -> Dict[str, Any]:
    """Run Enterprise NAT Port-Randomization (RFC 6056), Hairpinning Isolation & Legacy ALG Hardening Guard audit."""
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
