"""Enterprise IPv6 NPTv6 (RFC 6296) ULA-to-GUA Prefix-Translation & Stateful-Inspection Boundary Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_NPTV6_ULA_PREFIX_TRANSLATION_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('strict_stateful_fw_policy_on_nptv6_perimeter', 'NPTv6 gateways enforce strict default-deny inbound stateful IPv6 firewall policy rather than relying on stateless prefix translation as security', 'CRITICAL', 25, 'Pair every RFC 6296 NPTv6 1:1 prefix translation with an explicit default-deny inbound IPv6 stateful firewall rulebase.'), ('ula_fc00_7_egress_leak_and_ingress_spoof_blocked', 'External WAN interfaces drop un-translated RFC 4193 ULA (fc00::/7) source/destination packets in both ingress and egress directions', 'CRITICAL', 25, 'Apply WAN ingress/egress IPv6 ACLs blocking fc00::/7 so internal ULA topology never leaks onto public transit.'), ('symmetric_prefix_length_and_checksum_neutral_verify', 'NPTv6 mappings enforce symmetric /48 or /56 prefix lengths with RFC 6296 checksum-neutral adjustment verified against ICMPv6 error headers', 'HIGH', 20, 'Match internal ULA and external GUA prefix lengths cleanly and verify NPTv6 embedded-header ICMPv6 translation on edge firewalls.'), ('no_internal_ula_in_public_dns_or_bgp_exports', 'Public authoritative DNS zones and eBGP IPv6 route-maps block ULA prefixes and publish only authorized GUA records', 'HIGH', 15, 'Audit external DNS AAAA zones and eBGP IPv6 export prefix-lists to ensure zero fc00::/7 advertisements escape the perimeter.'), ('nptv6_unmapped_drop_and_ula_leak_siem_alerts', 'Unmapped NPTv6 translation drops, ULA perimeter leaks, and asymmetric return-path rejects stream alerts to central SIEM', 'MEDIUM', 15, 'Export NPTv6 translation-miss and ULA-bogon firewall drop logs to SIEM for rapid IPv6 perimeter misconfiguration detection.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'edge-nptv6-fw-01', 'platform': 'panos-fortios-opnsense-nptv6', 'cidr': '2001:db8:6296::/48', 'strict_stateful_fw_policy_on_nptv6_perimeter': True, 'ula_fc00_7_egress_leak_and_ingress_spoof_blocked': True, 'symmetric_prefix_length_and_checksum_neutral_verify': True, 'no_internal_ula_in_public_dns_or_bgp_exports': True, 'nptv6_unmapped_drop_and_ula_leak_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 6296 (NPTv6)', 'RFC 4193 (IPv6 ULA)', 'RFC 4864 (IPv6 Local Protection)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("nptv6_gateways")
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


@router.post("/api/v1/network/nptv6-ula-prefix-translation-sec/audit")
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
