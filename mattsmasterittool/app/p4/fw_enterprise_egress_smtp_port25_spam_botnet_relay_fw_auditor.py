"""Enterprise Egress SMTP Port-25 (RFC 6409) Botnet-Relay Blocking & MTA-Only Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_EGRESS_SMTP_PORT25_RELAY_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6409 (Message Submission for Mail - Port 587/465 vs. Port 25)', 'M3AAWG Managing Port 25 Traffic to Prevent Spam/Botnet Abuse', 'RFC 7208 (SPF) / RFC 7489 (DMARC) Egress IP Reputation Protection', 'NIST SP 800-53 SC-7 (Boundary Protection - Egress Filtering)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('outbound_tcp_25_blocked_for_all_workstations_servers_and_iot', 'Perimeter firewalls block outbound TCP/25 (`SMTP`) from all user, guest, IoT, server, and cloud-workload zones, permitting TCP/25 strictly from designated enterprise Secure Email Gateways (MTAs)', 'CRITICAL', 25, 'Create an explicit logged `deny tcp any any eq 25` egress rule above general Internet allow rules, exempting only authorized MTA IPs.'), ('authorized_mtas_use_dedicated_egress_nat_ip_with_matching_ptr_spf', 'Authorized enterprise MTAs egress via a dedicated static NAT IP (never shared with user NAT pools) with matching forward/reverse `PTR`, `SPF`, and `DKIM` records', 'CRITICAL', 25, 'Assign dedicated static egress NAT IPs to enterprise MTAs separate from corporate user/guest NAT pools.'), ('authenticated_submission_ports_587_465_scoped_with_tls_enforcement', 'Outbound authenticated mail submission (`TCP/587` STARTTLS and `TCP/465` SMTPS) is scoped to approved SaaS mail relays rather than arbitrary Internet hosts', 'HIGH', 20, 'Restrict outbound `TCP/587` and `TCP/465` strictly to approved enterprise mail-relay destinations.'), ('internal_printers_and_scanners_forced_through_authenticated_internal_relay', 'Internal MFPs, legacy apps, and monitoring tools relay mail solely through an authenticated internal SMTP relay with sender-domain allowlists', 'HIGH', 15, 'Force all internal devices and scripts to send via the authenticated internal SMTP relay rather than direct Internet TCP/25.'), ('blocked_egress_tcp25_attempts_trigger_botnet_compromise_siem_alert', 'Any blocked outbound TCP/25 attempt from a workstation, IoT device, or non-MTA server triggers a high-priority SIEM compromised-host alert', 'MEDIUM', 15, 'Alert SOC in SIEM whenever a non-MTA internal host attempts outbound TCP/25 connections.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-egress-smtp25-01', 'platform': 'panos-fortios-pfsense-f5-checkpoint-aws-nfw-azure-fw', 'cidr': '203.0.113.263/32', 'outbound_tcp_25_blocked_for_all_workstations_servers_and_iot': True, 'authorized_mtas_use_dedicated_egress_nat_ip_with_matching_ptr_spf': True, 'authenticated_submission_ports_587_465_scoped_with_tls_enforcement': True, 'internal_printers_and_scanners_forced_through_authenticated_internal_relay': True, 'blocked_egress_tcp25_attempts_trigger_botnet_compromise_siem_alert': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for egress-smtp-port25-relay-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('egress_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_egress_smtp_port25_spam_botnet_relay_fw_auditor',
        "title": 'Enterprise Egress SMTP Port-25 (RFC 6409) Botnet-Relay Blocking & MTA-Only Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/egress-smtp-port25-relay-sec/audit")
async def api_audit_fwv116c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Egress SMTP Port-25 (RFC 6409) Botnet-Relay Blocking & MTA-Only Guard audit."""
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
