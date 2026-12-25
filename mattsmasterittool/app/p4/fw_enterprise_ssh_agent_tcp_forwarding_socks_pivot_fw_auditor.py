"""Enterprise SSH ForwardAgent & AllowTcpForwarding (-L/-R/-D Pivot) Management Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_SSH_AGENT_TCP_FORWARD_PIVOT_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4254 (SSH Connection Protocol - Port Forwarding & Agent Channels)', 'CIS Benchmark / DISA STIG SSH Server Hardening (AllowTcpForwarding / AllowAgentForwarding)', 'CISA Living-off-the-Land (LOTL) Network-Device Pivot Mitigation', 'NIST SP 800-53 AC-17 / CM-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ssh_allow_agent_forwarding_disabled_on_all_network_devices_and_bastions', "`AllowAgentForwarding no` is enforced on all firewalls, routers, switches, and jump hosts so a compromised device can never hijack an admin's forwarded SSH agent socket", 'CRITICAL', 25, 'Disable SSH agent forwarding (`AllowAgentForwarding no`) across all network appliances and bastion hosts; use `ProxyJump` instead.'), ('ssh_tcp_port_forwarding_and_socks_dynamic_tunnels_disabled', '`AllowTcpForwarding no`, `GatewayPorts no`, and `PermitTunnel no` are enforced on network-device SSH daemons to block `-L`, `-R`, and `-D` SOCKS firewall-bypass pivoting', 'CRITICAL', 25, 'Set `AllowTcpForwarding no`, `GatewayPorts no`, and `PermitTunnel no` on all managed network devices.'), ('ssh_x11_forwarding_and_permit_user_environment_disabled', '`X11Forwarding no`, `PermitUserEnvironment no`, and `PermitUserRC no` are enforced on every management SSH daemon', 'HIGH', 20, 'Disable SSH X11 forwarding and user environment/rc overrides across all management planes.'), ('bastion_proxyjump_restricted_to_explicit_permitopen_mgmt_cidrs', 'Where administrative `ProxyJump` is required on hardened jump hosts, `PermitOpen` restricts forwarding strictly to approved management-VLAN IPs and port 22', 'HIGH', 15, 'Scope jump-host `ProxyJump` forwarding via explicit `PermitOpen` allowlists to OOB management subnets only.'), ('rejected_ssh_channel_forward_and_socks_attempts_streamed_siem', 'Rejected SSH `direct-tcpip`, `tcpip-forward`, and `auth-agent-req` channel requests stream high-priority SIEM alerts', 'MEDIUM', 15, 'Forward SSH daemon channel-rejection logs (`VERBOSE`/`INFO`) to SIEM and alert on tunneling attempts.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-fw-ssh-mgmt-01', 'platform': 'panos-fortios-iosxe-junos-f5-pfsense-vyos-linux-bastion', 'cidr': '203.0.113.293/32', 'ssh_allow_agent_forwarding_disabled_on_all_network_devices_and_bastions': True, 'ssh_tcp_port_forwarding_and_socks_dynamic_tunnels_disabled': True, 'ssh_x11_forwarding_and_permit_user_environment_disabled': True, 'bastion_proxyjump_restricted_to_explicit_permitopen_mgmt_cidrs': True, 'rejected_ssh_channel_forward_and_socks_attempts_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ssh-agent-tcp-forward-pivot-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ssh_mgmt_planes') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ssh_agent_tcp_forwarding_socks_pivot_fw_auditor',
        "title": 'Enterprise SSH ForwardAgent & AllowTcpForwarding (-L/-R/-D Pivot) Management Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ssh-agent-tcp-forward-pivot-sec/audit")
async def api_audit_fwv119c(request: Request) -> Dict[str, Any]:
    """Run Enterprise SSH ForwardAgent & AllowTcpForwarding (-L/-R/-D Pivot) Management Guard audit."""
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
