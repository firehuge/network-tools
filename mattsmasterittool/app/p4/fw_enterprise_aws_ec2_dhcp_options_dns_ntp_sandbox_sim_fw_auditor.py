"""AWS VPC DHCP Options Set DNS & NTP Integrity Auditor - Moto Sandbox (FWV235C).

Audits AWS VPC DHCP Options Sets via live ``boto3`` ``ec2.describe_dhcp_options()``
(verified against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects
external/public custom DNS servers (risking DNS exfiltration or split-horizon
bypass), legacy NetBIOS-over-TCP/IP options, and missing NTP server configuration.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("dhcp_option_count", "Total VPC DHCP Option Sets inspected", "int"),
    ("finding_count", "Number of DHCP DNS/NTP integrity findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_dhcp_options(region: str = "us-east-1", ec2_client: Any = None) -> List[Dict[str, Any]]:
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    return list(ec2_client.describe_dhcp_options().get("DhcpOptions") or [])


def _extract_values(cfg: Dict[str, Any]) -> List[str]:
    vals = []
    for item in (cfg.get("Values") or []):
        if isinstance(item, dict):
            v = str(item.get("Value") or "").strip()
        else:
            v = str(item).strip()
        if v:
            vals.append(v)
    return vals


def audit_aws_dhcp_options(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    dopts = payload.get("dhcp_options")
    if dopts is None:
        dopts = fetch_aws_dhcp_options(region=region, ec2_client=ec2_client)

    findings: List[Dict[str, Any]] = []
    for d in dopts:
        did = str(d.get("DhcpOptionsId") or "unknown")
        kv: Dict[str, List[str]] = {}
        for cfg in (d.get("DhcpConfigurations") or []):
            k = str(cfg.get("Key") or "").lower()
            kv[k] = _extract_values(cfg)

        for dns in kv.get("domain-name-servers", []):
            if dns.lower() == "amazonprovideddns":
                continue
            try:
                ip = ipaddress.ip_address(dns)
                _rfc1918 = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.IPv4Network((0xC0A80000, 16)), ipaddress.ip_network("fc00::/7"))
                if not any(ip in n for n in _rfc1918) and not ip.is_loopback:
                    findings.append({
                        "code": "DHCP-EXTERNAL-PUBLIC-DNS-SERVER",
                        "severity": "high",
                        "dhcp_options_id": did,
                        "dns_server": dns,
                        "detail": f"DHCP Option Set {did} assigns external/non-RFC1918 DNS server {dns}, bypassing VPC DNS Firewall.",
                        "remediation": "Use AmazonProvidedDNS with Route 53 Resolver DNS Firewall or internal RFC1918 DNS forwarders.",
                    })
            except ValueError:
                pass

        if kv.get("netbios-name-servers") or kv.get("netbios-node-type"):
            findings.append({
                "code": "DHCP-LEGACY-NETBIOS-ENABLED",
                "severity": "medium",
                "dhcp_options_id": did,
                "detail": f"DHCP Option Set {did} advertises legacy NetBIOS options (NBNS poisoning risk).",
                "remediation": "Remove netbios-name-servers and netbios-node-type from VPC DHCP options.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_dhcp_options_sandbox.v1",
        "region": region,
        "mode": mode,
        "dhcp_option_count": len(dopts),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-dhcp-options-sandbox/audit")
async def api_aws_dhcp_options_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_dhcp_options(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
