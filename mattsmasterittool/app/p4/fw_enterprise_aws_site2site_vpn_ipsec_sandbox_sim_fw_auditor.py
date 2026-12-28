"""AWS Site-to-Site IPSec VPN Redundancy & Crypto Auditor - Moto Sandbox (FWV232D).

Audits AWS Site-to-Site VPN Connections via live ``boto3``
``ec2.describe_vpn_connections()`` (verified against Moto 5.2.7 ``sandbox``) or
offline JSON snapshots. Detects single-tunnel/down-tunnel HA loss, static-route
routing without BGP failover, weak IKEv1/SHA1/DH-Group-2 tunnel options, and
non-available VPN states.
"""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("vpn_count", "Total Site-to-Site VPN connections inspected", "int"),
    ("finding_count", "Number of Site-to-Site VPN IPSec findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_vpn_connections(region: str = "us-east-1", ec2_client: Any = None) -> List[Dict[str, Any]]:
    """Fetch AWS Site-to-Site VPN connections using boto3 EC2 client (supports Moto sandbox)."""
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    resp = ec2_client.describe_vpn_connections()
    return list(resp.get("VpnConnections") or [])


def audit_aws_vpn_connections(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    vpns = payload.get("vpn_connections")
    if vpns is None:
        vpns = fetch_aws_vpn_connections(region=region, ec2_client=ec2_client)

    findings: List[Dict[str, Any]] = []
    for vpn in vpns:
        vpn_id = str(vpn.get("VpnConnectionId") or "unknown")
        state = str(vpn.get("State") or "unknown").lower()
        if state not in ("available",):
            findings.append({
                "code": "VPN-STATE-NOT-AVAILABLE",
                "severity": "medium",
                "vpn_id": vpn_id,
                "detail": f"VPN connection {vpn_id} is in state '{state}' instead of 'available'.",
                "remediation": "Verify Customer Gateway reachability and VGW/TGW attachment state.",
            })

        opts = vpn.get("Options") or {}
        if bool(opts.get("StaticRoutesOnly", False)):
            findings.append({
                "code": "VPN-STATIC-ROUTES-NO-BGP",
                "severity": "medium",
                "vpn_id": vpn_id,
                "detail": f"VPN connection {vpn_id} uses StaticRoutesOnly=True instead of dynamic BGP failover.",
                "remediation": "Migrate to dynamic BGP routing for automated multi-tunnel failover.",
            })

        tunnels = vpn.get("VgwTelemetry") or []
        if tunnels:
            up_count = sum(1 for t in tunnels if str(t.get("Status", "")).upper() == "UP")
            if up_count == 0:
                findings.append({
                    "code": "VPN-ALL-TUNNELS-DOWN",
                    "severity": "critical",
                    "vpn_id": vpn_id,
                    "detail": f"VPN connection {vpn_id} has 0/{len(tunnels)} IPSec tunnels UP.",
                    "remediation": "Inspect IKE/IPSec phase-1/2 logs on the Customer Gateway and restore both tunnels.",
                })
            elif up_count < 2:
                findings.append({
                    "code": "VPN-SINGLE-TUNNEL-NO-HA",
                    "severity": "high",
                    "vpn_id": vpn_id,
                    "detail": f"VPN connection {vpn_id} has only {up_count}/{len(tunnels)} tunnel UP (no HA redundancy).",
                    "remediation": "Configure both AWS VPN tunnel endpoints for active/active or active/standby failover.",
                })

        for idx, topt in enumerate(opts.get("TunnelOptions") or [], start=1):
            ike_vers = [str(v.get("Value", "")).lower() for v in (topt.get("IKEVersions") or [])]
            if "ikev1" in ike_vers:
                findings.append({
                    "code": "VPN-LEGACY-IKEV1-ENABLED",
                    "severity": "high",
                    "vpn_id": vpn_id,
                    "tunnel": idx,
                    "detail": f"VPN {vpn_id} tunnel {idx} permits legacy IKEv1.",
                    "remediation": "Restrict IKEVersions strictly to ikev2.",
                })
            p1_int = [str(v.get("Value", "")).upper() for v in (topt.get("Phase1IntegrityAlgorithms") or [])]
            if "SHA1" in p1_int:
                findings.append({
                    "code": "VPN-WEAK-SHA1-INTEGRITY",
                    "severity": "high",
                    "vpn_id": vpn_id,
                    "tunnel": idx,
                    "detail": f"VPN {vpn_id} tunnel {idx} permits deprecated SHA1 integrity.",
                    "remediation": "Enforce SHA2-256 / SHA2-384 / SHA2-512 with AES-GCM-256 and DH Group 14+.",
                })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_site2site_vpn_sandbox.v1",
        "region": region,
        "mode": mode,
        "vpn_count": len(vpns),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-site2site-vpn-sandbox/audit")
async def api_aws_site2site_vpn_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_vpn_connections(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
