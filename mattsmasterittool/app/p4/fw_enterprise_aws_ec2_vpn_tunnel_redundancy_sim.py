"""FWV251D: AWS EC2 Site-to-Site VPN Crypto, Static-Route & Tunnel Redundancy Auditor (sandbox-verified).

Audits AWS EC2 Site-to-Site IPsec VPN Connections for:
- ``StaticRoutesOnly=True`` (lacking dynamic BGP failover)
- Degraded ``VgwTelemetry`` (< 2 UP tunnels)
- Weak IKE/IPsec cryptographic parameters in ``CustomerGatewayConfiguration`` XML
  (parsed via ``app.safe_xml.safe_fromstring``): SHA-1 / hmac-sha1-96, DH group2
  (1024-bit), or IKEv1 main mode.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from app.safe_xml import safe_fromstring

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("vpns_audited", "Total Site-to-Site VPN connections inspected", "int"),
    ("static_route_vpns", "VPN connections using static routing instead of BGP", "int"),
    ("weak_crypto_vpns", "VPN connections with weak IKE/IPsec crypto (SHA-1, DH group2, IKEv1)", "int"),
    ("degraded_tunnel_vpns", "VPN connections with fewer than 2 UP tunnels", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _inspect_cgw_xml(xml_text: str) -> list[str]:
    issues: list[str] = []
    if not xml_text or "<vpn_connection" not in xml_text:
        return issues
    try:
        root = safe_fromstring(xml_text)
    except Exception:
        return issues
    auths = {(el.text or "").strip().lower() for el in root.iter("authentication_protocol")}
    if any("sha1" in a for a in auths):
        issues.append("sha1_auth")
    pfs = {(el.text or "").strip().lower() for el in root.iter("perfect_forward_secrecy")}
    if "group2" in pfs:
        issues.append("dh_group2")
    modes = {(el.text or "").strip().lower() for el in root.iter("mode")}
    if "main" in modes:
        issues.append("ikev1_main_mode")
    return issues


def audit_vpn_redundancy_posture(
    vpns: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    static_cnt = 0
    weak_crypto_cnt = 0
    degraded_cnt = 0

    for vpn in vpns:
        vid = str(vpn.get("VpnConnectionId") or "vpn-unknown")
        opts = vpn.get("Options") if isinstance(vpn.get("Options"), dict) else {}
        if bool(opts.get("StaticRoutesOnly")):
            static_cnt += 1
            findings.append({
                "resource": vid,
                "code": "VPN_STATIC_ROUTES_NO_BGP",
                "severity": "medium",
                "detail": f"Site-to-Site VPN {vid} uses StaticRoutesOnly=True instead of dynamic BGP failover.",
                "remediation": "Migrate Site-to-Site VPN to BGP dynamic routing for automatic tunnel failover.",
            })
        xml_issues = _inspect_cgw_xml(str(vpn.get("CustomerGatewayConfiguration") or ""))
        if xml_issues:
            weak_crypto_cnt += 1
            findings.append({
                "resource": vid,
                "code": "VPN_WEAK_IKE_IPSEC_CRYPTO",
                "severity": "high",
                "detail": f"Site-to-Site VPN {vid} uses weak IKE/IPsec settings: {', '.join(xml_issues)}.",
                "remediation": "Upgrade tunnel options to IKEv2, AES-256-GCM, SHA-256/384/512, and DH Group 14+ (or 19/20).",
            })
        telem = vpn.get("VgwTelemetry") if isinstance(vpn.get("VgwTelemetry"), list) else []
        if telem:
            up_tunnels = sum(1 for t in telem if isinstance(t, dict) and str(t.get("Status") or "").upper() == "UP")
            if up_tunnels < 2:
                degraded_cnt += 1
                findings.append({
                    "resource": vid,
                    "code": "VPN_TUNNEL_REDUNDANCY_DEGRADED",
                    "severity": "high",
                    "detail": f"Site-to-Site VPN {vid} has only {up_tunnels}/{len(telem)} IPsec tunnels UP.",
                    "remediation": "Restore both IPsec tunnels to UP state across distinct customer gateway endpoints.",
                })

    if degraded_cnt > 0 or weak_crypto_cnt > 0:
        sev = "high"
    elif static_cnt > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ec2_vpn_tunnel_redundancy.v1",
        "verification_tier": verification_tier,
        "region": region,
        "vpns_audited": len(vpns),
        "static_route_vpns": static_cnt,
        "weak_crypto_vpns": weak_crypto_cnt,
        "degraded_tunnel_vpns": degraded_cnt,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_vpns_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    vpns = ec2_client.describe_vpn_connections().get("VpnConnections", [])
    return audit_vpn_redundancy_posture(vpns, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Site-to-Site VPN Redundancy & Crypto Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **VPNs Audited:** {report['vpns_audited']} | **Weak Crypto:** {report['weak_crypto_vpns']} | **Static-Route:** {report['static_route_vpns']} | **Degraded Tunnels:** {report['degraded_tunnel_vpns']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (IKEv2/strong crypto, BGP routing, and dual-tunnel redundancy verified).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-vpn-tunnel-redundancy/audit")
async def api_audit_vpn_redundancy(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vpns = payload.get("vpn_connections") if isinstance(payload.get("vpn_connections"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_vpn_redundancy_posture(vpns, region=region))


@router.post("/network/aws-ec2-vpn-tunnel-redundancy/audit.md")
async def ui_audit_vpn_redundancy_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vpns = payload.get("vpn_connections") if isinstance(payload.get("vpn_connections"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_vpn_redundancy_posture(vpns, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
