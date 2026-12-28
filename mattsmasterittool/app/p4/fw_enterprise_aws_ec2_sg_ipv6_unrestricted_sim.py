"""FWV250C: AWS EC2 Security Group IPv6 (::/0) Unrestricted Admin Ingress Auditor (sandbox-verified).

Audits AWS EC2 Security Groups for world-open IPv6 ``::/0`` ingress on
sensitive administrative and database ports (22, 3389, 5432, 3306, 6379, or
all-traffic ``-1``).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_ADMIN_PORTS = {22, 3389, 5432, 3306, 6379}

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("security_groups_audited", "Total Security Groups inspected", "int"),
    ("ipv6_open_admin_sgs", "Security Groups allowing ::/0 on admin/DB or all ports", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _rule_hits_admin(perm: dict[str, Any]) -> bool:
    proto = str(perm.get("IpProtocol") or "")
    if proto == "-1":
        return True
    fp = perm.get("FromPort")
    tp = perm.get("ToPort")
    if fp is None or tp is None:
        return False
    return any(int(fp) <= p <= int(tp) for p in _ADMIN_PORTS)


def audit_sg_ipv6_posture(
    sgs: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    open_sgs: set[str] = set()

    for sg in sgs:
        sgid = str(sg.get("GroupId") or sg.get("GroupName") or "sg-unknown")
        for perm in sg.get("IpPermissions") or []:
            if not isinstance(perm, dict) or not _rule_hits_admin(perm):
                continue
            for rng in perm.get("Ipv6Ranges") or []:
                if isinstance(rng, dict) and str(rng.get("CidrIpv6") or "").strip() == "::/0":
                    open_sgs.add(sgid)
                    findings.append({
                        "resource": sgid,
                        "code": "EC2_SG_IPV6_WORLD_ADMIN_INGRESS",
                        "severity": "high",
                        "detail": f"Security Group {sgid} allows ::/0 IPv6 ingress on sensitive port range ({perm.get('FromPort')}-{perm.get('ToPort')}, proto={perm.get('IpProtocol')}).",
                        "remediation": "Restrict IPv6 ingress to explicit corporate /48 or bastion prefixes instead of ::/0.",
                    })

    return {
        "schema": "mmit.fw.aws_ec2_sg_ipv6_unrestricted.v1",
        "verification_tier": verification_tier,
        "region": region,
        "security_groups_audited": len(sgs),
        "ipv6_open_admin_sgs": len(open_sgs),
        "severity": "high" if findings else "pass",
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_sg_ipv6_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    sgs = ec2_client.describe_security_groups().get("SecurityGroups", [])
    return audit_sg_ipv6_posture(sgs, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Security Group IPv6 Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Security Groups Audited:** {report['security_groups_audited']} | **IPv6 ::/0 Admin Open:** {report['ipv6_open_admin_sgs']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (no ::/0 IPv6 admin ingress found).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-sg-ipv6-unrestricted/audit")
async def api_audit_sg_ipv6(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    sgs = payload.get("security_groups") if isinstance(payload.get("security_groups"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_sg_ipv6_posture(sgs, region=region))


@router.post("/network/aws-ec2-sg-ipv6-unrestricted/audit.md")
async def ui_audit_sg_ipv6_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    sgs = payload.get("security_groups") if isinstance(payload.get("security_groups"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_sg_ipv6_posture(sgs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
