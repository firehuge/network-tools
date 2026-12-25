"""Enterprise Cloud Serverless / Function VPC Egress NAT, PrivateLink & IMDSv2 Metadata Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SERVERLESS_VPC_EGRESS_IMDSV2_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['CIS AWS/Azure/GCP Benchmarks', 'NIST SP 800-204D', 'OWASP Serverless Top-10', 'Zero-Trust Cloud Egress']

_CHECKS = [('vpc_egress_fw_inspected_no_open_nat', 'Serverless functions attached to private VPC subnets route all outbound traffic through inspected egress firewalls', 'CRITICAL', 25, 'Attach production functions to private VPC subnets with explicit FQDN egress firewall allowlists instead of unrestricted internet NAT.'), ('imdsv2_and_metadata_ssrf_blocked', 'IMDSv2 hop-limit=1 enforced and link-local cloud metadata SSRF targets blocked by function egress policy', 'CRITICAL', 25, 'Enforce IMDSv2 with http-put-response-hop-limit=1 on compute backends and block unauthorized SSRF to link-local metadata endpoints.'), ('privatelink_secrets_db_pinned', 'Database, object-storage, and secrets-manager calls pinned exclusively over PrivateLink / Private Endpoints', 'HIGH', 20, 'Deploy VPC Interface/Gateway Endpoints (PrivateLink/Private Service Connect) with endpoint policies so credentials never traverse public internet.'), ('per_function_least_priv_sg', 'Each serverless workload uses a dedicated least-privilege Security Group / NSG (no shared wildcard egress SG)', 'HIGH', 15, 'Eliminate shared allow-all security groups; assign per-service egress SGs scoped to required destination ports and CIDRs.'), ('vpc_flow_and_dns_logs_siem', 'VPC Flow Logs and Route53/Cloud DNS resolver query logs for serverless subnets streamed to SIEM', 'MEDIUM', 15, 'Enable VPC Flow Logs and DNS query logging on all serverless subnets and forward anomalies to central SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'prod-payments-lambda-vpc-01', 'platform': 'aws-lambda-privatelink-nfw', 'cidr': '192.0.2.173/32', 'vpc_egress_fw_inspected_no_open_nat': True, 'imdsv2_and_metadata_ssrf_blocked': True, 'privatelink_secrets_db_pinned': True, 'per_function_least_priv_sg': True, 'vpc_flow_and_dns_logs_siem': True},
]


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def evaluate_targets(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evaluate target posture against enterprise firewall/network security controls."""
    records = items if isinstance(items, list) and len(items) > 0 else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_score = 0
    total_crit = 0
    total_high = 0

    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        score = 100
        findings: list[dict[str, Any]] = []
        crit_cnt = 0
        high_cnt = 0

        for field, desc, severity, weight, remediation in _CHECKS:
            passed = bool(item.get(field, False))
            if not passed:
                score = max(0, score - weight)
                if severity == "CRITICAL":
                    crit_cnt += 1
                elif severity == "HIGH":
                    high_cnt += 1
                findings.append({
                    "control": field,
                    "severity": severity,
                    "weight": weight,
                    "description": desc,
                    "remediation": remediation,
                })

        status = "PASS" if score >= 85 and crit_cnt == 0 else ("WARN" if score >= 65 and crit_cnt == 0 else "FAIL")
        total_score += score
        total_crit += crit_cnt
        total_high += high_cnt
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit_cnt,
            "high_findings": high_cnt,
            "findings": findings,
        })

    avg_score = round(total_score / max(1, len(rows)))
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "auditor": "Serverless VPC Egress/IMDSv2 Guard",
        "title": "Enterprise Cloud Serverless / Function VPC Egress NAT, PrivateLink & IMDSv2 Metadata Firewall Auditor",
        "standards": _STANDARDS,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_count": len(rows),
        "average_score": avg_score,
        "overall_grade": _grade(avg_score),
        "overall_status": overall_status,
        "critical_findings": total_crit,
        "high_findings": total_high,
        "rows": rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render audit report as Markdown."""
    lines = [
        f"# {report['title']}",
        "",
        f"- **Overall Score:** {report['average_score']}/100 ({report['overall_grade']}) — **{report['overall_status']}**",
        f"- **Targets Evaluated:** {report['target_count']} | **Critical:** {report['critical_findings']} | **High:** {report['high_findings']}",
        f"- **Standards:** {', '.join(report['standards'])}",
        "",
        "| Target | Platform | CIDR | Score | Grade | Status | Critical | High |",
        "| --- | --- | --- | ---: | :---: | :---: | ---: | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target_name']} | {r['platform']} | `{r['cidr']}` | {r['score']} | {r['grade']} | {r['status']} | {r['critical_findings']} | {r['high_findings']} |"
        )
    for r in report["rows"]:
        if r["findings"]:
            lines.append("")
            lines.append(f"## Findings: {r['target_name']}")
            for f in r["findings"]:
                lines.append(f"- **[{f['severity']}]** `{f['control']}`: {f['description']} — *Remediation:* {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/serverless-vpc-egress-imdsv2-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("serverless_vpcs") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/serverless-vpc-egress-imdsv2-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
