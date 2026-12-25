"""Observability Pipeline (OpenTelemetry / Prometheus / Grafana) Network Auditor.

Evaluates telemetry and metrics stacks for zero unauthenticated public dashboards
or /metrics endpoints, mTLS on OTel gRPC/4317 collectors, internal-only scrape
VLANs, PII/secret redaction before SaaS export, and SSO proxy enforcement.
Aligned with NIST SP 800-53 AU-9, CIS Benchmarks, and OWASP.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_OTEL_NET = [
    ("telemetry_stack", "Observability or metrics pipeline name", "text"),
    ("tooling", "Stack (OpenTelemetry, Prometheus, Grafana, OpenSearch)", "text"),
    ("zero_public_unauth_ui", "Zero unauthenticated public Grafana/Kibana/metrics endpoints", "bool"),
    ("otel_grpc_mtls", "OTel collectors (4317/4318) enforce mTLS and bearer auth", "bool"),
    ("scrape_vlan_isolated", "Prometheus scrape targets restricted to management/metrics VLAN", "bool"),
    ("pii_secret_redacted_egress", "PII/tokens scrubbed before exporting traces to external SaaS", "bool"),
    ("sso_rbac_proxy", "Dashboards fronted by SSO/MFA identity-aware reverse proxy", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified observability network findings", "text"),
]

_DEMO_OTEL = [
    {
        "telemetry_stack": "prod-otel-grafana-mesh",
        "tooling": "OpenTelemetry + Grafana Enterprise",
        "zero_public_unauth_ui": True,
        "otel_grpc_mtls": True,
        "scrape_vlan_isolated": True,
        "pii_secret_redacted_egress": True,
        "sso_rbac_proxy": True,
    },
    {
        "telemetry_stack": "staging-prom-kibana-open",
        "tooling": "Prometheus + Legacy Kibana",
        "zero_public_unauth_ui": False,
        "otel_grpc_mtls": False,
        "scrape_vlan_isolated": False,
        "pii_secret_redacted_egress": False,
        "sso_rbac_proxy": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_otel_metrics_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_OTEL
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_public_unauth_ui", False):
            risk += 30
            notes.append("Unauthenticated public /metrics, Grafana, or Kibana endpoint exposed")
        if not item.get("otel_grpc_mtls", False):
            risk += 20
            notes.append("OTel collector ports lack mTLS/auth (log injection & spoofing risk)")
        if not item.get("scrape_vlan_isolated", False):
            risk += 15
            notes.append("Metrics scrape endpoints reachable from general user subnets")
        if not item.get("pii_secret_redacted_egress", False):
            risk += 20
            notes.append("Traces/logs exported to external SaaS without PII/token redaction")
        if not item.get("sso_rbac_proxy", False):
            risk += 15
            notes.append("Observability UI lacks SSO/MFA identity-aware proxy")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "telemetry_stack": str(item.get("telemetry_stack", "unknown")),
            "tooling": str(item.get("tooling", "unknown")),
            "zero_public_unauth_ui": bool(item.get("zero_public_unauth_ui", False)),
            "otel_grpc_mtls": bool(item.get("otel_grpc_mtls", False)),
            "scrape_vlan_isolated": bool(item.get("scrape_vlan_isolated", False)),
            "pii_secret_redacted_egress": bool(item.get("pii_secret_redacted_egress", False)),
            "sso_rbac_proxy": bool(item.get("sso_rbac_proxy", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_observability_otel_prometheus_telemetry_auditor",
        "standards": ["NIST SP 800-53 AU-9", "CIS Benchmarks", "OWASP"],
        "total_stacks": len(results),
        "critical_stacks": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Observability Pipeline (OTel / Prometheus / Grafana) Network Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Stacks Audited:** {report['total_stacks']} ({report['critical_stacks']} critical)",
        "",
        "| Stack | Tooling | No Public UI | OTel mTLS | Scrape VLAN | PII Scrub | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['telemetry_stack']} | {r['tooling']} | "
            f"{'Yes' if r['zero_public_unauth_ui'] else 'No'} | "
            f"{'Yes' if r['otel_grpc_mtls'] else 'No'} | "
            f"{'Yes' if r['scrape_vlan_isolated'] else 'No'} | "
            f"{'Yes' if r['pii_secret_redacted_egress'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/observability-otel-metrics-perimeter/audit")
async def api_audit_otel_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_otel_metrics_perimeter(body.get("items"))


@router.post("/network/observability-otel-metrics-perimeter.md", response_class=PlainTextResponse)
async def md_audit_otel_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_otel_metrics_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
