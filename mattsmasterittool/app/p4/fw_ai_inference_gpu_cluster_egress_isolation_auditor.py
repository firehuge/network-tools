"""Enterprise AI/ML GPU Inference Cluster Network Isolation & Model-Exfil Auditor.

Evaluates LLM/GPU training and inference clusters for zero direct internet egress,
private artifact-registry model pulls, API-gateway prompt-DLP & token rate limits,
tenant namespace isolation, and outbound SSRF/metadata firewall blocking.
Aligned with NIST AI RMF, OWASP LLM Top 10, and CISA AI Security Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_AI_GPU_NET = [
    ("gpu_cluster", "AI/ML GPU training or inference cluster name", "text"),
    ("serving_stack", "Serving stack (vLLM, Triton, Bedrock VPC, AKS GPU)", "text"),
    ("zero_direct_internet_egress", "GPU nodes have zero direct internet egress (model-exfil block)", "bool"),
    ("private_model_registry_only", "Model weights pulled exclusively from signed private registry", "bool"),
    ("gateway_prompt_dlp_ratelimit", "Inference API fronted by gateway with prompt-DLP & token limits", "bool"),
    ("tenant_namespace_isolated", "Multi-tenant inference namespaces isolated via default-deny", "bool"),
    ("ssrf_metadata_blocked", "Tool-calling/RAG egress blocks RFC1918 and cloud metadata SSRF", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified AI GPU cluster network findings", "text"),
]

_DEMO_GPU = [
    {
        "gpu_cluster": "prod-llm-inference-enclave",
        "serving_stack": "vLLM on Private EKS GPU",
        "zero_direct_internet_egress": True,
        "private_model_registry_only": True,
        "gateway_prompt_dlp_ratelimit": True,
        "tenant_namespace_isolated": True,
        "ssrf_metadata_blocked": True,
    },
    {
        "gpu_cluster": "rd-notebook-gpu-flat",
        "serving_stack": "Unmanaged Jupyter GPU Nodes",
        "zero_direct_internet_egress": False,
        "private_model_registry_only": False,
        "gateway_prompt_dlp_ratelimit": False,
        "tenant_namespace_isolated": False,
        "ssrf_metadata_blocked": False,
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


def audit_ai_gpu_cluster_egress(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_GPU
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_direct_internet_egress", False):
            risk += 30
            notes.append("GPU nodes have direct internet egress (proprietary model-weight exfil risk)")
        if not item.get("private_model_registry_only", False):
            risk += 20
            notes.append("Unvetted public model-hub pulls permitted from GPU cluster")
        if not item.get("gateway_prompt_dlp_ratelimit", False):
            risk += 20
            notes.append("Inference API lacks gateway prompt-DLP and token rate limiting")
        if not item.get("tenant_namespace_isolated", False):
            risk += 15
            notes.append("Missing default-deny east-west isolation between AI tenant namespaces")
        if not item.get("ssrf_metadata_blocked", False):
            risk += 15
            notes.append("RAG/agentic tool egress vulnerable to internal RFC1918/metadata SSRF")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "gpu_cluster": str(item.get("gpu_cluster", "unknown")),
            "serving_stack": str(item.get("serving_stack", "unknown")),
            "zero_direct_internet_egress": bool(item.get("zero_direct_internet_egress", False)),
            "private_model_registry_only": bool(item.get("private_model_registry_only", False)),
            "gateway_prompt_dlp_ratelimit": bool(item.get("gateway_prompt_dlp_ratelimit", False)),
            "tenant_namespace_isolated": bool(item.get("tenant_namespace_isolated", False)),
            "ssrf_metadata_blocked": bool(item.get("ssrf_metadata_blocked", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_ai_inference_gpu_cluster_egress_isolation_auditor",
        "standards": ["NIST AI RMF", "OWASP LLM Top 10", "CISA AI Security"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# AI/ML GPU Inference Cluster Network Isolation & Model-Exfil Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **GPU Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| GPU Cluster | Stack | Zero Inet | Private Reg | Prompt DLP | Tenant Iso | SSRF Block | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['gpu_cluster']} | {r['serving_stack']} | "
            f"{'Yes' if r['zero_direct_internet_egress'] else 'No'} | "
            f"{'Yes' if r['private_model_registry_only'] else 'No'} | "
            f"{'Yes' if r['gateway_prompt_dlp_ratelimit'] else 'No'} | "
            f"{'Yes' if r['tenant_namespace_isolated'] else 'No'} | "
            f"{'Yes' if r['ssrf_metadata_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ai-gpu-cluster-egress-isolation/audit")
async def api_audit_ai_gpu(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ai_gpu_cluster_egress(body.get("items"))


@router.post("/network/ai-gpu-cluster-egress-isolation.md", response_class=PlainTextResponse)
async def md_audit_ai_gpu(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ai_gpu_cluster_egress(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
