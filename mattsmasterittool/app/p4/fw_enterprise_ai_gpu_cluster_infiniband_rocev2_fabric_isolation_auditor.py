"""Enterprise AI / GPU Cluster (InfiniBand / RoCEv2 / RDMA) Fabric Isolation Auditor.

Evaluates AI/ML training clusters (NVIDIA DGX/InfiniBand, Arista/Cisco RoCEv2
RDMA fabrics) for non-routable isolated GPU east-west fabrics, strict PKey/VRF
multi-tenant partitioning, zero direct internet egress from training nodes
(preventing model-weight exfiltration), authenticated checkpoint storage
traffic, and SIEM model-exfil/anomalous-egress alerting.
Aligned with NIST AI RMF, CISA AI Infrastructure Security & NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_AI_GPU_FABRIC = [
    ("ai_cluster_fabric", "Enterprise AI/ML GPU cluster fabric (InfiniBand or RoCEv2 RDMA enclave)", "text"),
    ("fabric_stack", "GPU Fabric Stack (NVIDIA Quantum InfiniBand, Arista/Cisco RoCEv2 RDMA, Spectrum-X)", "text"),
    ("non_routable_gpu_ew_fabric", "GPU RDMA/InfiniBand east-west training fabric strictly isolated from corp/user networks", "bool"),
    ("pkey_vrf_tenant_partitioned", "Strict InfiniBand PKey or RoCEv2 VRF partitioning isolates multi-tenant AI training jobs", "bool"),
    ("zero_direct_internet_egress", "Training nodes blocked from direct internet egress (preventing model-weight exfiltration)", "bool"),
    ("checkpoint_storage_auth_enc", "Model registry & checkpoint storage links enforce mTLS/IPsec and immutable access controls", "bool"),
    ("model_exfil_egress_siem", "Anomalous large egress transfers and unauthorized GPU fabric probes alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified AI/GPU cluster InfiniBand/RoCEv2 fabric isolation findings", "text"),
]

_DEMO_AI_GPU = [
    {
        "ai_cluster_fabric": "prod-dgx-spectrumx-rocev2-airgap",
        "fabric_stack": "NVIDIA Spectrum-X RoCEv2 (Isolated RDMA VRF + Zero Direct Internet + mTLS Checkpoints)",
        "non_routable_gpu_ew_fabric": True,
        "pkey_vrf_tenant_partitioned": True,
        "zero_direct_internet_egress": True,
        "checkpoint_storage_auth_enc": True,
        "model_exfil_egress_siem": True,
    },
    {
        "ai_cluster_fabric": "lab-gpu-flat-routed-open-egress",
        "fabric_stack": "Flat Routed GPU Cluster (Shared Corp LAN / Open Internet Egress / Unencrypted Checkpoints)",
        "non_routable_gpu_ew_fabric": False,
        "pkey_vrf_tenant_partitioned": False,
        "zero_direct_internet_egress": False,
        "checkpoint_storage_auth_enc": False,
        "model_exfil_egress_siem": False,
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


def audit_ai_gpu_rocev2_infiniband_fabric(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_AI_GPU
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_direct_internet_egress", False):
            risk += 30
            notes.append("Direct internet egress on GPU training nodes risks multi-GB proprietary model-weight exfiltration")
        if not item.get("non_routable_gpu_ew_fabric", False):
            risk += 25
            notes.append("RDMA/InfiniBand training fabric exposed to corp LAN permits lateral compromise of AI workloads")
        if not item.get("pkey_vrf_tenant_partitioned", False):
            risk += 20
            notes.append("Missing PKey/VRF partitioning allows cross-job RDMA memory snooping across tenants")
        if not item.get("checkpoint_storage_auth_enc", False):
            risk += 15
            notes.append("Unauthenticated checkpoint storage traffic risks training-data poisoning & model tampering")
        if not item.get("model_exfil_egress_siem", False):
            risk += 10
            notes.append("High-volume AI egress anomalies and fabric policy drops not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ai_cluster_fabric": str(item.get("ai_cluster_fabric", "unknown")),
            "fabric_stack": str(item.get("fabric_stack", "unknown")),
            "non_routable_gpu_ew_fabric": bool(item.get("non_routable_gpu_ew_fabric", False)),
            "pkey_vrf_tenant_partitioned": bool(item.get("pkey_vrf_tenant_partitioned", False)),
            "zero_direct_internet_egress": bool(item.get("zero_direct_internet_egress", False)),
            "checkpoint_storage_auth_enc": bool(item.get("checkpoint_storage_auth_enc", False)),
            "model_exfil_egress_siem": bool(item.get("model_exfil_egress_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ai_gpu_cluster_infiniband_rocev2_fabric_isolation_auditor",
        "standards": ["NIST AI RMF", "CISA AI Infrastructure Security", "NIST SP 800-53 SC-7"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise AI / GPU Cluster (InfiniBand / RoCEv2 / RDMA) Fabric Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **AI Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| AI Fabric | Stack | Isolated RDMA | PKey/VRF | Zero Inet | Auth Checkpts | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ai_cluster_fabric']} | {r['fabric_stack']} | "
            f"{'Yes' if r['non_routable_gpu_ew_fabric'] else 'No'} | "
            f"{'Yes' if r['pkey_vrf_tenant_partitioned'] else 'No'} | "
            f"{'Yes' if r['zero_direct_internet_egress'] else 'No'} | "
            f"{'Yes' if r['checkpoint_storage_auth_enc'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ai-gpu-rocev2-infiniband-fabric-sec/audit")
async def api_audit_ai_gpu_fabric(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ai_gpu_rocev2_infiniband_fabric(body.get("items"))


@router.post("/network/ai-gpu-rocev2-infiniband-fabric-sec.md", response_class=PlainTextResponse)
async def md_audit_ai_gpu_fabric(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ai_gpu_rocev2_infiniband_fabric(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
