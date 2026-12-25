"""AI / HPC Data-Center RDMA (RoCEv2) & InfiniBand Fabric Security Auditor (NIST SC-7 / SC-8 / SC-5).

Audits NVIDIA Spectrum-X / BlueField, Arista AI Spine, and Cisco Nexus 9000 RoCEv2/InfiniBand fabrics:
- PFC watchdog, ECN/DCQCN congestion control, and storm-control to prevent lossless fabric deadlock DoS.
- Per-tenant VRF/VXLAN or InfiniBand Partition Key (P_Key) isolation protecting AI training jobs & model weights.
- Hardware-offloaded PSP, IPsec, or MACsec line-rate encryption on SmartNIC/DPU for GPU-to-GPU RDMA traffic.
- Strict DPU/SmartNIC control-plane isolation from untrusted tenant GPU host OS.
- Physical/logical separation of GPU RDMA east-west, NVMe-oF storage, and north-south management/inference planes.
- Real-time RoCEv2 ECN/PFC-pause, P_Key violation, and DPU security telemetry exported to SIEM/NMS.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_AI_RDMA_FABRIC = (
    ("vendor", "Detected or specified AI/HPC RDMA fabric platform"),
    ("rdma_fabric_score", "NIST SC-7/SC-8/SC-5 AI RDMA & RoCEv2 fabric security score (0-100)", "int"),
    ("rdma_fabric_grade", "AI RDMA fabric security letter grade (A-F)"),
    ("ai_fabric_ready", "Whether AI/HPC RDMA fabric meets NIST SC-7/SC-8/SC-5 baseline", "bool"),
    ("checks", "Per-control PFC watchdog, P_Key/VRF isolation, PSP/MACsec, DPU & telemetry checks", "list"),
    ("recommendations", "Prioritized AI/HPC RDMA fabric hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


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


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("spectrum-x", "bluefield", "cumulus", "nvidia", "infiniband")):
        return "nvidia_spectrum_x"
    if any(k in low for k in ("arista", "7800r", "eos")):
        return "arista_ai_spine"
    if any(k in low for k in ("nexus 9", "nx-os", "cisco")):
        return "cisco_nxos_roce"
    if any(k in low for k in ("pensando", "juniper qfx")):
        return "multi_vendor_dpu_roce"
    return "multi_vendor_ai_rdma"


def audit_ai_rdma_rocev2_fabric(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit AI/HPC RoCEv2 & InfiniBand RDMA fabric configuration against NIST SC-7/SC-8/SC-5."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. PFC Watchdog & ECN/DCQCN Deadlock Protection
    has_pfc = bool(re.search(r"pfc-?watchdog|dcqcn|ecn-marking|priority-flow-control.*watchdog", low))
    has_no_wd = bool(re.search(r"no\s+pfc-?watchdog|pfc-watchdog\s+disable", low))
    if has_pfc and not has_no_wd:
        checks.append({"control": "roce_pfc_watchdog_ecn", "status": "pass", "detail": "PFC watchdog and ECN/DCQCN enabled to prevent lossless RoCEv2 deadlock DoS"})
    else:
        score -= 25
        checks.append({"control": "roce_pfc_watchdog_ecn", "status": "fail", "detail": "Missing PFC watchdog or ECN/DCQCN congestion protection on lossless fabric"})
        recs.append("Enable PFC watchdog with auto-restore and ECN/DCQCN thresholds on all RoCEv2 queues to prevent fabric-wide pause-frame DoS.")

    # 2. Per-Tenant VRF/VXLAN or InfiniBand P_Key Isolation
    has_iso = bool(re.search(r"p_?key-isolation|tenant-vrf|vxlan-evpn|rdma-namespace|multi-tenant-vrf", low))
    if has_iso:
        checks.append({"control": "rdma_tenant_vrf_pkey_isolation", "status": "pass", "detail": "Strict per-tenant VRF/VXLAN or InfiniBand P_Key isolation separates GPU jobs"})
    else:
        score -= 20
        checks.append({"control": "rdma_tenant_vrf_pkey_isolation", "status": "fail", "detail": "No per-tenant VRF/VXLAN or InfiniBand P_Key isolation detected"})
        recs.append("Enforce per-tenant VRF/VXLAN segmentation or InfiniBand P_Key boundaries to isolate AI training jobs and model weights.")

    # 3. Hardware-Offloaded PSP / IPsec / MACsec RDMA Encryption
    has_enc = bool(re.search(r"psp-encrypt|rdma-ipsec|macsec|dpu-crypto-offload|aes-256-gcm", low))
    if has_enc:
        checks.append({"control": "rdma_psp_ipsec_encryption", "status": "pass", "detail": "Hardware-offloaded PSP/IPsec/MACsec encryption protects GPU-to-GPU RDMA traffic"})
    else:
        score -= 15
        checks.append({"control": "rdma_psp_ipsec_encryption", "status": "fail", "detail": "No hardware-offloaded PSP, IPsec, or MACsec encryption detected on RDMA links"})
        recs.append("Enable line-rate PSP, IPsec, or MACsec hardware crypto offload on SmartNIC/DPU ports for east-west RDMA traffic.")

    # 4. DPU / SmartNIC Zero-Trust Host Control-Plane Boundary
    has_dpu = bool(re.search(r"dpu-isolated|host-restricted-mode|smartnic-oob|zero-trust-dpu|bluefield-embedded", low))
    if has_dpu:
        checks.append({"control": "dpu_zero_trust_host_boundary", "status": "pass", "detail": "DPU/SmartNIC control plane isolated from untrusted tenant GPU host OS"})
    else:
        score -= 15
        checks.append({"control": "dpu_zero_trust_host_boundary", "status": "fail", "detail": "No DPU host-restricted control-plane boundary detected"})
        recs.append("Lock DPU/SmartNICs into host-restricted zero-trust mode managed strictly over OOB so tenant GPU hosts cannot tamper with fabric policy.")

    # 5. Plane Separation (GPU RDMA vs Storage vs Mgmt/Inference)
    has_sep = bool(re.search(r"separate-storage-fabric|nvme-of-vrf|frontend-backend-split|dedicated-gpu-fabric", low))
    if has_sep:
        checks.append({"control": "storage_gpu_frontend_airgap", "status": "pass", "detail": "GPU RDMA east-west, NVMe-oF storage, and north-south inference planes separated"})
    else:
        score -= 15
        checks.append({"control": "storage_gpu_frontend_airgap", "status": "fail", "detail": "No separation between GPU RDMA, NVMe-oF storage, and north-south planes detected"})
        recs.append("Separate east-west GPU RDMA, NVMe-oF storage, and north-south inference/management onto dedicated physical or logical fabrics.")

    # 6. RoCEv2 ECN/PFC & DPU Security Telemetry to SIEM
    has_tel = bool(re.search(r"gnmi|telemetry|syslog|siem|pfc-counter-export|ufm-alert", low))
    if has_tel:
        checks.append({"control": "rdma_telemetry_siem_export", "status": "pass", "detail": "Real-time RoCEv2 PFC/ECN, P_Key violation, and DPU telemetry exported to SIEM"})
    else:
        score -= 10
        checks.append({"control": "rdma_telemetry_siem_export", "status": "fail", "detail": "No gNMI/syslog/SIEM telemetry export for RoCEv2 or DPU security events detected"})
        recs.append("Stream gNMI/UFM telemetry for PFC watchdog trips, P_Key violations, and DPU security events to central SIEM/NMS.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "rdma_fabric_score": score,
        "rdma_fabric_grade": _grade(score),
        "ai_fabric_ready": score >= 80 and not has_no_wd,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ai_rdma_fabric_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# AI / HPC Data-Center RDMA (RoCEv2) & InfiniBand Fabric Security Audit (NIST SC-7/SC-8/SC-5)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **AI RDMA Fabric Score:** **{res['rdma_fabric_score']} / 100 ({res['rdma_fabric_grade']})**",
        f"- **NIST SC-7/SC-8/SC-5 Ready:** `{'YES' if res['ai_fabric_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/ai-rdma-rocev2-fabric/audit")
async def api_ai_rdma_fabric_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ai_rdma_rocev2_fabric(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ai-rdma-rocev2-fabric/audit.md")
async def ui_ai_rdma_fabric_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ai_rdma_rocev2_fabric(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported AI/HPC RDMA RoCEv2 Fabric Security Audit ({res['rdma_fabric_score']}/100)")
    return Response(
        render_ai_rdma_fabric_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ai-rdma-rocev2-fabric-audit.md"'},
    )
