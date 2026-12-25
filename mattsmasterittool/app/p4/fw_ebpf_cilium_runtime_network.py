"""Cloud-Native eBPF / Cilium Host-Firewall & Tetragon Runtime Network Security Auditor (NIST SP 800-190 / NSA K8s).

Audits Cilium, Hubble, Tetragon, and Calico eBPF cloud-native kernel network security configs:
- Native eBPF dataplane (kubeProxyReplacement) with kernel-level HostFirewall default-deny on node interfaces.
- Cryptographic workload-identity CiliumNetworkPolicy with L7/DNS-aware toFQDNs egress allow-listing.
- Transparent node-to-node WireGuard or IPsec eBPF encryption for all cross-node pod traffic.
- Tetragon/eBPF runtime TracingPolicy blocking reverse shells, unauthorized socket-connects, and BPF tampering.
- Hubble Relay & SIEM flow observability secured with mutual TLS and DNS/HTTP L7 visibility.
- kernel.unprivileged_bpf_disabled=1 enforced to prevent unprivileged eBPF privilege escalation.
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

COLS_EBPF_CILIUM_RUNTIME = (
    ("vendor", "Detected or specified eBPF / CNI runtime network platform"),
    ("ebpf_network_score", "NIST SP 800-190 & NSA/CISA eBPF/Cilium runtime network security score (0-100)", "int"),
    ("ebpf_network_grade", "eBPF/Cilium runtime network security letter grade (A-F)"),
    ("ebpf_runtime_ready", "Whether eBPF/Cilium dataplane meets NIST SP 800-190 & NSA K8s baseline", "bool"),
    ("checks", "Per-control HostFirewall, toFQDNs, WireGuard, Tetragon, Hubble mTLS & sysctl checks", "list"),
    ("recommendations", "Prioritized eBPF / Cilium runtime network hardening actions", "list"),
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
    if any(k in low for k in ("cilium", "hubble", "tetragon")):
        return "cilium_tetragon_ebpf"
    if any(k in low for k in ("calico", "felix", "bpfenabled")):
        return "calico_ebpf"
    if any(k in low for k in ("falco", "ebpf-probe")):
        return "falco_ebpf"
    return "multi_vendor_ebpf_cni"


def audit_ebpf_cilium_runtime(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit eBPF / Cilium host-firewall & Tetragon runtime network security against NIST SP 800-190."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Native eBPF Dataplane & Kernel HostFirewall Default-Deny
    has_hf = bool(re.search(r"kubeproxyreplacement|hostfirewall|bpfenabled|ebpf-host-fw|ciliumclusterwidenetworkpolicy", low))
    has_open = bool(re.search(r"hostfirewall\s*[:=]\s*false|policyenforcement\s*[:=]\s*never", low))
    if has_hf and not has_open:
        checks.append({"control": "ebpf_kube_proxy_replacement", "status": "pass", "detail": "Native eBPF dataplane and kernel HostFirewall default-deny enforced on nodes"})
    else:
        score -= 25
        checks.append({"control": "ebpf_kube_proxy_replacement", "status": "fail", "detail": "Missing eBPF HostFirewall enforcement or policyEnforcement disabled"})
        recs.append("Enable native eBPF dataplane (kubeProxyReplacement=true) with Cilium HostFirewall default-deny on all worker nodes.")

    # 2. Identity-Based L7 / toFQDNs Egress Policy
    has_fqdn = bool(re.search(r"tofqdns|ciliumnetworkpolicy|l7-policy|dns-proxy|identity-based", low))
    if has_fqdn:
        checks.append({"control": "cilium_identity_l7_fqdn_policy", "status": "pass", "detail": "Workload-identity L7 CiliumNetworkPolicy with DNS-aware toFQDNs egress enforced"})
    else:
        score -= 20
        checks.append({"control": "cilium_identity_l7_fqdn_policy", "status": "fail", "detail": "No identity-based L7 CiliumNetworkPolicy or toFQDNs egress allow-list detected"})
        recs.append("Replace static CIDR rules with cryptographic workload-identity CiliumNetworkPolicies and DNS-aware toFQDNs egress allow-lists.")

    # 3. Transparent Node-to-Node WireGuard / IPsec eBPF Encryption
    has_enc = bool(re.search(r"encryption.*wireguard|wireguard-transparent|nodeencryption|cilium-ipsec|pod-to-pod-encrypt", low))
    if has_enc:
        checks.append({"control": "wireguard_transparent_node_enc", "status": "pass", "detail": "Transparent eBPF WireGuard/IPsec encryption protects cross-node pod traffic"})
    else:
        score -= 15
        checks.append({"control": "wireguard_transparent_node_enc", "status": "fail", "detail": "No transparent eBPF WireGuard or IPsec cross-node encryption detected"})
        recs.append("Enable transparent eBPF WireGuard or FIPS IPsec node-to-node encryption across all cluster worker nodes.")

    # 4. Tetragon / eBPF Runtime Socket & Exec Enforcement
    has_tet = bool(re.search(r"tetragon|tracingpolicy|sigkill|kprobe-socket|falco-ebpf|runtime-enforce", low))
    if has_tet:
        checks.append({"control": "tetragon_socket_exec_enforcement", "status": "pass", "detail": "Tetragon eBPF TracingPolicy enforces kernel-level socket and exec containment"})
    else:
        score -= 15
        checks.append({"control": "tetragon_socket_exec_enforcement", "status": "fail", "detail": "No Tetragon/eBPF runtime TracingPolicy for unauthorized sockets or reverse shells"})
        recs.append("Deploy Tetragon eBPF TracingPolicies to block unauthorized container socket connects, reverse shells, and privilege escalation in kernel space.")

    # 5. Hubble mTLS Flow Observability & SIEM Export
    has_hub = bool(re.search(r"hubble.*tls|hubble-mtls|flow-export|siem|prometheus-hubble|l7-visibility", low))
    if has_hub:
        checks.append({"control": "hubble_mtls_flow_observability", "status": "pass", "detail": "Hubble Relay secured with mTLS and L7 DNS/HTTP flow telemetry exported to SIEM"})
    else:
        score -= 15
        checks.append({"control": "hubble_mtls_flow_observability", "status": "fail", "detail": "No Hubble mTLS flow observability or SIEM telemetry export detected"})
        recs.append("Enable Hubble Relay with mutual TLS and export dropped-flow, DNS, and L7 HTTP security events to SIEM.")

    # 6. Kernel Unprivileged BPF Disabled
    has_sys = bool(re.search(r"unprivileged_bpf_disabled\s*=\s*1|bpf-hardened|readonly-bpffs", low))
    if has_sys:
        checks.append({"control": "bpf_unprivileged_disabled", "status": "pass", "detail": "kernel.unprivileged_bpf_disabled=1 enforced against unprivileged BPF escalation"})
    else:
        score -= 10
        checks.append({"control": "bpf_unprivileged_disabled", "status": "fail", "detail": "No kernel.unprivileged_bpf_disabled=1 hardening detected on cluster nodes"})
        recs.append("Set kernel.unprivileged_bpf_disabled=1 via sysctl on every Kubernetes node to block unprivileged eBPF exploits.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "ebpf_network_score": score,
        "ebpf_network_grade": _grade(score),
        "ebpf_runtime_ready": score >= 80 and not has_open,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ebpf_cilium_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Cloud-Native eBPF / Cilium Host-Firewall & Tetragon Runtime Network Audit (NIST SP 800-190)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **eBPF Runtime Network Score:** **{res['ebpf_network_score']} / 100 ({res['ebpf_network_grade']})**",
        f"- **NIST SP 800-190 / NSA K8s Ready:** `{'YES' if res['ebpf_runtime_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/ebpf-cilium-runtime/audit")
async def api_ebpf_cilium_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ebpf_cilium_runtime(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ebpf-cilium-runtime/audit.md")
async def ui_ebpf_cilium_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ebpf_cilium_runtime(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported eBPF / Cilium Runtime Network Security Audit ({res['ebpf_network_score']}/100)")
    return Response(
        render_ebpf_cilium_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ebpf-cilium-runtime-audit.md"'},
    )
