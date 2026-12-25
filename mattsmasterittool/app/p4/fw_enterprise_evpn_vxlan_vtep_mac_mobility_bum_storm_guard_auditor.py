"""Data-Center EVPN-VXLAN Fabric (Rogue VTEP, MAC-Mobility Spoofing, ARP-Suppression & BUM Storm Guard) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 7432 (BGP MPLS-Based EVPN), RFC 8365 (NVO3 EVPN-VXLAN), NIST SP 800-53 SC-7 / SC-8"

CHECKS = [('rogue_vtep_underlay_acl', 'Underlay VTEP Peering ACL & BGP EVPN Auth (Rogue UDP/4789 Prevention)', 'critical', 'Restrict UDP/4789 VXLAN encapsulation on the underlay exclusively to loopback prefixes of authorized leaf/border VTEPs and authenticate EVPN BGP sessions.'), ('mac_mobility_dup_freeze', 'EVPN Duplicate-MAC Detection & Auto-Freeze (RFC 7432 MAC-Move Dampening)', 'critical', 'Enable EVPN duplicate-MAC detection with rapid auto-freeze thresholds so spoofed MAC-flap storms cannot hijack tenant gateways or crash leaf CPUs.'), ('distributed_arp_nd_suppress', 'Distributed ARP & IPv6 ND Suppression Enabled on All L2VNIs', 'high', 'Activate control-plane ARP/ND suppression on every EVPN L2VNI to eliminate broadcast ARP storms and prevent tenant ARP spoofing across VTEPs.'), ('bum_ingress_storm_control', 'BUM (Broadcast / Unknown-Unicast / Multicast) Ingress Storm-Control Policing', 'high', 'Enforce strict ingress BUM traffic rate-limiters on all host-facing leaf ports to prevent fabric-wide replication exhaustion.'), ('vni_vrf_rt_tenant_isolation', 'L3VNI / VRF Route-Target Tenant Isolation & Zero Unintended Route Leaking', 'critical', 'Audit EVPN Route-Target import/export policies so tenant VRFs never leak prefixes across trust boundaries except through stateful border firewalls.'), ('underlay_bfd_mtu_consistency', 'Spine-Leaf Underlay BFD Fast-Failover & Jumbo-MTU (>=9216) Consistency', 'medium', 'Verify uniform jumbo MTU and sub-second BFD across all spine-leaf underlay links to prevent silent VXLAN inner-frame blackholing.')]

COLS_EVPN_VXLAN_VTEP_MOBILITY_SEC = [
    ("target", "Audited device or fabric identifier", "text"),
    ("mgmt_ip", "Management IP address (RFC 5737 safe)", "text"),
    ("score", "Overall posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("passed_checks", "Count of passing security controls", "int"),
    ("failed_checks", "Count of failing security controls", "int"),
    ("critical_findings", "Count of critical severity gaps", "int"),
    ("high_findings", "Count of high severity gaps", "int"),
    ("risk_level", "Aggregated risk level", "enum"),
    ("audited_at", "UTC audit timestamp", "datetime"),
]

DEFAULT_SAMPLE: Dict[str, Any] = {
    "target": "dc-spine-evpn-01.example.net",
    "mgmt_ip": "198.51.100.73",
    "controls": {c[0]: (idx % 3 != 0) for idx, c in enumerate(CHECKS)},
}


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


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    data = payload if isinstance(payload, dict) and payload else DEFAULT_SAMPLE
    target = str(data.get("target") or DEFAULT_SAMPLE["target"]).strip()[:120]
    mgmt_ip = str(data.get("mgmt_ip") or DEFAULT_SAMPLE["mgmt_ip"]).strip()[:64]
    raw_controls = data.get("controls") if isinstance(data.get("controls"), dict) else DEFAULT_SAMPLE["controls"]

    findings: List[Dict[str, Any]] = []
    passed = 0
    failed = 0
    critical_cnt = 0
    high_cnt = 0
    weights = {"critical": 25, "high": 18, "medium": 10, "low": 5}
    max_weight = sum(weights.get(c[2], 10) for c in CHECKS)
    lost_weight = 0

    for key, label, severity, guidance in CHECKS:
        ok = bool(raw_controls.get(key, False))
        if ok:
            passed += 1
        else:
            failed += 1
            lost_weight += weights.get(severity, 10)
            if severity == "critical":
                critical_cnt += 1
            elif severity == "high":
                high_cnt += 1
        findings.append({
            "control": key,
            "title": label,
            "severity": severity,
            "status": "pass" if ok else "fail",
            "remediation": "" if ok else guidance,
        })

    score = max(0, min(100, round(100 * (max_weight - lost_weight) / max_weight))) if max_weight else 100
    risk_level = "critical" if critical_cnt > 0 else ("high" if high_cnt > 0 else ("medium" if failed > 0 else "low"))

    return {
        "ok": True,
        "audit_title": "Data-Center EVPN-VXLAN Fabric (Rogue VTEP, MAC-Mobility & BUM Guard) Audit",
        "frameworks": FRAMEWORK_REFS,
        "target": target,
        "mgmt_ip": mgmt_ip,
        "score": score,
        "grade": _grade(score),
        "passed_checks": passed,
        "failed_checks": failed,
        "critical_findings": critical_cnt,
        "high_findings": high_cnt,
        "risk_level": risk_level,
        "findings": findings,
        "audited_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        f"# {result['audit_title']}",
        "",
        f"- **Target:** `{result['target']}` (`{result['mgmt_ip']}`)",
        f"- **Score:** `{result['score']}/100` (Grade `{result['grade']}`, Risk `{result['risk_level']}`)",
        f"- **Frameworks:** {result['frameworks']}",
        f"- **Audited At:** {result['audited_at']}",
        "",
        "| Control | Severity | Status | Remediation |",
        "| --- | --- | --- | --- |",
    ]
    for f in result.get("findings", []):
        rem = f.get("remediation") or "Compliant"
        lines.append(f"| `{f['control']}` | {f['severity']} | {f['status']} | {rem} |")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/evpn-vxlan-vtep-mac-mobility-sec/audit")
async def audit_posture_api(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    result = evaluate_posture(body if isinstance(body, dict) else {})
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown")
    return JSONResponse(result)


@router.get("/network/evpn-vxlan-vtep-mac-mobility-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
