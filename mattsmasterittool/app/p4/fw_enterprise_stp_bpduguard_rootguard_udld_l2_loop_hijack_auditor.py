"""Layer-2 Spanning-Tree (RSTP/MSTP), BPDU Guard, Root Guard, Loop Guard & UDLD Anti-Hijack Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "IEEE 802.1D / 802.1w / 802.1s, CIS Network Device Benchmarks, DISA STIG L2 Switch, NIST SP 800-53 SC-5"

CHECKS = [('bpduguard_all_access_ports', 'STP BPDU Guard & PortFast/Edge-Port Enabled on 100% of Access Ports', 'critical', 'Enable spanning-tree bpduguard globally on all edge/access ports so rogue switches or spoofed BPDUs immediately err-disable the port.'), ('rootguard_dist_downlinks', 'STP Root Guard Enforced on All Distribution-to-Access Downlinks', 'critical', 'Apply Root Guard on every distribution downlink so a compromised access switch cannot hijack the STP Root Bridge and intercept campus traffic.'), ('deterministic_root_priorities', 'Explicit Primary (4096) & Secondary (8192) Root Priorities (Never 32768)', 'high', 'Hardcode deterministic STP bridge priorities on core/distribution switches instead of leaving default 32768 MAC-based elections.'), ('loopguard_udld_aggressive', 'STP Loop Guard & UDLD Aggressive Mode Enabled on Fiber Uplinks', 'high', 'Enable Loop Guard and UDLD Aggressive Mode on optical inter-switch trunks to detect unidirectional fiber faults before L2 broadcast storms occur.'), ('vtp_dtp_disabled_nonegotiate', 'VTP Off/Transparent & DTP Disabled (switchport nonegotiate) Globally', 'high', 'Disable DTP dynamic trunk negotiation on all ports and set VTP to Off/Transparent to eliminate VLAN hopping and accidental VLAN database wipes.'), ('vlan1_unused_native_pruned', 'VLAN 1 Unused, Native VLAN Dedicated & Unnecessary Trunk VLANs Pruned', 'medium', 'Move all user/management traffic off VLAN 1, assign an unused tagged native VLAN on trunks, and prune allowed VLAN lists per trunk.')]

COLS_L2_STP_BPDUGUARD_ROOTGUARD_SEC = [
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
    "target": "campus-dist-stp-01.example.net",
    "mgmt_ip": "198.51.100.83",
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
        "audit_title": "Layer-2 Spanning-Tree (RSTP/MSTP), BPDU Guard, Root Guard & UDLD Audit",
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


@router.post("/api/v1/network/l2-stp-bpduguard-rootguard-udld-sec/audit")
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


@router.get("/network/l2-stp-bpduguard-rootguard-udld-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
