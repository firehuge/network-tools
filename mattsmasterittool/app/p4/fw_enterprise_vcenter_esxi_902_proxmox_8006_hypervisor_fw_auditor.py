"""Enterprise vCenter (443/5480), ESXi (902/22) & Proxmox VE (8006) Hypervisor Management Firewall Auditor.

Standard: CIS VMware ESXi Benchmark / CISA Ransomware Hypervisor Hardening / NIST SP 800-53 SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_VCENTER_ESXI902_PROXMOX8006_FW_SEC = [
    ('device_name', 'Virtualization management-plane firewall hostname', 'text'),
    ('vcenter_443_5480_bastion_only', 'True when vCenter 443 and VAMI 5480 are restricted to PAW/bastion IPs', 'bool'),
    ('esxi_902_ssh22_isolated', 'True when ESXi 902 and SSH 22 are blocked from guest, campus, and WAN zones', 'bool'),
    ('proxmox_8006_corosync_5405_isolated', 'True when Proxmox 8006 and Corosync 5405 are isolated to hypervisor VRF', 'bool'),
    ('guest_to_hypervisor_mgmt_blocked', 'True when guest-VM subnets have zero L3 access to hypervisor management', 'bool'),
    ('hypervisor_mgmt_probes_logged', 'True when unauthorized hypervisor-plane probes trigger critical SIEM alerts', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('vcenter_443_5480_bastion_only', 'vCenter UI (443) & VAMI Appliance (5480) Restricted Strictly to MFA PAW/Bastion IPs', 25, 'Allow vCenter TCP 443 and VAMI 5480 exclusively from hardened Privileged Access Workstations (PAWs) or MFA jump hosts.'),
    ('esxi_902_ssh22_isolated', 'ESXi authd (902) & SSH (22) Blocked from Guest VLANs, Campus & WAN', 25, 'Deny TCP/UDP 902 and SSH 22 to ESXi hosts from all guest VM, user, and WAN zones; permit 902 only from vCenter management IPs.'),
    ('proxmox_8006_corosync_5405_isolated', 'Proxmox VE Web/API (8006) & Corosync (5405) Isolated to Hypervisor Mgmt VRF', 25, 'Restrict Proxmox TCP 8006 to admin PAW subnets and isolate Corosync UDP 5404-5405 strictly between cluster nodes.'),
    ('guest_to_hypervisor_mgmt_blocked', 'Zero L3 Routing Permitted from Guest-VM Subnets to Hypervisor Mgmt VLAN', 15, 'Enforce strict deny rules blocking all guest-VM subnets from reaching hypervisor management, vMotion, or storage-plane VLANs.'),
    ('hypervisor_mgmt_probes_logged', 'Unauthorized Hypervisor-Plane Probes Logged as Critical Alerts to SOC SIEM', 10, 'Log any denied TCP 22, 443, 902, 5480, or 8006 traffic toward hypervisor management IPs as critical ransomware-prep alerts.'),
]


def _grade(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A", "low"
    if score >= 80:
        return "B", "low"
    if score >= 70:
        return "C", "medium"
    if score >= 60:
        return "D", "high"
    return "F", "critical"


def audit_target(item: dict) -> dict:
    score = 0
    findings = []
    res = {'device_name': str(item.get('device_name') or "unnamed-target.example.com")}
    for key, label, weight, remediation in CHECKS:
        passed = bool(item.get(key, False))
        res[key] = passed
        if passed:
            score += weight
        else:
            findings.append({"control": key, "label": label, "weight": weight, "remediation": remediation})
    grade, risk = _grade(score)
    res["score"] = score
    res["grade"] = grade
    res["risk_level"] = risk
    res["findings"] = findings
    return res


def run_audit(payload: dict) -> dict:
    raw_items = payload.get("items") or payload.get("targets")
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [{'device_name': 'fw-virt-mgmt-01.example.com', 'vcenter_443_5480_bastion_only': True, 'esxi_902_ssh22_isolated': True, 'proxmox_8006_corosync_5405_isolated': True, 'guest_to_hypervisor_mgmt_blocked': True, 'hypervisor_mgmt_probes_logged': True}, {'device_name': 'fw-legacy-esxi-02.example.org', 'vcenter_443_5480_bastion_only': False, 'esxi_902_ssh22_isolated': False, 'proxmox_8006_corosync_5405_isolated': False, 'guest_to_hypervisor_mgmt_blocked': False, 'hypervisor_mgmt_probes_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV152D',
        "title": 'Enterprise vCenter (443/5480), ESXi (902/22) & Proxmox VE (8006) Hypervisor Management Firewall Auditor',
        "standard": 'CIS VMware ESXi Benchmark / CISA Ransomware Hypervisor Hardening / NIST SP 800-53 SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/vcenter-esxi902-proxmox8006-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _ = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(run_audit(payload))


@router.get("/network/vcenter-esxi902-proxmox8006-fw-sec/report.md")
async def md_report():
    report = run_audit({})
    lines = [
        f"# {report['title']}",
        "",
        f"- Standard: {report['standard']}",
        f"- Average Score: {report['average_score']}/100 (Grade {report['grade']}, Risk: {report['risk_level']})",
        "",
        "| Target | Score | Grade | Risk | Findings |",
        "| --- | ---: | :---: | :---: | ---: |",
    ]
    for item in report["items"]:
        lines.append(
            f"| {item['device_name']} | {item['score']} | {item['grade']} | {item['risk_level']} | {len(item['findings'])} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
