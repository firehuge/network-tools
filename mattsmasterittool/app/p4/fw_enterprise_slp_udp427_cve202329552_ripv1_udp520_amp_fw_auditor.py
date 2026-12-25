"""Enterprise Legacy SLP (UDP/TCP 427 CVE-2023-29552) & RIPv1/v2 (UDP 520) Amplification Firewall Auditor.

Standard: CVE-2023-29552 / RFC 2608 / RFC 2453 / NIST SP 800-53 SC-5 / SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SLP427_RIPV1_UDP520_AMP_FW_SEC = [
    ('device_name', 'Firewall or perimeter router hostname', 'text'),
    ('slp_port427_blocked_perimeter', 'True when SLP UDP/TCP 427 is blocked at perimeter zones', 'bool'),
    ('slp_internal_multicast_scoped', 'True when internal SLP multicast is blocked on hypervisor/server VLANs', 'bool'),
    ('ripv1_udp520_blocked', 'True when unauthenticated RIP UDP 520 is blocked globally', 'bool'),
    ('bcp38_spoof_filtering_enabled', 'True when BCP 38 / uRPF anti-spoofing is active on WAN interfaces', 'bool'),
    ('slp_rip_probes_logged_siem', 'True when blocked SLP 427 and RIP 520 probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('slp_port427_blocked_perimeter', 'SLP UDP/TCP 427 Blocked at Perimeter to Prevent CVE-2023-29552 2200x Amplification', 25, 'Deny UDP and TCP 427 (Service Location Protocol) across all external and DMZ firewall zones to prevent CVE-2023-29552 reflection.'),
    ('slp_internal_multicast_scoped', 'Internal SLP Multicast (239.255.255.253) Restricted from Management & Hypervisor VLANs', 25, 'Block SLP UDP 427 and multicast 239.255.255.253 across hypervisor management and server VLANs.'),
    ('ripv1_udp520_blocked', 'Unauthenticated RIPv1/RIPv2 UDP 520 Denied on All Non-Routing Interfaces', 25, 'Deny UDP 520 (RIP) across perimeter, WAN, and access VLANs so rogue hosts cannot inject spoofed routing announcements.'),
    ('bcp38_spoof_filtering_enabled', 'BCP 38 / uRPF Anti-Spoofing Enabled on Perimeter Interfaces', 15, 'Enable strict or loose uRPF (BCP 38) on WAN interfaces to drop spoofed-source UDP amplification probes.'),
    ('slp_rip_probes_logged_siem', 'Blocked SLP 427 & RIP 520 Probes Forwarded to SOC SIEM', 10, 'Log denied UDP/TCP 427 and UDP 520 traffic to SIEM to detect reflection scanners or rogue routing daemons.'),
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
        raw_items = [{'device_name': 'fw-wan-edge-01.example.com', 'slp_port427_blocked_perimeter': True, 'slp_internal_multicast_scoped': True, 'ripv1_udp520_blocked': True, 'bcp38_spoof_filtering_enabled': True, 'slp_rip_probes_logged_siem': True}, {'device_name': 'fw-legacy-dc-02.example.net', 'slp_port427_blocked_perimeter': False, 'slp_internal_multicast_scoped': False, 'ripv1_udp520_blocked': False, 'bcp38_spoof_filtering_enabled': False, 'slp_rip_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV147A',
        "title": 'Enterprise Legacy SLP (UDP/TCP 427 CVE-2023-29552) & RIPv1/v2 (UDP 520) Amplification Firewall Auditor',
        "standard": 'CVE-2023-29552 / RFC 2608 / RFC 2453 / NIST SP 800-53 SC-5 / SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/slp427-ripv1-udp520-amp-fw-sec/audit")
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


@router.get("/network/slp427-ripv1-udp520-amp-fw-sec/report.md")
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
