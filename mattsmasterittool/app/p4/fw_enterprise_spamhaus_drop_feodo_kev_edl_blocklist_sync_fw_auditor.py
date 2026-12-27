"""Enterprise Spamhaus DROP/EDROP, Feodo Tracker & CISA KEV Dynamic EDL Blocklist Firewall Auditor.

Standard: CISA BOD 22-01 / NIST SP 800-53 SI-5 / SC-7 / CIS Perimeter Threat-Intel Controls
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SPAMHAUS_FEODO_KEV_EDL_BLOCKLIST_FW_SEC = [
    ('device_name', 'Perimeter firewall or EDL-enforcing gateway hostname', 'text'),
    ('spamhaus_drop_edrop_bidirectional_deny', 'True when Spamhaus DROP/EDROP netblocks are enforced bidirectionally pre-NAT', 'bool'),
    ('feodo_c2_botnet_egress_blocked', 'True when abuse.ch Feodo Tracker C2 feed is enforced on outbound egress', 'bool'),
    ('edl_feed_tls_pinned_and_fresh', 'True when EDL polling enforces TLS verification and alerts on >24h staleness', 'bool'),
    ('cisa_kev_ips_virtual_patch_active', 'True when IPS signatures for CISA KEV CVEs are set to block/reset on edge zones', 'bool'),
    ('edl_hit_telemetry_logged_siem', 'True when all EDL blocklist hits are logged to SOC SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('spamhaus_drop_edrop_bidirectional_deny', 'Spamhaus DROP/EDROP Netblocks Enforced as Bidirectional Pre-NAT Perimeter Deny Rules', 25, 'Ingest Spamhaus DROP/EDROP via authenticated HTTPS EDL and apply as bidirectional pre-NAT drop rules on all WAN interfaces.'),
    ('feodo_c2_botnet_egress_blocked', 'abuse.ch Feodo Tracker Botnet C2 Feed Enforced on Outbound Egress Policies', 25, 'Enforce hourly abuse.ch Feodo C2 IP blocklists on all outbound workstation, server, and DMZ egress zones to sever botnet callbacks.'),
    ('edl_feed_tls_pinned_and_fresh', 'EDL Feed Polling Enforces HTTPS TLS Verification & Alerts on Feeds Older Than 24h', 25, 'Require valid TLS certificate verification for all EDL polls and trigger SOC alerts if any feed fails to refresh within 24 hours.'),
    ('cisa_kev_ips_virtual_patch_active', 'IPS Signatures Mapped to Active CISA KEV Exploits Set to Block/Reset on Edge Zones', 15, 'Map CISA Known Exploited Vulnerabilities (KEV) CVEs to blocking IPS profiles on internet-facing virtual servers and DMZ zones.'),
    ('edl_hit_telemetry_logged_siem', 'Every Inbound & Outbound EDL Blocklist Hit Logged with Source Host to SOC SIEM', 10, 'Forward all EDL block hits (especially outbound C2 hits) to SOC SIEM for immediate endpoint containment.'),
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
        raw_items = [{'device_name': 'fw-edge-edl-01.example.com', 'spamhaus_drop_edrop_bidirectional_deny': True, 'feodo_c2_botnet_egress_blocked': True, 'edl_feed_tls_pinned_and_fresh': True, 'cisa_kev_ips_virtual_patch_active': True, 'edl_hit_telemetry_logged_siem': True}, {'device_name': 'fw-legacy-edge-02.example.net', 'spamhaus_drop_edrop_bidirectional_deny': False, 'feodo_c2_botnet_egress_blocked': False, 'edl_feed_tls_pinned_and_fresh': False, 'cisa_kev_ips_virtual_patch_active': False, 'edl_hit_telemetry_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV157A',
        "title": 'Enterprise Spamhaus DROP/EDROP, Feodo Tracker & CISA KEV Dynamic EDL Blocklist Firewall Auditor',
        "standard": 'CISA BOD 22-01 / NIST SP 800-53 SI-5 / SC-7 / CIS Perimeter Threat-Intel Controls',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/spamhaus-feodo-kev-edl-blocklist-fw-sec/audit")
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


@router.get("/network/spamhaus-feodo-kev-edl-blocklist-fw-sec/report.md")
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
