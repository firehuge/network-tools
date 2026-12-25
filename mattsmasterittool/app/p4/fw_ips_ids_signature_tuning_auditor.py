"""NGFW IPS/IDS Signature Currency, Inline Prevention Mode & Exception Hygiene Auditor.

Evaluates Palo Alto Threat Prevention, FortiGuard IPS, Firepower, Suricata,
and Snort deployments against NIST SI-4 and CISA BOD 22-01.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_IPS_TUNING = [
    ("sensor_id", "IPS/IDS sensor or NGFW cluster identifier", "text"),
    ("engine", "IPS engine (PaloAlto/FortiGuard/Firepower/Suricata/Snort)", "text"),
    ("critical_cve_inline_block", "Critical/High signatures set to inline block/drop", "bool"),
    ("signature_age_hours", "Hours since last threat signature DB update", "num"),
    ("blanket_bypass_rules", "Count of overly broad ANY/ANY IPS bypass exceptions", "int"),
    ("fail_open_unmonitored", "Bypass/fail-open active without SOC alerting", "bool"),
    ("score", "IPS/IDS prevention hygiene score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified IPS/IDS gaps", "list"),
]

_SAMPLE_SENSORS: list[dict[str, Any]] = [
    {
        "sensor_id": "ips-edge-ngfw-01",
        "engine": "PaloAlto",
        "critical_cve_inline_block": True,
        "signature_age_hours": 6.0,
        "blanket_bypass_rules": 0,
        "fail_open_unmonitored": False,
    },
    {
        "sensor_id": "ips-dmz-suricata-02",
        "engine": "Suricata",
        "critical_cve_inline_block": False,
        "signature_age_hours": 48.0,
        "blanket_bypass_rules": 4,
        "fail_open_unmonitored": False,
    },
    {
        "sensor_id": "ips-branch-legacy-03",
        "engine": "Firepower",
        "critical_cve_inline_block": False,
        "signature_age_hours": 360.0,
        "blanket_bypass_rules": 12,
        "fail_open_unmonitored": True,
    },
]


def audit_ips_tuning(sensors: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = sensors if isinstance(sensors, list) and sensors else _SAMPLE_SENSORS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, s in enumerate(items):
        sid = str(s.get("sensor_id") or f"ips-{idx + 1}")
        engine = str(s.get("engine") or "unknown")
        inline_blk = bool(s.get("critical_cve_inline_block", False))
        sig_age = float(s.get("signature_age_hours", 0.0))
        bypasses = int(s.get("blanket_bypass_rules", 0))
        fail_open = bool(s.get("fail_open_unmonitored", False))

        score = 100
        findings: list[str] = []

        if not inline_blk:
            score -= 30
            findings.append("Critical/High IPS signatures running in alert-only mode instead of inline block")
        if sig_age > 24.0:
            score -= 25 if sig_age > 168.0 else 15
            findings.append(f"IPS signature DB is {sig_age:.0f}h old (exceeds 24h BOD 22-01 / SI-4 target)")
        if bypasses > 0:
            score -= min(25, bypasses * 4)
            findings.append(f"{bypasses} overly broad IPS bypass exception rule(s) weaken inline detection")
        if fail_open:
            score -= 20
            findings.append("Hardware/software fail-open bypass active without SOC alert escalation")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "sensor_id": sid,
                "engine": engine,
                "critical_cve_inline_block": inline_blk,
                "signature_age_hours": round(sig_age, 1),
                "blanket_bypass_rules": bypasses,
                "fail_open_unmonitored": fail_open,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST SI-4 / CISA BOD 22-01",
        "sensors_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_ips_tuning_md(report: dict[str, Any]) -> str:
    lines = [
        "# NGFW IPS/IDS Signature Currency & Inline Prevention Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Sensor | Engine | Inline Block | Sig Age (h) | Blanket Bypasses | Fail-Open Unmon | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['sensor_id']} | {r['engine']} | {r['critical_cve_inline_block']} | {r['signature_age_hours']} | "
            f"{r['blanket_bypass_rules']} | {r['fail_open_unmonitored']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ips-ids-signature-tuning/audit")
async def api_audit_ips_tuning(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_ips_tuning(body.get("sensors")))


@router.post("/network/ips-ids-signature-tuning/audit.md")
async def ui_audit_ips_tuning_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_ips_tuning_md(audit_ips_tuning(body.get("sensors"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
