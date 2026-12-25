"""Network Packet Broker (NPB), Out-of-Band TAP & NDR/Zeek Sensor Blind-Spot Auditor.

Evaluates north-south and east-west packet visibility, drop rates, and PCAP
retention against OMB M-21-31 (EL3) and NIST AU-12.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_NPB_NDR = [
    ("fabric_site", "Data center or visibility fabric identifier", "text"),
    ("tap_visibility_pct", "Percentage of critical links covered by optical/virtual TAP", "num"),
    ("packet_drop_pct", "Observed NPB/NDR sensor packet drop rate (%)", "num"),
    ("pcap_retention_hours", "Full-packet forensic PCAP rolling retention in hours", "int"),
    ("ja4_metadata_enabled", "TLS 1.3 JA4 / Zeek connection metadata extraction enabled", "bool"),
    ("score", "Packet visibility & NDR health score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified NDR/TAP blind spots", "list"),
]

_SAMPLE_FABRICS: list[dict[str, Any]] = [
    {
        "fabric_site": "dc-east-gigamon-01",
        "tap_visibility_pct": 98.0,
        "packet_drop_pct": 0.05,
        "pcap_retention_hours": 168,
        "ja4_metadata_enabled": True,
    },
    {
        "fabric_site": "dc-west-zeek-02",
        "tap_visibility_pct": 72.0,
        "packet_drop_pct": 1.4,
        "pcap_retention_hours": 48,
        "ja4_metadata_enabled": True,
    },
    {
        "fabric_site": "branch-hub-span-03",
        "tap_visibility_pct": 20.0,
        "packet_drop_pct": 8.5,
        "pcap_retention_hours": 0,
        "ja4_metadata_enabled": False,
    },
]


def audit_npb_ndr_tap(fabrics: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = fabrics if isinstance(fabrics, list) and fabrics else _SAMPLE_FABRICS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, f in enumerate(items):
        site = str(f.get("fabric_site") or f"fabric-{idx + 1}")
        vis_pct = float(f.get("tap_visibility_pct", 0.0))
        drop_pct = float(f.get("packet_drop_pct", 0.0))
        pcap_h = int(f.get("pcap_retention_hours", 0))
        ja4 = bool(f.get("ja4_metadata_enabled", False))

        score = 100
        findings: list[str] = []

        if vis_pct < 90.0:
            score -= 35 if vis_pct < 50.0 else 15
            findings.append(f"TAP visibility ({vis_pct:.1f}%) leaves east-west/north-south blind spots")
        if drop_pct > 0.5:
            score -= 25 if drop_pct > 3.0 else 15
            findings.append(f"NDR sensor packet drop rate ({drop_pct:.2f}%) exceeds 0.5% forensic integrity ceiling")
        if pcap_h < 72:
            score -= 25 if pcap_h == 0 else 15
            findings.append(f"Full-PCAP retention ({pcap_h}h) below 72h OMB M-21-31 EL3 target")
        if not ja4:
            score -= 15
            findings.append("TLS 1.3 JA4 / Zeek metadata extraction disabled")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "fabric_site": site,
                "tap_visibility_pct": round(vis_pct, 1),
                "packet_drop_pct": round(drop_pct, 2),
                "pcap_retention_hours": pcap_h,
                "ja4_metadata_enabled": ja4,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "OMB M-21-31 (EL3) / NIST AU-12",
        "fabrics_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_npb_ndr_tap_md(report: dict[str, Any]) -> str:
    lines = [
        "# Network Packet Broker (NPB), TAP & NDR Sensor Visibility Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Fabric Site | TAP Visibility % | Drop % | PCAP (h) | JA4/Zeek | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['fabric_site']} | {r['tap_visibility_pct']}% | {r['packet_drop_pct']}% | "
            f"{r['pcap_retention_hours']} | {r['ja4_metadata_enabled']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/packet-broker-ndr-tap/audit")
async def api_audit_npb_ndr_tap(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_npb_ndr_tap(body.get("fabrics")))


@router.post("/network/packet-broker-ndr-tap/audit.md")
async def ui_audit_npb_ndr_tap_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_npb_ndr_tap_md(audit_npb_ndr_tap(body.get("fabrics"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
