"""Enterprise NTP/NTS, PTP & Cryptographic Time-Sync Integrity Auditor.

Evaluates network device and core infrastructure time synchronization for
NTS (RFC 8915) / SHA-256 authentication, Stratum redundancy (>=3 sources),
clock drift <=100ms, and disabled mode-6/monlist amplification against
OMB M-21-31, NIST AU-8, and PCI-DSS 4.0 Req 10.6.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_NTP_INTEGRITY = [
    ("device_id", "Network device or time server identifier", "text"),
    ("vendor", "Platform vendor (PaloAlto/FortiGate/Cisco/F5/Linux)", "text"),
    ("auth_mode", "Time-sync authentication (NTS/SHA256/MD5/none)", "enum"),
    ("stratum_sources", "Count of independent redundant time sources", "int"),
    ("clock_drift_ms", "Observed absolute clock offset in milliseconds", "num"),
    ("monlist_mode6_disabled", "NTP mode-6/monlist amplification disabled", "bool"),
    ("score", "Time-sync integrity score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified time-sync integrity gaps", "list"),
]

_SAMPLE_NTP_DEVICES: list[dict[str, Any]] = [
    {
        "device_id": "fw-edge-primary-01",
        "vendor": "PaloAlto",
        "auth_mode": "NTS",
        "stratum_sources": 4,
        "clock_drift_ms": 4.2,
        "monlist_mode6_disabled": True,
    },
    {
        "device_id": "sw-core-dist-02",
        "vendor": "Cisco",
        "auth_mode": "MD5",
        "stratum_sources": 2,
        "clock_drift_ms": 85.0,
        "monlist_mode6_disabled": True,
    },
    {
        "device_id": "rtr-branch-wan-03",
        "vendor": "MikroTik",
        "auth_mode": "none",
        "stratum_sources": 1,
        "clock_drift_ms": 640.5,
        "monlist_mode6_disabled": False,
    },
]


def audit_ntp_integrity(devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = devices if isinstance(devices, list) and devices else _SAMPLE_NTP_DEVICES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, dev in enumerate(items):
        dev_id = str(dev.get("device_id") or f"ntp-dev-{idx + 1}")
        vendor = str(dev.get("vendor") or "unknown")
        auth_mode = str(dev.get("auth_mode") or "none").upper()
        sources = int(dev.get("stratum_sources", 0))
        drift = abs(float(dev.get("clock_drift_ms", 0.0)))
        mode6_off = bool(dev.get("monlist_mode6_disabled", True))

        score = 100
        findings: list[str] = []

        if auth_mode in {"NONE", ""}:
            score -= 30
            findings.append("Unauthenticated NTP allows MITM time-skew / Kerberos & TLS validation bypass")
        elif auth_mode == "MD5":
            score -= 15
            findings.append("Legacy MD5 NTP key in use; upgrade to NTS (RFC 8915) or SHA-256 symmetric keys")
        if sources < 3:
            score -= 20 if sources <= 1 else 10
            findings.append(f"Only {sources} time source(s) configured; minimum 3 required to detect falsetickers")
        if drift > 100.0:
            score -= 30 if drift > 500.0 else 20
            findings.append(f"Clock drift {drift:.1f}ms exceeds 100ms SIEM/OMB M-21-31 correlation threshold")
        if not mode6_off:
            score -= 20
            findings.append("NTP mode-6/monlist queries enabled (DDoS amplification & recon exposure)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "device_id": dev_id,
                "vendor": vendor,
                "auth_mode": auth_mode,
                "stratum_sources": sources,
                "clock_drift_ms": round(drift, 2),
                "monlist_mode6_disabled": mode6_off,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST AU-8 / OMB M-21-31 / PCI-DSS 4.0 Req 10.6",
        "devices_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_ntp_integrity_md(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NTP/NTS & Cryptographic Time-Sync Integrity Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        f"- **Devices Audited:** {report['devices_audited']} (Critical Fails: {report['critical_fail_count']})",
        "",
        "| Device | Vendor | Auth | Sources | Drift (ms) | Mode-6 Off | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['device_id']} | {r['vendor']} | {r['auth_mode']} | {r['stratum_sources']} | "
            f"{r['clock_drift_ms']} | {r['monlist_mode6_disabled']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ntp-ptp-time-integrity/audit")
async def api_audit_ntp_integrity(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_ntp_integrity(body.get("devices")))


@router.post("/network/ntp-ptp-time-integrity/audit.md")
async def ui_audit_ntp_integrity_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_ntp_integrity_md(audit_ntp_integrity(body.get("devices"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
