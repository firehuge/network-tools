"""Enterprise VoIP / SIP-TLS, SRTP & Session Border Controller (SBC) Perimeter Auditor.

Evaluates voice SBCs and VoIP enclaves against NIST SP 800-58 and DISA UC STIG.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_VOIP_SBC = [
    ("sbc_id", "SBC or voice gateway identifier", "text"),
    ("sip_tls_enforced", "SIP signaling encrypted with TLS (TCP/5061)", "bool"),
    ("srtp_media_enforced", "Voice media encrypted with SRTP", "bool"),
    ("voip_vlan_isolated", "VoIP VLAN strictly isolated from corporate data VLANs", "bool"),
    ("toll_fraud_limits_enabled", "International/premium toll-fraud rate limits enabled", "bool"),
    ("sip_alg_disabled", "Legacy firewall SIP ALG disabled to prevent mangling/bypass", "bool"),
    ("score", "VoIP/SBC security score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified VoIP/SBC gaps", "list"),
]

_SAMPLE_SBCS: list[dict[str, Any]] = [
    {
        "sbc_id": "sbc-hq-cube-01",
        "sip_tls_enforced": True,
        "srtp_media_enforced": True,
        "voip_vlan_isolated": True,
        "toll_fraud_limits_enabled": True,
        "sip_alg_disabled": True,
    },
    {
        "sbc_id": "sbc-branch-ac-02",
        "sip_tls_enforced": True,
        "srtp_media_enforced": False,
        "voip_vlan_isolated": True,
        "toll_fraud_limits_enabled": False,
        "sip_alg_disabled": True,
    },
    {
        "sbc_id": "sbc-legacy-pbx-03",
        "sip_tls_enforced": False,
        "srtp_media_enforced": False,
        "voip_vlan_isolated": False,
        "toll_fraud_limits_enabled": False,
        "sip_alg_disabled": False,
    },
]


def audit_voip_sbc(sbcs: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = sbcs if isinstance(sbcs, list) and sbcs else _SAMPLE_SBCS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, s in enumerate(items):
        sid = str(s.get("sbc_id") or f"sbc-{idx + 1}")
        sip_tls = bool(s.get("sip_tls_enforced", False))
        srtp = bool(s.get("srtp_media_enforced", False))
        vlan_iso = bool(s.get("voip_vlan_isolated", False))
        toll = bool(s.get("toll_fraud_limits_enabled", False))
        alg_off = bool(s.get("sip_alg_disabled", True))

        score = 100
        findings: list[str] = []

        if not sip_tls:
            score -= 30
            findings.append("Cleartext SIP UDP/5060 permitted; enforce SIP-TLS (NIST SP 800-58)")
        if not srtp:
            score -= 30
            findings.append("Unencrypted RTP voice media permitted; enforce SRTP")
        if not vlan_iso:
            score -= 20
            findings.append("Voice endpoints share corporate data VLAN (eavesdropping & lateral risk)")
        if not toll:
            score -= 15
            findings.append("Toll-fraud rate limits and international dial-plan blocks not configured")
        if not alg_off:
            score -= 10
            findings.append("Firewall SIP ALG enabled (breaks SIP-TLS & introduces pinhole risk)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "sbc_id": sid,
                "sip_tls_enforced": sip_tls,
                "srtp_media_enforced": srtp,
                "voip_vlan_isolated": vlan_iso,
                "toll_fraud_limits_enabled": toll,
                "sip_alg_disabled": alg_off,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST SP 800-58 / DISA UC STIG",
        "sbcs_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_voip_sbc_md(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise VoIP / SIP-TLS, SRTP & SBC Perimeter Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| SBC | SIP-TLS | SRTP | VoIP VLAN Isolated | Toll-Fraud Limits | SIP ALG Off | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['sbc_id']} | {r['sip_tls_enforced']} | {r['srtp_media_enforced']} | "
            f"{r['voip_vlan_isolated']} | {r['toll_fraud_limits_enabled']} | {r['sip_alg_disabled']} | "
            f"{r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/voip-sip-tls-srtp-sbc/audit")
async def api_audit_voip_sbc(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_voip_sbc(body.get("sbcs")))


@router.post("/network/voip-sip-tls-srtp-sbc/audit.md")
async def ui_audit_voip_sbc_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_voip_sbc_md(audit_voip_sbc(body.get("sbcs"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
