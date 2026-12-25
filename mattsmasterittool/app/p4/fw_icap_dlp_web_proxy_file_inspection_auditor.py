"""Enterprise ICAP / DLP Web Proxy & Egress File-Inspection Auditor.

Evaluates secure web gateways and ICAP DLP engines for TLS-decrypted upload
scanning (PII/CUI/source-code), blocking unsanctioned personal cloud storage,
flagging password-protected archive exfiltration, fail-closed ICAP enforcement,
and SIEM incident evidence logging.
Aligned with NIST SP 800-53 SC-7, CMMC 2.0, and GDPR.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ICAP_DLP = [
    ("proxy_cluster", "Secure Web Gateway or ICAP DLP cluster name", "text"),
    ("swg_vendor", "Vendor (Zscaler, Netskope, Symantec ProxySG, Squid+ICAP)", "text"),
    ("tls_upload_icap_scanned", "TLS-decrypted HTTPS uploads scanned via ICAP DLP for PII/CUI", "bool"),
    ("personal_cloud_uploads_blocked", "Unsanctioned personal cloud-storage and file-share uploads blocked", "bool"),
    ("encrypted_archive_flagged", "Password-protected ZIP/7z exfiltration uploads blocked or flagged", "bool"),
    ("icap_fail_closed_sensitive", "ICAP DLP configured fail-closed for sensitive/CUI zones", "bool"),
    ("dlp_evidence_to_siem", "DLP policy hits and metadata forwarded to SIEM in real time", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified ICAP/DLP web proxy findings", "text"),
]

_DEMO_ICAP = [
    {
        "proxy_cluster": "prod-swg-icap-dlp-cui",
        "swg_vendor": "Netskope SWG + Enterprise ICAP DLP",
        "tls_upload_icap_scanned": True,
        "personal_cloud_uploads_blocked": True,
        "encrypted_archive_flagged": True,
        "icap_fail_closed_sensitive": True,
        "dlp_evidence_to_siem": True,
    },
    {
        "proxy_cluster": "branch-uninspected-web-proxy",
        "swg_vendor": "Basic Proxy (No ICAP DLP)",
        "tls_upload_icap_scanned": False,
        "personal_cloud_uploads_blocked": False,
        "encrypted_archive_flagged": False,
        "icap_fail_closed_sensitive": False,
        "dlp_evidence_to_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_icap_dlp_web_proxy(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_ICAP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tls_upload_icap_scanned", False):
            risk += 30
            notes.append("HTTPS uploads bypass TLS decryption / ICAP DLP inspection")
        if not item.get("personal_cloud_uploads_blocked", False):
            risk += 25
            notes.append("Unsanctioned personal cloud-storage uploads permitted")
        if not item.get("encrypted_archive_flagged", False):
            risk += 15
            notes.append("Password-protected archives exfiltrate undetected")
        if not item.get("icap_fail_closed_sensitive", False):
            risk += 15
            notes.append("ICAP DLP fails open on sensitive/CUI egress zones")
        if not item.get("dlp_evidence_to_siem", False):
            risk += 15
            notes.append("DLP violation events not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "proxy_cluster": str(item.get("proxy_cluster", "unknown")),
            "swg_vendor": str(item.get("swg_vendor", "unknown")),
            "tls_upload_icap_scanned": bool(item.get("tls_upload_icap_scanned", False)),
            "personal_cloud_uploads_blocked": bool(item.get("personal_cloud_uploads_blocked", False)),
            "encrypted_archive_flagged": bool(item.get("encrypted_archive_flagged", False)),
            "icap_fail_closed_sensitive": bool(item.get("icap_fail_closed_sensitive", False)),
            "dlp_evidence_to_siem": bool(item.get("dlp_evidence_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_icap_dlp_web_proxy_file_inspection_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CMMC 2.0", "GDPR"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise ICAP / DLP Web Proxy & Egress File-Inspection Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Proxy Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Proxy Cluster | SWG Vendor | ICAP Scan | Block Personal | Enc Archive | Fail-Closed | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['proxy_cluster']} | {r['swg_vendor']} | "
            f"{'Yes' if r['tls_upload_icap_scanned'] else 'No'} | "
            f"{'Yes' if r['personal_cloud_uploads_blocked'] else 'No'} | "
            f"{'Yes' if r['encrypted_archive_flagged'] else 'No'} | "
            f"{'Yes' if r['icap_fail_closed_sensitive'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/icap-dlp-web-proxy-inspection/audit")
async def api_audit_icap_dlp(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_icap_dlp_web_proxy(body.get("items"))


@router.post("/network/icap-dlp-web-proxy-inspection.md", response_class=PlainTextResponse)
async def md_audit_icap_dlp(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_icap_dlp_web_proxy(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
