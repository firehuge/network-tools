"""Enterprise HTTP Unrestricted File Upload (CWE-434), Polyglot Magic-Byte & Double-Extension Edge WAF Auditor.

Standard: CWE-434 / OWASP ASVS V12.1 / NIST SP 800-53 SI-3 / SI-10
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_POLYGLOT_UPLOAD_CWE434_SEC = [
    ('gateway_name', 'Edge WAF or upload gateway hostname', 'text'),
    ('magic_byte_mime_verified', 'True when magic-byte verification enforces allowlisted file types', 'bool'),
    ('double_extension_blocked', 'True when double extensions and null-byte filenames are blocked', 'bool'),
    ('svg_html_active_content_blocked', 'True when SVG scripts, web shells, and polyglot uploads are blocked', 'bool'),
    ('icap_malware_av_scanning', 'True when uploads pass through ICAP/AV or CDR sanitization', 'bool'),
    ('upload_block_telemetry_logged', 'True when blocked CWE-434 upload attempts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('magic_byte_mime_verified', 'Magic-Byte File Signature Matches Declared Content-Type & Extension', 25, 'Verify actual file magic bytes against an explicit allowlist and reject mismatches between extension, MIME header, and binary signature.'),
    ('double_extension_blocked', 'Double Extensions (.php.jpg, .aspx;.png) & Null-Byte Filenames Blocked', 25, 'Reject multipart filenames containing executable secondary extensions, semicolon path params, or null bytes at the WAF.'),
    ('svg_html_active_content_blocked', 'Executable Web Scripts, SVG <script>, & Polyglot GIF/PHP Payloads Blocked', 25, 'Block uploaded SVG/HTML/PHP/JSP/ASPX payloads and inspect image headers/comments for embedded script or PHP tags.'),
    ('icap_malware_av_scanning', 'Inbound Uploads Routed Through ICAP/AV & CDR Sanitization Before Storage', 15, 'Route multipart file uploads through ICAP antivirus and Content Disarm & Reconstruction (CDR) prior to object storage.'),
    ('upload_block_telemetry_logged', 'Blocked CWE-434 Polyglot & Malicious Upload Attempts Logged to SIEM', 10, 'Log rejected file-upload attempts with SHA-256 hash, filename, detected magic type, and user session to SIEM.'),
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
    res = {'gateway_name': str(item.get('gateway_name') or "unnamed-target.example.com")}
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
        raw_items = [{'gateway_name': 'waf-upload-gw-01.example.com', 'magic_byte_mime_verified': True, 'double_extension_blocked': True, 'svg_html_active_content_blocked': True, 'icap_malware_av_scanning': True, 'upload_block_telemetry_logged': True}, {'gateway_name': 'waf-legacy-cms-02.example.net', 'magic_byte_mime_verified': False, 'double_extension_blocked': False, 'svg_html_active_content_blocked': False, 'icap_malware_av_scanning': False, 'upload_block_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV147C',
        "title": 'Enterprise HTTP Unrestricted File Upload (CWE-434), Polyglot Magic-Byte & Double-Extension Edge WAF Auditor',
        "standard": 'CWE-434 / OWASP ASVS V12.1 / NIST SP 800-53 SI-3 / SI-10',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-polyglot-upload-cwe434-sec/audit")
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


@router.get("/network/http-polyglot-upload-cwe434-sec/report.md")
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
            f"| {item['gateway_name']} | {item['score']} | {item['grade']} | {item['risk_level']} | {len(item['findings'])} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
