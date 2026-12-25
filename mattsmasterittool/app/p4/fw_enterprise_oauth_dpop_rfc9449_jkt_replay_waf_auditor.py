"""OAuth 2.0 DPoP Proof-of-Possession (RFC 9449) JKT-Binding & Nonce Replay API-Gateway WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_OAUTH_DPOP_RFC9449_JKT_REPLAY_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("dpop_jkt_cnf_verified", "Access token cnf.jkt thumbprint matched against DPoP proof JWK (RFC 9449)", "bool"),
    ("htm_htu_ath_validated", "DPoP proof htm (method), htu (URI), and ath (token hash) strictly validated", "bool"),
    ("dpop_nonce_jti_replay_guarded", "Server-issued DPoP-Nonce and unique jti replay cache enforced", "bool"),
    ("dpop_iat_skew_tight", "DPoP proof iat clock-skew window capped (<= 60 seconds)", "int"),
    ("dpop_replay_siem", "DPoP jkt/ath mismatches & jti replay attempts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_oauth_dpop_rfc9449_jkt_replay_records() -> list[dict[str, Any]]:
    return [{'device': 'api-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.241', 'zone': 'public-api', 'dpop_jkt_cnf_verified': True, 'htm_htu_ath_validated': True, 'dpop_nonce_jti_replay_guarded': True, 'dpop_iat_skew_tight': 30, 'dpop_replay_siem': True}, {'device': 'spa-gw-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.242', 'zone': 'app-dmz', 'dpop_jkt_cnf_verified': False, 'htm_htu_ath_validated': False, 'dpop_nonce_jti_replay_guarded': False, 'dpop_iat_skew_tight': 3600, 'dpop_replay_siem': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.243', 'zone': 'ext-api', 'dpop_jkt_cnf_verified': True, 'htm_htu_ath_validated': True, 'dpop_nonce_jti_replay_guarded': True, 'dpop_iat_skew_tight': 60, 'dpop_replay_siem': True}, {'device': 'kong-gw-04.example.com', 'vendor': 'Kong', 'mgmt_ip': '192.0.2.244', 'zone': 'partner-api', 'dpop_jkt_cnf_verified': True, 'htm_htu_ath_validated': True, 'dpop_nonce_jti_replay_guarded': False, 'dpop_iat_skew_tight': 300, 'dpop_replay_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("dpop_jkt_cnf_verified")):
        passed += 1
    else:
        findings.append({"control": "dpop_jkt_cnf_verified", "issue": "Without cnf.jkt verification, stolen DPoP access tokens can be replayed with an attacker-generated keypair", "remediation": "Verify that the SHA-256 JWK thumbprint of the DPoP proof header matches the token cnf.jkt claim"})
    if bool(rec.get("htm_htu_ath_validated")):
        passed += 1
    else:
        findings.append({"control": "htm_htu_ath_validated", "issue": "Skipping htm/htu/ath checks lets attackers replay a captured DPoP proof across different API endpoints", "remediation": "Validate htm, normalized htu (without query/fragment), and base64url SHA-256 ath on every API call"})
    if bool(rec.get("dpop_nonce_jti_replay_guarded")):
        passed += 1
    else:
        findings.append({"control": "dpop_nonce_jti_replay_guarded", "issue": "Without DPoP-Nonce and jti caching, captured proofs can be pre-computed or replayed within the iat window", "remediation": "Require rotating server DPoP-Nonce headers and reject duplicate jti values within the skew window"})
    if 1 <= rec.get("dpop_iat_skew_tight", 9999) <= 60:
        passed += 1
    else:
        findings.append({"control": "dpop_iat_skew_tight", "issue": "Wide iat acceptance windows allow long-lived replay of intercepted DPoP proof JWTs", "remediation": "Restrict DPoP proof iat freshness to <= 60 seconds"})
    if bool(rec.get("dpop_replay_siem")):
        passed += 1
    else:
        findings.append({"control": "dpop_replay_siem", "issue": "Silent 401 DPoP failures hide active browser-token exfiltration and replay attacks", "remediation": "Log and alert DPoP proof signature, jkt, ath, and jti replay violations to SIEM"})

    total = 5
    score = int(round((passed / total) * 100)) if total else 100
    if score == 100:
        risk_level = "low"
    elif score >= 80:
        risk_level = "medium"
    elif score >= 40:
        risk_level = "high"
    else:
        risk_level = "critical"
    out = dict(rec)
    out.update({
        "passed_controls": passed,
        "total_controls": total,
        "score": score,
        "risk_level": risk_level,
        "findings_count": len(findings),
        "findings": findings,
    })
    return out


def audit_oauth_dpop_rfc9449_jkt_replay(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_oauth_dpop_rfc9449_jkt_replay_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV134D",
        "title": "OAuth 2.0 DPoP Proof-of-Possession (RFC 9449) JKT-Binding & Nonce Replay API-Gateway WAF Auditor",
        "device_count": len(items),
        "average_score": avg_score,
        "critical_count": critical_count,
        "high_count": high_count,
        "items": items,
    }


def _render_markdown(result: dict[str, Any]) -> str:
    lines = [
        f"# {result['title']}",
        "",
        f"- **Devices Audited:** {result['device_count']}",
        f"- **Average Score:** {result['average_score']}%",
        f"- **Critical / High:** {result['critical_count']} / {result['high_count']}",
        "",
        "| Device | Vendor | IP | Zone | Score | Risk | Findings |",
        "| --- | --- | --- | --- | ---: | --- | ---: |",
    ]
    for it in result["items"]:
        lines.append(
            f"| {it['device']} | {it['vendor']} | {it['mgmt_ip']} | {it['zone']} | {it['score']}% | {it['risk_level']} | {it['findings_count']} |"
        )
    return "\n".join(lines) + "\n"


@router.get("/network/oauth-dpop-rfc9449-jkt-replay-sec", response_class=HTMLResponse)
async def page_fwv134d(request: Request) -> HTMLResponse:
    res = audit_oauth_dpop_rfc9449_jkt_replay()
    rows = []
    for it in res["items"]:
        rows.append(
            "<tr>"
            f"<td>{it['device']}</td>"
            f"<td>{it['vendor']}</td>"
            f"<td>{it['mgmt_ip']}</td>"
            f"<td>{it['zone']}</td>"
            f"<td>{it['score']}%</td>"
            f"<td>{it['risk_level']}</td>"
            f"<td>{it['findings_count']}</td>"
            "</tr>"
        )
    html = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{res['title']}</title></head><body>"
        f"<h1>{res['title']}</h1>"
        f"<p>Devices: {res['device_count']} | Average Score: {res['average_score']}%</p>"
        "<table><thead><tr>"
        "<th scope=\"col\">Device</th><th scope=\"col\">Vendor</th>"
        "<th scope=\"col\">IP</th><th scope=\"col\">Zone</th>"
        "<th scope=\"col\">Score</th><th scope=\"col\">Risk</th>"
        "<th scope=\"col\">Findings</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(content=html)


@router.get("/network/oauth-dpop-rfc9449-jkt-replay-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv134d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_oauth_dpop_rfc9449_jkt_replay()))


@router.post("/api/v1/network/oauth-dpop-rfc9449-jkt-replay-sec/audit")
async def api_audit_fwv134d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_oauth_dpop_rfc9449_jkt_replay(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
