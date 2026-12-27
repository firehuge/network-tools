"""LiveKit 7880 / Mediasoup / Jitsi / coturn 3478 WebRTC SFU & TURN Relay Firewall Auditor (FWV169C)."""
from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_KEY = "fw_enterprise_livekit_7880_mediasoup_coturn_3478_webrtc_fw_auditor"
ROUTE_BASE = "/network/livekit7880-mediasoup-coturn3478-webrtc-fw-sec"
API_BASE = "/api/v1/network/livekit7880-mediasoup-coturn3478-webrtc-fw-sec"

COLS_LIVEKIT7880_MEDIASOUP_COTURN3478_WEBRTC_FW_SEC = [
    ("cluster", "Target service cluster or gateway FQDN", "text"),
    ("engine", "Platform or control-plane engine audited", "text"),
    ("mgmt_ip", "RFC 5737 management or VIP endpoint address", "text"),
    ("admin_port_exposed", "Whether control/admin plane is exposed beyond management allowlist", "bool"),
    ("interbroker_mtls", "Whether mTLS is enforced across internal control/data planes", "bool"),
    ("strong_auth_enforced", "Whether strong signed-JWT/SASL/OIDC authentication is mandatory", "bool"),
    ("backend_isolated", "Whether upstream/backend storage, relay, or origin networks are segmented", "bool"),
    ("risk_score", "Computed firewall risk score from 0 (hardened) to 100 (critical)", "int"),
    ("severity", "Normalized severity bucket (PASS, LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Concise technical finding and firewall remediation guidance", "text"),
]

_DEFAULT_FIXTURES = [{'cluster': 'sfu-edge-01.example.com', 'engine': 'livekit', 'mgmt_ip': '192.0.2.78', 'admin_port_exposed': False, 'interbroker_mtls': True, 'sasl_scram_enforced': True, 'zk_bookie_isolated': True}, {'cluster': 'turn-relay-01.example.org', 'engine': 'coturn', 'mgmt_ip': '198.51.100.34', 'admin_port_exposed': True, 'interbroker_mtls': False, 'sasl_scram_enforced': True, 'zk_bookie_isolated': False}, {'cluster': 'rtc-media-02.example.net', 'engine': 'mediasoup', 'mgmt_ip': '203.0.113.90', 'admin_port_exposed': True, 'interbroker_mtls': False, 'sasl_scram_enforced': False, 'zk_bookie_isolated': False}]


def evaluate_livekit_mediasoup_coturn_webrtc_fw(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    items = body.get("targets")
    if not isinstance(items, list) or not items:
        items = _DEFAULT_FIXTURES

    rows: list[dict[str, Any]] = []
    for raw in items[:50]:
        if not isinstance(raw, dict):
            continue
        cluster = str(raw.get("cluster", "node.example.com")).strip()
        engine = str(raw.get("engine", "generic")).strip()
        mgmt_ip = str(raw.get("mgmt_ip", "192.0.2.10")).strip()
        admin_exposed = bool(raw.get("admin_port_exposed", False))
        mtls = bool(raw.get("interbroker_mtls", True))
        strong_auth = bool(raw.get("sasl_scram_enforced", raw.get("strong_auth_enforced", True)))
        isolated = bool(raw.get("zk_bookie_isolated", raw.get("backend_isolated", True)))

        risk = 0
        notes: list[str] = []
        if admin_exposed:
            risk += 35
            notes.append("Control/admin port reachable outside management firewall zone")
        if not mtls:
            risk += 25
            notes.append("Internal service-to-service mTLS not enforced")
        if not strong_auth:
            risk += 25
            notes.append("Strong authentication/signed header enforcement disabled")
        if not isolated:
            risk += 20
            notes.append("Backend relay/origin/stateful tier lacks strict firewall segmentation")

        risk = min(100, risk)
        if risk >= 75:
            sev = "CRITICAL"
        elif risk >= 50:
            sev = "HIGH"
        elif risk >= 25:
            sev = "MEDIUM"
        elif risk > 0:
            sev = "LOW"
        else:
            sev = "PASS"

        rows.append(
            {
                "cluster": cluster,
                "engine": engine,
                "mgmt_ip": mgmt_ip,
                "admin_port_exposed": admin_exposed,
                "interbroker_mtls": mtls,
                "strong_auth_enforced": strong_auth,
                "backend_isolated": isolated,
                "risk_score": risk,
                "severity": sev,
                "finding": "; ".join(notes) if notes else "Control plane, mTLS, authentication, and backend segmentation hardened",
            }
        )

    critical_count = sum(1 for r in rows if r["severity"] == "CRITICAL")
    high_count = sum(1 for r in rows if r["severity"] == "HIGH")
    avg_risk = round(sum(r["risk_score"] for r in rows) / max(1, len(rows)), 1)
    return {
        "module": MODULE_KEY,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_targets": len(rows),
            "critical": critical_count,
            "high": high_count,
            "average_risk": avg_risk,
        },
        "rows": rows,
    }


def _render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# LiveKit 7880 / Mediasoup / Jitsi / coturn 3478 WebRTC SFU & TURN Relay Firewall Auditor",
        "",
        f"- Targets Audited: {s['total_targets']} | Critical: {s['critical']} | High: {s['high']} | Avg Risk: {s['average_risk']}",
        "",
        "| Cluster | Engine | Mgmt IP | Admin Exposed | mTLS | Strong Auth | Isolated | Risk | Severity | Finding |",
        "| --- | --- | --- | --- | --- | --- | --- | ---: | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['cluster']} | {r['engine']} | {r['mgmt_ip']} | {r['admin_port_exposed']} | "
            f"{r['interbroker_mtls']} | {r['strong_auth_enforced']} | {r['backend_isolated']} | "
            f"{r['risk_score']} | {r['severity']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(ROUTE_BASE, response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    report = evaluate_livekit_mediasoup_coturn_webrtc_fw({})
    s = report["summary"]
    rows_html = "".join(
        "<tr>"
        f"<td>{html.escape(str(r['cluster']))}</td>"
        f"<td>{html.escape(str(r['engine']))}</td>"
        f"<td>{html.escape(str(r['mgmt_ip']))}</td>"
        f"<td>{r['admin_port_exposed']}</td>"
        f"<td>{r['interbroker_mtls']}</td>"
        f"<td>{r['risk_score']}</td>"
        f"<td>{html.escape(str(r['severity']))}</td>"
        f"<td>{html.escape(str(r['finding']))}</td>"
        "</tr>"
        for r in report["rows"]
    )
    page = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>LiveKit 7880 / Mediasoup / Jitsi / coturn 3478 WebRTC SFU & TURN Relay Firewall Auditor</title></head><body>"
        "<main><h1>LiveKit 7880 / Mediasoup / Jitsi / coturn 3478 WebRTC SFU & TURN Relay Firewall Auditor</h1>"
        f"<p>Targets: {s['total_targets']} | Critical: {s['critical']} | High: {s['high']} | Avg Risk: {s['average_risk']}</p>"
        f"<p><a href=\"{ROUTE_BASE}/report.md\">Export Markdown Report</a></p>"
        "<table><thead><tr>"
        "<th scope=\"col\">Cluster</th><th scope=\"col\">Engine</th><th scope=\"col\">Mgmt IP</th>"
        "<th scope=\"col\">Admin Exposed</th><th scope=\"col\">mTLS</th>"
        "<th scope=\"col\">Risk</th><th scope=\"col\">Severity</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{rows_html}</tbody></table></main></body></html>"
    )
    return HTMLResponse(page)


@router.get(f"{ROUTE_BASE}/report.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(_render_markdown(evaluate_livekit_mediasoup_coturn_webrtc_fw({})), media_type="text/markdown")


@router.post(f"{API_BASE}/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _orgs = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(evaluate_livekit_mediasoup_coturn_webrtc_fw(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
