"""Wazuh 1515 / Falco Sidekick 2801 / Tetragon / Tracee Runtime eBPF-SIEM Collector Firewall Auditor (FWV170D)."""
from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_KEY = "fw_enterprise_wazuh_1515_falco_2801_tetragon_tracee_ebpf_fw_auditor"
ROUTE_BASE = "/network/wazuh1515-falco2801-tetragon-tracee-ebpf-fw-sec"
API_BASE = "/api/v1/network/wazuh1515-falco2801-tetragon-tracee-ebpf-fw-sec"

COLS_WAZUH1515_FALCO2801_TETRAGON_TRACEE_EBPF_FW_SEC = [
    ("cluster", "Target service cluster or collector FQDN", "text"),
    ("engine", "Storage, CSI, or runtime-security engine audited", "text"),
    ("mgmt_ip", "RFC 5737 management or VIP endpoint address", "text"),
    ("admin_port_exposed", "Whether control/enrollment port is exposed outside management allowlist", "bool"),
    ("interbroker_mtls", "Whether mTLS is enforced across peer/agent channels", "bool"),
    ("strong_auth_enforced", "Whether strong certificate/token authentication is mandatory", "bool"),
    ("backend_isolated", "Whether storage, backup, or telemetry sink tier is firewall-segmented", "bool"),
    ("risk_score", "Computed firewall risk score from 0 (hardened) to 100 (critical)", "int"),
    ("severity", "Normalized severity bucket (PASS, LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Concise technical finding and firewall remediation guidance", "text"),
]

_DEFAULT_FIXTURES = [{'cluster': 'wazuh-mgr-01.example.com', 'engine': 'wazuh', 'mgmt_ip': '192.0.2.15', 'admin_port_exposed': False, 'interbroker_mtls': True, 'strong_auth_enforced': True, 'backend_isolated': True}, {'cluster': 'falco-sidekick.example.org', 'engine': 'falco-sidekick', 'mgmt_ip': '198.51.100.28', 'admin_port_exposed': True, 'interbroker_mtls': False, 'strong_auth_enforced': True, 'backend_isolated': False}, {'cluster': 'tetragon-grpc.example.net', 'engine': 'tetragon', 'mgmt_ip': '203.0.113.28', 'admin_port_exposed': True, 'interbroker_mtls': False, 'strong_auth_enforced': False, 'backend_isolated': False}]


def evaluate_wazuh_falco_tetragon_tracee_ebpf_fw(payload: dict[str, Any] | None = None) -> dict[str, Any]:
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
        strong_auth = bool(raw.get("strong_auth_enforced", True))
        isolated = bool(raw.get("backend_isolated", True))

        risk = 0
        notes: list[str] = []
        if admin_exposed:
            risk += 35
            notes.append("Control/enrollment port reachable outside management firewall allowlist")
        if not mtls:
            risk += 25
            notes.append("Internal peer/agent mTLS not enforced")
        if not strong_auth:
            risk += 25
            notes.append("Strong certificate/token authentication disabled")
        if not isolated:
            risk += 20
            notes.append("Backend storage, backup, or telemetry sink lacks firewall segmentation")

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
        "# Wazuh 1515 / Falco Sidekick 2801 / Tetragon / Tracee Runtime eBPF-SIEM Collector Firewall Auditor",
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
    report = evaluate_wazuh_falco_tetragon_tracee_ebpf_fw({})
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
        "<title>Wazuh 1515 / Falco Sidekick 2801 / Tetragon / Tracee Runtime eBPF-SIEM Collector Firewall Auditor</title></head><body>"
        "<main><h1>Wazuh 1515 / Falco Sidekick 2801 / Tetragon / Tracee Runtime eBPF-SIEM Collector Firewall Auditor</h1>"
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
    return PlainTextResponse(_render_markdown(evaluate_wazuh_falco_tetragon_tracee_ebpf_fw({})), media_type="text/markdown")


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
    return JSONResponse(evaluate_wazuh_falco_tetragon_tracee_ebpf_fw(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
