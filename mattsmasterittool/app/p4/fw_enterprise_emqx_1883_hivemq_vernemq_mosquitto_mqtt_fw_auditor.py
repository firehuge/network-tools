"""EMQX 1883/8883, HiveMQ, VerneMQ & Mosquitto Industrial MQTT-Broker Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with IEC 62443-3-3, NIST SP 800-82 Rev. 3, NIST SP 800-53 SC-7/SC-8.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_EMQX1883_HIVEMQ_VERNEMQ_MOSQUITTO_MQTT_FW_SEC = [
    ("score", "Audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
    ("findings", "Detailed findings list", "list"),
    ("remediation_cli", "Vendor-neutral CLI remediation lines", "list"),
    ("standards", "Compliance standards referenced", "text"),
    ("audited_at", "UTC ISO-8601 audit timestamp", "datetime"),
]

_CHECKS = [('MQTT-01', 'Cleartext MQTT TCP 1883 Permitted Across Untrusted or Cross-Zone Boundaries', 'critical', 'Block cleartext TCP 1883 at perimeter/zone boundaries and require MQTTS TCP 8883 with TLS 1.2+/mTLS.'), ('MQTT-02', 'EMQX Dashboard TCP 18083 / HiveMQ Control Center 8080 Exposed Broadly', 'critical', 'Restrict MQTT broker admin dashboards exclusively to OOB bastion /32 IPs over HTTPS.'), ('MQTT-03', 'MQTT Cluster Erlang/Dist Ports (4369/5370) Exposed Outside Broker VLAN', 'critical', 'Keep Erlang EPMD 4369 and broker inter-node clustering strictly inside the private broker subnet.'), ('MQTT-04', 'MQTT Broker Zone Permitted Any-Any Pivot Into Corporate/OT Control LAN', 'high', 'Enforce strict unidirectional/allow-listed ingestion paths from MQTT brokers to backend consumers.'), ('MQTT-05', 'MQTT WebSockets WS TCP 8083 Permitted Without TLS (WSS 8084)', 'high', 'Block cleartext MQTT-over-WS 8083 and enforce encrypted WSS 8084 only.'), ('MQTT-06', 'MQTT-Broker Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all MQTT/MQTTS firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|iot-zone)|source\\s+any).*tcp-1883.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:18083|hivemq-8080).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:4369|5370).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+mqtt-zone\\s+to\\s+(?:corp-lan|ot-zone).*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-8083\\s+action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
]


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall configuration text."""
    text = (config_text or "").strip()
    findings = []
    remediation = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    for idx, pat in _BAD_PATTERNS:
        cid, name, sev, fix = _CHECKS[idx]
        matched = [ln for ln in lines if pat.search(ln)]
        if matched:
            findings.append({
                "id": cid,
                "title": name,
                "severity": sev,
                "matched_lines": matched[:5],
                "recommendation": fix,
            })
            remediation.append(f"# {cid} ({sev.upper()}): {fix}")

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "high_count": sum(1 for f in findings if f["severity"] == "high"),
        "findings": findings,
        "remediation_cli": remediation,
        "standards": "IEC 62443-3-3, NIST SP 800-82 Rev. 3, NIST SP 800-53 SC-7/SC-8",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/emqx1883-hivemq-vernemq-mosquitto-mqtt-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("EMQX 1883/8883, HiveMQ, VerneMQ & Mosquitto Industrial MQTT-Broker Firewall Auditor")
    esc_std = html.escape("IEC 62443-3-3, NIST SP 800-82 Rev. 3, NIST SP 800-53 SC-7/SC-8")
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1><p>Standards: {esc_std}</p>"
        "<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th><th scope=\"col\">Severity</th></tr></thead><tbody>"
        + "".join(
            f"<tr><th scope=\"row\">{html.escape(c[0])}</th><td>{html.escape(c[1])}</td><td>{html.escape(c[2])}</td></tr>"
            for c in _CHECKS
        )
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/emqx1883-hivemq-vernemq-mosquitto-mqtt-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# EMQX 1883/8883, HiveMQ, VerneMQ & Mosquitto Industrial MQTT-Broker Firewall Auditor", "", "Standards: IEC 62443-3-3, NIST SP 800-82 Rev. 3, NIST SP 800-53 SC-7/SC-8", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/emqx1883-hivemq-vernemq-mosquitto-mqtt-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cfg = str(payload.get("config_text") or payload.get("config") or "")
    return JSONResponse(evaluate_config(cfg))


def register(app, T=None):
    app.include_router(router)
