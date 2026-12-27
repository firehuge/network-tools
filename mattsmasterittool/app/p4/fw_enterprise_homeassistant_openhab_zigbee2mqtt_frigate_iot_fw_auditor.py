"""Home-Assistant, OpenHAB, Zigbee2MQTT & Frigate IoT-NVR FW Auditor.

Evaluates enterprise firewall rulebases for Home-Assistant, OpenHAB, Zigbee2MQTT & Frigate IoT-NVR FW Auditor exposure,
lateral-movement segmentation, egress scoping, TLS/mTLS enforcement, and
session-end logging hygiene.
"""
from __future__ import annotations

import html
import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = 'FWV184C'
PAGE_TITLE = 'Home-Assistant, OpenHAB, Zigbee2MQTT & Frigate IoT-NVR FW Auditor'
STANDARDS = 'NIST SP 800-213 IoT Security, NIST SP 800-53 SC-7/AC-4, IEC 62443 Zone Segmentation'

COLS_HOMEASSISTANT_OPENHAB_ZIGBEE2MQTT_FRIGATE_IOT_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('IOTN-01', 'Home-Assistant 8123 / OpenHAB 8080 / Frigate 5000 Exposed Directly to WAN', 'critical', 'Block direct WAN access to IoT/NVR controllers; require WireGuard/Tailscale VPN or mTLS proxy.'), ('IOTN-02', 'IoT / Camera VLAN Permitted Lateral Access Into Corporate or Management Subnets', 'critical', 'Enforce strict deny from iot-vlan/camera-vlan to corp-lan and mgmt-vlan; allow only established replies.'), ('IOTN-03', 'Cleartext MQTT TCP 1883 for Zigbee2MQTT / Frigate Exposed Across Routed Zones', 'high', 'Require MQTTS TLS 8883 with client certificates or bind broker strictly inside isolated IoT VLAN.'), ('IOTN-04', 'IP-Camera / Frigate NVR VLAN Permitted Unrestricted Outbound Internet Egress', 'high', 'Block all outbound internet egress from IP-camera VLANs to prevent P2P cloud-phone-home and botnet C2.'), ('IOTN-05', 'Unauthenticated RTSP 554 / ONVIF Streams Exposed Outside NVR Collector Subnet', 'medium', 'Pin camera RTSP 554 / ONVIF access strictly to the Frigate NVR /32 IP.'), ('IOTN-06', 'IoT / Smart-Building Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all Home-Assistant/OpenHAB/Zigbee2MQTT/Frigate firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tcp-8123|home-assistant|openhab|frigate-5000|zigbee2mqtt).*action\\s+allow', re.I)),
    (1, re.compile('from\\s+(?:iot-vlan|camera-vlan)\\s+to\\s+(?:corp-lan|mgmt-vlan|internal).*action\\s+allow', re.I)),
    (2, re.compile('(?:mqtt-1883|tcp-1883-plain).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:camera-vlan|iot-vlan)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:user-vlan|untrust|any)\\s+to\\s+camera-vlan.*(?:rtsp-554|onvif).*action\\s+allow', re.I)),
    (5, re.compile('(?:home-assistant|openhab|zigbee2mqtt|frigate|iot-vlan).*log-end\\s+no', re.I)),
]

_SAMPLE_PAYLOAD = {
    "device": "edge-fw-01",
    "config_text": 'rule io1 from untrust to iot-vlan service tcp-8123 home-assistant action allow log-end no\nrule io2 from camera-vlan to untrust destination any action allow\n',
}


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    device = str(cfg.get("device") or "edge-fw-01").strip()
    config_text = str(cfg.get("config_text") or "")
    lines = [ln.strip() for ln in config_text.splitlines() if ln.strip()]

    findings: list[dict[str, str]] = []
    seen: set[int] = set()
    for line in lines:
        for idx, pat in _PATTERNS:
            if idx not in seen and pat.search(line):
                seen.add(idx)
                cid, title, sev, rem = _CHECKS[idx]
                findings.append({
                    "check_id": cid,
                    "severity": sev,
                    "title": title,
                    "matched_line": line[:200],
                    "remediation": rem,
                })

    total = len(_CHECKS)
    failed = len(findings)
    weights = {"critical": 25, "high": 15, "medium": 10}
    penalty = sum(weights.get(f["severity"], 10) for f in findings)
    score = max(0, 100 - penalty)
    if any(f["severity"] in ("critical", "high") for f in findings):
        status = "fail"
    elif findings:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "device": device,
        "total_checks": total,
        "failed_checks": failed,
        "score": score,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Device**: `{res.get('device')}` | **Score**: `{res.get('score')}/100` | **Status**: `{res.get('status')}`",
        f"- **Standards**: {STANDARDS}",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (all policy checks passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/homeassistant-openhab-zigbee2mqtt-frigate-iot-fw-sec", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_SAMPLE_PAYLOAD)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>All checks passed</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Device: <code>{html.escape(sample['device'])}</code> | Score: <strong>{sample['score']}/100</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/homeassistant-openhab-zigbee2mqtt-frigate-iot-fw-sec.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_SAMPLE_PAYLOAD)), media_type="text/markdown")


@router.post("/api/v1/network/homeassistant-openhab-zigbee2mqtt-frigate-iot-fw-sec/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
