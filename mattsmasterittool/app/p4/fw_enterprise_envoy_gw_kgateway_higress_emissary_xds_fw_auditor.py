"""Firewall v2870 (FWV172D): Envoy Gateway / kgateway / Higress / Emissary-Ingress xDS Control-Plane Firewall Auditor."""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_SLUG = "envoy-gw-kgateway-higress-emissary-xds-fw-sec"
MODULE_TITLE = "Envoy Gateway / kgateway / Higress / Emissary-Ingress xDS Control-Plane Firewall Auditor"
API_PATH = "/api/v1/network/envoy-gw-kgateway-higress-emissary-xds-fw-sec/audit"
UI_PATH = "/network/envoy-gw-kgateway-higress-emissary-xds-fw-sec"
MD_PATH = "/network/envoy-gw-kgateway-higress-emissary-xds-fw-sec.md"

COLS_ENVOY_GW_KGATEWAY_HIGRESS_EMISSARY_XDS_FW_SEC = [
    ("target", "Audited service endpoint or cluster host", "text"),
    ("engine", "Platform or control-plane engine", "text"),
    ("port", "Audited TCP/gRPC control-plane port", "int"),
    ("mtls_enabled", "Whether mutual TLS is enforced on control-plane traffic", "bool"),
    ("egress_allowlist_locked", "Whether outbound firewall egress allowlist is locked", "bool"),
    ("webhook_hmac_verified", "Whether webhook/API auth or HMAC verification is active", "bool"),
    ("exposed_to_untrusted", "Whether control-plane port is reachable from untrusted zones", "bool"),
    ("risk_level", "Computed firewall posture risk (LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Primary firewall or segmentation finding", "text"),
    ("remediation", "Recommended perimeter or east-west firewall remediation", "text"),
]

DEFAULT_SAMPLES = [{'target': 'envoy-gw-xds.example.org', 'engine': 'Envoy-Gateway', 'port': 18000, 'mtls_enabled': True, 'egress_allowlist_locked': True, 'webhook_hmac_verified': True, 'exposed_to_untrusted': False}, {'target': 'kgateway-admin.example.org', 'engine': 'kgateway', 'port': 19000, 'mtls_enabled': False, 'egress_allowlist_locked': False, 'webhook_hmac_verified': False, 'exposed_to_untrusted': True}, {'target': 'higress-ctrl.example.org', 'engine': 'Higress', 'port': 15051, 'mtls_enabled': True, 'egress_allowlist_locked': True, 'webhook_hmac_verified': True, 'exposed_to_untrusted': False}, {'target': 'emissary-diag.example.org', 'engine': 'Emissary-Ingress', 'port': 8877, 'mtls_enabled': False, 'egress_allowlist_locked': True, 'webhook_hmac_verified': True, 'exposed_to_untrusted': False}]


def audit_envoy_gw_kgateway_higress_emissary_xds_fw_sec(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    items = data.get("targets")
    if not isinstance(items, list) or not items:
        items = DEFAULT_SAMPLES

    rows: list[dict[str, Any]] = []
    high_or_crit = 0
    for item in items[:100]:
        if not isinstance(item, dict):
            continue
        target = str(item.get("target") or "unknown.example.org")
        engine = str(item.get("engine") or "Unknown")
        port = int(item.get("port") or 0)
        mtls = bool(item.get("mtls_enabled", False))
        egress = bool(item.get("egress_allowlist_locked", False))
        auth_ok = bool(item.get("webhook_hmac_verified", False))
        exposed = bool(item.get("exposed_to_untrusted", False))

        if exposed and not mtls:
            risk = "CRITICAL"
            finding = f"{engine} control-plane port {port} on {target} is exposed to untrusted zones without mTLS"
            remediation = "Block external access to Envoy admin (:9901/:19000) and xDS gRPC (:18000/:18001), require SPIFFE/mTLS for xDS, and enforce Gateway-API ReferenceGrant boundaries"
            high_or_crit += 1
        elif exposed or (not mtls and not auth_ok):
            risk = "HIGH"
            finding = f"{engine} on {target}:{port} lacks strict zone isolation or strong control-plane auth"
            remediation = "Block external access to Envoy admin (:9901/:19000) and xDS gRPC (:18000/:18001), require SPIFFE/mTLS for xDS, and enforce Gateway-API ReferenceGrant boundaries"
            high_or_crit += 1
        elif not mtls or not egress:
            risk = "MEDIUM"
            finding = f"{engine} on {target}:{port} has partial hardening (mtls={mtls}, egress_locked={egress})"
            remediation = "Enable mTLS and tighten outbound firewall egress rules to explicit FQDN/CIDR allowlists"
        else:
            risk = "LOW"
            finding = f"{engine} on {target}:{port} passes mTLS, egress lock, and zone isolation checks"
            remediation = "Maintain continuous firewall drift monitoring"

        rows.append({
            "target": target,
            "engine": engine,
            "port": port,
            "mtls_enabled": mtls,
            "egress_allowlist_locked": egress,
            "webhook_hmac_verified": auth_ok,
            "exposed_to_untrusted": exposed,
            "risk_level": risk,
            "finding": finding,
            "remediation": remediation,
        })

    score = max(0, 100 - high_or_crit * 25)
    return {
        "module": MODULE_SLUG,
        "title": MODULE_TITLE,
        "verification_tier": "Simulated / automated tests",
        "total_targets": len(rows),
        "high_or_critical_count": high_or_crit,
        "posture_score": score,
        "rows": rows,
    }


def _render_md(report: dict[str, Any]) -> str:
    lines = [
        f"# {report['title']}",
        "",
        f"- Posture score: **{report['posture_score']}/100**",
        f"- Targets audited: **{report['total_targets']}** (High/Critical: **{report['high_or_critical_count']}**)",
        "",
        "| Target | Engine | Port | mTLS | Exposed | Risk | Finding |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target']} | {r['engine']} | {r['port']} | {r['mtls_enabled']} | {r['exposed_to_untrusted']} | {r['risk_level']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(UI_PATH, response_class=HTMLResponse)
async def ui_envoy_gw_kgateway_higress_emissary_xds_fw_sec(request: Request):
    rep = audit_envoy_gw_kgateway_higress_emissary_xds_fw_sec({})
    trs = "".join(
        f"<tr><td>{r['target']}</td><td>{r['engine']}</td><td>{r['port']}</td><td>{r['mtls_enabled']}</td><td>{r['risk_level']}</td><td>{r['finding']}</td></tr>"
        for r in rep["rows"]
    )
    html = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{MODULE_TITLE}</title></head>"
        f"<body><main><h1>{MODULE_TITLE}</h1>"
        f"<p>Posture score: <strong>{rep['posture_score']}/100</strong> | "
        f"<a href=\"{MD_PATH}\">Export Markdown</a></p>"
        f"<table><thead><tr>"
        f"<th scope=\"col\">Target</th><th scope=\"col\">Engine</th><th scope=\"col\">Port</th>"
        f"<th scope=\"col\">mTLS</th><th scope=\"col\">Risk</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{trs}</tbody></table></main></body></html>"
    )
    return HTMLResponse(html)


@router.get(MD_PATH, response_class=PlainTextResponse)
async def md_envoy_gw_kgateway_higress_emissary_xds_fw_sec(request: Request):
    return PlainTextResponse(_render_md(audit_envoy_gw_kgateway_higress_emissary_xds_fw_sec({})), media_type="text/markdown")


@router.post(API_PATH)
async def api_envoy_gw_kgateway_higress_emissary_xds_fw_sec(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_envoy_gw_kgateway_higress_emissary_xds_fw_sec(payload))


def register(app, T=None):
    app.include_router(router)
