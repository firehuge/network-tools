"""Firewall & Network TLS/IPsec Certificate Fleet Expiry & Auto-Renewal Radar.

Audits a fleet of firewall management, VPN/IKEv2, and VIP/load-balancer
certificates against NIST SP 800-52r2, OMB M-22-09, and NSA CNSA 2.0 to produce:
- Imminent expiration alerts (expired / <=7d critical / <=30d high)
- Weak key-length (<2048 RSA / <256 ECDSA) and legacy signature (SHA-1/MD5) flags
- Legacy TLS < 1.2 listener flags
- Manual-only certificate flags lacking ACME / EST / AD-CS 1-click auto-renewal
- Prioritized 1-Click Certificate Rotation Queue.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CERT_FLEET_RADAR = [
    ("certs_evaluated", "Total firewall/network certificates evaluated", "int"),
    ("fleet_health_score", "Certificate fleet health & auto-renewal score (0-100)", "int"),
    ("critical_expiring_count", "Expired or <= 7-day expiring certificates", "int"),
    ("weak_crypto_count", "Certificates with weak key size or legacy SHA-1/MD5 signature", "int"),
    ("manual_only_count", "Certificates lacking automated ACME/EST/AD-CS renewal", "int"),
    ("fleet_healthy", "True when fleet_health_score >= 85 and zero critical expirations", "bool"),
]


def analyze_cert_tls_fleet_radar(certs: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(certs or [])
    findings: list[dict[str, Any]] = []
    rotation_queue: list[dict[str, Any]] = []
    crit_exp = 0
    weak_crypto = 0
    manual_only = 0
    penalties = 0

    for c in items:
        dev = str(c.get("device", "unknown-device"))
        vendor = str(c.get("vendor", "generic"))
        cn = str(c.get("cn", "cert.example.org"))
        days = int(c.get("days_to_expiry", 90))
        key_bits = int(c.get("key_bits", 2048))
        sig_alg = str(c.get("sig_alg", "sha256WithRSAEncryption")).lower()
        tls_min = str(c.get("tls_min", "1.2")).lower()
        auto_renew = bool(c.get("auto_renew", False))

        reasons: list[str] = []
        urgency = "low"

        if days <= 7:
            crit_exp += 1
            penalties += 30
            urgency = "critical"
            reasons.append(f"Expires in {days}d (critical <= 7d window)")
        elif days <= 30:
            penalties += 15
            urgency = "high"
            reasons.append(f"Expires in {days}d (<= 30d renewal window)")

        if key_bits < 2048 and key_bits not in (256, 384, 521):
            weak_crypto += 1
            penalties += 20
            urgency = "critical" if urgency != "critical" else urgency
            reasons.append(f"Weak key length ({key_bits} bits)")

        if "sha1" in sig_alg or "md5" in sig_alg:
            weak_crypto += 1
            penalties += 25
            urgency = "critical"
            reasons.append(f"Deprecated signature algorithm ({sig_alg})")

        if tls_min in ("1.0", "1.1", "tls1.0", "tls1.1"):
            penalties += 15
            if urgency == "low":
                urgency = "high"
            reasons.append(f"Legacy minimum TLS version ({tls_min})")

        if not auto_renew:
            manual_only += 1
            penalties += 10
            if urgency == "low":
                urgency = "medium"
            reasons.append("Manual renewal only (enable ACME/EST/AD-CS 1-click rotation)")

        if reasons:
            entry = {
                "device": dev,
                "vendor": vendor,
                "cn": cn,
                "days_to_expiry": days,
                "urgency": urgency,
                "reasons": reasons,
                "recommended_action": "Trigger MMIT 1-click certificate rotation & enable ACME/AD-CS auto-renewal",
            }
            findings.append(entry)
            rotation_queue.append(entry)

    urg_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    rotation_queue.sort(key=lambda x: (urg_rank[x["urgency"]], x["days_to_expiry"]))

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "certs_evaluated": len(items),
        "fleet_health_score": score,
        "critical_expiring_count": crit_exp,
        "weak_crypto_count": weak_crypto,
        "manual_only_count": manual_only,
        "fleet_healthy": score >= 85 and crit_exp == 0,
        "rotation_queue": rotation_queue,
        "findings": findings,
    }


def render_cert_fleet_radar_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Firewall & Network TLS/IPsec Certificate Fleet Expiry Radar",
        f"- **Certificates Evaluated:** `{res['certs_evaluated']}` | **Fleet Health Score:** `{res['fleet_health_score']}/100` (Healthy: `{res['fleet_healthy']}`)",
        f"- **Critical Expiring (<=7d):** `{res['critical_expiring_count']}` | **Weak Crypto:** `{res['weak_crypto_count']}` | **Manual-Only:** `{res['manual_only_count']}`",
        "",
        "## Prioritized 1-Click Rotation Queue",
    ]
    for idx, q in enumerate(res["rotation_queue"][:20], start=1):
        lines.append(
            f"{idx}. **[{q['urgency'].upper()}] `{q['device']}` (`{q['cn']}`)** — {q['days_to_expiry']}d left — {'; '.join(q['reasons'])}"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cert-tls-fleet-radar/analyze")
async def api_analyze_cert_fleet_radar(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = analyze_cert_tls_fleet_radar(body.get("certs"))
    return JSONResponse(res)


@router.post("/network/cert-tls-fleet-radar/analyze.md")
async def ui_analyze_cert_fleet_radar_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = analyze_cert_tls_fleet_radar(body.get("certs"))
    return PlainTextResponse(render_cert_fleet_radar_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
