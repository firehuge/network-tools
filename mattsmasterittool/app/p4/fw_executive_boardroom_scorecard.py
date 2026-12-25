"""CISO & Boardroom 100-Domain Enterprise Network Security Executive Scorecard.

Aggregates MMIT's 100-Domain Enterprise Network & Firewall Security Posture Index
into 8 executive risk categories, computes overall boardroom grade (A-F),
identifies the top 5 highest-leverage remediation priorities, and exports a
boardroom-ready Markdown briefing.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_BOARDROOM_SCORECARD = [
    ("domains_evaluated", "Total network posture domains aggregated (100)", "int"),
    ("overall_score", "Executive network posture score (0-100)", "int"),
    ("overall_grade", "Boardroom letter grade (A-F)", "text"),
    ("categories_count", "Executive risk categories rolled up (8)", "int"),
    ("ready_domains", "Domains scoring >= 85 (enterprise-ready)", "int"),
    ("at_risk_domains", "Domains scoring < 85 requiring remediation", "int"),
]

_CATEGORIES: list[tuple[str, str, tuple[str, ...]]] = [
    ("perimeter_ngfw", "Perimeter & NGFW Policy Hygiene", ("appid", "shadow", "nat", "waf", "dos", "acl", "rule", "egress", "session", "ips", "ssl")),
    ("zero_trust_identity", "Zero Trust, ZTNA & Identity Micro-Perimeter", ("ztna", "zt_", "nac", "microseg", "segmentation", "8021x", "sase", "identity", "bastion", "split_tunnel")),
    ("cloud_k8s", "Cloud, GovCloud & Kubernetes Edge", ("cloud", "govcloud", "k8s", "kubernetes", "privatelink", "container", "mesh", "ai_llm", "mcp")),
    ("routing_ddos", "Routing Security, BGP & DDoS Resilience", ("bgp", "ospf", "flowspec", "rpki", "ddos", "sdwan", "mpls", "evpn", "srv6", "dci", "ipv6", "multicast")),
    ("crypto_pqc", "Cryptography, TLS & Post-Quantum Readiness", ("pqc", "tls", "ipsec", "macsec", "cert", "ocsp", "crl", "wireguard", "ssh", "vpn")),
    ("ot_iot_wireless", "OT/ICS, IoT, Branch PCI & Wireless", ("ot_", "ics", "iot", "wifi", "wireless", "5g", "pos", "pci", "branch", "bluetooth", "voip", "webrtc")),
    ("dns_app_edge", "Protective DNS, NTP & Telemetry Edge", ("dns", "rpz", "ntp", "ptp", "snmp", "syslog", "gnmi", "netconf", "telemetry", "dhcp")),
    ("governance_dr_soar", "Governance, OOB, DR Rollback & SOAR Automation", ("dr_", "rollback", "oob", "soar", "ztp", "firmware", "secure_boot", "ha_", "backup", "change")),
]


def _classify_domain(domain_key: str) -> str:
    low = domain_key.lower()
    for cat_id, _cat_name, keywords in _CATEGORIES:
        if any(k in low for k in keywords):
            return cat_id
    return "perimeter_ngfw"


def generate_executive_boardroom_scorecard(
    config_text: str,
    vendor: str = "auto",
) -> dict[str, Any]:
    from . import fw_enterprise_posture_v2

    posture = fw_enterprise_posture_v2.build_enterprise_network_posture(config_text, vendor=vendor)
    domains = posture.get("domains", [])

    buckets: dict[str, list[dict[str, Any]]] = {cid: [] for cid, _, _ in _CATEGORIES}
    for d in domains:
        buckets[_classify_domain(d["domain"])].append(d)

    category_rollups: list[dict[str, Any]] = []
    for cid, cname, _ in _CATEGORIES:
        items = buckets[cid]
        avg = round(sum(int(x.get("score", 0)) for x in items) / max(1, len(items))) if items else 0
        ready = sum(1 for x in items if x.get("ready"))
        category_rollups.append({
            "category_id": cid,
            "category_name": cname,
            "domains_count": len(items),
            "ready_count": ready,
            "average_score": avg,
            "status": "strong" if avg >= 85 else ("moderate" if avg >= 60 else "critical_attention"),
        })

    top_priorities = [
        {
            "domain": d["domain"],
            "label": d["label"],
            "score": d["score"],
            "grade": d["grade"],
        }
        for d in sorted(domains, key=lambda x: int(x.get("score", 0)))[:5]
    ]

    return {
        "domains_evaluated": int(posture.get("domains_evaluated", len(domains))),
        "overall_score": int(posture.get("overall_score", 0)),
        "overall_grade": str(posture.get("overall_grade", "F")),
        "categories_count": len(category_rollups),
        "ready_domains": int(posture.get("ready_domains", 0)),
        "at_risk_domains": int(posture.get("at_risk_domains", 0)),
        "category_rollups": category_rollups,
        "top_5_executive_priorities": top_priorities,
    }


def render_boardroom_scorecard_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# CISO & Boardroom 100-Domain Network Security Executive Scorecard",
        f"- **Overall Posture Score:** `{res['overall_score']}/100` (Grade: **`{res['overall_grade']}`**)",
        f"- **Domains Evaluated:** `{res['domains_evaluated']}` | **Enterprise-Ready:** `{res['ready_domains']}` | **At-Risk:** `{res['at_risk_domains']}`",
        "",
        "## Executive Risk Category Rollup",
        "| Category | Domains | Ready | Avg Score | Status |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for c in res["category_rollups"]:
        lines.append(
            f"| {c['category_name']} | {c['domains_count']} | {c['ready_count']} | {c['average_score']}/100 | `{c['status']}` |"
        )
    lines += [
        "",
        "## Top 5 Boardroom Remediation Priorities",
    ]
    for idx, p in enumerate(res["top_5_executive_priorities"], start=1):
        lines.append(f"{idx}. **{p['label']}** (`{p['domain']}`) — Score `{p['score']}/100` (Grade `{p['grade']}`)")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/executive-boardroom-scorecard/generate")
async def api_generate_boardroom_scorecard(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = generate_executive_boardroom_scorecard(
        str(body.get("config_text", "")),
        vendor=str(body.get("vendor", "auto")),
    )
    return JSONResponse(res)


@router.post("/network/executive-boardroom-scorecard/generate.md")
async def ui_generate_boardroom_scorecard_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = generate_executive_boardroom_scorecard(
        str(body.get("config_text", "")),
        vendor=str(body.get("vendor", "auto")),
    )
    return PlainTextResponse(render_boardroom_scorecard_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
