"""In-Memory Cache (Redis/Valkey/Memcached) Network Isolation & TLS Perimeter Auditor.

Evaluates Redis, Valkey, and Memcached clusters for zero public/UDP-11211 exposure,
mandatory TLS 1.2+ in-transit, ACL/AUTH enforcement, app-subnet-only binding,
and disablement of dangerous admin commands over the network.
Aligned with NIST SP 800-53 SC-7, CIS Cache Benchmarks, and CISA KEV.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CACHE_NET = [
    ("cache_cluster", "In-memory cache cluster name", "text"),
    ("engine", "Cache engine (Redis, Valkey, ElastiCache, Memcached)", "text"),
    ("private_no_udp11211", "Private subnet only with UDP/11211 amplification disabled", "bool"),
    ("in_transit_tls_enforced", "TLS 1.2+/1.3 enforced for all client and replica traffic", "bool"),
    ("acl_auth_required", "Strong Redis ACL / SASL auth required (no unauth access)", "bool"),
    ("app_sg_only_ingress", "Ingress restricted strictly to app-tier security groups", "bool"),
    ("dangerous_cmds_disabled", "Dangerous admin commands (CONFIG/FLUSHALL/DEBUG) disabled", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified cache network perimeter findings", "text"),
]

_DEMO_CACHES = [
    {
        "cache_cluster": "prod-session-valkey-cluster",
        "engine": "Valkey 8 (ElastiCache)",
        "private_no_udp11211": True,
        "in_transit_tls_enforced": True,
        "acl_auth_required": True,
        "app_sg_only_ingress": True,
        "dangerous_cmds_disabled": True,
    },
    {
        "cache_cluster": "legacy-memcached-dmz-01",
        "engine": "Memcached Legacy",
        "private_no_udp11211": False,
        "in_transit_tls_enforced": False,
        "acl_auth_required": False,
        "app_sg_only_ingress": False,
        "dangerous_cmds_disabled": False,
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


def audit_cache_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CACHES
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("private_no_udp11211", False):
            risk += 30
            notes.append("Cache exposed publicly or UDP/11211 DDoS amplification enabled")
        if not item.get("in_transit_tls_enforced", False):
            risk += 25
            notes.append("Cleartext cache traffic on wire (enable TLS 1.2+)")
        if not item.get("acl_auth_required", False):
            risk += 25
            notes.append("Unauthenticated cache access permitted (enforce ACL/AUTH)")
        if not item.get("app_sg_only_ingress", False):
            risk += 10
            notes.append("Cache ports reachable outside explicit app-tier security groups")
        if not item.get("dangerous_cmds_disabled", False):
            risk += 10
            notes.append("Dangerous admin commands (CONFIG/FLUSHALL) enabled over network")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cache_cluster": str(item.get("cache_cluster", "unknown")),
            "engine": str(item.get("engine", "unknown")),
            "private_no_udp11211": bool(item.get("private_no_udp11211", False)),
            "in_transit_tls_enforced": bool(item.get("in_transit_tls_enforced", False)),
            "acl_auth_required": bool(item.get("acl_auth_required", False)),
            "app_sg_only_ingress": bool(item.get("app_sg_only_ingress", False)),
            "dangerous_cmds_disabled": bool(item.get("dangerous_cmds_disabled", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_redis_memcached_cache_tls_auth_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CIS Cache Benchmarks", "CISA KEV"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# In-Memory Cache (Redis/Valkey/Memcached) Network Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster | Engine | Private/No-UDP | TLS | ACL Auth | App-SG Only | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cache_cluster']} | {r['engine']} | "
            f"{'Yes' if r['private_no_udp11211'] else 'No'} | "
            f"{'Yes' if r['in_transit_tls_enforced'] else 'No'} | "
            f"{'Yes' if r['acl_auth_required'] else 'No'} | "
            f"{'Yes' if r['app_sg_only_ingress'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cache-redis-memcached-perimeter/audit")
async def api_audit_cache_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cache_perimeter(body.get("items"))


@router.post("/network/cache-redis-memcached-perimeter.md", response_class=PlainTextResponse)
async def md_audit_cache_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cache_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
