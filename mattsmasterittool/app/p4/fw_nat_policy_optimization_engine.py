"""Firewall Rulebase & NAT Policy Optimization, Unused-Rule & Hit-Count Hygiene Engine.

Analyzes structured firewall & NAT policy rulebases against NIST SP 800-41r1 and
PCI-DSS 4.0 Req 1.2.7 (semi-annual rulebase review) to flag:
- Zero-hit or stale unused rules (> 90 days since last hit)
- Expired temporary firewall exceptions still enabled
- Duplicate / shadowed rules (identical src/dst/port tuple appearing after an earlier rule)
- Undocumented rules lacking a CAB/change-ticket comment
- Outputs a prioritized Safe Decommission & Tightening Queue.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_POLICY_OPTIMIZATION = [
    ("rules_evaluated", "Total firewall/NAT rules analyzed", "int"),
    ("hygiene_score", "Rulebase hygiene & optimization score (0-100)", "int"),
    ("unused_stale_rules", "Zero-hit or >90-day stale rules eligible for decommission", "int"),
    ("expired_temp_rules", "Expired temporary exception rules still active", "int"),
    ("duplicate_shadowed_rules", "Duplicate or shadowed rule entries", "int"),
    ("undocumented_rules", "Rules missing CAB/ticket justification", "int"),
]


def analyze_policy_optimization(rules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(rules or [])
    seen_tuples: dict[tuple[str, str, str], str] = {}
    decommission_queue: list[dict[str, Any]] = []
    unused = 0
    expired = 0
    dups = 0
    undoc = 0
    penalties = 0

    for r in items:
        rid = str(r.get("id", r.get("name", "rule-unknown")))
        src = str(r.get("src", "any")).strip().lower()
        dst = str(r.get("dst", "any")).strip().lower()
        port = str(r.get("port", "any")).strip().lower()
        action = str(r.get("action", "allow")).strip().lower()
        hits = int(r.get("hit_count", 0))
        days_idle = int(r.get("days_since_hit", 0))
        has_ticket = bool(r.get("has_ticket_comment", False))
        is_expired = bool(r.get("expired", False))

        reasons: list[str] = []
        priority = "low"

        if is_expired:
            expired += 1
            penalties += 25
            priority = "critical"
            reasons.append("Temporary firewall exception has expired and must be removed")

        tup = (src, dst, port)
        if tup in seen_tuples:
            dups += 1
            penalties += 15
            if priority != "critical":
                priority = "high"
            reasons.append(f"Duplicate/shadowed by earlier rule '{seen_tuples[tup]}'")
        else:
            seen_tuples[tup] = rid

        if hits == 0 or days_idle > 90:
            unused += 1
            penalties += 10
            if priority == "low":
                priority = "medium"
            reasons.append(f"Unused/stale rule (hits={hits}, days_idle={days_idle})")

        if not has_ticket and action in ("allow", "permit", "accept"):
            undoc += 1
            penalties += 10
            if priority == "low":
                priority = "medium"
            reasons.append("Missing CAB/change-ticket justification comment")

        if reasons:
            decommission_queue.append({
                "rule_id": rid,
                "tuple": f"{src} -> {dst}:{port} ({action})",
                "priority": priority,
                "reasons": reasons,
                "recommended_action": "Remove expired/shadowed rule or stage disable-and-monitor before decommission",
            })

    prio_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    decommission_queue.sort(key=lambda x: prio_rank[x["priority"]])

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "rules_evaluated": len(items),
        "hygiene_score": score,
        "unused_stale_rules": unused,
        "expired_temp_rules": expired,
        "duplicate_shadowed_rules": dups,
        "undocumented_rules": undoc,
        "decommission_queue": decommission_queue,
    }


def render_policy_optimization_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Firewall Rulebase & NAT Policy Optimization Report",
        f"- **Rules Evaluated:** `{res['rules_evaluated']}` | **Hygiene Score:** `{res['hygiene_score']}/100`",
        f"- **Expired Exceptions:** `{res['expired_temp_rules']}` | **Duplicate/Shadowed:** `{res['duplicate_shadowed_rules']}` | **Unused/Stale (>90d):** `{res['unused_stale_rules']}` | **Undocumented:** `{res['undocumented_rules']}`",
        "",
        "## Safe Decommission & Tightening Queue",
    ]
    for idx, q in enumerate(res["decommission_queue"][:25], start=1):
        lines.append(f"{idx}. **[{q['priority'].upper()}] `{q['rule_id']}`** `{q['tuple']}` — {'; '.join(q['reasons'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/nat-policy-optimization/analyze")
async def api_analyze_policy_opt(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = analyze_policy_optimization(body.get("rules"))
    return JSONResponse(res)


@router.post("/network/nat-policy-optimization/analyze.md")
async def ui_analyze_policy_opt_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = analyze_policy_optimization(body.get("rules"))
    return PlainTextResponse(render_policy_optimization_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
