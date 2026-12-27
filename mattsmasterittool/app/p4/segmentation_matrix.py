"""Network Segmentation & Zero-Trust Matrix (N-10, NIST SP 800-53 SC-7).

Org-defined allowed/forbidden/restricted zone-pair segmentation policies
(e.g., DMZ -> Internal, Untrust -> Mgmt, Guest -> Prod) audited automatically
against collected PAN-OS, FortiGate, Juniper Junos, pfSense, and Cisco FTD
firewall rulebases to flag violations with exact offending rule IDs and emit
SHA-256 SC-7 evidence into evidence_vault_artifacts.

Offline-first, strict CSP, WCAG 2.1 AA, strict org tenancy, formula-safe
CSV/JSON exports, and versioned REST API v1.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from typing import Any, Iterable, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from ..db import conn as db, now
from ..main import audit, render, require, user
from . import apiq, auto_evidence, rule_hygiene as RHYG, tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("Network", "ISSO", "Auditor", "Server")
WRITE_ROLES = ("Network", "ISSO", "Server")

POLICY_ACTIONS = ("allow", "forbid", "restrict")
VALID_POLICY_ACTIONS = frozenset(POLICY_ACTIONS)

SEVERITIES = ("critical", "high", "medium", "low")
VALID_SEVERITIES = frozenset(SEVERITIES)
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

_ANY_ZONES = frozenset({"any", "all", "*", "any-zone", ""})

DEFAULT_STARTER_POLICIES: tuple[dict[str, str], ...] = (
    {
        "src_zone": "dmz",
        "dst_zone": "internal",
        "action": "forbid",
        "allowed_ports": "",
        "severity": "high",
        "rationale": "NIST SC-7: DMZ workloads must not initiate direct connections into internal trust zones.",
    },
    {
        "src_zone": "guest",
        "dst_zone": "prod",
        "action": "forbid",
        "allowed_ports": "",
        "severity": "critical",
        "rationale": "NIST SC-7: Guest/visitor networks must be strictly isolated from production segments.",
    },
    {
        "src_zone": "untrust",
        "dst_zone": "mgmt",
        "action": "forbid",
        "allowed_ports": "",
        "severity": "critical",
        "rationale": "NIST SC-7: Untrusted external zones must never reach out-of-band management planes.",
    },
)

COLS_SEG_VIOLATIONS = (
    ("violation_id", "Deterministic violation identifier"),
    ("org_id", "Organization ID"),
    ("policy_id", "Violated segmentation policy ID", "int"),
    ("policy_pair", "Policy zone pair (src_zone -> dst_zone)"),
    ("policy_action", "Policy action: forbid or restrict"),
    ("severity", "Violation severity: critical, high, medium, low"),
    ("asset_id", "Firewall asset ID", "int"),
    ("device_name", "Firewall device name"),
    ("vendor", "Firewall vendor (panos, fortigate, junos, pfsense, ftd)"),
    ("rule_id", "Exact offending firewall rule name or ID"),
    ("rule_position", "1-based rule position in device rulebase", "int"),
    ("rule_src_zones", "Offending rule source zones"),
    ("rule_dst_zones", "Offending rule destination zones"),
    ("rule_services", "Offending rule services or ports"),
    ("reason", "Human-readable SC-7 segmentation violation explanation"),
)
KEEP_SEG_VIOLATIONS = frozenset(c[0] for c in COLS_SEG_VIOLATIONS)


class SegMatrixWriteIn(BaseModel):
    """Request body for POST /api/v1/network/segmentation-matrix."""
    mode: str = Field(default="policy", description="Operation mode: 'policy' (upsert zone-pair policy) or 'audit' (run SC-7 audit & emit evidence)")
    org_id: Optional[int] = Field(default=None, description="Target organization ID (must be allowed for token)")
    src_zone: str = Field(default="", max_length=64, description="Source zone name (required when mode='policy')")
    dst_zone: str = Field(default="", max_length=64, description="Destination zone name (required when mode='policy')")
    action: str = Field(default="forbid", description="Policy action: allow, forbid, or restrict")
    allowed_ports: str = Field(default="", max_length=200, description="Comma-separated allowed ports/services when action='restrict'")
    severity: str = Field(default="high", description="Violation severity: critical, high, medium, low")
    rationale: str = Field(default="", max_length=400, description="NIST SC-7 rationale for this zone-pair policy")
    emit_evidence: bool = Field(default=True, description="When mode='audit', emit SHA-256 SC-7 evidence into evidence_vault_artifacts")


def migrate() -> None:
    for tbl in ("seg_matrix_policies", "seg_matrix_audits"):
        if tbl not in ten.ORG_TABLES:
            ten.ORG_TABLES.append(tbl)
    with db() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS seg_matrix_policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id INTEGER NOT NULL,
                src_zone TEXT NOT NULL,
                dst_zone TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT 'forbid',
                allowed_ports TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'high',
                rationale TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                idem_key TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                UNIQUE(org_id, src_zone, dst_zone)
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_seg_pol_org ON seg_matrix_policies(org_id, enabled)")
        c.execute("""
            CREATE TABLE IF NOT EXISTS seg_matrix_audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id INTEGER NOT NULL,
                policy_count INTEGER NOT NULL DEFAULT 0,
                devices_audited INTEGER NOT NULL DEFAULT 0,
                rules_evaluated INTEGER NOT NULL DEFAULT 0,
                violations_count INTEGER NOT NULL DEFAULT 0,
                verdict TEXT NOT NULL DEFAULT 'pass',
                evidence_artifact_id INTEGER,
                report_sha256 TEXT NOT NULL DEFAULT '',
                idem_key TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_seg_aud_org ON seg_matrix_audits(org_id, id DESC)")


# ------------------------------------------------------------------ zone & port matching

def _norm_zone(z: str) -> str:
    return re.sub(r"\s+", "-", (z or "").strip().lower())


def _zone_matches(rule_zones: Iterable[str], policy_zone: str) -> bool:
    pz = _norm_zone(policy_zone)
    if not pz:
        return False
    rzs = [_norm_zone(z) for z in rule_zones]
    if not rzs:
        return True
    for rz in rzs:
        if rz in _ANY_ZONES or pz in _ANY_ZONES:
            return True
        if rz == pz:
            return True
    return False


def _extract_rule_ports(rule: dict[str, Any]) -> set[str]:
    svcs = rule.get("svc") or rule.get("services") or rule.get("service") or rule.get("dst_ports") or []
    if isinstance(svcs, str):
        svcs = [s.strip() for s in svcs.split(",") if s.strip()]
    out: set[str] = set()
    for s in svcs:
        sl = str(s).strip().lower()
        if not sl:
            continue
        out.add(sl)
        # Extract trailing numeric port if present (e.g., tcp/443 -> 443)
        m = re.search(r"(\d{1,5})$", sl)
        if m:
            out.add(m.group(1))
    return out


def _services_violate_restrict(rule: dict[str, Any], allowed_ports_csv: str) -> Optional[str]:
    allowed = {p.strip().lower() for p in (allowed_ports_csv or "").split(",") if p.strip()}
    if not allowed:
        return "Restrict policy has no allowed_ports specified; rule permits traffic."
    rports = _extract_rule_ports(rule)
    if not rports or any(p in ("any", "all", "application-default", "*") for p in rports):
        return f"Rule permits broad/any services outside restricted allow-list ({', '.join(sorted(allowed))})."
    # Check each raw service entry from rule
    raw_svcs = rule.get("svc") or rule.get("services") or rule.get("service") or rule.get("dst_ports") or []
    if isinstance(raw_svcs, str):
        raw_svcs = [raw_svcs]
    disallowed: list[str] = []
    for s in raw_svcs:
        sl = str(s).strip().lower()
        m = re.search(r"(\d{1,5})$", sl)
        num = m.group(1) if m else ""
        if sl not in allowed and (not num or num not in allowed):
            disallowed.append(str(s))
    if disallowed:
        return f"Rule permits disallowed services ({', '.join(disallowed)}); allowed: {', '.join(sorted(allowed))}."
    return None


# ------------------------------------------------------------------ policy CRUD

def upsert_policy(
    org_id: int,
    *,
    src_zone: str,
    dst_zone: str,
    action: str = "forbid",
    allowed_ports: str = "",
    severity: str = "high",
    rationale: str = "",
    created_by: str = "user",
    idem_key: str = "",
    audit_user: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    migrate()
    sz = _norm_zone(src_zone)[:64]
    dz = _norm_zone(dst_zone)[:64]
    if not sz or not dz:
        raise ValueError("Both src_zone and dst_zone are required.")
    act = (action or "forbid").strip().lower()
    if act not in VALID_POLICY_ACTIONS:
        raise ValueError(f"Unsupported policy action '{act}'.")
    sev = (severity or "high").strip().lower()
    if sev not in VALID_SEVERITIES:
        raise ValueError(f"Unsupported severity '{sev}'.")
    ports = ",".join(p.strip() for p in (allowed_ports or "").split(",") if p.strip())[:200]
    rat = auto_evidence._scrub_str((rationale or "").strip(), max_len=400)
    actor = auto_evidence._scrub_str((created_by or "user").strip(), max_len=80)
    ts = now()
    with db() as c:
        c.execute(
            """
            INSERT INTO seg_matrix_policies (
                org_id, src_zone, dst_zone, action, allowed_ports, severity, rationale,
                enabled, idem_key, created_by, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            ON CONFLICT(org_id, src_zone, dst_zone) DO UPDATE SET
                action=excluded.action,
                allowed_ports=excluded.allowed_ports,
                severity=excluded.severity,
                rationale=excluded.rationale,
                enabled=1,
                idem_key=excluded.idem_key,
                created_by=excluded.created_by,
                updated_at=excluded.updated_at
            """,
            (int(org_id), sz, dz, act, ports, sev, rat, (idem_key or "")[:120], actor, ts),
        )
        row = c.execute(
            "SELECT * FROM seg_matrix_policies WHERE org_id=? AND src_zone=? AND dst_zone=?",
            (int(org_id), sz, dz),
        ).fetchone()
    if audit_user:
        audit(audit_user, "network.segmentation_matrix.policy", target=f"org={org_id} {sz}->{dz} {act}")
    return dict(row) if row else {
        "org_id": int(org_id),
        "src_zone": sz,
        "dst_zone": dz,
        "action": act,
        "allowed_ports": ports,
        "severity": sev,
        "rationale": rat,
        "updated_at": ts,
    }


def delete_policy(org_id: int, policy_id: int, *, audit_user: Optional[dict[str, Any]] = None) -> bool:
    migrate()
    with db() as c:
        cur = c.execute(
            "DELETE FROM seg_matrix_policies WHERE org_id=? AND id=?",
            (int(org_id), int(policy_id)),
        )
        deleted = cur.rowcount > 0
    if deleted and audit_user:
        audit(audit_user, "network.segmentation_matrix.policy_delete", target=f"org={org_id} id={policy_id}")
    return deleted


def seed_starter_policies(org_id: int, *, created_by: str = "user", audit_user: Optional[dict[str, Any]] = None) -> int:
    count = 0
    for sp in DEFAULT_STARTER_POLICIES:
        upsert_policy(
            org_id,
            src_zone=sp["src_zone"],
            dst_zone=sp["dst_zone"],
            action=sp["action"],
            allowed_ports=sp["allowed_ports"],
            severity=sp["severity"],
            rationale=sp["rationale"],
            created_by=created_by,
            audit_user=audit_user,
        )
        count += 1
    return count


def list_policies(allowed_orgs: set[int], *, target_org: Optional[int] = None) -> list[dict[str, Any]]:
    migrate()
    org_list = [int(target_org)] if (target_org is not None and int(target_org) in allowed_orgs) else sorted(allowed_orgs)
    if not org_list:
        return []
    ph = ",".join("?" for _ in org_list)
    rows = ten.q_raw(
        "SELECT id, org_id, src_zone, dst_zone, action, allowed_ports, severity, rationale, enabled, created_by, updated_at "
        "FROM seg_matrix_policies WHERE enabled=1 AND org_id IN (SELECT value FROM json_each(?)) ORDER BY src_zone, dst_zone",
        (json.dumps(list(org_list)),),
    )
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ rulebase evaluation engine

def evaluate_rules_against_policies(
    rules: list[dict[str, Any]],
    policies: list[dict[str, Any]],
    *,
    org_id: int,
    asset_id: int = 0,
    device_name: str = "firewall",
    vendor: str = "panos",
) -> list[dict[str, Any]]:
    """Audit normalized firewall rules (from rule_hygiene parsers) against zone-pair policies."""
    violations: list[dict[str, Any]] = []
    for idx, rule in enumerate(rules, start=1):
        if rule.get("disabled") or rule.get("enabled") is False:
            continue
        act = str(rule.get("action") or "").strip().lower()
        if act not in ("allow", "permit", "accept", "pass"):
            continue

        r_src_zones = rule.get("src_zones") or rule.get("from_zones") or ["any"]
        r_dst_zones = rule.get("dst_zones") or rule.get("to_zones") or ["any"]
        if isinstance(r_src_zones, str):
            r_src_zones = [r_src_zones]
        if isinstance(r_dst_zones, str):
            r_dst_zones = [r_dst_zones]

        rule_id = str(rule.get("name") or rule.get("rule_id") or f"rule-{idx}")
        rule_pos = int(rule.get("position") or idx)
        svcs = rule.get("svc") or rule.get("services") or rule.get("service") or rule.get("dst_ports") or ["any"]
        if isinstance(svcs, str):
            svcs = [svcs]
        svc_str = ", ".join(str(s) for s in svcs) if svcs else "any"

        for pol in policies:
            p_act = str(pol.get("action") or "").lower()
            if p_act == "allow":
                continue
            p_src = str(pol.get("src_zone") or "")
            p_dst = str(pol.get("dst_zone") or "")
            if not (_zone_matches(r_src_zones, p_src) and _zone_matches(r_dst_zones, p_dst)):
                continue

            reason = ""
            if p_act == "forbid":
                reason = (
                    f"Rule '{rule_id}' (#{rule_pos}) permits {','.join(r_src_zones)} -> {','.join(r_dst_zones)} "
                    f"({svc_str}), violating forbidden zone pair {p_src} -> {p_dst}."
                )
            elif p_act == "restrict":
                restr = _services_violate_restrict(rule, str(pol.get("allowed_ports") or ""))
                if not restr:
                    continue
                reason = f"Rule '{rule_id}' (#{rule_pos}) violates restricted pair {p_src} -> {p_dst}: {restr}"
            else:
                continue

            vid_raw = f"{org_id}|{pol.get('id', 0)}|{device_name}|{rule_id}|{rule_pos}".lower().encode("utf-8")
            violations.append({
                "violation_id": "seg-" + hashlib.sha256(vid_raw).hexdigest()[:12],
                "org_id": int(org_id),
                "policy_id": int(pol.get("id") or 0),
                "policy_pair": f"{p_src} -> {p_dst}",
                "policy_action": p_act,
                "severity": str(pol.get("severity") or "high"),
                "asset_id": int(asset_id),
                "device_name": str(device_name),
                "vendor": str(vendor),
                "rule_id": rule_id,
                "rule_position": rule_pos,
                "rule_src_zones": ", ".join(str(z) for z in r_src_zones),
                "rule_dst_zones": ", ".join(str(z) for z in r_dst_zones),
                "rule_services": svc_str,
                "reason": reason,
            })
    return violations


def load_org_segmentation_audit(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    severity: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    migrate()
    org_list = [int(target_org)] if (target_org is not None and int(target_org) in allowed_orgs) else sorted(allowed_orgs)
    if not org_list:
        return [], [], {
            "policy_count": 0,
            "devices_audited": 0,
            "rules_evaluated": 0,
            "violations_count": 0,
            "verdict": "pass",
            "by_severity": {s: 0 for s in SEVERITIES},
            "by_vendor": {},
        }

    policies = list_policies(allowed_orgs, target_org=target_org)
    pol_by_org: dict[int, list[dict[str, Any]]] = {}
    for p in policies:
        pol_by_org.setdefault(int(p["org_id"]), []).append(p)

    ph = ",".join("?" for _ in org_list)
    assets = ten.q_raw(
        "SELECT id, org_id, name, vendor FROM assets WHERE org_id IN (SELECT value FROM json_each(?)) ORDER BY id",
        (json.dumps(list(org_list)),),
    )

    all_violations: list[dict[str, Any]] = []
    devices_audited = 0
    rules_evaluated = 0
    v_filter = (vendor or "").strip().lower()
    sev_filter = (severity or "").strip().lower()
    q_low = (q_text or "").strip().lower()

    for a in assets:
        oid = int(a["org_id"])
        org_pols = pol_by_org.get(oid, [])
        if not org_pols:
            continue
        aid = int(a["id"])
        cvs = ten.q_raw("SELECT body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,))
        if not cvs or not cvs[0].get("body"):
            continue
        body = str(cvs[0]["body"])
        vend, parsed_rules = RHYG.parse_vendor_config(body, str(a.get("vendor") or ""))
        if not parsed_rules:
            continue
        devices_audited += 1
        rules_evaluated += len(parsed_rules)
        vs = evaluate_rules_against_policies(
            parsed_rules,
            org_pols,
            org_id=oid,
            asset_id=aid,
            device_name=str(a.get("name") or f"asset-{aid}"),
            vendor=vend,
        )
        all_violations.extend(vs)

    filtered: list[dict[str, Any]] = []
    for v in all_violations:
        if v_filter and v["vendor"].lower() != v_filter:
            continue
        if sev_filter and v["severity"].lower() != sev_filter:
            continue
        if q_low:
            hay = f"{v['device_name']} {v['vendor']} {v['rule_id']} {v['policy_pair']} {v['reason']}".lower()
            if q_low not in hay:
                continue
        filtered.append(v)

    filtered.sort(key=lambda x: (
        SEV_RANK.get(x["severity"], 9),
        x["device_name"].lower(),
        x["rule_position"],
        x["policy_pair"],
    ))

    by_sev = {s: 0 for s in SEVERITIES}
    by_vendor: dict[str, int] = {}
    for v in filtered:
        if v["severity"] in by_sev:
            by_sev[v["severity"]] += 1
        by_vendor[v["vendor"]] = by_vendor.get(v["vendor"], 0) + 1

    summary = {
        "policy_count": len(policies),
        "devices_audited": devices_audited,
        "rules_evaluated": rules_evaluated,
        "violations_count": len(filtered),
        "verdict": "fail" if filtered else "pass",
        "by_severity": by_sev,
        "by_vendor": dict(sorted(by_vendor.items())),
    }
    return filtered, policies, summary


def emit_sc7_evidence(
    org_id: int,
    *,
    actor: str = "system",
    idem_key: str = "",
    audit_user: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Run an SC-7 segmentation audit for org_id and emit SHA-256 evidence into evidence_vault_artifacts."""
    migrate()
    oid = int(org_id)
    violations, policies, summary = load_org_segmentation_audit({oid}, target_org=oid)
    ts = now()
    payload = {
        "generated_at": ts,
        "org_id": oid,
        "nist_controls": ["SC-7"],
        "summary": summary,
        "policies": policies,
        "violations": violations,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    payload["report_sha256"] = digest

    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="host_fw_push",
        source_id=f"seg-matrix-org{oid}-{digest[:12]}",
        title=f"Network Segmentation & Zero-Trust Matrix Audit (SC-7) — {summary['verdict'].upper()}"[:240],
        summary=(
            f"Audited {summary['devices_audited']} firewall(s) ({summary['rules_evaluated']} rules) against "
            f"{summary['policy_count']} zone-pair policies: {summary['violations_count']} SC-7 violation(s)."
        ),
        actor=actor or "system",
        controls=["SC-7"],
        payload=payload,
    )
    art_id = int(ev["evidence_artifact_id"]) if ev.get("evidence_artifact_id") else None
    ev_sha = str(ev.get("sha256") or digest)

    with db() as c:
        cur = c.execute(
            """
            INSERT INTO seg_matrix_audits (
                org_id, policy_count, devices_audited, rules_evaluated, violations_count,
                verdict, evidence_artifact_id, report_sha256, idem_key, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                oid,
                summary["policy_count"],
                summary["devices_audited"],
                summary["rules_evaluated"],
                summary["violations_count"],
                summary["verdict"],
                art_id,
                ev_sha,
                (idem_key or "")[:120],
                auto_evidence._scrub_str(actor or "system", max_len=80),
                ts,
            ),
        )
        run_id = int(cur.lastrowid)

    if audit_user:
        audit(audit_user, "network.segmentation_matrix.emit_evidence", target=f"org={oid} run={run_id} art={art_id}")

    return {
        "audit_id": run_id,
        "org_id": oid,
        "verdict": summary["verdict"],
        "violations_count": summary["violations_count"],
        "evidence_artifact_id": art_id,
        "report_sha256": ev_sha,
        "summary": summary,
        "created_at": ts,
    }


def list_recent_audits(org_id: int, limit: int = 10) -> list[dict[str, Any]]:
    migrate()
    return ten.q_raw(
        "SELECT id, org_id, policy_count, devices_audited, rules_evaluated, violations_count, "
        "verdict, evidence_artifact_id, report_sha256, created_by, created_at "
        "FROM seg_matrix_audits WHERE org_id=? ORDER BY id DESC LIMIT ?",
        (int(org_id), int(limit)),
    )


# ------------------------------------------------------------------ exports

def build_seg_matrix_csv(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    severity: str = "",
    q_text: str = "",
) -> str:
    violations, _, _ = load_org_segmentation_audit(
        allowed_orgs, target_org=target_org, vendor=vendor, severity=severity, q_text=q_text
    )
    cols = [c[0] for c in COLS_SEG_VIOLATIONS]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for v in violations:
        w.writerow([RHYG._csv_safe(v.get(c, "")) for c in cols])
    return buf.getvalue()


def build_seg_matrix_json(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    severity: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    violations, policies, summary = load_org_segmentation_audit(
        allowed_orgs, target_org=target_org, vendor=vendor, severity=severity, q_text=q_text
    )
    payload = {
        "generated_at": now(),
        "nist_controls": ["SC-7"],
        "summary": summary,
        "policies": policies,
        "violations": violations,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


# ------------------------------------------------------------------ UI routes

def _user_allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    allowed = {int(o) for o in (ten.view_orgs(u) or ())}
    if not allowed:
        raise HTTPException(status_code=403, detail="No organization access")
    return allowed


def _active_org(u: dict[str, Any]) -> int:
    allowed = sorted(_user_allowed_orgs(u))
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


@router.get("/network/segmentation-matrix", response_class=HTMLResponse)
def ui_seg_matrix(
    request: Request,
    vendor: str = "",
    severity: str = "",
    q: str = "",
    msg: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    v_clean = vendor.strip().lower()
    sev_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_clean = (q or "").strip()[:120]

    violations, policies, summary = load_org_segmentation_audit(
        allowed,
        target_org=org_id,
        vendor=v_clean,
        severity=sev_clean,
        q_text=q_clean,
    )
    audits = list_recent_audits(org_id, limit=5)
    return render(
        request,
        "segmentation_matrix.html",
        u,
        violations=violations,
        policies=policies,
        summary=summary,
        audits=audits,
        f_vendor=v_clean,
        f_severity=sev_clean,
        f_q=q_clean,
        msg=msg.strip()[:160],
    )


@router.post("/network/segmentation-matrix/policy")
def ui_seg_matrix_policy(
    request: Request,
    src_zone: str = Form(...),
    dst_zone: str = Form(...),
    action: str = Form(default="forbid"),
    allowed_ports: str = Form(default=""),
    severity: str = Form(default="high"),
    rationale: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    org_id = _active_org(u)
    try:
        upsert_policy(
            org_id,
            src_zone=src_zone,
            dst_zone=dst_zone,
            action=action,
            allowed_ports=allowed_ports,
            severity=severity,
            rationale=rationale,
            created_by=str(u.get("username") or "user"),
            audit_user=u,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return RedirectResponse("/network/segmentation-matrix?msg=Policy+saved", status_code=303)


@router.post("/network/segmentation-matrix/seed")
def ui_seg_matrix_seed(request: Request, u=Depends(user)):
    require(u, *WRITE_ROLES)
    org_id = _active_org(u)
    seed_starter_policies(org_id, created_by=str(u.get("username") or "user"), audit_user=u)
    return RedirectResponse("/network/segmentation-matrix?msg=Zero-Trust+starter+policies+loaded", status_code=303)


@router.post("/network/segmentation-matrix/policy/{pid}/delete")
def ui_seg_matrix_delete(pid: int, request: Request, u=Depends(user)):
    require(u, *WRITE_ROLES)
    org_id = _active_org(u)
    delete_policy(org_id, pid, audit_user=u)
    return RedirectResponse("/network/segmentation-matrix?msg=Policy+removed", status_code=303)


@router.post("/network/segmentation-matrix/emit-evidence")
def ui_seg_matrix_emit(request: Request, u=Depends(user)):
    require(u, *WRITE_ROLES)
    org_id = _active_org(u)
    res = emit_sc7_evidence(org_id, actor=str(u.get("username") or "user"), audit_user=u)
    return RedirectResponse(
        f"/network/segmentation-matrix?msg=SC-7+evidence+emitted+(artifact+{res['evidence_artifact_id']})",
        status_code=303,
    )


@router.get("/network/segmentation-matrix/export.csv")
def ui_seg_matrix_export_csv(vendor: str = "", severity: str = "", q: str = "", u=Depends(user)):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    body = build_seg_matrix_csv(allowed, target_org=org_id, vendor=vendor, severity=severity, q_text=q)
    audit(u, "network.segmentation_matrix.export", target=f"format=csv org={org_id}")
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="segmentation-matrix-org{org_id}.csv"'},
    )


@router.get("/network/segmentation-matrix/export.json")
def ui_seg_matrix_export_json(vendor: str = "", severity: str = "", q: str = "", u=Depends(user)):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    data = build_seg_matrix_json(allowed, target_org=org_id, vendor=vendor, severity=severity, q_text=q)
    audit(u, "network.segmentation_matrix.export", target=f"format=json org={org_id}")
    return Response(
        json.dumps(data, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="segmentation-matrix-org{org_id}.json"'},
    )


# ------------------------------------------------------------------ REST API v1

@router.get("/api/v1/network/segmentation-matrix")
def api_get_seg_matrix(
    request: Request,
    vendor: str = "",
    severity: str = "",
    org_id: Optional[int] = None,
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(x) for x in apiq.allowed_orgs(tok)}
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    sev_clean = (severity or "").strip().lower()
    if sev_clean and sev_clean not in VALID_SEVERITIES:
        raise ApiError(400, "invalid_parameter", f"Unsupported severity '{sev_clean}'")

    violations, policies, summary = load_org_segmentation_audit(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        vendor=(vendor or "").strip().lower(),
        severity=sev_clean,
        q_text=(q or "").strip()[:120],
    )
    resp = apiq.listing_py(request, tok, "segmentation_matrix", violations, COLS_SEG_VIOLATIONS, KEEP_SEG_VIOLATIONS)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    payload["policies"] = policies
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/network/segmentation-matrix", status_code=201)
def api_post_seg_matrix(request: Request, body: SegMatrixWriteIn):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = sorted(int(x) for x in apiq.allowed_orgs(tok))
    if not allowed:
        raise ApiError(403, "forbidden", "No organization allowed for this token")
    target_org = int(body.org_id) if body.org_id is not None else allowed[0]
    if target_org not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    idem = (request.headers.get("Idempotency-Key") or "").strip()[:120]
    actor = str(tok.get("name") or tok.get("client_id") or "api")
    mode = (body.mode or "policy").strip().lower()

    if mode == "audit":
        if idem:
            prev = ten.q_raw(
                "SELECT id, org_id, verdict, violations_count, evidence_artifact_id, report_sha256, created_at "
                "FROM seg_matrix_audits WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
                (target_org, idem),
            )
            if prev:
                r = dict(prev[0])
                r["audit_id"] = r.pop("id")
                r["idempotent_replay"] = True
                return JSONResponse(r, status_code=200)
        res = emit_sc7_evidence(target_org, actor=actor, idem_key=idem)
        return JSONResponse(res, status_code=201)

    if mode != "policy":
        raise ApiError(400, "invalid_parameter", f"Unsupported mode '{mode}'; use 'policy' or 'audit'")

    try:
        pol = upsert_policy(
            target_org,
            src_zone=body.src_zone,
            dst_zone=body.dst_zone,
            action=body.action,
            allowed_ports=body.allowed_ports,
            severity=body.severity,
            rationale=body.rationale,
            created_by=actor,
            idem_key=idem,
        )
    except ValueError as exc:
        raise ApiError(422, "validation_error", str(exc))
    return JSONResponse({"policy": pol, "mode": "policy"}, status_code=201)


migrate()


# ── Pillar 89: Server Workload Micro-Segmentation Matrix Compliance Auditor ──
def audit_workload_segmentation_matrix(org_id: int | None = None) -> dict:
    from datetime import datetime, timezone
    from app import db as _db
    now = datetime.now(timezone.utc)
    if org_id is not None:
        policies = _db.q("SELECT id, src_zone, dst_zone, action, enabled FROM seg_matrix_policies WHERE org_id=?", (org_id,))
        audits = _db.q("SELECT id, policy_count, violations_count, verdict, report_sha256, created_at FROM seg_matrix_audits WHERE org_id=? ORDER BY id DESC LIMIT 50", (org_id,))
    else:
        policies = _db.q("SELECT id, src_zone, dst_zone, action, enabled FROM seg_matrix_policies")
        audits = _db.q("SELECT id, policy_count, violations_count, verdict, report_sha256, created_at FROM seg_matrix_audits ORDER BY id DESC LIMIT 50")

    enabled_policies = sum(1 for x in policies if int(x.get("enabled") or 0) == 1)
    disabled_policies = len(policies) - enabled_policies
    latest_violations = 0
    latest_failed = False
    stale_audit = False
    missing_sha = 0
    findings = []

    if audits:
        latest = audits[0]
        latest_violations = int(latest.get("violations_count") or 0)
        if latest_violations > 0 or (latest.get("verdict") or "").lower() in ("fail", "failed", "noncompliant"):
            latest_failed = True
            findings.append({"severity": "critical", "control": "NIST SC-7 / SP 800-207",
                             "item": f"seg-audit:{latest.get('id')}",
                             "issue": f"Latest segmentation matrix audit failed with {latest_violations} zone-policy violations"})
        ca = (latest.get("created_at") or "").strip()
        if ca:
            try:
                dt = datetime.fromisoformat(ca.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if (now - dt).total_seconds() > 86400 * 30:
                    stale_audit = True
                    findings.append({"severity": "high", "control": "NIST CA-7 / SC-7",
                                     "item": f"seg-audit:{latest.get('id')}",
                                     "issue": "Latest segmentation matrix audit is older than 30 days"})
            except Exception:
                pass
        for a in audits:
            if not (a.get("report_sha256") or "").strip():
                missing_sha += 1
    elif enabled_policies > 0:
        stale_audit = True
        findings.append({"severity": "high", "control": "NIST SC-7 / CA-7",
                         "item": "seg-matrix-never-audited",
                         "issue": f"{enabled_policies} segmentation policies defined with zero executed audits"})

    if disabled_policies > 0:
        findings.append({"severity": "medium", "control": "NIST SC-7",
                         "item": "seg-matrix-disabled",
                         "issue": f"{disabled_policies} segmentation matrix policies are disabled"})

    score = max(0, 100 - (25 if latest_failed else 0) - min(latest_violations, 5) * 8 - (15 if stale_audit else 0) - min(disabled_policies, 5) * 5 - min(missing_sha, 5) * 4)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "workload_segmentation_matrix",
        "score": score,
        "grade": grade,
        "controls": ["NIST SC-7", "NIST SP 800-207", "PCI-DSS 4.0 Req 1.3", "CIS v8 12.2"],
        "summary": {
            "total_policies": len(policies),
            "enabled_policies": enabled_policies,
            "disabled_policies": disabled_policies,
            "total_audits": len(audits),
            "latest_violations": latest_violations,
            "stale_audit": stale_audit,
            "missing_report_sha256": missing_sha,
        },
        "findings": findings[:50],
    }


def _workload_segmentation_matrix_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Server Workload Micro-Segmentation Matrix Compliance Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Policies: {s['total_policies']} (enabled: {s['enabled_policies']}, disabled: {s['disabled_policies']})",
        f"- Audits: {s['total_audits']} | Latest violations: {s['latest_violations']} | Stale (>30d): {s['stale_audit']}",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/workload-segmentation-matrix-audit")
def api_v1_workload_segmentation_matrix_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_workload_segmentation_matrix(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_workload_segmentation_matrix_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
