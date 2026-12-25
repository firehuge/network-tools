"""Firewall Policy Diff & Pre-Flight Change Impact Simulator (N-08).

Compares a baseline and candidate firewall configuration across:
  - Palo Alto PAN-OS (XML and set format)
  - Fortinet FortiGate (FortiOS CLI config)
  - Juniper Junos (SRX display set and curly-brace security policies)
  - pfSense (config.xml <filter><rule>)
  - Cisco FTD (FMC/FTD access policy JSON)

Reports before deployment:
  - Added, removed, modified (with field-level diffs), and unchanged rules
  - Newly exposed internet/admin ports (22/23/80/3389, high-risk DB/SMB/VNC/WinRM, any->any)
  - Newly introduced and resolved N-07 rule-hygiene regressions
  - Deterministic baseline/candidate risk scores, risk delta, and pre-flight verdict (pass|warn|block)

Strict-CSP UI (/network/policy-diff), formula-safe CSV/JSON exports, and
tenant-scoped Integrator REST API (POST/GET /api/v1/network/policy-diff).
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import secrets
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from ..db import conn as db, now
from ..main import audit, render, require, user
from . import apiq
from . import rule_hygiene as RHYG
from . import tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("Network", "ISSO", "Auditor", "Server")
WRITE_ROLES = ("Network", "ISSO", "Server")

VERDICTS = ("block", "warn", "pass")
VALID_VERDICTS = frozenset(VERDICTS)

# Extended internet-facing high-risk ports (beyond core ADMIN_PORTS 22/23/80/3389)
HIGH_RISK_PORTS: dict[int, str] = {
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
}
EXTERNAL_ZONE_HINTS = frozenset({
    "untrust", "wan", "internet", "external", "outside", "ext", "public", "any", "all", "*",
})

_SEV_WEIGHT: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 6,
    "low": 2,
}
_EXP_WEIGHT: dict[str, int] = {
    "internet_any_any": 25,
    "admin_port": 20,
    "internet_high_risk_port": 12,
}

COLS_POLICY_DIFF = (
    ("run_id", "Unique pre-flight policy diff run identifier"),
    ("org_id", "Organization ID"),
    ("asset_id", "Optional firewall asset ID when comparing stored cfg_versions"),
    ("device_name", "Firewall device name"),
    ("vendor", "Vendor key: panos, fortigate, junos, pfsense, ftd"),
    ("vendor_label", "Human-readable vendor name"),
    ("label", "Optional change ticket or run label"),
    ("verdict", "Pre-flight change verdict: pass, warn, or block"),
    ("baseline_rule_count", "Number of rules in the baseline configuration"),
    ("candidate_rule_count", "Number of rules in the candidate configuration"),
    ("added_count", "Number of rules added in candidate"),
    ("removed_count", "Number of rules removed in candidate"),
    ("modified_count", "Number of rules modified between baseline and candidate"),
    ("unchanged_count", "Number of rules unchanged"),
    ("new_exposures_count", "Count of newly exposed internet or admin ports"),
    ("resolved_exposures_count", "Count of previously exposed ports closed by candidate"),
    ("new_regressions_count", "Count of newly introduced N-07 rule-hygiene regressions"),
    ("resolved_regressions_count", "Count of N-07 rule-hygiene findings resolved by candidate"),
    ("baseline_risk_score", "Deterministic baseline policy risk score"),
    ("candidate_risk_score", "Deterministic candidate policy risk score"),
    ("risk_delta", "Candidate risk score minus baseline risk score"),
    ("baseline_sha256", "SHA-256 digest of baseline config input"),
    ("candidate_sha256", "SHA-256 digest of candidate config input"),
    ("actor", "User or API token that ran the simulation"),
    ("source", "Origin of the run: ui or api"),
    ("created_at", "UTC timestamp when the simulation was recorded"),
)
KEEP_POLICY_DIFF = frozenset(c[0] for c in COLS_POLICY_DIFF)


class PolicyDiffIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID (must be allowed for token)")
    vendor: str = Field(default="", description="Vendor key (panos, fortigate, junos, pfsense, ftd) or empty to auto-detect")
    device_name: str = Field(default="", description="Optional firewall hostname or label")
    label: str = Field(default="", description="Optional change ticket or scenario label")
    baseline_config: str = Field(default="", description="Baseline firewall configuration text")
    candidate_config: str = Field(default="", description="Candidate firewall configuration text")
    asset_id: Optional[int] = Field(default=None, description="Optional org-scoped firewall asset ID to compare stored cfg_versions")
    baseline_version_id: Optional[int] = Field(default=None, description="Optional baseline cfg_versions.id (defaults to previous version)")
    candidate_version_id: Optional[int] = Field(default=None, description="Optional candidate cfg_versions.id (defaults to latest version)")


def migrate() -> None:
    if "policy_diff_runs" not in ten.ORG_TABLES:
        ten.ORG_TABLES.append("policy_diff_runs")
    with db() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS policy_diff_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL UNIQUE,
                org_id INTEGER NOT NULL,
                asset_id INTEGER,
                device_name TEXT NOT NULL DEFAULT '',
                vendor TEXT NOT NULL DEFAULT '',
                label TEXT NOT NULL DEFAULT '',
                verdict TEXT NOT NULL DEFAULT 'pass',
                baseline_rule_count INTEGER NOT NULL DEFAULT 0,
                candidate_rule_count INTEGER NOT NULL DEFAULT 0,
                added_count INTEGER NOT NULL DEFAULT 0,
                removed_count INTEGER NOT NULL DEFAULT 0,
                modified_count INTEGER NOT NULL DEFAULT 0,
                unchanged_count INTEGER NOT NULL DEFAULT 0,
                new_exposures_count INTEGER NOT NULL DEFAULT 0,
                resolved_exposures_count INTEGER NOT NULL DEFAULT 0,
                new_regressions_count INTEGER NOT NULL DEFAULT 0,
                resolved_regressions_count INTEGER NOT NULL DEFAULT 0,
                baseline_risk_score INTEGER NOT NULL DEFAULT 0,
                candidate_risk_score INTEGER NOT NULL DEFAULT 0,
                risk_delta INTEGER NOT NULL DEFAULT 0,
                baseline_sha256 TEXT NOT NULL DEFAULT '',
                candidate_sha256 TEXT NOT NULL DEFAULT '',
                idem_key TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'ui',
                result_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_policy_diff_org_created ON policy_diff_runs(org_id, id DESC)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_policy_diff_idem ON policy_diff_runs(org_id, idem_key)")


# ------------------------------------------------------------------ deterministic diff & exposure engine

def _norm_list(vals: Any) -> list[str]:
    if not vals:
        return []
    return sorted({str(v).strip() for v in vals if str(v).strip()}, key=lambda s: s.lower())


def _rule_snapshot(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(r.get("name") or ""),
        "position": int(r.get("position") or 0),
        "action": str(r.get("action") or "deny"),
        "enabled": bool(r.get("enabled", True)),
        "src_zones": _norm_list(r.get("from_zones")),
        "dst_zones": _norm_list(r.get("to_zones")),
        "src_addrs": _norm_list(r.get("src")),
        "dst_addrs": _norm_list(r.get("dst")),
        "services": _norm_list(r.get("svc")),
        "applications": _norm_list(r.get("applications")),
        "logging": bool(r.get("logging", False)),
        "description": str(r.get("description") or "").strip(),
    }


def _index_rules(rules: list[dict[str, Any]]) -> dict[tuple[str, int], dict[str, Any]]:
    counts: dict[str, int] = {}
    out: dict[tuple[str, int], dict[str, Any]] = {}
    for r in rules:
        base_k = str(r.get("name") or f"rule-{r.get('position', 0)}").strip().lower()
        idx = counts.get(base_k, 0)
        counts[base_k] = idx + 1
        out[(base_k, idx)] = r
    return out


_COMPARE_FIELDS = (
    "action",
    "enabled",
    "src_zones",
    "dst_zones",
    "src_addrs",
    "dst_addrs",
    "services",
    "applications",
    "logging",
    "description",
)


def _matching_high_risk_ports(ranges: list[tuple[Any, ...]]) -> list[int]:
    found: set[int] = set()
    for item in ranges:
        if not isinstance(item, tuple) or len(item) != 3:
            continue
        proto, lo, hi = item
        if proto not in ("any", "tcp", "udp"):
            continue
        for p in HIGH_RISK_PORTS:
            if lo <= p <= hi:
                found.add(p)
    return sorted(found)


def _is_external_source(rule: dict[str, Any]) -> bool:
    if RHYG._is_any(rule.get("src") or []):
        return True
    zones = {str(z).strip().lower() for z in (rule.get("from_zones") or [])}
    return bool(zones & EXTERNAL_ZONE_HINTS)


def _detect_exposures(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return deterministic list of internet/admin-port exposures for enabled allow rules."""
    exposures: list[dict[str, Any]] = []
    for r in rules:
        if not r.get("enabled", True) or r.get("action") != "allow":
            continue
        if not _is_external_source(r):
            continue
        rname = str(r.get("name") or "")
        pos = int(r.get("position") or 0)
        src_any = RHYG._is_any(r.get("src") or [])
        dst_any = RHYG._is_any(r.get("dst") or [])
        svc_ranges = r.get("ranges") or []
        svc_any = RHYG._is_any(r.get("svc") or []) or any(
            isinstance(it, tuple) and len(it) == 3 and it[0] == "any" and it[1] == 0 and it[2] >= 65535
            for it in svc_ranges
        )
        app_any = RHYG._is_any(r.get("applications") or []) if r.get("applications") else True

        if src_any and dst_any and svc_any and app_any:
            exposures.append({
                "rule_name": rname,
                "rule_position": pos,
                "exposure_type": "internet_any_any",
                "port": 0,
                "service_label": "ANY",
                "severity": "critical",
                "src_zones": _norm_list(r.get("from_zones")),
                "src_addrs": _norm_list(r.get("src")),
                "dst_addrs": _norm_list(r.get("dst")),
                "detail": f"Rule '{rname}' (#{pos}) permits ANY -> ANY across all ports/services.",
            })
            continue

        # Admin ports (22/23/80/3389) exposed from broad/external source
        admin_ports = RHYG._matching_admin_ports(svc_ranges)
        for item in admin_ports:
            p, p_label = item if isinstance(item, tuple) else (int(item), RHYG.ADMIN_PORTS.get(int(item), str(item)))
            exposures.append({
                "rule_name": rname,
                "rule_position": pos,
                "exposure_type": "admin_port",
                "port": int(p),
                "service_label": str(p_label),
                "severity": "critical" if int(p) in (22, 23, 3389) else "high",
                "src_zones": _norm_list(r.get("from_zones")),
                "src_addrs": _norm_list(r.get("src")),
                "dst_addrs": _norm_list(r.get("dst")),
                "detail": f"Rule '{rname}' (#{pos}) exposes admin port {p} ({p_label}) from broad/external source.",
            })

        # Other high-risk ports (SMB/DB/VNC/WinRM) exposed from broad/external source
        hr_ports = _matching_high_risk_ports(svc_ranges)
        for p in hr_ports:
            exposures.append({
                "rule_name": rname,
                "rule_position": pos,
                "exposure_type": "internet_high_risk_port",
                "port": int(p),
                "service_label": HIGH_RISK_PORTS.get(p, str(p)),
                "severity": "high",
                "src_zones": _norm_list(r.get("from_zones")),
                "src_addrs": _norm_list(r.get("src")),
                "dst_addrs": _norm_list(r.get("dst")),
                "detail": f"Rule '{rname}' (#{pos}) exposes high-risk port {p} ({HIGH_RISK_PORTS.get(p, str(p))}) from broad/external source.",
            })

    exposures.sort(key=lambda e: (RHYG.SEV_RANK.get(e["severity"], 9), e["rule_position"], e["port"], e["rule_name"].lower()))
    return exposures


def _exposure_key(e: dict[str, Any]) -> tuple[str, str, int]:
    return (str(e["rule_name"]).lower(), str(e["exposure_type"]), int(e["port"]))


def _hygiene_key(f: dict[str, Any]) -> tuple[str, str, str]:
    return (str(f["rule_name"]).lower(), str(f["finding_type"]), str(f.get("related_rule") or "").lower())


def _compute_risk_score(hygiene_findings: list[dict[str, Any]], exposures: list[dict[str, Any]]) -> int:
    score = 0
    for f in hygiene_findings:
        score += _SEV_WEIGHT.get(str(f.get("severity") or "low"), 2)
    for e in exposures:
        score += _EXP_WEIGHT.get(str(e.get("exposure_type") or ""), 10)
    return score


def simulate_policy_diff(
    baseline_text: str,
    candidate_text: str,
    *,
    vendor: str = "",
    device_name: str = "firewall",
    org_id: int = 1,
    asset_id: Optional[int] = None,
    label: str = "",
) -> dict[str, Any]:
    """Deterministically compare baseline and candidate firewall configs and compute pre-flight impact."""
    base_txt = (baseline_text or "").strip()
    cand_txt = (candidate_text or "").strip()
    if not base_txt or not cand_txt:
        raise ValueError("Both baseline_config and candidate_config must be non-empty.")

    v_hint = (vendor or "").strip().lower()
    detected_v = v_hint if v_hint in RHYG.VALID_VENDORS else (
        RHYG.detect_vendor(cand_txt, v_hint) or RHYG.detect_vendor(base_txt, v_hint)
    )
    if detected_v not in RHYG.VALID_VENDORS:
        raise ValueError(
            "Unable to detect firewall vendor. Supported vendors: "
            + ", ".join(sorted(RHYG.VALID_VENDORS))
        )

    _, base_rules = RHYG.parse_vendor_config(base_txt, detected_v)
    _, cand_rules = RHYG.parse_vendor_config(cand_txt, detected_v)
    if not base_rules and not cand_rules:
        raise ValueError(f"No firewall rules could be parsed for vendor '{detected_v}'.")

    base_idx = _index_rules(base_rules)
    cand_idx = _index_rules(cand_rules)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    unchanged_count = 0

    for k, cr in cand_idx.items():
        if k not in base_idx:
            added.append({
                "change_type": "added",
                "rule_name": str(cr["name"]),
                "baseline_position": None,
                "candidate_position": int(cr["position"]),
                "action": str(cr["action"]),
                "enabled": bool(cr["enabled"]),
                "changes": [],
                "after": _rule_snapshot(cr),
            })
        else:
            br = base_idx[k]
            b_snap = _rule_snapshot(br)
            c_snap = _rule_snapshot(cr)
            diffs: list[dict[str, Any]] = []
            for field in _COMPARE_FIELDS:
                if b_snap[field] != c_snap[field]:
                    diffs.append({"field": field, "before": b_snap[field], "after": c_snap[field]})
            if b_snap["position"] != c_snap["position"]:
                diffs.append({"field": "position", "before": b_snap["position"], "after": c_snap["position"]})
            if diffs:
                modified.append({
                    "change_type": "modified",
                    "rule_name": str(cr["name"]),
                    "baseline_position": int(br["position"]),
                    "candidate_position": int(cr["position"]),
                    "action": str(cr["action"]),
                    "enabled": bool(cr["enabled"]),
                    "semantic_change": any(d["field"] != "position" for d in diffs),
                    "changes": diffs,
                    "before": b_snap,
                    "after": c_snap,
                })
            else:
                unchanged_count += 1

    for k, br in base_idx.items():
        if k not in cand_idx:
            removed.append({
                "change_type": "removed",
                "rule_name": str(br["name"]),
                "baseline_position": int(br["position"]),
                "candidate_position": None,
                "action": str(br["action"]),
                "enabled": bool(br["enabled"]),
                "changes": [],
                "before": _rule_snapshot(br),
            })

    added.sort(key=lambda x: (x["candidate_position"] or 0, x["rule_name"].lower()))
    removed.sort(key=lambda x: (x["baseline_position"] or 0, x["rule_name"].lower()))
    modified.sort(key=lambda x: (x["candidate_position"] or 0, x["rule_name"].lower()))

    # Exposure delta
    base_exposures = _detect_exposures(base_rules)
    cand_exposures = _detect_exposures(cand_rules)
    base_exp_keys = {_exposure_key(e) for e in base_exposures}
    cand_exp_keys = {_exposure_key(e) for e in cand_exposures}
    newly_exposed_ports = [e for e in cand_exposures if _exposure_key(e) not in base_exp_keys]
    resolved_exposures = [e for e in base_exposures if _exposure_key(e) not in cand_exp_keys]

    # N-07 hygiene delta
    dev_label = (device_name or "firewall").strip() or "firewall"
    aid = int(asset_id or 0)
    base_hygiene = RHYG.analyze_rules(base_rules, vendor=detected_v, device_name=dev_label, org_id=org_id, asset_id=aid)
    cand_hygiene = RHYG.analyze_rules(cand_rules, vendor=detected_v, device_name=dev_label, org_id=org_id, asset_id=aid)
    base_hyg_keys = {_hygiene_key(f) for f in base_hygiene}
    cand_hyg_keys = {_hygiene_key(f) for f in cand_hygiene}

    hygiene_regressions = [f for f in cand_hygiene if _hygiene_key(f) not in base_hyg_keys]
    hygiene_resolved = [f for f in base_hygiene if _hygiene_key(f) not in cand_hyg_keys]
    hygiene_unchanged_count = sum(1 for f in cand_hygiene if _hygiene_key(f) in base_hyg_keys)

    hygiene_regressions.sort(key=lambda f: (RHYG.SEV_RANK.get(f["severity"], 9), f["rule_position"], f["finding_type"]))
    hygiene_resolved.sort(key=lambda f: (RHYG.SEV_RANK.get(f["severity"], 9), f["rule_position"], f["finding_type"]))

    base_risk = _compute_risk_score(base_hygiene, base_exposures)
    cand_risk = _compute_risk_score(cand_hygiene, cand_exposures)
    risk_delta = cand_risk - base_risk

    # Pre-flight verdict
    has_blocking_exposure = any(
        e["exposure_type"] in ("admin_port", "internet_any_any") for e in newly_exposed_ports
    )
    has_blocking_regression = any(
        f["severity"] in ("critical", "high") for f in hygiene_regressions
    )
    if has_blocking_exposure or has_blocking_regression:
        verdict = "block"
    elif newly_exposed_ports or hygiene_regressions or risk_delta > 0:
        verdict = "warn"
    else:
        verdict = "pass"

    base_sha = hashlib.sha256(base_txt.encode("utf-8")).hexdigest()
    cand_sha = hashlib.sha256(cand_txt.encode("utf-8")).hexdigest()

    return {
        "org_id": int(org_id),
        "asset_id": int(asset_id) if asset_id is not None else None,
        "device_name": dev_label,
        "vendor": detected_v,
        "vendor_label": RHYG.VENDORS.get(detected_v, detected_v),
        "label": (label or "").strip()[:120],
        "verdict": verdict,
        "baseline_sha256": base_sha,
        "candidate_sha256": cand_sha,
        "summary": {
            "baseline_rule_count": len(base_rules),
            "candidate_rule_count": len(cand_rules),
            "added_count": len(added),
            "removed_count": len(removed),
            "modified_count": len(modified),
            "unchanged_count": unchanged_count,
            "new_exposures_count": len(newly_exposed_ports),
            "resolved_exposures_count": len(resolved_exposures),
            "new_regressions_count": len(hygiene_regressions),
            "resolved_regressions_count": len(hygiene_resolved),
            "hygiene_unchanged_count": hygiene_unchanged_count,
            "baseline_risk_score": base_risk,
            "candidate_risk_score": cand_risk,
            "risk_delta": risk_delta,
            "verdict": verdict,
        },
        "rule_diff": {
            "added": added,
            "removed": removed,
            "modified": modified,
        },
        "newly_exposed_ports": newly_exposed_ports,
        "resolved_exposures": resolved_exposures,
        "hygiene_regressions": hygiene_regressions,
        "hygiene_resolved": hygiene_resolved,
    }


# ------------------------------------------------------------------ persistence & org-scoped queries

def _load_asset_versions(
    org_id: int,
    asset_id: int,
    baseline_version_id: Optional[int] = None,
    candidate_version_id: Optional[int] = None,
) -> tuple[str, str, str, str]:
    """Load baseline and candidate config bodies from org-scoped cfg_versions."""
    assets = ten.q_raw(
        "SELECT id, name, vendor FROM assets WHERE id=? AND org_id=?",
        (int(asset_id), int(org_id)),
    )
    if not assets:
        raise ValueError("Firewall asset not found in organization.")
    asset = assets[0]
    dev_name = str(asset.get("name") or f"asset-{asset_id}")
    vendor_hint = str(asset.get("vendor") or "")

    if baseline_version_id is not None and candidate_version_id is not None:
        b_rows = ten.q_raw(
            "SELECT id, body FROM cfg_versions WHERE id=? AND asset_id=?",
            (int(baseline_version_id), int(asset_id)),
        )
        c_rows = ten.q_raw(
            "SELECT id, body FROM cfg_versions WHERE id=? AND asset_id=?",
            (int(candidate_version_id), int(asset_id)),
        )
        if not b_rows or not c_rows:
            raise ValueError("Requested cfg_versions not found for this asset.")
        return str(b_rows[0]["body"] or ""), str(c_rows[0]["body"] or ""), dev_name, vendor_hint

    rows = ten.q_raw(
        "SELECT id, body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 2",
        (int(asset_id),),
    )
    if len(rows) < 2:
        raise ValueError("At least two saved cfg_versions are required on this asset to diff.")
    cand_body = str(rows[0]["body"] or "")
    base_body = str(rows[1]["body"] or "")
    return base_body, cand_body, dev_name, vendor_hint


def _list_org_diffable_assets(org_id: int) -> list[dict[str, Any]]:
    rows = ten.q_raw(
        """
        SELECT a.id, a.name, a.vendor, COUNT(cv.id) AS version_count
        FROM assets a
        JOIN cfg_versions cv ON cv.asset_id = a.id
        WHERE a.org_id = ?
        GROUP BY a.id, a.name, a.vendor
        HAVING COUNT(cv.id) >= 2
        ORDER BY LOWER(a.name) ASC
        """,
        (int(org_id),),
    )
    return [dict(r) for r in rows]


def _format_run_row(r: dict[str, Any]) -> dict[str, Any]:
    v = str(r.get("vendor") or "")
    return {
        "run_id": str(r["run_id"]),
        "org_id": int(r["org_id"]),
        "asset_id": int(r["asset_id"]) if r.get("asset_id") is not None else None,
        "device_name": str(r.get("device_name") or ""),
        "vendor": v,
        "vendor_label": RHYG.VENDORS.get(v, v),
        "label": str(r.get("label") or ""),
        "verdict": str(r.get("verdict") or "pass"),
        "baseline_rule_count": int(r.get("baseline_rule_count") or 0),
        "candidate_rule_count": int(r.get("candidate_rule_count") or 0),
        "added_count": int(r.get("added_count") or 0),
        "removed_count": int(r.get("removed_count") or 0),
        "modified_count": int(r.get("modified_count") or 0),
        "unchanged_count": int(r.get("unchanged_count") or 0),
        "new_exposures_count": int(r.get("new_exposures_count") or 0),
        "resolved_exposures_count": int(r.get("resolved_exposures_count") or 0),
        "new_regressions_count": int(r.get("new_regressions_count") or 0),
        "resolved_regressions_count": int(r.get("resolved_regressions_count") or 0),
        "baseline_risk_score": int(r.get("baseline_risk_score") or 0),
        "candidate_risk_score": int(r.get("candidate_risk_score") or 0),
        "risk_delta": int(r.get("risk_delta") or 0),
        "baseline_sha256": str(r.get("baseline_sha256") or ""),
        "candidate_sha256": str(r.get("candidate_sha256") or ""),
        "actor": str(r.get("actor") or ""),
        "source": str(r.get("source") or "ui"),
        "created_at": str(r.get("created_at") or ""),
    }


def save_policy_diff_run(
    result: dict[str, Any],
    *,
    actor: str = "user",
    source: str = "ui",
    idem_key: str = "",
    audit_user: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    migrate()
    org_id = int(result["org_id"])
    clean_idem = (idem_key or "").strip()[:128]
    if clean_idem:
        existing = ten.q_raw(
            "SELECT * FROM policy_diff_runs WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
            (org_id, clean_idem),
        )
        if existing:
            row = existing[0]
            stored = json.loads(row.get("result_json") or "{}")
            return {
                **_format_run_row(row),
                "summary": stored.get("summary", {}),
                "rule_diff": stored.get("rule_diff", {}),
                "newly_exposed_ports": stored.get("newly_exposed_ports", []),
                "resolved_exposures": stored.get("resolved_exposures", []),
                "hygiene_regressions": stored.get("hygiene_regressions", []),
                "hygiene_resolved": stored.get("hygiene_resolved", []),
                "idempotent_replay": True,
            }

    run_id = "pd-" + secrets.token_hex(6)
    ts = now()
    sm = result["summary"]
    with db() as c:
        c.execute(
            """
            INSERT INTO policy_diff_runs (
                run_id, org_id, asset_id, device_name, vendor, label, verdict,
                baseline_rule_count, candidate_rule_count, added_count, removed_count,
                modified_count, unchanged_count, new_exposures_count, resolved_exposures_count,
                new_regressions_count, resolved_regressions_count,
                baseline_risk_score, candidate_risk_score, risk_delta,
                baseline_sha256, candidate_sha256, idem_key, actor, source, result_json, created_at
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                run_id,
                org_id,
                result.get("asset_id"),
                result["device_name"],
                result["vendor"],
                result.get("label") or "",
                result["verdict"],
                int(sm["baseline_rule_count"]),
                int(sm["candidate_rule_count"]),
                int(sm["added_count"]),
                int(sm["removed_count"]),
                int(sm["modified_count"]),
                int(sm["unchanged_count"]),
                int(sm["new_exposures_count"]),
                int(sm["resolved_exposures_count"]),
                int(sm["new_regressions_count"]),
                int(sm["resolved_regressions_count"]),
                int(sm["baseline_risk_score"]),
                int(sm["candidate_risk_score"]),
                int(sm["risk_delta"]),
                result["baseline_sha256"],
                result["candidate_sha256"],
                clean_idem,
                str(actor)[:80],
                source if source in ("ui", "api") else "ui",
                json.dumps(result, sort_keys=True),
                ts,
            ),
        )

    if audit_user:
        audit(
            audit_user,
            "network.policy_diff",
            target=f"run={run_id} vendor={result['vendor']} device={result['device_name']} verdict={result['verdict']} delta={sm['risk_delta']}",
        )

    row_meta = {
        "run_id": run_id,
        "org_id": org_id,
        "asset_id": result.get("asset_id"),
        "device_name": result["device_name"],
        "vendor": result["vendor"],
        "vendor_label": result["vendor_label"],
        "label": result.get("label") or "",
        "verdict": result["verdict"],
        "baseline_rule_count": int(sm["baseline_rule_count"]),
        "candidate_rule_count": int(sm["candidate_rule_count"]),
        "added_count": int(sm["added_count"]),
        "removed_count": int(sm["removed_count"]),
        "modified_count": int(sm["modified_count"]),
        "unchanged_count": int(sm["unchanged_count"]),
        "new_exposures_count": int(sm["new_exposures_count"]),
        "resolved_exposures_count": int(sm["resolved_exposures_count"]),
        "new_regressions_count": int(sm["new_regressions_count"]),
        "resolved_regressions_count": int(sm["resolved_regressions_count"]),
        "baseline_risk_score": int(sm["baseline_risk_score"]),
        "candidate_risk_score": int(sm["candidate_risk_score"]),
        "risk_delta": int(sm["risk_delta"]),
        "baseline_sha256": result["baseline_sha256"],
        "candidate_sha256": result["candidate_sha256"],
        "actor": str(actor)[:80],
        "source": source if source in ("ui", "api") else "ui",
        "created_at": ts,
    }
    return {
        **row_meta,
        "summary": sm,
        "rule_diff": result["rule_diff"],
        "newly_exposed_ports": result["newly_exposed_ports"],
        "resolved_exposures": result["resolved_exposures"],
        "hygiene_regressions": result["hygiene_regressions"],
        "hygiene_resolved": result["hygiene_resolved"],
        "idempotent_replay": False,
    }


def load_policy_diff_run(run_id: str, allowed_orgs: set[int]) -> Optional[dict[str, Any]]:
    migrate()
    if not run_id or not allowed_orgs:
        return None
    rows = ten.q_raw("SELECT * FROM policy_diff_runs WHERE run_id=? LIMIT 1", (run_id.strip(),))
    if not rows:
        return None
    row = rows[0]
    if int(row["org_id"]) not in allowed_orgs:
        return None
    stored = json.loads(row.get("result_json") or "{}")
    return {
        **_format_run_row(row),
        "summary": stored.get("summary", {}),
        "rule_diff": stored.get("rule_diff", {"added": [], "removed": [], "modified": []}),
        "newly_exposed_ports": stored.get("newly_exposed_ports", []),
        "resolved_exposures": stored.get("resolved_exposures", []),
        "hygiene_regressions": stored.get("hygiene_regressions", []),
        "hygiene_resolved": stored.get("hygiene_resolved", []),
    }


def list_policy_diff_runs(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    verdict: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    migrate()
    if not allowed_orgs:
        return [], {"total_runs": 0, "by_verdict": {"block": 0, "warn": 0, "pass": 0}, "by_vendor": {}}

    org_list = [int(target_org)] if (target_org is not None and int(target_org) in allowed_orgs) else sorted(allowed_orgs)
    if not org_list:
        return [], {"total_runs": 0, "by_verdict": {"block": 0, "warn": 0, "pass": 0}, "by_vendor": {}}

    rows = []
    for oid in org_list:
        rows.extend(
            ten.q_raw(
                "SELECT * FROM policy_diff_runs WHERE org_id=? ORDER BY id DESC LIMIT 500",
                (int(oid),),
            )
        )
    rows.sort(key=lambda r: int(r.get("id") or 0), reverse=True)
    rows = rows[:500]

    v_filter = (vendor or "").strip().lower()
    verd_filter = (verdict or "").strip().lower()
    q_low = (q_text or "").strip().lower()

    items: list[dict[str, Any]] = []
    by_verdict = {"block": 0, "warn": 0, "pass": 0}
    by_vendor: dict[str, int] = {}

    for r in rows:
        item = _format_run_row(r)
        if v_filter and item["vendor"] != v_filter:
            continue
        if verd_filter and item["verdict"] != verd_filter:
            continue
        if q_low:
            hay = f"{item['run_id']} {item['device_name']} {item['vendor']} {item['label']} {item['verdict']} {item['actor']}".lower()
            if q_low not in hay:
                continue
        items.append(item)
        if item["verdict"] in by_verdict:
            by_verdict[item["verdict"]] += 1
        by_vendor[item["vendor"]] = by_vendor.get(item["vendor"], 0) + 1

    summary = {
        "total_runs": len(items),
        "by_verdict": by_verdict,
        "by_vendor": dict(sorted(by_vendor.items())),
        "total_new_exposures": sum(x["new_exposures_count"] for x in items),
        "total_new_regressions": sum(x["new_regressions_count"] for x in items),
    }
    return items, summary


# ------------------------------------------------------------------ exports (formula-safe CSV & SHA-256 JSON)

def build_policy_diff_csv(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    run_id: str = "",
    vendor: str = "",
    verdict: str = "",
    q_text: str = "",
) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    if run_id:
        run = load_policy_diff_run(run_id, allowed_orgs)
        if not run:
            raise ValueError("Policy diff run not found.")
        w.writerow([
            "run_id", "device_name", "vendor", "verdict", "section", "category",
            "rule_name", "severity", "port", "detail",
        ])
        for e in run.get("newly_exposed_ports", []):
            w.writerow([
                RHYG._csv_safe(run["run_id"]),
                RHYG._csv_safe(run["device_name"]),
                RHYG._csv_safe(run["vendor"]),
                RHYG._csv_safe(run["verdict"]),
                "newly_exposed_port",
                RHYG._csv_safe(e["exposure_type"]),
                RHYG._csv_safe(e["rule_name"]),
                RHYG._csv_safe(e["severity"]),
                RHYG._csv_safe(e["port"]),
                RHYG._csv_safe(e["detail"]),
            ])
        for f in run.get("hygiene_regressions", []):
            w.writerow([
                RHYG._csv_safe(run["run_id"]),
                RHYG._csv_safe(run["device_name"]),
                RHYG._csv_safe(run["vendor"]),
                RHYG._csv_safe(run["verdict"]),
                "hygiene_regression",
                RHYG._csv_safe(f["finding_type"]),
                RHYG._csv_safe(f["rule_name"]),
                RHYG._csv_safe(f["severity"]),
                "",
                RHYG._csv_safe(f["detail"]),
            ])
        rd = run.get("rule_diff", {})
        for sec in ("added", "removed", "modified"):
            for item in rd.get(sec, []):
                detail = "; ".join(
                    f"{ch['field']}: {ch['before']} -> {ch['after']}" for ch in item.get("changes", [])
                ) or f"Rule {sec} ({item.get('action', '')})"
                w.writerow([
                    RHYG._csv_safe(run["run_id"]),
                    RHYG._csv_safe(run["device_name"]),
                    RHYG._csv_safe(run["vendor"]),
                    RHYG._csv_safe(run["verdict"]),
                    f"rule_{sec}",
                    RHYG._csv_safe(item.get("action", "")),
                    RHYG._csv_safe(item.get("rule_name", "")),
                    "info",
                    "",
                    RHYG._csv_safe(detail),
                ])
        return buf.getvalue()

    items, _ = list_policy_diff_runs(
        allowed_orgs, target_org=target_org, vendor=vendor, verdict=verdict, q_text=q_text
    )
    cols = [
        "run_id", "org_id", "device_name", "vendor", "label", "verdict",
        "baseline_rule_count", "candidate_rule_count", "added_count", "removed_count",
        "modified_count", "new_exposures_count", "new_regressions_count",
        "resolved_regressions_count", "baseline_risk_score", "candidate_risk_score",
        "risk_delta", "actor", "source", "created_at",
    ]
    w.writerow(cols)
    for it in items:
        w.writerow([RHYG._csv_safe(it.get(c, "")) for c in cols])
    return buf.getvalue()


def build_policy_diff_json(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    run_id: str = "",
    vendor: str = "",
    verdict: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    if run_id:
        run = load_policy_diff_run(run_id, allowed_orgs)
        if not run:
            raise ValueError("Policy diff run not found.")
        payload = {"generated_at": now(), "run": run}
    else:
        items, summary = list_policy_diff_runs(
            allowed_orgs, target_org=target_org, vendor=vendor, verdict=verdict, q_text=q_text
        )
        payload = {"generated_at": now(), "summary": summary, "runs": items}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


# ------------------------------------------------------------------ UI helpers & routes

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


@router.get("/network/policy-diff", response_class=HTMLResponse)
def ui_policy_diff(
    request: Request,
    run_id: str = "",
    vendor: str = "",
    verdict: str = "",
    q: str = "",
    err: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    v_clean = vendor.strip().lower() if vendor.strip().lower() in RHYG.VALID_VENDORS else ""
    verd_clean = verdict.strip().lower() if verdict.strip().lower() in VALID_VERDICTS else ""
    q_clean = (q or "").strip()[:120]

    runs, summary = list_policy_diff_runs(
        allowed, target_org=org_id, vendor=v_clean, verdict=verd_clean, q_text=q_clean
    )
    selected_run = None
    if run_id.strip():
        selected_run = load_policy_diff_run(run_id.strip(), allowed)
    elif runs:
        selected_run = load_policy_diff_run(runs[0]["run_id"], allowed)

    assets = _list_org_diffable_assets(org_id)
    vendor_choices = sorted(RHYG.VENDORS.items(), key=lambda kv: kv[1].lower())
    return render(
        request,
        "policy_diff.html",
        u,
        runs=runs,
        summary=summary,
        selected_run=selected_run,
        diffable_assets=assets,
        vendor_choices=vendor_choices,
        verdicts=VERDICTS,
        f_vendor=v_clean,
        f_verdict=verd_clean,
        f_q=q_clean,
        err=err.strip()[:240],
    )


@router.post("/network/policy-diff")
def ui_policy_diff_run(
    request: Request,
    vendor: str = Form(default=""),
    device_name: str = Form(default=""),
    label: str = Form(default=""),
    baseline_config: str = Form(default=""),
    candidate_config: str = Form(default=""),
    asset_id: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    org_id = _active_org(u)
    aid: Optional[int] = None
    if asset_id.strip().isdigit():
        aid = int(asset_id.strip())

    try:
        if aid is not None and not (baseline_config.strip() and candidate_config.strip()):
            b_txt, c_txt, a_dev, a_vendor = _load_asset_versions(org_id, aid)
            dev = device_name.strip() or a_dev
            v_use = vendor.strip().lower() or a_vendor
        else:
            b_txt, c_txt = baseline_config, candidate_config
            dev = device_name.strip() or "firewall"
            v_use = vendor.strip().lower()

        res = simulate_policy_diff(
            b_txt,
            c_txt,
            vendor=v_use,
            device_name=dev,
            org_id=org_id,
            asset_id=aid,
            label=label,
        )
        saved = save_policy_diff_run(
            res,
            actor=str(u.get("username") or "user"),
            source="ui",
            audit_user=u,
        )
    except ValueError as exc:
        return RedirectResponse(f"/network/policy-diff?err={exc}", status_code=303)

    return RedirectResponse(f"/network/policy-diff?run_id={saved['run_id']}", status_code=303)


@router.get("/network/policy-diff/export.csv")
def ui_policy_diff_export_csv(
    run_id: str = "",
    vendor: str = "",
    verdict: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    try:
        body = build_policy_diff_csv(
            allowed,
            target_org=org_id,
            run_id=run_id.strip(),
            vendor=vendor.strip().lower(),
            verdict=verdict.strip().lower(),
            q_text=q.strip(),
        )
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    audit(u, "network.policy_diff.export", target=f"format=csv run_id={run_id or 'all'} org={org_id}")
    fname = f"policy-diff-{run_id.strip() or f'org{org_id}'}.csv"
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/network/policy-diff/export.json")
def ui_policy_diff_export_json(
    run_id: str = "",
    vendor: str = "",
    verdict: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    try:
        data = build_policy_diff_json(
            allowed,
            target_org=org_id,
            run_id=run_id.strip(),
            vendor=vendor.strip().lower(),
            verdict=verdict.strip().lower(),
            q_text=q.strip(),
        )
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    audit(u, "network.policy_diff.export", target=f"format=json run_id={run_id or 'all'} org={org_id}")
    fname = f"policy-diff-{run_id.strip() or f'org{org_id}'}.json"
    return Response(
        json.dumps(data, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


# ------------------------------------------------------------------ REST API v1

@router.get("/api/v1/network/policy-diff")
def api_list_policy_diffs(
    request: Request,
    vendor: str = "",
    verdict: str = "",
    org_id: Optional[int] = None,
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = set(int(x) for x in apiq.allowed_orgs(tok))
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    v_clean = (vendor or "").strip().lower()
    if v_clean and v_clean not in RHYG.VALID_VENDORS:
        raise ApiError(400, "invalid_parameter", f"Unsupported vendor '{v_clean}'")
    verd_clean = (verdict or "").strip().lower()
    if verd_clean and verd_clean not in VALID_VERDICTS:
        raise ApiError(400, "invalid_parameter", f"Unsupported verdict '{verd_clean}'")

    items, summary = list_policy_diff_runs(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        vendor=v_clean,
        verdict=verd_clean,
        q_text=(q or "").strip()[:120],
    )
    resp = apiq.listing_py(request, tok, "policy_diff", items, COLS_POLICY_DIFF, KEEP_POLICY_DIFF)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/network/policy-diff")
def api_run_policy_diff(
    request: Request,
    body: PolicyDiffIn,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = set(int(x) for x in apiq.allowed_orgs(tok))
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")

    req_org = body.org_id if body.org_id is not None else org_id
    if req_org is None:
        tok_org = tok.get("org_id")
        target_org = int(tok_org) if (tok_org is not None and int(tok_org) in allowed) else min(allowed)
    else:
        target_org = int(req_org)
        if target_org not in allowed:
            raise ApiError(403, "forbidden", "Organization not allowed for this token")

    idem_key = (request.headers.get("idempotency-key") or "").strip()
    try:
        if body.asset_id is not None and not (body.baseline_config.strip() and body.candidate_config.strip()):
            b_txt, c_txt, a_dev, a_vendor = _load_asset_versions(
                target_org,
                int(body.asset_id),
                baseline_version_id=body.baseline_version_id,
                candidate_version_id=body.candidate_version_id,
            )
            dev = body.device_name.strip() or a_dev
            v_use = body.vendor.strip().lower() or a_vendor
        else:
            b_txt, c_txt = body.baseline_config, body.candidate_config
            dev = body.device_name.strip() or "firewall"
            v_use = body.vendor.strip().lower()

        res = simulate_policy_diff(
            b_txt,
            c_txt,
            vendor=v_use,
            device_name=dev,
            org_id=target_org,
            asset_id=body.asset_id,
            label=body.label,
        )
        actor = f"token:{tok.get('name') or tok.get('id') or 'api'}"
        saved = save_policy_diff_run(
            res,
            actor=actor,
            source="api",
            idem_key=idem_key,
            audit_user={"username": actor, "org_id": target_org},
        )
    except ValueError as exc:
        raise ApiError(422, "invalid_input", str(exc))

    apiq.log_read(tok, "network/policy-diff", 1)
    return JSONResponse(saved, status_code=200 if saved.get("idempotent_replay") else 201)


migrate()


# ── Pillar 159: Policy Diff & Exposure Regression Governance ───────────────
def audit_policy_diff_drift() -> dict:
    from ..db import q as _q

    findings = []
    try:
        runs = _q(
            "SELECT run_id, device_name, vendor, verdict, new_exposures_count, "
            "new_regressions_count, risk_delta, baseline_sha256, candidate_sha256, created_at "
            "FROM policy_diff_runs ORDER BY id DESC LIMIT 100"
        )
    except Exception:
        runs = []

    failed_verdicts = [r for r in runs if str(r.get("verdict") or "").lower() in ("fail", "failed", "block", "blocked", "critical", "error")]
    exposure_runs = [r for r in runs if int(r.get("new_exposures_count") or 0) > 0]
    regression_runs = [r for r in runs if int(r.get("new_regressions_count") or 0) > 0]
    risk_increase_runs = [r for r in runs if int(r.get("risk_delta") or 0) > 0]
    missing_hashes = [r for r in runs if not str(r.get("baseline_sha256") or "").strip() or not str(r.get("candidate_sha256") or "").strip()]

    if failed_verdicts:
        findings.append({
            "id": "PDIFF-001", "severity": "critical",
            "title": f"{len(failed_verdicts)} policy diff runs resulted in a failing/blocked verdict",
            "detail": f"Devices: {', '.join(str(r.get('device_name') or r.get('run_id')) for r in failed_verdicts[:5])}",
            "recommendation": "Block candidate policy promotion until failing security invariants are resolved.",
        })
    if exposure_runs:
        findings.append({
            "id": "PDIFF-002", "severity": "high",
            "title": f"{len(exposure_runs)} policy diff runs introduced new network/service exposures",
            "detail": f"Total new exposures: {sum(int(r.get('new_exposures_count') or 0) for r in exposure_runs)}",
            "recommendation": "Review newly exposed rules and tighten source/destination CIDRs and service ports.",
        })
    if regression_runs:
        findings.append({
            "id": "PDIFF-003", "severity": "high",
            "title": f"{len(regression_runs)} policy diff runs introduced security regressions",
            "detail": f"Total new regressions: {sum(int(r.get('new_regressions_count') or 0) for r in regression_runs)}",
            "recommendation": "Rollback or remediate regressed baseline rules prior to change approval.",
        })
    if risk_increase_runs:
        findings.append({
            "id": "PDIFF-004", "severity": "medium",
            "title": f"{len(risk_increase_runs)} policy diff runs increased aggregate risk score",
            "detail": f"Max risk delta: +{max(int(r.get('risk_delta') or 0) for r in risk_increase_runs)}",
            "recommendation": "Require CAB risk sign-off for any candidate policy with positive risk_delta.",
        })
    if missing_hashes:
        findings.append({
            "id": "PDIFF-005", "severity": "low",
            "title": f"{len(missing_hashes)} policy diff runs lack baseline or candidate SHA-256 hashes",
            "detail": f"Run IDs: {', '.join(str(r.get('run_id') or '') for r in missing_hashes[:5])}",
            "recommendation": "Ensure all policy diff runs record cryptographic SHA-256 digests for audit custody.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "policy_diff_drift",
        "title": "Policy Diff & Exposure Regression Governance",
        "framework": "NIST CM-3 / PCI DSS 1.2 / SOC 2 CC8.1",
        "score": score, "grade": grade,
        "summary": {
            "runs_evaluated": len(runs),
            "failed_verdicts": len(failed_verdicts),
            "exposure_runs": len(exposure_runs),
            "regression_runs": len(regression_runs),
            "risk_increase_runs": len(risk_increase_runs),
            "missing_hashes": len(missing_hashes),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_policy_diff_drift_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. All evaluated policy diffs are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/policy-diff-drift-audit")
def api_policy_diff_drift_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_policy_diff_drift()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_policy_diff_drift_md(res), media_type="text/markdown")
    return JSONResponse(res)
