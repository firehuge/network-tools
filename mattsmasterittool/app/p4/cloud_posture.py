"""Deterministic read-only multi-cloud posture evaluator (AWS, Azure, GCP).

Evaluates organization-scoped rows from cloud_inv_resources across four core
control domains using strictly deterministic, offline, read-only rules:
  1. IAM & MFA (IA-2, AC-6)
  2. Audit Logging (AU-2, AU-12)
  3. Encryption at Rest (SC-28)
  4. Public Exposure (SC-7, AC-3)

Uses control and benchmark identifiers and crosswalks only — zero copyrighted
CIS, ISO, or NIST prose is bundled. Makes zero outbound network calls and zero
cloud mutations.

Persists org-scoped runs (cloud_inv_posture_runs) and idempotent upserted
findings (cloud_inv_posture_findings), and emits SHA-256-hashed compliance
evidence into MMIT's shared evidence_vault_artifacts / evidence_vault_links
store without duplicating rows on re-evaluation.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import csvsafe, db
from ..db import now
from ..main import audit, render, user
from ..main_p2 import go
from . import apiq, evidence_auto, tenancy as ten
from .apiq import ApiError

log = logging.getLogger("mmit.cloud_posture")
router = APIRouter()

csvsafe.install()

VALID_PROVIDERS = ("aws", "azure", "gcp")
VALID_DOMAINS = ("iam_mfa", "audit_logging", "encryption_at_rest", "public_exposure")
VALID_STATUSES = ("pass", "fail", "not_applicable")
VALID_SEVERITIES = ("critical", "high", "medium", "low")

DOMAIN_LABELS = {
    "iam_mfa": "IAM & MFA",
    "audit_logging": "Audit Logging",
    "encryption_at_rest": "Encryption at Rest",
    "public_exposure": "Public Exposure",
}
PROVIDER_LABELS = {
    "aws": "AWS",
    "azure": "Azure",
    "gcp": "GCP",
}
DOMAIN_NIST_CONTROLS = {
    "iam_mfa": ("IA-2", "AC-6"),
    "audit_logging": ("AU-2", "AU-12"),
    "encryption_at_rest": ("SC-28",),
    "public_exposure": ("SC-7", "AC-3"),
}

READ_ROLES = frozenset({"Admin", "ISSO", "Auditor", "Server", "Network"})
WRITE_ROLES = frozenset({"Admin", "ISSO", "Server", "Network"})
EVIDENCE_ASSESSMENT_REF = "cloud-posture-eval"
STALE_KEY_MAX_DAYS = 90
MGMT_PORTS = frozenset({22, 3389})
PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0", "*", "internet", "any"})
_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cloud_inv_posture_runs(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    triggered_by TEXT NOT NULL DEFAULT '',
    resources_evaluated INTEGER NOT NULL DEFAULT 0,
    total_findings INTEGER NOT NULL DEFAULT 0,
    passed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    not_applicable INTEGER NOT NULL DEFAULT 0,
    critical_failed INTEGER NOT NULL DEFAULT 0,
    high_failed INTEGER NOT NULL DEFAULT 0,
    evidence_artifact_id INTEGER,
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    evaluated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_cipr_org ON cloud_inv_posture_runs(org_id, id DESC);

CREATE TABLE IF NOT EXISTS cloud_inv_posture_findings(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    run_id INTEGER NOT NULL,
    provider TEXT NOT NULL,
    account_or_project TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    resource_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    nist_controls TEXT NOT NULL DEFAULT '',
    cis_benchmark_id TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    evidence_hash TEXT NOT NULL DEFAULT '',
    evaluated_at TEXT NOT NULL,
    UNIQUE(org_id, provider, account_or_project, resource_type, resource_id, rule_id)
);
CREATE INDEX IF NOT EXISTS ix_cipf_org ON cloud_inv_posture_findings(org_id, provider, domain, status);
"""


def migrate() -> None:
    with db.conn() as c:
        c.executescript(SCHEMA)
    ten._tables.clear()


# ---------------------------------------------------------------- API v1 column definitions

COLS_CLOUD_POSTURE = [
    ("id", "Finding row ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("run_id", "Posture evaluation run ID", "int"),
    ("provider", "Cloud provider (aws, azure, gcp)", "text"),
    ("account_or_project", "Cloud account, subscription, or project identifier", "text"),
    ("region", "Cloud region or location", "text"),
    ("resource_id", "Cloud resource identifier", "text"),
    ("resource_type", "Cloud resource type", "text"),
    ("rule_id", "Deterministic posture rule identifier", "text"),
    ("domain", "Control domain (iam_mfa, audit_logging, encryption_at_rest, public_exposure)", "text"),
    ("severity", "Finding severity (critical, high, medium, low)", "text"),
    ("status", "Evaluation status (pass, fail, not_applicable)", "text"),
    ("nist_controls", "Mapped NIST SP 800-53 control identifiers", "text"),
    ("cis_benchmark_id", "Mapped CIS benchmark identifier (ID only)", "text"),
    ("summary", "Short factual evaluation result", "text"),
    ("evidence_hash", "Deterministic SHA-256 digest of the canonical finding", "text"),
    ("evaluated_at", "UTC timestamp of the evaluation run", "text"),
]

KEEP_CLOUD_POSTURE = tuple(c[0] for c in COLS_CLOUD_POSTURE)


# ---------------------------------------------------------------- Auth / Org / Helpers

def _formula_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _DANGEROUS_PREFIXES:
        return "'" + s
    return s


def _allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    return {int(o) for o in (ten.view_orgs(u) or ())}


def _active_org(u: dict[str, Any]) -> int:
    allowed = sorted(_allowed_orgs(u))
    if not allowed:
        raise HTTPException(status_code=403, detail="No organization access")
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


def _user_groups(u: dict[str, Any]) -> set[str]:
    raw = u.get("groups") or u.get("group_list") or ()
    if isinstance(raw, str):
        return {g.strip() for g in raw.split(",") if g.strip()}
    return {str(g).strip() for g in raw if str(g).strip()}


def _can_read(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    groups = _user_groups(u)
    if groups & READ_ROLES:
        return True
    return bool(_allowed_orgs(u))


def _can_write(u: dict[str, Any], org_id: int) -> bool:
    if u.get("is_platform_admin"):
        return True
    groups = _user_groups(u)
    if groups and groups.issubset({"Auditor", "Viewer"}):
        return False
    if "Auditor" in groups and not (groups & WRITE_ROLES):
        return False
    return bool(ten.can_write_tenant(u, int(org_id)))


def _require_read(u: dict[str, Any]) -> int:
    if not _can_read(u):
        raise HTTPException(status_code=403, detail="Insufficient permissions for cloud posture")
    return _active_org(u)


def _require_write(u: dict[str, Any]) -> int:
    org_id = _active_org(u)
    if not _can_write(u, org_id):
        raise HTTPException(status_code=403, detail="Write role required to run posture evaluation")
    return org_id


def _parse_tags(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _as_bool(val: Any) -> Optional[bool]:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on", "enabled", "active"):
        return True
    if s in ("0", "false", "no", "off", "disabled", "inactive"):
        return False
    return None


def _as_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _first_attr(tags: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if k in tags and tags[k] is not None and tags[k] != "":
            return tags[k]
    return None


def _finding_hash(
    org_id: int,
    provider: str,
    account_or_project: str,
    region: str,
    resource_type: str,
    resource_id: str,
    rule_id: str,
    domain: str,
    severity: str,
    status: str,
    nist_controls: str,
    cis_benchmark_id: str,
    summary: str,
) -> str:
    canonical = json.dumps(
        {
            "org_id": int(org_id),
            "provider": provider,
            "account_or_project": account_or_project,
            "region": region,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "rule_id": rule_id,
            "domain": domain,
            "severity": severity,
            "status": status,
            "nist_controls": nist_controls,
            "cis_benchmark_id": cis_benchmark_id,
            "summary": summary,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


# ---------------------------------------------------------------- Deterministic Rule Engine

_CIS_MAP = {
    "CP-IAM-001": {"aws": "CIS-AWS-1.5", "azure": "CIS-AZURE-1.1", "gcp": "CIS-GCP-1.1"},
    "CP-IAM-002": {"aws": "CIS-AWS-1.16", "azure": "CIS-AZURE-1.23", "gcp": "CIS-GCP-1.5"},
    "CP-IAM-003": {"aws": "CIS-AWS-1.14", "azure": "CIS-AZURE-1.15", "gcp": "CIS-GCP-1.7"},
    "CP-LOG-001": {"aws": "CIS-AWS-3.1", "azure": "CIS-AZURE-5.1", "gcp": "CIS-GCP-2.1"},
    "CP-ENC-001": {"aws": "CIS-AWS-2.1.1", "azure": "CIS-AZURE-3.1", "gcp": "CIS-GCP-5.1"},
    "CP-EXP-001": {"aws": "CIS-AWS-2.1.5", "azure": "CIS-AZURE-3.7", "gcp": "CIS-GCP-5.1"},
    "CP-EXP-002": {"aws": "CIS-AWS-5.2", "azure": "CIS-AZURE-6.1", "gcp": "CIS-GCP-3.6"},
}

_IDENTITY_TYPES = {
    "aws": frozenset({"iam_account", "iam_user", "iam_root"}),
    "azure": frozenset({"aad_user", "entra_user", "iam_user", "subscription_admin"}),
    "gcp": frozenset({"iam_member", "iam_user", "org_admin", "service_account"}),
}
_POLICY_TYPES = {
    "aws": frozenset({"iam_policy", "iam_role", "iam_user"}),
    "azure": frozenset({"role_assignment", "rbac_role", "iam_role", "iam_policy"}),
    "gcp": frozenset({"iam_policy", "iam_binding", "iam_role", "service_account"}),
}
_KEY_TYPES = frozenset({"iam_access_key", "service_account_key", "app_credential"})
_AUDIT_TYPES = {
    "aws": frozenset({"cloudtrail", "audit_trail", "log_group"}),
    "azure": frozenset({"activity_log", "diagnostic_setting", "monitor_diagnostic", "log_profile"}),
    "gcp": frozenset({"audit_log", "cloud_audit_log", "log_sink", "logging_sink"}),
}
_STORAGE_DB_TYPES = {
    "aws": frozenset({"s3_bucket", "ebs_volume", "rds_instance", "rds_cluster", "dynamodb_table", "kms_key"}),
    "azure": frozenset({"storage_account", "sql_database", "sql_server", "managed_disk", "key_vault", "blob_container"}),
    "gcp": frozenset({"gcs_bucket", "storage_bucket", "compute_disk", "cloudsql_instance", "sql_instance", "bigquery_dataset"}),
}
_BUCKET_TYPES = {
    "aws": frozenset({"s3_bucket"}),
    "azure": frozenset({"storage_account", "blob_container"}),
    "gcp": frozenset({"gcs_bucket", "storage_bucket"}),
}
_NETWORK_TYPES = {
    "aws": frozenset({"security_group", "ec2_security_group", "network_acl"}),
    "azure": frozenset({"nsg", "network_security_group", "firewall_rule"}),
    "gcp": frozenset({"firewall_rule", "vpc_firewall", "compute_firewall"}),
}


def _port_exposes_mgmt(port_spec: Any, from_port: Any = None, to_port: Any = None) -> set[int]:
    exposed: set[int] = set()
    if from_port is not None or to_port is not None:
        fp = _as_int(from_port)
        tp = _as_int(to_port)
        if fp is not None and tp is not None:
            for p in MGMT_PORTS:
                if fp <= p <= tp:
                    exposed.add(p)
            return exposed
    if port_spec is None:
        return exposed
    if isinstance(port_spec, (list, tuple, set)):
        for item in port_spec:
            exposed.update(_port_exposes_mgmt(item))
        return exposed
    s = str(port_spec).strip().lower()
    if s in ("*", "all", "any", "0-65535", "0"):
        return set(MGMT_PORTS)
    if "-" in s:
        parts = s.split("-", 1)
        fp = _as_int(parts[0])
        tp = _as_int(parts[1])
        if fp is not None and tp is not None:
            for p in MGMT_PORTS:
                if fp <= p <= tp:
                    exposed.add(p)
        return exposed
    pi = _as_int(s)
    if pi in MGMT_PORTS:
        exposed.add(pi)
    return exposed


def _is_public_cidr(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, (list, tuple, set)):
        return any(_is_public_cidr(v) for v in val)
    return str(val).strip().lower() in PUBLIC_CIDRS


def _eval_resource(org_id: int, row: dict[str, Any]) -> list[dict[str, Any]]:
    provider = str(row.get("provider") or "").strip().lower()
    if provider not in VALID_PROVIDERS:
        return []
    account = str(row.get("account_or_project") or "").strip()
    region = str(row.get("region") or "").strip()
    rtype = str(row.get("resource_type") or "").strip().lower()
    rid = str(row.get("resource_id") or "").strip()
    state = str(row.get("state") or "").strip().lower()
    tags = _parse_tags(row.get("tags_json"))
    out: list[dict[str, Any]] = []

    def add(rule_id: str, domain: str, severity: str, status: str, nist: str, summary: str) -> None:
        cis_id = _CIS_MAP.get(rule_id, {}).get(provider, "")
        ehash = _finding_hash(
            org_id, provider, account, region, rtype, rid,
            rule_id, domain, severity, status, nist, cis_id, summary,
        )
        out.append({
            "org_id": int(org_id),
            "provider": provider,
            "account_or_project": account,
            "region": region,
            "resource_id": rid,
            "resource_type": rtype,
            "rule_id": rule_id,
            "domain": domain,
            "severity": severity,
            "status": status,
            "nist_controls": nist,
            "cis_benchmark_id": cis_id,
            "summary": summary,
            "evidence_hash": ehash,
        })

    # ---- Domain 1: IAM & MFA (IA-2, AC-6) ----
    if rtype in _IDENTITY_TYPES[provider]:
        mfa = _as_bool(_first_attr(tags, "mfa_enabled", "mfa", "root_mfa_enabled"))
        is_priv = _as_bool(_first_attr(tags, "is_root", "is_admin", "privileged"))
        if mfa is True:
            add("CP-IAM-001", "iam_mfa", "critical", "pass", "IA-2", f"{rtype} {rid}: MFA enabled")
        elif mfa is False:
            add("CP-IAM-001", "iam_mfa", "critical", "fail", "IA-2", f"{rtype} {rid}: MFA disabled")
        elif is_priv is True or rtype in ("iam_root", "iam_account", "subscription_admin", "org_admin"):
            add("CP-IAM-001", "iam_mfa", "critical", "fail", "IA-2", f"{rtype} {rid}: privileged identity missing MFA attestation")
        else:
            add("CP-IAM-001", "iam_mfa", "critical", "not_applicable", "IA-2", f"{rtype} {rid}: non-privileged identity without MFA flag")

    if rtype in _POLICY_TYPES[provider]:
        wildcard = _as_bool(_first_attr(tags, "wildcard_admin", "has_wildcard_policy", "admin_wildcard", "overly_permissive"))
        actions = tags.get("actions")
        resources = tags.get("resources")
        role_val = str(tags.get("role") or "").strip().lower()
        inferred_wildcard = (
            (actions in ("*", ["*"]) and resources in ("*", ["*"]))
            or (role_val in ("*", "owner", "roles/owner", "administratoraccess") and wildcard is not False)
        )
        if wildcard is True or inferred_wildcard:
            add("CP-IAM-002", "iam_mfa", "high", "fail", "AC-6", f"{rtype} {rid}: wildcard or broad admin privilege detected")
        elif wildcard is False or ("actions" in tags or "role" in tags or rtype in ("iam_policy", "iam_role", "role_assignment", "rbac_role", "iam_binding")):
            add("CP-IAM-002", "iam_mfa", "high", "pass", "AC-6", f"{rtype} {rid}: scoped least-privilege policy")

    key_age = _as_int(_first_attr(tags, "access_key_age_days", "key_age_days"))
    if rtype in _KEY_TYPES or key_age is not None:
        if state in ("inactive", "deleted", "revoked", "disabled"):
            add("CP-IAM-003", "iam_mfa", "medium", "not_applicable", "IA-2,AC-6", f"{rtype} {rid}: inactive credential")
        elif key_age is None:
            add("CP-IAM-003", "iam_mfa", "medium", "not_applicable", "IA-2,AC-6", f"{rtype} {rid}: credential age not reported")
        elif key_age > STALE_KEY_MAX_DAYS:
            add("CP-IAM-003", "iam_mfa", "medium", "fail", "IA-2,AC-6", f"{rtype} {rid}: access key age {key_age}d exceeds {STALE_KEY_MAX_DAYS}d threshold")
        else:
            add("CP-IAM-003", "iam_mfa", "medium", "pass", "IA-2,AC-6", f"{rtype} {rid}: access key age {key_age}d within {STALE_KEY_MAX_DAYS}d threshold")

    # ---- Domain 2: Audit Logging (AU-2, AU-12) ----
    if rtype in _AUDIT_TYPES[provider]:
        enabled = _as_bool(_first_attr(tags, "enabled", "is_logging", "logging_enabled"))
        if enabled is None:
            enabled = state in ("active", "enabled", "running", "logging")
        if provider == "aws":
            multi = _as_bool(_first_attr(tags, "multi_region", "is_multi_region"))
            valid = _as_bool(_first_attr(tags, "log_validation", "log_file_validation", "log_file_validation_enabled"))
            gaps = []
            if not enabled:
                gaps.append("logging disabled")
            if multi is not True:
                gaps.append("multi-region disabled")
            if valid is not True:
                gaps.append("log validation disabled")
            if gaps:
                add("CP-LOG-001", "audit_logging", "high", "fail", "AU-2,AU-12", f"{rtype} {rid}: {', '.join(gaps)}")
            else:
                add("CP-LOG-001", "audit_logging", "high", "pass", "AU-2,AU-12", f"{rtype} {rid}: multi-region logging with validation enabled")
        elif provider == "azure":
            ret = _as_int(_first_attr(tags, "retention_days"))
            gaps = []
            if not enabled:
                gaps.append("diagnostic logging disabled")
            if ret is not None and ret < 90:
                gaps.append(f"retention {ret}d < 90d")
            if gaps:
                add("CP-LOG-001", "audit_logging", "high", "fail", "AU-2,AU-12", f"{rtype} {rid}: {', '.join(gaps)}")
            else:
                add("CP-LOG-001", "audit_logging", "high", "pass", "AU-2,AU-12", f"{rtype} {rid}: Azure activity/diagnostic logging enabled")
        else:  # gcp
            data_access = _as_bool(_first_attr(tags, "data_access_enabled", "audit_logs_enabled"))
            if not enabled or data_access is False:
                add("CP-LOG-001", "audit_logging", "high", "fail", "AU-2,AU-12", f"{rtype} {rid}: GCP audit logging incomplete or disabled")
            else:
                add("CP-LOG-001", "audit_logging", "high", "pass", "AU-2,AU-12", f"{rtype} {rid}: GCP Cloud Audit Logs enabled")

    # ---- Domain 3: Encryption at Rest (SC-28) ----
    if rtype in _STORAGE_DB_TYPES[provider]:
        enc = _as_bool(_first_attr(tags, "encrypted", "encryption_enabled", "encryption_at_rest", "storage_encrypted", "cmek_enabled"))
        kms_ref = _first_attr(tags, "kms_key_id", "cmek_key", "encryption_key_id")
        if enc is True or (enc is None and bool(kms_ref)):
            add("CP-ENC-001", "encryption_at_rest", "high", "pass", "SC-28", f"{rtype} {rid}: encryption at rest enabled")
        else:
            add("CP-ENC-001", "encryption_at_rest", "high", "fail", "SC-28", f"{rtype} {rid}: encryption at rest disabled or unverified")

    # ---- Domain 4: Public Exposure (SC-7, AC-3) ----
    if rtype in _BUCKET_TYPES[provider]:
        pub = _as_bool(_first_attr(tags, "public_access", "allow_blob_public_access", "all_users", "all_authenticated_users", "public_read"))
        block_pub = _as_bool(_first_attr(tags, "block_public_access", "public_access_prevention"))
        if pub is True or block_pub is False:
            add("CP-EXP-001", "public_exposure", "critical", "fail", "SC-7,AC-3", f"{rtype} {rid}: public bucket/container access permitted")
        else:
            add("CP-EXP-001", "public_exposure", "critical", "pass", "SC-7,AC-3", f"{rtype} {rid}: public bucket/container access blocked")

    if rtype in _NETWORK_TYPES[provider]:
        exposed_ports: set[int] = set()
        if _as_bool(_first_attr(tags, "unrestricted_ssh")) is True:
            exposed_ports.add(22)
        if _as_bool(_first_attr(tags, "unrestricted_rdp")) is True:
            exposed_ports.add(3389)
        if _as_bool(_first_attr(tags, "public_mgmt_ports")) is True:
            exposed_ports.update(MGMT_PORTS)

        rules = tags.get("ingress_rules")
        if isinstance(rules, list):
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                action = str(rule.get("action") or "allow").strip().lower()
                if action in ("deny", "drop", "reject"):
                    continue
                cidr = _first_attr(rule, "cidr", "source", "source_cidr", "source_ranges", "cidrs")
                if _is_public_cidr(cidr):
                    exposed_ports.update(
                        _port_exposes_mgmt(
                            _first_attr(rule, "port", "ports", "destination_port_range"),
                            rule.get("from_port"),
                            rule.get("to_port"),
                        )
                    )

        flat_cidrs = _first_attr(tags, "open_cidrs", "source_cidrs", "cidr")
        if _is_public_cidr(flat_cidrs):
            exposed_ports.update(_port_exposes_mgmt(_first_attr(tags, "open_ports", "ports", "port")))

        if exposed_ports:
            ports_str = ",".join(str(p) for p in sorted(exposed_ports))
            add("CP-EXP-002", "public_exposure", "critical", "fail", "SC-7,AC-3", f"{rtype} {rid}: unrestricted ingress on management port(s) {ports_str}")
        else:
            add("CP-EXP-002", "public_exposure", "critical", "pass", "SC-7,AC-3", f"{rtype} {rid}: no unrestricted ingress on ports 22/3389")

    return out


# ---------------------------------------------------------------- Shared Compliance Evidence Emission

def _emit_shared_evidence(
    org_id: int,
    actor: str,
    resources_evaluated: int,
    findings: list[dict[str, Any]],
) -> tuple[Optional[int], str]:
    """Emit deterministic SHA-256 compliance evidence into MMIT's shared evidence vault (idempotent)."""
    canonical_doc = {
        "schema": "mmit.cloud_posture.evidence.v1",
        "org_id": int(org_id),
        "resources_evaluated": int(resources_evaluated),
        "counts": {
            "total": len(findings),
            "pass": sum(1 for f in findings if f["status"] == "pass"),
            "fail": sum(1 for f in findings if f["status"] == "fail"),
            "not_applicable": sum(1 for f in findings if f["status"] == "not_applicable"),
        },
        "findings": [
            {
                "provider": f["provider"],
                "account_or_project": f["account_or_project"],
                "region": f["region"],
                "resource_type": f["resource_type"],
                "resource_id": f["resource_id"],
                "rule_id": f["rule_id"],
                "domain": f["domain"],
                "severity": f["severity"],
                "status": f["status"],
                "nist_controls": f["nist_controls"],
                "cis_benchmark_id": f["cis_benchmark_id"],
                "evidence_hash": f["evidence_hash"],
            }
            for f in sorted(
                findings,
                key=lambda x: (x["provider"], x["account_or_project"], x["resource_type"], x["resource_id"], x["rule_id"]),
            )
        ],
    }
    payload = (json.dumps(canonical_doc, sort_keys=True, indent=2) + "\n").encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    filename = f"cloud-posture-org{int(org_id)}.json"
    title = f"Cloud Posture Evaluation Evidence (Org {int(org_id)})"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    existing = db.q(
        "SELECT id, sha256, rel_path FROM evidence_vault_artifacts "
        "WHERE org_id=? AND assessment_ref=? ORDER BY id DESC LIMIT 1",
        (int(org_id), EVIDENCE_ASSESSMENT_REF),
        one=True,
    )

    if existing and str(existing.get("sha256") or "") == digest:
        aid = int(existing["id"])
    elif existing:
        aid = int(existing["id"])
        abs_path, rel_path = evidence_auto._safe_vault_path(int(org_id), aid, "txt")
        fd = os.open(abs_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        db.ex(
            "UPDATE evidence_vault_artifacts SET title=?, filename=?, size_bytes=?, sha256=?, rel_path=?, "
            "extracted_text=?, notes=?, uploaded_by=?, verified_ts=?, verified_ok=1 WHERE id=? AND org_id=?",
            (
                title, filename, len(payload), digest, rel_path,
                payload.decode("utf-8")[:20000],
                f"Deterministic multi-cloud posture summary ({len(findings)} findings, {resources_evaluated} resources)",
                actor, ts, aid, int(org_id),
            ),
        )
    else:
        art = evidence_auto.ingest_evidence_artifact(
            org_id=int(org_id),
            filename=filename,
            data=payload,
            uploaded_by=actor,
            title=title,
            content_type="text/plain",
            framework_key="nist-800-53",
            control_id="SC-7",
            assessment_ref=EVIDENCE_ASSESSMENT_REF,
            notes=f"Deterministic multi-cloud posture summary ({len(findings)} findings, {resources_evaluated} resources)",
        )
        aid = int(art["id"])

    controls_to_link: set[str] = set()
    for ctrls in DOMAIN_NIST_CONTROLS.values():
        controls_to_link.update(ctrls)
    for cid in sorted(controls_to_link):
        evidence_auto.link_artifact_control(
            org_id=int(org_id),
            artifact_id=aid,
            framework_key="nist-800-53",
            control_id=cid,
            assessment_ref=EVIDENCE_ASSESSMENT_REF,
            linked_by=actor,
        )

    return aid, digest


def evaluate_org_posture(org_id: int, actor: str = "system") -> dict[str, Any]:
    """Deterministically evaluate all cloud_inv_resources for org_id (read-only, offline, idempotent)."""
    oid = int(org_id)
    ts = now()
    resources = db.q(
        "SELECT id, org_id, provider, account_or_project, region, resource_type, resource_id, name, state, tags_json, synced_at "
        "FROM cloud_inv_resources WHERE org_id=? "
        "ORDER BY provider, account_or_project, region, resource_type, resource_id",
        (oid,),
    )
    findings: list[dict[str, Any]] = []
    for res in resources:
        findings.extend(_eval_resource(oid, res))

    passed = sum(1 for f in findings if f["status"] == "pass")
    failed = sum(1 for f in findings if f["status"] == "fail")
    na = sum(1 for f in findings if f["status"] == "not_applicable")
    crit_fail = sum(1 for f in findings if f["status"] == "fail" and f["severity"] == "critical")
    high_fail = sum(1 for f in findings if f["status"] == "fail" and f["severity"] == "high")

    artifact_id, evidence_sha = _emit_shared_evidence(oid, actor, len(resources), findings)

    run_id = db.ex(
        "INSERT INTO cloud_inv_posture_runs("
        "org_id, triggered_by, resources_evaluated, total_findings, passed, failed, not_applicable, "
        "critical_failed, high_failed, evidence_artifact_id, evidence_sha256, evaluated_at"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (oid, actor, len(resources), len(findings), passed, failed, na, crit_fail, high_fail, artifact_id, evidence_sha, ts),
    )

    keep_keys: set[tuple[str, str, str, str, str]] = set()
    with db.conn() as c:
        for f in findings:
            key = (f["provider"], f["account_or_project"], f["resource_type"], f["resource_id"], f["rule_id"])
            keep_keys.add(key)
            c.execute(
                "INSERT INTO cloud_inv_posture_findings("
                "org_id, run_id, provider, account_or_project, region, resource_id, resource_type, "
                "rule_id, domain, severity, status, nist_controls, cis_benchmark_id, summary, evidence_hash, evaluated_at"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(org_id, provider, account_or_project, resource_type, resource_id, rule_id) DO UPDATE SET "
                "run_id=excluded.run_id, region=excluded.region, domain=excluded.domain, severity=excluded.severity, "
                "status=excluded.status, nist_controls=excluded.nist_controls, cis_benchmark_id=excluded.cis_benchmark_id, "
                "summary=excluded.summary, evidence_hash=excluded.evidence_hash, evaluated_at=excluded.evaluated_at",
                (
                    oid, run_id, f["provider"], f["account_or_project"], f["region"], f["resource_id"],
                    f["resource_type"], f["rule_id"], f["domain"], f["severity"], f["status"],
                    f["nist_controls"], f["cis_benchmark_id"], f["summary"], f["evidence_hash"], ts,
                ),
            )
        existing_rows = c.execute(
            "SELECT id, provider, account_or_project, resource_type, resource_id, rule_id "
            "FROM cloud_inv_posture_findings WHERE org_id=?",
            (oid,),
        ).fetchall()
        stale_ids = [
            int(r["id"]) for r in existing_rows
            if (r["provider"], r["account_or_project"], r["resource_type"], r["resource_id"], r["rule_id"]) not in keep_keys
        ]
        for sid in stale_ids:
            c.execute("DELETE FROM cloud_inv_posture_findings WHERE id=? AND org_id=?", (sid, oid))

    return {
        "run_id": int(run_id),
        "org_id": oid,
        "resources_evaluated": len(resources),
        "total_findings": len(findings),
        "passed": passed,
        "failed": failed,
        "not_applicable": na,
        "critical_failed": crit_fail,
        "high_failed": high_fail,
        "evidence_artifact_id": artifact_id,
        "evidence_sha256": evidence_sha,
        "evaluated_at": ts,
    }


# ---------------------------------------------------------------- Query & Summary Rollup

def _build_summary(org_id: int, all_rows: list[dict[str, Any]]) -> dict[str, Any]:
    org_row = db.q("SELECT name FROM orgs WHERE id=?", (int(org_id),), one=True)
    org_name = str(org_row["name"]) if org_row else f"Org {int(org_id)}"
    res_cnt_row = db.q("SELECT COUNT(*) AS n FROM cloud_inv_resources WHERE org_id=?", (int(org_id),), one=True)
    res_count = int(res_cnt_row["n"]) if res_cnt_row else 0
    latest_run = db.q(
        "SELECT id, triggered_by, resources_evaluated, total_findings, passed, failed, not_applicable, "
        "critical_failed, high_failed, evidence_artifact_id, evidence_sha256, evaluated_at "
        "FROM cloud_inv_posture_runs WHERE org_id=? ORDER BY id DESC LIMIT 1",
        (int(org_id),),
        one=True,
    )

    total = len(all_rows)
    passed = sum(1 for r in all_rows if r["status"] == "pass")
    failed = sum(1 for r in all_rows if r["status"] == "fail")
    na = sum(1 for r in all_rows if r["status"] == "not_applicable")
    applicable = passed + failed
    pass_rate = round((passed / applicable) * 100.0, 1) if applicable else 0.0

    by_provider: dict[str, dict[str, int]] = {}
    for p in VALID_PROVIDERS:
        sub = [r for r in all_rows if r["provider"] == p]
        by_provider[p] = {
            "total": len(sub),
            "pass": sum(1 for r in sub if r["status"] == "pass"),
            "fail": sum(1 for r in sub if r["status"] == "fail"),
            "not_applicable": sum(1 for r in sub if r["status"] == "not_applicable"),
        }

    by_domain: dict[str, dict[str, int]] = {}
    for d in VALID_DOMAINS:
        sub = [r for r in all_rows if r["domain"] == d]
        by_domain[d] = {
            "total": len(sub),
            "pass": sum(1 for r in sub if r["status"] == "pass"),
            "fail": sum(1 for r in sub if r["status"] == "fail"),
            "not_applicable": sum(1 for r in sub if r["status"] == "not_applicable"),
        }

    return {
        "org_id": int(org_id),
        "org_name": org_name,
        "resources_in_inventory": res_count,
        "resources_evaluated": int(latest_run["resources_evaluated"]) if latest_run else 0,
        "total_findings": total,
        "passed": passed,
        "failed": failed,
        "not_applicable": na,
        "critical_failed": sum(1 for r in all_rows if r["status"] == "fail" and r["severity"] == "critical"),
        "high_failed": sum(1 for r in all_rows if r["status"] == "fail" and r["severity"] == "high"),
        "pass_rate_pct": pass_rate,
        "by_provider": by_provider,
        "by_domain": by_domain,
        "latest_run": dict(latest_run) if latest_run else None,
    }


def list_posture_findings(
    org_id: int,
    *,
    provider: str = "",
    domain: str = "",
    status: str = "",
    severity: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    all_rows = db.q(
        "SELECT id, org_id, run_id, provider, account_or_project, region, resource_id, resource_type, "
        "rule_id, domain, severity, status, nist_controls, cis_benchmark_id, summary, evidence_hash, evaluated_at "
        "FROM cloud_inv_posture_findings WHERE org_id=? "
        "ORDER BY CASE status WHEN 'fail' THEN 0 WHEN 'pass' THEN 1 ELSE 2 END, "
        "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
        "provider, domain, resource_id, rule_id",
        (int(org_id),),
    )
    summary = _build_summary(int(org_id), all_rows)

    p_f = (provider or "").strip().lower()
    d_f = (domain or "").strip().lower()
    st_f = (status or "").strip().lower()
    sev_f = (severity or "").strip().lower()
    q_f = (q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for r in all_rows:
        if p_f and r["provider"] != p_f:
            continue
        if d_f and r["domain"] != d_f:
            continue
        if st_f and r["status"] != st_f:
            continue
        if sev_f and r["severity"] != sev_f:
            continue
        if q_f:
            hay = " ".join(
                str(r.get(k) or "")
                for k in ("provider", "account_or_project", "region", "resource_id", "resource_type", "rule_id", "domain", "nist_controls", "cis_benchmark_id", "summary")
            ).lower()
            if q_f not in hay:
                continue
        filtered.append(r)

    return filtered, summary


# ---------------------------------------------------------------- Formula-safe Exports

def build_posture_csv(org_id: int, **filters: str) -> bytes:
    rows, _ = list_posture_findings(org_id, **filters)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Provider", "Account/Project", "Region", "Resource Type", "Resource ID",
        "Rule ID", "Domain", "Severity", "Status", "NIST 800-53", "CIS ID",
        "Summary", "Evidence SHA-256", "Evaluated At",
    ])
    for r in rows:
        w.writerow([
            _formula_safe(r["provider"]),
            _formula_safe(r["account_or_project"]),
            _formula_safe(r["region"]),
            _formula_safe(r["resource_type"]),
            _formula_safe(r["resource_id"]),
            _formula_safe(r["rule_id"]),
            _formula_safe(r["domain"]),
            _formula_safe(r["severity"]),
            _formula_safe(r["status"]),
            _formula_safe(r["nist_controls"]),
            _formula_safe(r["cis_benchmark_id"]),
            _formula_safe(r["summary"]),
            _formula_safe(r["evidence_hash"]),
            _formula_safe(r["evaluated_at"]),
        ])
    return buf.getvalue().encode("utf-8")


def build_posture_json(org_id: int, **filters: str) -> bytes:
    rows, summary = list_posture_findings(org_id, **filters)
    doc = {
        "schema": "mmit.cloud_posture.export.v1",
        "summary": summary,
        "count": len(rows),
        "items": rows,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


# ---------------------------------------------------------------- UI Routes

@router.get("/compliance/cloud-posture", response_class=HTMLResponse)
def ui_cloud_posture(
    request: Request,
    provider: str = "",
    domain: str = "",
    status: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    p_clean = provider.strip().lower() if provider.strip().lower() in VALID_PROVIDERS else ""
    d_clean = domain.strip().lower() if domain.strip().lower() in VALID_DOMAINS else ""
    st_clean = status.strip().lower() if status.strip().lower() in VALID_STATUSES else ""
    sev_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_clean = q.strip()[:120]

    rows, summary = list_posture_findings(
        org_id,
        provider=p_clean,
        domain=d_clean,
        status=st_clean,
        severity=sev_clean,
        q_text=q_clean,
    )
    return render(
        request,
        "cloud_inv_posture.html",
        u,
        summary=summary,
        findings=rows,
        can_write=_can_write(u, org_id),
        providers=VALID_PROVIDERS,
        domains=VALID_DOMAINS,
        statuses=VALID_STATUSES,
        severities=VALID_SEVERITIES,
        provider_labels=PROVIDER_LABELS,
        domain_labels=DOMAIN_LABELS,
        filter_provider=p_clean,
        filter_domain=d_clean,
        filter_status=st_clean,
        filter_severity=sev_clean,
        filter_q=q_clean,
    )


@router.post("/compliance/cloud-posture/evaluate")
def ui_cloud_posture_evaluate(u=Depends(user)):
    org_id = _require_write(u)
    actor = str(u.get("username") or "unknown")
    res = evaluate_org_posture(org_id, actor=actor)
    audit(
        u,
        f"Ran cloud posture evaluation org={org_id} resources={res['resources_evaluated']} "
        f"pass={res['passed']} fail={res['failed']} evidence={res['evidence_sha256'][:12]}",
    )
    return go("/compliance/cloud-posture")


@router.get("/compliance/cloud-posture/export.csv")
def ui_cloud_posture_export_csv(
    provider: str = "",
    domain: str = "",
    status: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    data = build_posture_csv(org_id, provider=provider, domain=domain, status=status, severity=severity, q_text=q)
    audit(u, f"Exported cloud posture CSV (org {org_id})")
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-cloud-posture-org{org_id}.csv"'},
    )


@router.get("/compliance/cloud-posture/export.json")
def ui_cloud_posture_export_json(
    provider: str = "",
    domain: str = "",
    status: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    org_id = _require_read(u)
    data = build_posture_json(org_id, provider=provider, domain=domain, status=status, severity=severity, q_text=q)
    audit(u, f"Exported cloud posture JSON (org {org_id})")
    return Response(
        data,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-cloud-posture-org{org_id}.json"'},
    )


# ---------------------------------------------------------------- Integrator REST API

@router.get("/api/v1/compliance/cloud-posture")
def api_list_cloud_posture(
    request: Request,
    provider: Optional[str] = None,
    domain: Optional[str] = None,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(org_id)
    else:
        target_org = min(allowed)

    p_clean = (provider or "").strip().lower()
    if p_clean and p_clean not in VALID_PROVIDERS:
        raise ApiError(400, "invalid_parameter", "provider must be 'aws', 'azure', or 'gcp'")
    d_clean = (domain or "").strip().lower()
    if d_clean and d_clean not in VALID_DOMAINS:
        raise ApiError(400, "invalid_parameter", "domain must be 'iam_mfa', 'audit_logging', 'encryption_at_rest', or 'public_exposure'")
    st_clean = (status or "").strip().lower()
    if st_clean and st_clean not in VALID_STATUSES:
        raise ApiError(400, "invalid_parameter", "status must be 'pass', 'fail', or 'not_applicable'")
    sev_clean = (severity or "").strip().lower()
    if sev_clean and sev_clean not in VALID_SEVERITIES:
        raise ApiError(400, "invalid_parameter", "severity must be 'critical', 'high', 'medium', or 'low'")

    rows, summary = list_posture_findings(
        target_org,
        provider=p_clean,
        domain=d_clean,
        status=st_clean,
        severity=sev_clean,
    )
    resp = apiq.listing_py(request, tok, "cloud_posture", rows, COLS_CLOUD_POSTURE, KEEP_CLOUD_POSTURE)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


# ── Pillar 151: Cloud Inventory CSPM Posture Runs & Finding Hygiene ───────────

def audit_cloud_inventory_posture(*, top_n: int = 25) -> dict:
    """Audit cloud_inv_posture_runs and cloud_inv_posture_findings for runs with critical/high failures and missing evidence_artifact_id."""
    from ..db import q as _q
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        runs = [dict(r) for r in _q("SELECT id, org_id, critical_failed, high_failed, failed, evidence_artifact_id FROM cloud_inv_posture_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    try:
        f_rows = [dict(r) for r in _q("SELECT id, run_id, provider, resource_id, rule_id, severity, status FROM cloud_inv_posture_findings WHERE lower(status)='fail' LIMIT 500")]
    except Exception:
        f_rows = []
    crit_runs = [r for r in runs if int(r.get("critical_failed") or 0) > 0]
    high_runs = [r for r in runs if int(r.get("high_failed") or 0) > 0]
    no_ev = [r for r in runs if r.get("evidence_artifact_id") is None]
    findings = []
    for r in crit_runs[:top_n]:
        findings.append({
            "severity": "critical",
            "category": "cloud_posture_critical_failures",
            "run_id": r.get("id"),
            "detail": f"Cloud CSPM posture run #{r.get('id')} (org #{r.get('org_id')}) recorded {r.get('critical_failed')} critical failures.",
        })
    for r in high_runs[:top_n]:
        findings.append({
            "severity": "high",
            "category": "cloud_posture_high_failures",
            "run_id": r.get("id"),
            "detail": f"Cloud CSPM posture run #{r.get('id')} (org #{r.get('org_id')}) recorded {r.get('high_failed')} high failures.",
        })
    for r in no_ev[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "cloud_posture_missing_evidence_artifact",
            "run_id": r.get("id"),
            "detail": f"Cloud CSPM posture run #{r.get('id')} has no linked evidence_artifact_id.",
        })
    score = 100
    score -= min(45, len(crit_runs) * 20)
    score -= min(35, len(high_runs) * 15)
    score -= min(20, len(no_ev) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.cloud_inventory_posture.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_runs": len(runs),
            "runs_with_critical_fail": len(crit_runs),
            "runs_with_high_fail": len(high_runs),
            "runs_missing_evidence": len(no_ev),
            "open_failed_findings": len(f_rows),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/cloud-inventory-posture-audit")
def api_cloud_inventory_posture_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_cloud_inventory_posture(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Cloud Inventory CSPM Posture Runs & Finding Hygiene ({data['grade']} / {data['score']})",
            f"- Runs: {sm['total_runs']} (critical fail {sm['runs_with_critical_fail']}, high fail {sm['runs_with_high_fail']}, missing evidence {sm['runs_missing_evidence']})",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
