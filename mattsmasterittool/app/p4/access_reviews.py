"""Privileged Access Review & Entitlement Campaigns (NIST SP 800-53 AC-2(3) / AC-6).

Periodic org-scoped access review campaigns snapshotting:
  1. MMIT users (org-scoped via org_members; never exposes password hashes)
  2. API PATs / tokens (org-scoped via api_tokens; never exposes token hashes)
  3. Directory / SSO role rosters (org-scoped rbac_perms, ad_dirs, people, plus manual roster items)

Enforces strict separation of duties (no self-approval of own user account or
own API PAT — rejected with HTTP 403 and logged to the audit log), keeps final
campaign completion / attestation human-in-UI, and emits deterministic SHA-256
NIST AC-2 / AC-2(3) / AC-6 evidence into 'evidence_vault_artifacts',
'evidence_vault_links', and 'auto_evidence_events'.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
from types import SimpleNamespace
from typing import Any, Iterable, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db
from .. import exports_pdf
from .. import main as _main
from ..db import now
from ..main import audit, render, require, user
from . import apiq
from . import auto_evidence
from . import tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("ISSO", "Auditor")
WRITE_ROLES = ("ISSO",)

VALID_CADENCES = ("ad_hoc", "annual", "quarterly", "semi_annual")
VALID_CAMPAIGN_STATUSES = ("completed", "open")
VALID_DECISIONS = ("approved", "flagged", "pending", "revoked")
DECIDABLE_DECISIONS = ("approved", "flagged", "revoked")
VALID_SUBJECT_TYPES = ("api_pat", "directory_role", "user")
VALID_SCOPE_TOKENS = ("directory", "pats", "users")

PRIVILEGED_ROLES = frozenset({
    "admin",
    "executive",
    "isso",
    "network",
    "security",
    "server",
    "tenant_admin",
})

NIST_CONTROLS = ("AC-2", "AC-2(3)", "AC-6")
_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

SCHEMA = """
CREATE TABLE IF NOT EXISTS access_review_campaigns(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    cadence TEXT NOT NULL DEFAULT 'quarterly',
    scope_types TEXT NOT NULL DEFAULT 'users,pats,directory',
    due_date TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    completed_by TEXT NOT NULL DEFAULT '',
    completed_at TEXT NOT NULL DEFAULT '',
    evidence_artifact_id INTEGER,
    report_sha256 TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    idem_key TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_arc_org ON access_review_campaigns(org_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_arc_idem ON access_review_campaigns(org_id, idem_key);

CREATE TABLE IF NOT EXISTS access_review_items(
    id INTEGER PRIMARY KEY,
    campaign_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_name TEXT NOT NULL,
    principal_username TEXT NOT NULL DEFAULT '',
    role_or_scopes TEXT NOT NULL DEFAULT '',
    is_privileged INTEGER NOT NULL DEFAULT 0,
    last_activity_at TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL DEFAULT 'pending',
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    applied INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_ari_campaign ON access_review_items(campaign_id, id);
CREATE INDEX IF NOT EXISTS ix_ari_org ON access_review_items(org_id, campaign_id);
"""


def migrate() -> None:
    with db.conn() as c:
        c.executescript(SCHEMA)


class SeparationOfDutiesError(PermissionError):
    """Raised when a reviewer attempts to self-approve their own account or PAT."""


# ---------------------------------------------------------------- API v1 Columns & Models

COLS_ACCESS_REVIEWS = [
    ("id", "Campaign ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("title", "Campaign title", "text"),
    ("cadence", "Review cadence (ad_hoc, annual, quarterly, semi_annual)", "text"),
    ("scope_types", "Comma-separated scope types (directory, pats, users)", "text"),
    ("due_date", "Campaign due date (YYYY-MM-DD)", "text"),
    ("status", "Campaign status (open or completed)", "text"),
    ("items_total", "Total snapshotted entitlement items", "int"),
    ("pending_items", "Items still pending decision", "int"),
    ("approved_items", "Items approved", "int"),
    ("revoked_items", "Items revoked", "int"),
    ("flagged_items", "Items flagged for follow-up", "int"),
    ("privileged_items", "Privileged accounts, PATs, or roles in campaign", "int"),
    ("created_by", "User or token that created the campaign", "text"),
    ("created_at", "UTC creation timestamp", "text"),
    ("completed_by", "Human reviewer who completed the campaign", "text"),
    ("completed_at", "UTC completion timestamp", "text"),
    ("evidence_artifact_id", "Linked Evidence Vault artifact ID (NIST AC-2 / AC-2(3) / AC-6)", "int"),
    ("report_sha256", "Deterministic SHA-256 digest of the sealed completion report", "text"),
]
KEEP_ACCESS_REVIEWS = {"id", "org_id", "title", "status"}


class AccessReviewActionIn(BaseModel):
    action: str = Field(
        default="create_campaign",
        description="Action: 'create_campaign', 'add_directory_item', or 'decide_item'",
    )
    org_id: Optional[int] = Field(default=None, description="Target organization ID within token scope")
    # create_campaign fields
    title: str = Field(default="", max_length=200)
    cadence: str = Field(default="quarterly", max_length=32)
    scope_types: str = Field(default="users,pats,directory", max_length=100)
    due_date: str = Field(default="", max_length=32)
    notes: str = Field(default="", max_length=2000)
    # add_directory_item fields
    campaign_id: Optional[int] = Field(default=None)
    subject_id: str = Field(default="", max_length=120)
    subject_name: str = Field(default="", max_length=200)
    principal_username: str = Field(default="", max_length=120)
    role_or_scopes: str = Field(default="", max_length=300)
    is_privileged: bool = Field(default=False)
    last_activity_at: str = Field(default="", max_length=64)
    # decide_item fields
    item_id: Optional[int] = Field(default=None)
    decision: str = Field(default="", max_length=32)
    rationale: str = Field(default="", max_length=1000)
    apply_revoke: bool = Field(default=False)


# ---------------------------------------------------------------- Helpers

def _q_one(sql: str, params: tuple[Any, ...] = ()) -> Optional[dict[str, Any]]:
    rows = ten.q_raw(sql, params)
    return rows[0] if rows else None


def _table_exists(name: str) -> bool:
    row = _q_one("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,))
    return bool(row)


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    s = s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    if s and s[0] in _DANGEROUS_CSV_PREFIXES:
        return "'" + s
    return s


def _user_groups(u: dict[str, Any]) -> set[str]:
    raw = u.get("groups") or u.get("group_list") or ()
    if isinstance(raw, str):
        return {g.strip() for g in raw.split(",") if g.strip()}
    return {str(g).strip() for g in raw if str(g).strip()}


def _user_allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    adm = {int(o) for o in (ten.admin_orgs(u) or ())}
    if adm:
        return adm
    if _user_groups(u) & set(READ_ROLES):
        return {int(o) for o in (ten.view_orgs(u) or ())}
    return set()


def _can_write(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    if ten.admin_orgs(u):
        return True
    return bool(_user_groups(u) & set(WRITE_ROLES))


def _resolve_web_org(u: dict[str, Any], requested_org: Optional[int] = None) -> tuple[int, list[dict[str, Any]]]:
    allowed = sorted(_user_allowed_orgs(u))
    if not allowed:
        raise HTTPException(status_code=403, detail="Insufficient permissions for privileged access reviews")
    if requested_org is not None:
        if int(requested_org) not in allowed:
            raise HTTPException(status_code=403, detail="Organization not in your allowed scope")
        active = int(requested_org)
    else:
        cur = u.get("active_org") or u.get("org_id")
        active = int(cur) if (cur is not None and int(cur) in allowed) else allowed[0]
    choices: list[dict[str, Any]] = []
    for oid in allowed:
        row = _q_one("SELECT id, name FROM orgs WHERE id=?", (oid,))
        choices.append({"id": oid, "name": str(row["name"]) if row else f"Org #{oid}"})
    choices.sort(key=lambda x: (x["name"].lower(), x["id"]))
    return active, choices


def _normalize_scope_types(raw: str) -> str:
    tokens = sorted({
        tok.strip().lower()
        for tok in str(raw or "").split(",")
        if tok.strip().lower() in VALID_SCOPE_TOKENS
    })
    return ",".join(tokens) if tokens else "directory,pats,users"


def _is_privileged_user(groups_csv: str, org_role: str, platform_admin: int) -> bool:
    if int(platform_admin or 0) == 1:
        return True
    if str(org_role or "").strip().lower() in PRIVILEGED_ROLES:
        return True
    for g in str(groups_csv or "").split(","):
        if g.strip().lower() in PRIVILEGED_ROLES:
            return True
    return False


def _is_privileged_pat(scopes_str: str) -> bool:
    scopes = [s.strip().lower() for s in str(scopes_str or "").replace(",", " ").split() if s.strip()]
    for sc in scopes:
        if sc == "*" or ":write" in sc or ":admin" in sc or sc.startswith("admin"):
            return True
    return len(scopes) >= 4


def _is_privileged_role(role_text: str) -> bool:
    low = str(role_text or "").lower()
    for kw in ("admin", "isso", "owner", "root", "superuser", "write", "security", "network", "server"):
        if kw in low:
            return True
    return False


def _fmt_epoch_iso(val: Any) -> str:
    if val is None or val == "":
        return ""
    if isinstance(val, (int, float)):
        try:
            return dt.datetime.fromtimestamp(float(val), tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            return ""
    return str(val).strip()[:32]


def _is_self_approval(
    item: dict[str, Any],
    *,
    actor: str,
    actor_user_id: Optional[int] = None,
) -> bool:
    """Return True if approving this item would constitute self-approval."""
    actor_norm = str(actor or "").strip().lower()
    if actor_norm.startswith("token:"):
        actor_norm = actor_norm[6:].strip()
    principal_norm = str(item.get("principal_username") or "").strip().lower()
    subject_id = str(item.get("subject_id") or "").strip().lower()
    subject_name = str(item.get("subject_name") or "").strip().lower()
    stype = str(item.get("subject_type") or "").strip().lower()

    if actor_norm and principal_norm and actor_norm == principal_norm:
        return True
    if stype == "user":
        if actor_norm and subject_name == actor_norm:
            return True
        if actor_user_id is not None and subject_id in (f"user-{actor_user_id}", str(actor_user_id)):
            return True
    return False


def _format_item(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "campaign_id": int(row["campaign_id"]),
        "org_id": int(row["org_id"]),
        "subject_type": str(row.get("subject_type") or "user"),
        "subject_id": str(row.get("subject_id") or ""),
        "subject_name": str(row.get("subject_name") or ""),
        "principal_username": str(row.get("principal_username") or ""),
        "role_or_scopes": str(row.get("role_or_scopes") or ""),
        "is_privileged": bool(int(row.get("is_privileged") or 0)),
        "last_activity_at": str(row.get("last_activity_at") or ""),
        "decision": str(row.get("decision") or "pending"),
        "decided_by": str(row.get("decided_by") or ""),
        "decided_at": str(row.get("decided_at") or ""),
        "rationale": str(row.get("rationale") or ""),
        "applied": bool(int(row.get("applied") or 0)),
    }


def _format_campaign(row: dict[str, Any], items: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    cid = int(row["id"])
    oid = int(row["org_id"])
    if items is None:
        item_rows = ten.q_raw(
            "SELECT * FROM access_review_items WHERE org_id=? AND campaign_id=? "
            "ORDER BY is_privileged DESC, subject_type ASC, subject_name ASC, id ASC",
            (oid, cid),
        )
        items = [_format_item(r) for r in item_rows]

    pending = sum(1 for i in items if i["decision"] == "pending")
    approved = sum(1 for i in items if i["decision"] == "approved")
    revoked = sum(1 for i in items if i["decision"] == "revoked")
    flagged = sum(1 for i in items if i["decision"] == "flagged")
    privileged = sum(1 for i in items if i["is_privileged"])

    return {
        "id": cid,
        "org_id": oid,
        "title": str(row.get("title") or ""),
        "cadence": str(row.get("cadence") or "quarterly"),
        "scope_types": str(row.get("scope_types") or "directory,pats,users"),
        "due_date": str(row.get("due_date") or ""),
        "status": str(row.get("status") or "open"),
        "items_total": len(items),
        "pending_items": pending,
        "approved_items": approved,
        "revoked_items": revoked,
        "flagged_items": flagged,
        "privileged_items": privileged,
        "created_by": str(row.get("created_by") or "system"),
        "created_at": str(row.get("created_at") or ""),
        "completed_by": str(row.get("completed_by") or ""),
        "completed_at": str(row.get("completed_at") or ""),
        "evidence_artifact_id": int(row["evidence_artifact_id"]) if row.get("evidence_artifact_id") else None,
        "report_sha256": str(row.get("report_sha256") or ""),
        "notes": str(row.get("notes") or ""),
        "items": items,
    }


def _empty_summary() -> dict[str, Any]:
    return {
        "campaigns_total": 0,
        "open_campaigns": 0,
        "completed_campaigns": 0,
        "items_total": 0,
        "pending_items": 0,
        "approved_items": 0,
        "revoked_items": 0,
        "flagged_items": 0,
        "privileged_items": 0,
        "evidence_emitted_campaigns": 0,
        "nist_controls": list(NIST_CONTROLS),
    }


# ---------------------------------------------------------------- Snapshot & Core Engine

def _snapshot_org_entitlements(org_id: int, scope_types: str) -> list[dict[str, Any]]:
    """Collect org-scoped users, API PATs, and directory/SSO roles using pure static SQL.

    Never selects or exposes password hashes, token hashes, or secrets.
    """
    oid = int(org_id)
    scopes = {s.strip().lower() for s in scope_types.split(",") if s.strip()}
    items: list[dict[str, Any]] = []

    if "users" in scopes:
        last_seen_by_uid: dict[int, str] = {}
        if _table_exists("user_sessions"):
            for sr in ten.q_raw("SELECT uid, MAX(last_seen) AS ls FROM user_sessions GROUP BY uid"):
                if sr.get("uid") is not None and sr.get("ls") is not None:
                    last_seen_by_uid[int(sr["uid"])] = _fmt_epoch_iso(sr["ls"])

        user_rows = ten.q_raw(
            "SELECT u.id, u.username, u.name, u.groups, u.source, "
            "COALESCE(u.platform_admin, 0) AS platform_admin, om.role AS org_role "
            "FROM users u "
            "INNER JOIN org_members om ON om.username = u.username "
            "WHERE om.org_id = ? AND COALESCE(u.active, 1) = 1 "
            "ORDER BY u.username ASC",
            (oid,),
        )
        for ur in user_rows:
            uid = int(ur["id"])
            uname = str(ur.get("username") or "").strip()
            display = str(ur.get("name") or uname).strip()
            groups_str = str(ur.get("groups") or "").strip()
            org_role = str(ur.get("org_role") or "operator").strip()
            role_label = f"{groups_str} (org:{org_role})" if groups_str else f"org:{org_role}"
            items.append({
                "subject_type": "user",
                "subject_id": f"user-{uid}",
                "subject_name": auto_evidence._scrub_str(display or uname, max_len=160),
                "principal_username": auto_evidence._scrub_str(uname, max_len=120),
                "role_or_scopes": auto_evidence._scrub_str(role_label, max_len=300),
                "is_privileged": 1 if _is_privileged_user(groups_str, org_role, int(ur.get("platform_admin") or 0)) else 0,
                "last_activity_at": last_seen_by_uid.get(uid, ""),
            })

    if "pats" in scopes and _table_exists("api_tokens"):
        # Explicitly omit token_hash; use SQLite rowid as opaque subject_id.
        pat_rows = ten.q_raw(
            "SELECT rowid AS rid, client_id, kind, name, created_by, scopes, exp, last_used, created "
            "FROM api_tokens "
            "WHERE org_id = ? AND COALESCE(revoked, 0) = 0 "
            "ORDER BY rowid ASC",
            (oid,),
        )
        for pr in pat_rows:
            rid = int(pr["rid"])
            label = str(pr.get("name") or pr.get("client_id") or f"API Token #{rid}").strip()
            owner = str(pr.get("created_by") or pr.get("client_id") or "").strip()
            scopes_str = str(pr.get("scopes") or "").strip()
            exp_iso = _fmt_epoch_iso(pr.get("exp"))
            scope_desc = f"{scopes_str} (exp:{exp_iso})" if exp_iso else scopes_str
            last_act = str(pr.get("last_used") or pr.get("created") or "").strip()[:32]
            items.append({
                "subject_type": "api_pat",
                "subject_id": f"pat-{rid}",
                "subject_name": auto_evidence._scrub_str(label, max_len=160),
                "principal_username": auto_evidence._scrub_str(owner, max_len=120),
                "role_or_scopes": auto_evidence._scrub_str(scope_desc, max_len=300),
                "is_privileged": 1 if _is_privileged_pat(scopes_str) else 0,
                "last_activity_at": last_act,
            })

    if "directory" in scopes:
        if _table_exists("rbac_perms"):
            perm_rows = ten.q_raw(
                "SELECT username, perm, ts FROM rbac_perms WHERE org_id = ? ORDER BY username ASC, perm ASC",
                (oid,),
            )
            for rr in perm_rows:
                uname = str(rr.get("username") or "").strip()
                perm = str(rr.get("perm") or "").strip()
                if not uname or not perm:
                    continue
                items.append({
                    "subject_type": "directory_role",
                    "subject_id": f"rbac-{uname}-{perm}"[:120],
                    "subject_name": auto_evidence._scrub_str(f"{uname} ({perm})", max_len=160),
                    "principal_username": auto_evidence._scrub_str(uname, max_len=120),
                    "role_or_scopes": auto_evidence._scrub_str(f"rbac:{perm}", max_len=300),
                    "is_privileged": 1 if _is_privileged_role(perm) else 0,
                    "last_activity_at": str(rr.get("ts") or "")[:32],
                })

        if _table_exists("ad_dirs"):
            ad_rows = ten.q_raw(
                "SELECT id, name, bind_dn FROM ad_dirs WHERE org_id = ? ORDER BY name ASC, id ASC",
                (oid,),
            )
            for ar in ad_rows:
                aid = int(ar["id"])
                dname = str(ar.get("name") or f"Directory #{aid}").strip()
                bdn = str(ar.get("bind_dn") or "").strip()
                items.append({
                    "subject_type": "directory_role",
                    "subject_id": f"ad-dir-{aid}",
                    "subject_name": auto_evidence._scrub_str(f"Directory Bind: {dname}", max_len=160),
                    "principal_username": auto_evidence._scrub_str(bdn, max_len=120),
                    "role_or_scopes": "directory:ldap_bind",
                    "is_privileged": 1,
                    "last_activity_at": "",
                })

    return items


def create_campaign(
    org_id: int,
    *,
    title: str = "",
    cadence: str = "quarterly",
    scope_types: str = "users,pats,directory",
    due_date: str = "",
    notes: str = "",
    actor: str = "system",
    idem_key: str = "",
) -> dict[str, Any]:
    oid = int(org_id)
    clean_idem = (idem_key or "").strip()[:128]
    if clean_idem:
        existing = _q_one(
            "SELECT * FROM access_review_campaigns WHERE org_id=? AND idem_key=? ORDER BY id DESC LIMIT 1",
            (oid, clean_idem),
        )
        if existing:
            res = _format_campaign(existing)
            res["idempotent_replay"] = True
            return res

    cad = str(cadence or "quarterly").strip().lower()
    if cad not in VALID_CADENCES:
        raise ValueError(f"Unsupported cadence '{cad}'. Must be one of {', '.join(VALID_CADENCES)}.")

    scopes_norm = _normalize_scope_types(scope_types)
    ts = now()
    clean_title = auto_evidence._scrub_str(
        str(title or "").strip() or f"{cad.replace('_', ' ').title()} Privileged Access Review ({ts[:10]})",
        max_len=200,
    )
    clean_due = str(due_date or "").strip()[:32]
    if not clean_due:
        clean_due = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30)).strftime("%Y-%m-%d")
    clean_notes = auto_evidence._scrub_str(str(notes or "").strip(), max_len=2000)
    clean_actor = auto_evidence._scrub_str(str(actor or "system"), max_len=120)

    snap_items = _snapshot_org_entitlements(oid, scopes_norm)

    with db.conn() as c:
        cur = c.execute(
            "INSERT INTO access_review_campaigns("
            "org_id, title, cadence, scope_types, due_date, status, "
            "created_by, created_at, completed_by, completed_at, "
            "evidence_artifact_id, report_sha256, notes, idem_key"
            ") VALUES(?,?,?,?,?,'open',?,?,'','',NULL,'',?,?)",
            (oid, clean_title, cad, scopes_norm, clean_due, clean_actor, ts, clean_notes, clean_idem),
        )
        cid = int(cur.lastrowid)
        for it in snap_items:
            c.execute(
                "INSERT INTO access_review_items("
                "campaign_id, org_id, subject_type, subject_id, subject_name, "
                "principal_username, role_or_scopes, is_privileged, last_activity_at, "
                "decision, decided_by, decided_at, rationale, applied"
                ") VALUES(?,?,?,?,?,?,?,?,?,'pending','','','',0)",
                (
                    cid,
                    oid,
                    it["subject_type"],
                    it["subject_id"],
                    it["subject_name"],
                    it["principal_username"],
                    it["role_or_scopes"],
                    int(it["is_privileged"]),
                    it["last_activity_at"],
                ),
            )

    row = _q_one("SELECT * FROM access_review_campaigns WHERE org_id=? AND id=?", (oid, cid))
    res = _format_campaign(row)
    res["idempotent_replay"] = False
    return res


def add_directory_roster_item(
    org_id: int,
    campaign_id: int,
    *,
    subject_id: str = "",
    subject_name: str,
    principal_username: str = "",
    role_or_scopes: str = "",
    is_privileged: bool = False,
    last_activity_at: str = "",
) -> dict[str, Any]:
    oid = int(org_id)
    camp = _q_one(
        "SELECT * FROM access_review_campaigns WHERE org_id=? AND id=?",
        (oid, int(campaign_id)),
    )
    if not camp:
        raise ValueError("Access review campaign not found in organization scope.")
    if str(camp.get("status") or "") != "open":
        raise ValueError("Cannot add items to a completed access review campaign.")

    clean_name = auto_evidence._scrub_str(str(subject_name or "").strip(), max_len=200)
    if not clean_name:
        raise ValueError("subject_name is required.")
    clean_principal = auto_evidence._scrub_str(str(principal_username or "").strip(), max_len=120)
    clean_roles = auto_evidence._scrub_str(str(role_or_scopes or "").strip(), max_len=300)
    clean_sid = auto_evidence._scrub_str(
        str(subject_id or "").strip() or f"dir-{clean_principal or clean_name.lower().replace(' ', '-')}",
        max_len=120,
    )
    clean_last = auto_evidence._scrub_str(str(last_activity_at or "").strip(), max_len=64)
    priv_flag = 1 if (is_privileged or _is_privileged_role(clean_roles)) else 0

    with db.conn() as c:
        cur = c.execute(
            "INSERT INTO access_review_items("
            "campaign_id, org_id, subject_type, subject_id, subject_name, "
            "principal_username, role_or_scopes, is_privileged, last_activity_at, "
            "decision, decided_by, decided_at, rationale, applied"
            ") VALUES(?,?,'directory_role',?,?,?,?,?,?,'pending','','','',0)",
            (
                int(campaign_id),
                oid,
                clean_sid,
                clean_name,
                clean_principal,
                clean_roles,
                priv_flag,
                clean_last,
            ),
        )
        new_id = int(cur.lastrowid)

    row = _q_one("SELECT * FROM access_review_items WHERE org_id=? AND id=?", (oid, new_id))
    return _format_item(row)


def decide_item(
    org_id: int,
    item_id: int,
    *,
    decision: str,
    rationale: str = "",
    actor: str = "system",
    actor_user_id: Optional[int] = None,
    apply_revoke: bool = False,
) -> dict[str, Any]:
    oid = int(org_id)
    dec = str(decision or "").strip().lower()
    if dec not in DECIDABLE_DECISIONS:
        raise ValueError(f"Unsupported decision '{dec}'. Must be approved, revoked, or flagged.")

    row = _q_one("SELECT * FROM access_review_items WHERE org_id=? AND id=?", (oid, int(item_id)))
    if not row:
        raise ValueError("Access review item not found in organization scope.")

    camp = _q_one(
        "SELECT * FROM access_review_campaigns WHERE org_id=? AND id=?",
        (oid, int(row["campaign_id"])),
    )
    if not camp:
        raise ValueError("Parent access review campaign not found.")
    if str(camp.get("status") or "") != "open":
        raise ValueError("Cannot modify decisions on a completed access review campaign.")

    if dec == "approved" and _is_self_approval(row, actor=actor, actor_user_id=actor_user_id):
        raise SeparationOfDutiesError(
            "Separation of duties violation: reviewers cannot approve their own user account or API PAT."
        )

    applied = int(row.get("applied") or 0)
    if dec == "revoked" and apply_revoke:
        stype = str(row.get("subject_type") or "")
        sid = str(row.get("subject_id") or "")
        if stype == "api_pat" and sid.startswith("pat-") and sid[4:].isdigit():
            with db.conn() as c:
                c.execute(
                    "UPDATE api_tokens SET revoked=1 WHERE rowid=? AND org_id=?",
                    (int(sid[4:]), oid),
                )
            applied = 1
        elif stype == "user" and sid.startswith("user-") and sid[5:].isdigit():
            if _is_self_approval(row, actor=actor, actor_user_id=actor_user_id):
                raise SeparationOfDutiesError(
                    "Safety guard: reviewers cannot disable their own user account."
                )
            with db.conn() as c:
                c.execute(
                    "UPDATE users SET active=0 WHERE id=? AND username IN "
                    "(SELECT username FROM org_members WHERE org_id=?)",
                    (int(sid[5:]), oid),
                )
            applied = 1

    ts = now()
    clean_rat = auto_evidence._scrub_str(str(rationale or "").strip(), max_len=1000)
    clean_actor = auto_evidence._scrub_str(str(actor or "system"), max_len=120)

    with db.conn() as c:
        c.execute(
            "UPDATE access_review_items SET decision=?, decided_by=?, decided_at=?, rationale=?, applied=? "
            "WHERE org_id=? AND id=?",
            (dec, clean_actor, ts, clean_rat, applied, oid, int(item_id)),
        )

    updated = _q_one("SELECT * FROM access_review_items WHERE org_id=? AND id=?", (oid, int(item_id)))
    return _format_item(updated)


def complete_campaign(
    org_id: int,
    campaign_id: int,
    *,
    notes: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    """Complete an open access review campaign and emit SHA-256 NIST AC-2/AC-2(3)/AC-6 evidence."""
    oid = int(org_id)
    row = _q_one(
        "SELECT * FROM access_review_campaigns WHERE org_id=? AND id=?",
        (oid, int(campaign_id)),
    )
    if not row:
        raise ValueError("Access review campaign not found in organization scope.")
    if str(row.get("status") or "") == "completed":
        return _format_campaign(row)

    camp = _format_campaign(row)
    if camp["pending_items"] > 0:
        raise ValueError(
            f"Cannot complete campaign while {camp['pending_items']} item(s) remain pending."
        )

    ts = now()
    clean_actor = auto_evidence._scrub_str(str(actor or "system"), max_len=120)
    clean_notes = auto_evidence._scrub_str(str(notes or camp["notes"] or "").strip(), max_len=2000)

    report_payload = {
        "schema": "mmit.access_review_campaign.v1",
        "campaign_id": camp["id"],
        "org_id": oid,
        "title": camp["title"],
        "cadence": camp["cadence"],
        "scope_types": camp["scope_types"],
        "due_date": camp["due_date"],
        "created_by": camp["created_by"],
        "created_at": camp["created_at"],
        "completed_by": clean_actor,
        "completed_at": ts,
        "notes": clean_notes,
        "nist_controls": list(NIST_CONTROLS),
        "counts": {
            "items_total": camp["items_total"],
            "approved_items": camp["approved_items"],
            "revoked_items": camp["revoked_items"],
            "flagged_items": camp["flagged_items"],
            "privileged_items": camp["privileged_items"],
        },
        "items": [
            {
                "id": it["id"],
                "subject_type": it["subject_type"],
                "subject_id": it["subject_id"],
                "subject_name": it["subject_name"],
                "principal_username": it["principal_username"],
                "role_or_scopes": it["role_or_scopes"],
                "is_privileged": it["is_privileged"],
                "decision": it["decision"],
                "decided_by": it["decided_by"],
                "decided_at": it["decided_at"],
                "rationale": it["rationale"],
                "applied": it["applied"],
            }
            for it in camp["items"]
        ],
    }

    ev = auto_evidence.emit_operational_evidence(
        org_id=oid,
        event_type="access_review",
        source_id=f"access-review-campaign-{camp['id']}",
        title=f"Privileged Access Review Campaign: {camp['title']}"[:240],
        summary=(
            f"Completed {camp['cadence']} privileged access review "
            f"({camp['items_total']} items: {camp['approved_items']} approved, "
            f"{camp['revoked_items']} revoked, {camp['flagged_items']} flagged; "
            f"controls: {', '.join(NIST_CONTROLS)})."
        ),
        actor=clean_actor,
        controls=list(NIST_CONTROLS),
        payload=report_payload,
    )

    with db.conn() as c:
        c.execute(
            "UPDATE access_review_campaigns SET status='completed', completed_by=?, completed_at=?, "
            "evidence_artifact_id=?, report_sha256=?, notes=? WHERE org_id=? AND id=?",
            (
                clean_actor,
                ts,
                int(ev["evidence_artifact_id"]) if ev.get("evidence_artifact_id") else None,
                str(ev.get("sha256") or ""),
                clean_notes,
                oid,
                int(campaign_id),
            ),
        )

    updated = _q_one(
        "SELECT * FROM access_review_campaigns WHERE org_id=? AND id=?",
        (oid, int(campaign_id)),
    )
    res = _format_campaign(updated)
    res["evidence_event"] = ev
    return res


def load_campaign_for_orgs(campaign_id: int, allowed_orgs: Iterable[int]) -> Optional[dict[str, Any]]:
    allowed = {int(o) for o in allowed_orgs}
    row = _q_one("SELECT * FROM access_review_campaigns WHERE id=?", (int(campaign_id),))
    if not row or int(row["org_id"]) not in allowed:
        return None
    return _format_campaign(row)


def list_org_campaigns(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    status: str = "",
    cadence: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    org_ids = sorted({int(o) for o in allowed_orgs})
    if target_org is not None:
        if int(target_org) not in org_ids:
            return {"campaigns": [], "summary": _empty_summary()}
        org_ids = [int(target_org)]

    campaigns: list[dict[str, Any]] = []
    for oid in org_ids:
        rows = ten.q_raw(
            "SELECT * FROM access_review_campaigns WHERE org_id=? ORDER BY id DESC",
            (oid,),
        )
        for r in rows:
            camp = _format_campaign(r)
            if status and camp["status"] != status:
                continue
            if cadence and camp["cadence"] != cadence:
                continue
            if q_text:
                hay = f"{camp['title']} {camp['cadence']} {camp['created_by']} {camp['notes']}".lower()
                if q_text.lower() not in hay:
                    continue
            campaigns.append(camp)

    campaigns.sort(key=lambda c: (-c["id"],))
    summary = {
        "campaigns_total": len(campaigns),
        "open_campaigns": sum(1 for c in campaigns if c["status"] == "open"),
        "completed_campaigns": sum(1 for c in campaigns if c["status"] == "completed"),
        "items_total": sum(c["items_total"] for c in campaigns),
        "pending_items": sum(c["pending_items"] for c in campaigns),
        "approved_items": sum(c["approved_items"] for c in campaigns),
        "revoked_items": sum(c["revoked_items"] for c in campaigns),
        "flagged_items": sum(c["flagged_items"] for c in campaigns),
        "privileged_items": sum(c["privileged_items"] for c in campaigns),
        "evidence_emitted_campaigns": sum(1 for c in campaigns if c["evidence_artifact_id"]),
        "nist_controls": list(NIST_CONTROLS),
    }
    return {"campaigns": campaigns, "summary": summary}


# ---------------------------------------------------------------- Exports

def build_export_csv(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    status: str = "",
    cadence: str = "",
    q_text: str = "",
) -> str:
    data = list_org_campaigns(
        allowed_orgs,
        target_org=target_org,
        status=status,
        cadence=cadence,
        q_text=q_text,
    )
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = [
        "campaign_id", "org_id", "campaign_title", "cadence", "campaign_status",
        "due_date", "item_id", "subject_type", "subject_id", "subject_name",
        "principal_username", "role_or_scopes", "is_privileged", "last_activity_at",
        "decision", "decided_by", "decided_at", "rationale", "applied",
        "evidence_artifact_id", "report_sha256",
    ]
    w.writerow(cols)
    for camp in data["campaigns"]:
        if not camp["items"]:
            w.writerow([
                _csv_safe(camp["id"]), _csv_safe(camp["org_id"]), _csv_safe(camp["title"]),
                _csv_safe(camp["cadence"]), _csv_safe(camp["status"]), _csv_safe(camp["due_date"]),
                "", "", "", "", "", "", "", "", "", "", "", "", "",
                _csv_safe(camp["evidence_artifact_id"] or ""), _csv_safe(camp["report_sha256"]),
            ])
            continue
        for it in camp["items"]:
            w.writerow([
                _csv_safe(camp["id"]),
                _csv_safe(camp["org_id"]),
                _csv_safe(camp["title"]),
                _csv_safe(camp["cadence"]),
                _csv_safe(camp["status"]),
                _csv_safe(camp["due_date"]),
                _csv_safe(it["id"]),
                _csv_safe(it["subject_type"]),
                _csv_safe(it["subject_id"]),
                _csv_safe(it["subject_name"]),
                _csv_safe(it["principal_username"]),
                _csv_safe(it["role_or_scopes"]),
                "yes" if it["is_privileged"] else "no",
                _csv_safe(it["last_activity_at"]),
                _csv_safe(it["decision"]),
                _csv_safe(it["decided_by"]),
                _csv_safe(it["decided_at"]),
                _csv_safe(it["rationale"]),
                "yes" if it["applied"] else "no",
                _csv_safe(camp["evidence_artifact_id"] or ""),
                _csv_safe(camp["report_sha256"]),
            ])
    return buf.getvalue()


def build_export_json(
    allowed_orgs: Iterable[int],
    *,
    target_org: Optional[int] = None,
    status: str = "",
    cadence: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    data = list_org_campaigns(
        allowed_orgs,
        target_org=target_org,
        status=status,
        cadence=cadence,
        q_text=q_text,
    )
    payload: dict[str, Any] = {
        "schema": "mmit.access_reviews.export.v1",
        "generated_at": now(),
        "nist_controls": list(NIST_CONTROLS),
        "summary": data["summary"],
        "campaigns": data["campaigns"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def build_campaign_pdf(campaign: dict[str, Any], *, actor: str = "system") -> bytes:
    """Build an offline ReportLab PDF Privileged Access Review Report (NIST AC-2(3) / AC-6)."""
    cols = [
        SimpleNamespace(key="subject_type", label="Type", type="text", width=65),
        SimpleNamespace(key="subject_name", label="Subject", type="text", width=120),
        SimpleNamespace(key="principal_username", label="Principal", type="text", width=85),
        SimpleNamespace(key="role_or_scopes", label="Role / Scopes", type="text", width=130),
        SimpleNamespace(key="privileged", label="Priv", type="text", width=35),
        SimpleNamespace(key="decision", label="Decision", type="text", width=60),
        SimpleNamespace(key="decided_by", label="Reviewer", type="text", width=75),
        SimpleNamespace(key="rationale", label="Rationale", type="text", width=110),
    ]
    rows = [
        {
            "subject_type": it["subject_type"],
            "subject_name": it["subject_name"],
            "principal_username": it["principal_username"] or "-",
            "role_or_scopes": it["role_or_scopes"] or "-",
            "privileged": "Yes" if it["is_privileged"] else "No",
            "decision": it["decision"],
            "decided_by": it["decided_by"] or "-",
            "rationale": it["rationale"] or "-",
        }
        for it in campaign.get("items", [])
    ]
    digest = str(campaign.get("report_sha256") or "") or hashlib.sha256(
        json.dumps(campaign, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    ts = now()
    filters_desc = [
        f"Campaign #{campaign['id']} ({campaign['cadence']}) — Status: {campaign['status']}",
        f"Scope: {campaign['scope_types']} | Due: {campaign['due_date'] or '-'}",
        (
            f"Items: {campaign['items_total']} total "
            f"({campaign['approved_items']} approved, {campaign['revoked_items']} revoked, "
            f"{campaign['flagged_items']} flagged, {campaign['pending_items']} pending; "
            f"{campaign['privileged_items']} privileged)"
        ),
        (
            f"NIST Controls: {', '.join(NIST_CONTROLS)} | "
            f"Evidence Vault Artifact: {campaign['evidence_artifact_id'] or 'pending'}"
        ),
        f"Completed By: {campaign['completed_by'] or '-'} at {campaign['completed_at'] or '-'}",
    ]
    if campaign.get("notes"):
        filters_desc.append(f"Notes: {campaign['notes'][:180]}")

    meta = {
        "title": f"Privileged Access Review (NIST AC-2(3) / AC-6) — {campaign['title']}",
        "key": f"access-review-campaign-{campaign['id']}",
        "version": getattr(_main, "VERSION", "0.59.0-beta.1"),
        "build": getattr(_main, "BUILD", "dev"),
        "user": actor,
        "generated_utc": ts,
        "generated_local": ts,
        "filters": filters_desc,
        "count": len(rows),
        "truncated": False,
        "marking": "",
        "digest": digest,
    }
    return exports_pdf.build(cols, rows, meta)


# ---------------------------------------------------------------- Web UI Routes

@router.get("/security/access-reviews", response_class=HTMLResponse)
def ui_access_reviews(
    request: Request,
    org_id: str = "",
    campaign_id: str = "",
    status: str = "",
    cadence: str = "",
    q: str = "",
    msg: str = "",
    err: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, org_choices = _resolve_web_org(u, req_oid)

    st_clean = status.strip().lower() if status.strip().lower() in VALID_CAMPAIGN_STATUSES else ""
    cad_clean = cadence.strip().lower() if cadence.strip().lower() in VALID_CADENCES else ""
    q_clean = q.strip()[:120]

    data = list_org_campaigns(
        {active_org},
        target_org=active_org,
        status=st_clean,
        cadence=cad_clean,
        q_text=q_clean,
    )

    selected_campaign = None
    if str(campaign_id or "").isdigit():
        selected_campaign = load_campaign_for_orgs(int(campaign_id), {active_org})
    if selected_campaign is None and data["campaigns"]:
        selected_campaign = data["campaigns"][0]

    return render(
        request,
        "access_reviews.html",
        u,
        active_org=active_org,
        org_choices=org_choices,
        can_write=_can_write(u),
        campaigns=data["campaigns"],
        summary=data["summary"],
        selected_campaign=selected_campaign,
        status=st_clean,
        cadence=cad_clean,
        q=q_clean,
        cadences=VALID_CADENCES,
        statuses=VALID_CAMPAIGN_STATUSES,
        decisions=DECIDABLE_DECISIONS,
        msg=msg,
        err=err,
    )


@router.post("/security/access-reviews/campaigns")
def ui_create_campaign(
    request: Request,
    org_id: str = Form(default=""),
    title: str = Form(default=""),
    cadence: str = Form(default="quarterly"),
    scope_users: str = Form(default=""),
    scope_pats: str = Form(default=""),
    scope_directory: str = Form(default=""),
    due_date: str = Form(default=""),
    notes: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    picked = []
    if str(scope_users).strip().lower() in ("1", "true", "yes", "on", "users"):
        picked.append("users")
    if str(scope_pats).strip().lower() in ("1", "true", "yes", "on", "pats"):
        picked.append("pats")
    if str(scope_directory).strip().lower() in ("1", "true", "yes", "on", "directory"):
        picked.append("directory")
    scopes_csv = ",".join(picked) if picked else "users,pats,directory"
    try:
        camp = create_campaign(
            active_org,
            title=title,
            cadence=cadence,
            scope_types=scopes_csv,
            due_date=due_date,
            notes=notes,
            actor=str(u.get("username") or "user"),
        )
        audit(
            u,
            "security.access_reviews.campaign_create",
            target=f"campaign={camp['id']} items={camp['items_total']} org={active_org}",
        )
    except ValueError as exc:
        return RedirectResponse(f"/security/access-reviews?org_id={active_org}&err={exc}", status_code=303)
    return RedirectResponse(
        f"/security/access-reviews?org_id={active_org}&campaign_id={camp['id']}&msg=Campaign+created",
        status_code=303,
    )


@router.post("/security/access-reviews/campaigns/{campaign_id}/directory-item")
def ui_add_directory_item(
    campaign_id: int,
    request: Request,
    org_id: str = Form(default=""),
    subject_id: str = Form(default=""),
    subject_name: str = Form(default=""),
    principal_username: str = Form(default=""),
    role_or_scopes: str = Form(default=""),
    is_privileged: str = Form(default=""),
    last_activity_at: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    try:
        item = add_directory_roster_item(
            active_org,
            campaign_id,
            subject_id=subject_id,
            subject_name=subject_name,
            principal_username=principal_username,
            role_or_scopes=role_or_scopes,
            is_privileged=str(is_privileged).strip().lower() in ("1", "true", "yes", "on"),
            last_activity_at=last_activity_at,
        )
        audit(
            u,
            "security.access_reviews.directory_item_add",
            target=f"campaign={campaign_id} item={item['id']} org={active_org}",
        )
    except ValueError as exc:
        return RedirectResponse(
            f"/security/access-reviews?org_id={active_org}&campaign_id={campaign_id}&err={exc}",
            status_code=303,
        )
    return RedirectResponse(
        f"/security/access-reviews?org_id={active_org}&campaign_id={campaign_id}&msg=Directory+roster+item+added",
        status_code=303,
    )


@router.post("/security/access-reviews/items/{item_id}/decide")
def ui_decide_item(
    item_id: int,
    request: Request,
    org_id: str = Form(default=""),
    campaign_id: str = Form(default=""),
    decision: str = Form(...),
    rationale: str = Form(default=""),
    apply_revoke: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    actor = str(u.get("username") or "user")
    actor_uid = int(u["id"]) if u.get("id") is not None else None
    try:
        item = decide_item(
            active_org,
            item_id,
            decision=decision,
            rationale=rationale,
            actor=actor,
            actor_user_id=actor_uid,
            apply_revoke=str(apply_revoke).strip().lower() in ("1", "true", "yes", "on"),
        )
        audit(
            u,
            "security.access_reviews.item_decide",
            target=f"campaign={item['campaign_id']} item={item['id']} decision={item['decision']} applied={int(item['applied'])} org={active_org}",
        )
    except SeparationOfDutiesError as exc:
        audit(
            u,
            "security.access_reviews.sod_violation",
            target=f"item={item_id} actor={actor} org={active_org}",
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404 if "not found" in str(exc).lower() else 400, detail=str(exc))

    cid = item["campaign_id"] if not str(campaign_id).isdigit() else int(campaign_id)
    return RedirectResponse(
        f"/security/access-reviews?org_id={active_org}&campaign_id={cid}&msg=Decision+recorded",
        status_code=303,
    )


@router.post("/security/access-reviews/campaigns/{campaign_id}/complete")
def ui_complete_campaign(
    campaign_id: int,
    request: Request,
    org_id: str = Form(default=""),
    notes: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    try:
        camp = complete_campaign(
            active_org,
            campaign_id,
            notes=notes,
            actor=str(u.get("username") or "user"),
        )
        audit(
            u,
            "security.access_reviews.campaign_complete",
            target=f"campaign={campaign_id} artifact={camp['evidence_artifact_id']} org={active_org}",
        )
    except ValueError as exc:
        if "not found" in str(exc).lower():
            raise HTTPException(status_code=404, detail=str(exc))
        raise HTTPException(status_code=400, detail=str(exc))
    return RedirectResponse(
        f"/security/access-reviews?org_id={active_org}&campaign_id={campaign_id}&msg=Campaign+completed+and+AC-2/AC-6+evidence+emitted",
        status_code=303,
    )


@router.get("/security/access-reviews/export.csv")
def ui_export_csv(
    org_id: str = "",
    status: str = "",
    cadence: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    body = build_export_csv(
        {active_org},
        target_org=active_org,
        status=status.strip().lower() if status.strip().lower() in VALID_CAMPAIGN_STATUSES else "",
        cadence=cadence.strip().lower() if cadence.strip().lower() in VALID_CADENCES else "",
        q_text=q.strip()[:120],
    )
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="privileged-access-reviews.csv"'},
    )


@router.get("/security/access-reviews/export.json")
def ui_export_json(
    org_id: str = "",
    status: str = "",
    cadence: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    payload = build_export_json(
        {active_org},
        target_org=active_org,
        status=status.strip().lower() if status.strip().lower() in VALID_CAMPAIGN_STATUSES else "",
        cadence=cadence.strip().lower() if cadence.strip().lower() in VALID_CADENCES else "",
        q_text=q.strip()[:120],
    )
    return JSONResponse(
        payload,
        headers={"Content-Disposition": 'attachment; filename="privileged-access-reviews.json"'},
    )


@router.get("/security/access-reviews/campaigns/{campaign_id}/report.pdf")
def ui_export_campaign_pdf(
    campaign_id: int,
    org_id: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    req_oid = int(org_id) if str(org_id or "").isdigit() else None
    active_org, _ = _resolve_web_org(u, req_oid)
    camp = load_campaign_for_orgs(campaign_id, {active_org})
    if not camp:
        raise HTTPException(status_code=404, detail="Access review campaign not found in organization scope")
    pdf_bytes = build_campaign_pdf(camp, actor=str(u.get("username") or "user"))
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="access-review-campaign-{campaign_id}.pdf"'},
    )


# ---------------------------------------------------------------- REST API v1

@router.get("/api/v1/security/access-reviews")
def api_list_access_reviews(
    request: Request,
    org_id: Optional[int] = None,
    status: str = "",
    cadence: str = "",
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
    if not allowed:
        raise ApiError(403, "forbidden", "No organizations allowed for this token")
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    st_clean = (status or "").strip().lower()
    if st_clean and st_clean not in VALID_CAMPAIGN_STATUSES:
        raise ApiError(400, "invalid_parameter", f"Unsupported status '{st_clean}'")
    cad_clean = (cadence or "").strip().lower()
    if cad_clean and cad_clean not in VALID_CADENCES:
        raise ApiError(400, "invalid_parameter", f"Unsupported cadence '{cad_clean}'")

    data = list_org_campaigns(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        status=st_clean,
        cadence=cad_clean,
        q_text=(q or "").strip()[:120],
    )
    resp = apiq.listing_py(
        request,
        tok,
        "access_reviews",
        data["campaigns"],
        COLS_ACCESS_REVIEWS,
        KEEP_ACCESS_REVIEWS,
    )
    payload = json.loads(resp.body)
    payload["summary"] = data["summary"]
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


@router.post("/api/v1/security/access-reviews")
def api_mutate_access_reviews(
    request: Request,
    body: AccessReviewActionIn,
    org_id: Optional[int] = None,
):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = {int(o) for o in apiq.allowed_orgs(tok)}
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
    actor = str(tok.get("created_by") or "").strip()
    if not actor and tok.get("client_id"):
        _cli = _q_one("SELECT created_by, name FROM api_clients WHERE client_id=?", (str(tok["client_id"]),))
        if _cli:
            actor = str(_cli.get("created_by") or _cli.get("name") or "").strip()
    if not actor:
        actor = str(tok.get("name") or tok.get("client_id") or "api")
    act = str(body.action or "create_campaign").strip().lower()

    replayed = False
    try:
        if act == "create_campaign":
            res = create_campaign(
                target_org,
                title=body.title,
                cadence=body.cadence,
                scope_types=body.scope_types,
                due_date=body.due_date,
                notes=body.notes,
                actor=f"token:{actor}",
                idem_key=idem_key,
            )
            replayed = bool(res.get("idempotent_replay"))
            out: dict[str, Any] = {"action": act, "campaign": res, "idempotent_replay": replayed}
        elif act == "add_directory_item":
            if body.campaign_id is None:
                raise ValueError("campaign_id is required for action='add_directory_item'.")
            item = add_directory_roster_item(
                target_org,
                int(body.campaign_id),
                subject_id=body.subject_id,
                subject_name=body.subject_name,
                principal_username=body.principal_username,
                role_or_scopes=body.role_or_scopes,
                is_privileged=bool(body.is_privileged),
                last_activity_at=body.last_activity_at,
            )
            out = {"action": act, "item": item, "idempotent_replay": False}
        elif act == "decide_item":
            if body.item_id is None:
                raise ValueError("item_id is required for action='decide_item'.")
            item = decide_item(
                target_org,
                int(body.item_id),
                decision=body.decision,
                rationale=body.rationale,
                actor=actor,
                apply_revoke=bool(body.apply_revoke),
            )
            out = {"action": act, "item": item, "idempotent_replay": False}
        else:
            raise ValueError(
                f"Unsupported action '{act}'. Must be create_campaign, add_directory_item, or decide_item "
                "(final campaign completion and attestation is human-in-UI)."
            )
    except SeparationOfDutiesError as exc:
        raise ApiError(403, "separation_of_duties", str(exc))
    except ValueError as exc:
        raise ApiError(422, "invalid_input", str(exc))

    apiq.log_read(tok, "security/access-reviews", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
    return JSONResponse(out, status_code=200 if replayed else 201, headers=hdrs)


migrate()


def audit_quarterly_access_review_sod() -> dict:
    """SOX, NIST SP 800-53 AC-2(3) & ISO 27001 A.9.2.5 Quarterly Access Review & Self-Certification SoD Auditor."""
    from datetime import date, datetime, timezone
    from ..db import q as _q

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    today = now_dt.date()

    try:
        campaigns = _q("SELECT id, title, due_date, status FROM access_review_campaigns")
    except Exception:
        campaigns = []
    try:
        items = _q("SELECT id, campaign_id, subject_name, principal_username, decision, decided_by, applied FROM access_review_items")
    except Exception:
        items = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append({"severity": severity, "control": control, "code": code, "resource": resource, "detail": detail, "remediation": remediation})

    for c in campaigns:
        st = str(c.get("status") or "open").strip().lower()
        due = str(c.get("due_date") or "").strip()[:10]
        if st not in ("completed", "closed", "archived") and due:
            try:
                if today > date.fromisoformat(due):
                    _add("high", "NIST AC-2(3) / SOX ITGC", "ACCESS_REVIEW_CAMPAIGN_OVERDUE", f"access_review_campaign:{c.get('id')}",
                         f"Access review campaign '{c.get('title')}' is overdue past {due} (status={st}).",
                         "Complete all pending access certifications and close the quarterly review campaign.")
            except Exception:
                pass

    for it in items:
        prin = str(it.get("principal_username") or "").strip().lower()
        dec_by = str(it.get("decided_by") or "").strip().lower()
        dec = str(it.get("decision") or "pending").strip().lower()
        if prin and dec_by and prin == dec_by and dec_by != "system":
            _add("critical", "NIST AC-5 / SOX SoD", "ACCESS_REVIEW_SOD_SELF_CERT", f"access_review_item:{it.get('id')}",
                 f"Access review item #{it.get('id')} ({it.get('subject_name')}) was self-certified by '{prin}'.",
                 "Re-certify the entitlement via an independent manager or system owner.")
        if dec in ("revoke", "revoked", "remove") and not int(it.get("applied") or 0):
            _add("critical", "NIST AC-2(3) / ISO 27001 A.9.2.5", "ACCESS_REVIEW_REVOKE_UNAPPLIED", f"access_review_item:{it.get('id')}",
                 f"Revocation decision for '{it.get('subject_name')}' has not been applied (applied=0).",
                 "Execute the revocation immediately across directory/PAT stores and mark applied=1.")

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    return {
        "audited_at": now_iso,
        "frameworks": ["NIST SP 800-53 AC-2(3) / AC-5", "SOX 404 ITGC Access Recertification", "ISO 27001 A.9.2.5"],
        "summary": {"score": score, "grade": grade, "campaigns_audited": len(campaigns), "items_audited": len(items), "findings_total": len(findings), "severity_counts": sev_counts},
        "findings": findings,
    }


def _quarterly_access_review_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Quarterly Access Review & Self-Certification SoD Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** campaigns={s['campaigns_audited']}, items={s['items_audited']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "", "| Severity | Control | Code | Resource | Detail |", "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | AC-2(3) / AC-5 | CLEAN | access_reviews | Zero overdue campaigns, self-certifications, or unapplied revocations |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/quarterly-access-review-audit")
def api_quarterly_access_review_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require, user
    from . import apiq
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        require(user(request), "Admin", "ISSO", "Auditor", "Server", "Network")
    report = audit_quarterly_access_review_sod()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_quarterly_access_review_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
