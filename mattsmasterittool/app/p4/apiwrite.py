"""Targeted write API (B-15): narrow, per-tenant-gated POST/PATCH endpoints for external tools.

* Per-tenant toggles (OFF by default, fail-closed 403 write_api_disabled): each customer enables
  only the write scopes it wants outside tools to use (assets:write, changes:write, findings:write,
  tickets:write) on /apitokens.
* Optimistic concurrency: every PATCH requires If-Match (428 when missing, 412 when stale) against
  the canonical ETag returned by GET/POST/PATCH.
* Idempotency: every POST requires Idempotency-Key (replayed to the same key; 409 across keys).
* No DELETE routes. Verdicts, approvals, e-signatures, settings, finance, roles and users are never
  writable over this API.
"""
from __future__ import annotations
import hashlib, ipaddress, json, re
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import JSONResponse
from .. import db
from ..db import q, ex, now
from ..main import user, audit
from ..main_p2 import go
from . import tenancy as ten, apiq, cfgredact

router = APIRouter()

# Register/refine write scopes (alphabetical descriptions in UI come from sorted ten.SCOPES)
ten.SCOPES.update({
    "assets:write": "Create and update assets (allow-listed fields)",
    "changes:write": "Create and update changes and attach implementation evidence",
    "findings:write": "Push scanner findings (bulk) and mark findings fixed or reopened",
    "tickets:write": "Create and update tickets and add notes",
})

WRITE_TOGGLE_SCOPES = (
    ("assets:write", "Let outside tools update assets"),
    ("changes:write", "Let outside tools create and update changes"),
    ("findings:write", "Let outside tools push and update findings"),
    ("tickets:write", "Let outside tools update tickets"),
)
_TOGGLE_KEYS = frozenset(k for k, _ in WRITE_TOGGLE_SCOPES)

DEFAULT_WRITE_RATE = 120
_SOURCE_RX = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_DT_RX = re.compile(r"^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_write_toggles(
  org_id INTEGER NOT NULL,
  scope TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT,
  updated_ts TEXT,
  PRIMARY KEY(org_id, scope)
);
"""


def migrate():
    ten._ensure_col("changes", "impl_result", "TEXT")
    ten._ensure_col("assets", "external_id", "TEXT")


def tick():
    pass


def start():
    pass


# ---------------------------------------------------------------- per-tenant toggles & write rate limit
def write_enabled(org_id: int | None, scope: str) -> bool:
    if org_id is None or scope not in _TOGGLE_KEYS:
        return False
    row = ten.q_raw("SELECT enabled FROM api_write_toggles WHERE org_id=? AND scope=?", (int(org_id), scope))
    return bool(row and row[0]["enabled"])


def require_write_enabled(org_id: int | None, scope: str):
    if not write_enabled(org_id, scope):
        raise apiq.ApiError(
            403,
            "write_api_disabled",
            f"Write API for {scope} is turned off for this customer; enable it on API keys",
        )


def set_write_toggle(org_id: int, scope: str, enabled: bool, who: str):
    if scope not in _TOGGLE_KEYS:
        raise ValueError(f"unknown write toggle scope: {scope}")
    ex(
        "INSERT INTO api_write_toggles(org_id, scope, enabled, updated_by, updated_ts) VALUES(?,?,?,?,?) "
        "ON CONFLICT(org_id, scope) DO UPDATE SET enabled=excluded.enabled, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts",
        (int(org_id), scope, 1 if enabled else 0, who, now()),
    )


def toggles_for_orgs(org_ids) -> dict[int, dict[str, bool]]:
    ids = [int(i) for i in org_ids]
    out = {i: {k: False for k, _ in WRITE_TOGGLE_SCOPES} for i in ids}
    if not ids:
        return out
    for r in ten.q_raw("SELECT org_id, scope, enabled FROM api_write_toggles WHERE org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps(list(ids)),)):
        if r["org_id"] in out and r["scope"] in out[r["org_id"]]:
            out[r["org_id"]][r["scope"]] = bool(r["enabled"])
    return out


def write_rate_per_min() -> int:
    return apiq._cfg_int("api_write_rate_per_min", "MMIT_API_WRITE_RATE_PER_MIN", DEFAULT_WRITE_RATE, 5, 100000)


def _check_write_rate(request: Request, tok: dict):
    lim = write_rate_per_min()
    allowed, rem, rst, _cnt = apiq._hit("w:" + tok["token_hash"][:12], lim)
    if not allowed:
        wait = max(1, int(rst - __import__("time").time()))
        raise apiq.ApiError(429, "rate_limited", f"Write rate limit ({lim}/minute per key) exceeded", {"Retry-After": str(wait)})


def _req_ip(request: Request) -> str:
    return ((request.client.host if request.client else "") or "unknown")[:64]


def _audit_write(request: Request, tok: dict, action: str, org_id: int | None):
    apiq.log_write(tok, f"{action} [ip={_req_ip(request)}]", org_id)


# ---------------------------------------------------------------- canonical ETags & If-Match
def _etag(kind: str, fields: dict) -> str:
    blob = (kind + ":" + json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str)).encode()
    return '"' + hashlib.sha256(blob).hexdigest()[:32] + '"'


def ticket_etag(row: dict) -> str:
    return _etag("ticket", {k: row.get(k) for k in ("id", "title", "description", "priority", "status", "assignee", "group_name", "closed", "org_id")})


def change_etag(row: dict) -> str:
    return _etag("change", {k: row.get(k) for k in ("id", "title", "description", "change_type", "risk", "status", "start", "end", "backout", "impl_result", "close_code", "org_id")})


def asset_etag(row: dict) -> str:
    return _etag("asset", {k: row.get(k) for k in ("id", "name", "type", "vendor", "model", "os_version", "serial", "external_id", "ip", "site", "owner_group", "criticality", "status", "lifecycle_state", "org_id")})


def finding_etag(row: dict) -> str:
    return _etag("finding", {k: row.get(k) for k in ("id", "asset_id", "source", "ref", "title", "severity", "status", "cve", "port", "disposition")})


def require_if_match(request: Request, current_etag: str):
    raw = (request.headers.get("if-match") or "").strip()
    if not raw:
        raise apiq.ApiError(428, "precondition_required", "Send an If-Match header with the current ETag from GET before updating")
    tags = []
    for part in raw.split(","):
        p = part.strip()
        if p.startswith("W/"):
            p = p[2:].strip()
        if p:
            tags.append(p)
    if current_etag not in tags:
        raise apiq.ApiError(412, "precondition_failed", "ETag does not match the current record; fetch the latest version and retry")


# ---------------------------------------------------------------- column definitions for OpenAPI & allow-trees
COLS_TICKET_NOTE = [
    ("id", "Note ID", "int"),
    ("ticket_id", "Ticket ID", "int"),
    ("ts", "Created time", "datetime"),
    ("author", "Author"),
    ("note", "Note text"),
    ("visibility", "Visibility (internal or customer)"),
    ("org_id", "Customer", "int"),
]

COLS_CHANGE_DETAIL = apiq.COLS_CHANGES + [
    ("change_key", "Key"),
    ("description", "Description"),
    ("backout", "Backout plan"),
    ("impl_result", "Implementation result"),
    ("close_code", "Close code"),
]

COLS_CHANGE_EVIDENCE = [
    ("id", "Evidence note ID", "int"),
    ("change_id", "Change ID", "int"),
    ("ts", "Recorded time", "datetime"),
    ("author", "Author"),
    ("kind", "Entry kind"),
    ("summary", "Summary"),
    ("result", "Result (pass, fail, info)"),
    ("source", "External tool source"),
    ("org_id", "Customer", "int"),
]

COLS_FINDING_DETAIL = apiq.COLS_FINDINGS + [
    ("source", "Scanner source"),
    ("ref", "Scanner rule/plugin reference"),
    ("cve", "CVE"),
    ("port", "Port"),
    ("last_seen", "Last seen", "datetime"),
    ("org_id", "Customer", "int"),
]

COLS_FINDINGS_BULK = [
    ("source", "Scanner source"),
    ("org_id", "Customer", "int"),
    ("created", "Findings created", "int"),
    ("updated", "Findings updated", "int"),
    ("reopened", "Findings reopened", "int"),
    ("ids", "Affected finding IDs", "list_int"),
]


# ---------------------------------------------------------------- Pydantic models (extra="forbid" everywhere)
def _models():
    from pydantic import BaseModel, ConfigDict, Field
    from typing import Literal, Optional

    class TicketPatchIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        status: Optional[Literal["Open", "In Progress", "Waiting", "Resolved", "Closed"]] = Field(None, description="Ticket status (use Closed/Resolved to close, Open/In Progress to reopen)")
        assignee: Optional[str] = Field(None, max_length=80, description="Assignee username (empty string clears assignee)")
        priority: Optional[Literal["P1", "P2", "P3", "P4"]] = Field(None, description="Ticket priority")
        group_name: Optional[str] = Field(None, max_length=40, description="Resolver group")

    class TicketNoteIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        note: str = Field(min_length=1, max_length=20000, description="Work note or update text")
        visibility: Literal["internal", "customer"] = Field("internal", description="Note visibility")

    class ChangeIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        title: str = Field(min_length=1, max_length=150, description="Short description")
        description: str = Field("", max_length=20000, description="Change description")
        change_type: Literal["Normal", "Standard", "Emergency"] = Field("Normal", description="Change type")
        risk: Literal["Low", "Medium", "High"] = Field("Medium", description="Risk level")
        start: Optional[str] = Field(None, max_length=32, description="Planned start (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")
        end: Optional[str] = Field(None, max_length=32, description="Planned end (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")
        backout: str = Field("", max_length=10000, description="Backout plan")
        ticket_id: Optional[int] = Field(None, ge=1, description="Optional linked ticket ID")
        org_id: Optional[int] = Field(None, ge=1, description="Customer; defaults to the token's customer")

    class ChangePatchIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        status: Optional[Literal["Draft", "Scheduled", "In Progress", "Completed", "Failed - Backed Out", "Cancelled"]] = Field(
            None, description="Implementation status (Approved and Rejected are human-only and never writable over the API)"
        )
        impl_result: Optional[str] = Field(None, max_length=4000, description="Implementation result summary")
        close_code: Optional[Literal["Successful", "Successful with issues", "Backed out", "Failed", "Cancelled"]] = Field(None, description="Close code")
        start: Optional[str] = Field(None, max_length=32, description="Planned start (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")
        end: Optional[str] = Field(None, max_length=32, description="Planned end (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")

    class ChangeEvidenceIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        summary: str = Field(min_length=1, max_length=200, description="Short evidence summary")
        details: str = Field(min_length=1, max_length=20000, description="Implementation log or verification output (secrets are masked)")
        source: str = Field("", max_length=80, description="External tool name (e.g. ansible, itential, servicenow)")
        result: Literal["pass", "fail", "info"] = Field("info", description="Verification outcome")

    class AssetPatchIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        name: Optional[str] = Field(None, min_length=1, max_length=120, description="Asset name / hostname")
        type: Optional[str] = Field(None, max_length=60)
        vendor: Optional[str] = Field(None, max_length=80)
        model: Optional[str] = Field(None, max_length=80)
        os_version: Optional[str] = Field(None, max_length=80)
        serial: Optional[str] = Field(None, max_length=80)
        external_id: Optional[str] = Field(None, max_length=120, description="External CMDB / MDM identifier")
        ip: Optional[str] = Field(None, max_length=45, description="IPv4 or IPv6 address")
        site: Optional[str] = Field(None, max_length=80)
        owner_group: Optional[str] = Field(None, max_length=40, description="Owner resolver group")
        criticality: Optional[Literal["High", "Medium", "Low"]] = Field(None)
        status: Optional[Literal["up", "down", "unknown", "retired"]] = Field(None)

    class FindingItemIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        asset_id: int = Field(ge=1, description="Target asset ID")
        ref: str = Field(min_length=1, max_length=120, description="Scanner plugin or rule ID")
        title: str = Field(min_length=1, max_length=240, description="Finding title")
        severity: Literal["Critical", "High", "Medium", "Low", "Info"] = Field(description="Severity")
        cve: Optional[str] = Field(None, max_length=40, description="CVE identifier")
        port: Optional[str] = Field(None, max_length=40, description="Port or service")
        solution: Optional[str] = Field(None, max_length=4000, description="Remediation guidance")
        evidence: Optional[str] = Field(None, max_length=4000, description="Scanner output (secrets are masked)")

    class FindingsBulkIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        source: str = Field(min_length=1, max_length=40, description="Scanner source tag (e.g. tenable, qualys, crowdstrike, defender)")
        org_id: Optional[int] = Field(None, ge=1, description="Customer; defaults to the token's customer")
        items: list[FindingItemIn] = Field(min_length=1, max_length=200, description="Findings to upsert (1 to 200 per request)")

    class FindingPatchIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        status: Literal["Fixed", "Reopened", "Open"] = Field(description="New finding status (Fixed or Reopened/Open only; compliance verdicts are never writable)")
        note: Optional[str] = Field(None, max_length=2000, description="Optional audit note")

    return TicketPatchIn, TicketNoteIn, ChangeIn, ChangePatchIn, ChangeEvidenceIn, AssetPatchIn, FindingItemIn, FindingsBulkIn, FindingPatchIn


TicketPatchIn, TicketNoteIn, ChangeIn, ChangePatchIn, ChangeEvidenceIn, AssetPatchIn, FindingItemIn, FindingsBulkIn, FindingPatchIn = _models()


# ---------------------------------------------------------------- helpers
def _check_dt(val: str | None, field: str) -> str | None:
    if val is None:
        return None
    s = val.strip()
    if not s:
        return None
    if not _DT_RX.match(s):
        raise apiq.ApiError(422, "validation_error", [{"loc": ["body", field], "msg": "expected YYYY-MM-DD or YYYY-MM-DD HH:MM:SS", "type": "value_error"}])
    return s.replace("T", " ")


def _ticket_row(tid: int):
    return q(
        "SELECT id, ticket_key, title, description, requester, group_name, assignee, priority, status, created, due, closed, change_id, asset_id, org_id "
        "FROM tickets WHERE id=?",
        (tid,),
        one=True,
    )


def _change_row(cid: int):
    return q(
        "SELECT id, change_key, title, description, change_type, risk, requester, start, end, status, backout, impl_result, close_code, ticket_id, org_id "
        "FROM changes WHERE id=?",
        (cid,),
        one=True,
    )


def _finding_row(fid: int):
    return q(
        "SELECT f.id, f.asset_id, a.name asset, f.source, f.ref, f.title, f.severity, f.status, f.cve, f.port, f.first_seen, f.last_seen, f.disposition, a.org_id "
        "FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?",
        (fid,),
        one=True,
    )


def _asset_raw_row(aid: int):
    return q(
        "SELECT id, name, type, vendor, model, os_version, serial, external_id, ip, site, owner_group, criticality, status, lifecycle_state, last_seen, updated_ts, org_id "
        "FROM assets WHERE id=?",
        (aid,),
        one=True,
    )


def _asset_view(aid: int, allowed):
    sql, args = apiq._asset_sql_args(allowed)
    return q(sql + " WHERE id=?", tuple(args) + (aid,))


def _resolve_asset(aid_key: str, allowed) -> dict:
    s = (aid_key or "").strip()
    if not s:
        raise apiq.ApiError(404, "not_found", "Asset not found")
    if s.isdigit():
        row = _asset_raw_row(int(s))
        if not row or row["org_id"] not in allowed:
            raise apiq.ApiError(404, "not_found", "Asset not found")
        return row
    col, val = None, s
    for prefix, cname in (("serial:", "serial"), ("hostname:", "name"), ("external:", "external_id"), ("external_id:", "external_id")):
        if s.lower().startswith(prefix):
            col, val = cname, s[len(prefix):].strip()
            break
    if not val:
        raise apiq.ApiError(404, "not_found", "Asset not found")
    _ASSET_LOOKUP_SQL = {
        "external_id": "SELECT id, name, type, vendor, model, os_version, serial, external_id, ip, site, owner_group, criticality, status, lifecycle_state, last_seen, updated_ts, org_id FROM assets WHERE external_id=?",
        "serial": "SELECT id, name, type, vendor, model, os_version, serial, external_id, ip, site, owner_group, criticality, status, lifecycle_state, last_seen, updated_ts, org_id FROM assets WHERE serial=?",
        "name": "SELECT id, name, type, vendor, model, os_version, serial, external_id, ip, site, owner_group, criticality, status, lifecycle_state, last_seen, updated_ts, org_id FROM assets WHERE name=?",
    }
    if col:
        rows = q(_ASSET_LOOKUP_SQL[col], (val,))
    else:
        rows = []
        for cname in ("external_id", "serial", "name"):
            rows = q(_ASSET_LOOKUP_SQL[cname], (val,))
            if rows:
                break
    rows = [r for r in rows if r["org_id"] in allowed]
    if not rows:
        raise apiq.ApiError(404, "not_found", "Asset not found")
    if len(rows) > 1:
        raise apiq.ApiError(409, "ambiguous_asset", "Multiple assets match that identifier; use the numeric asset ID")
    return rows[0]


# ---------------------------------------------------------------- tickets:write
@router.patch("/api/v1/tickets/{tid}")
async def api_ticket_patch(tid: int, request: Request):
    tok = apiq.authenticate(request, "tickets:write")
    _check_write_rate(request, tok)
    old = _ticket_row(tid)
    if not old or old["org_id"] not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Ticket not found")
    oid = old["org_id"]
    require_write_enabled(oid, "tickets:write")
    require_if_match(request, ticket_etag(old))
    b = apiq._validate(TicketPatchIn, await apiq._json_body(request))
    if b.status is None and b.assignee is None and b.priority is None and b.group_name is None:
        raise apiq.ApiError(422, "validation_error", [{"loc": ["body"], "msg": "provide at least one field to update", "type": "value_error"}])
    if b.group_name is not None and (b.group_name not in db.GROUPS or b.group_name in ("Admin", "Customer", "HR")):
        raise apiq.ApiError(422, "invalid_group", "group_name is not a resolver group")
    new_status = b.status if b.status is not None else old["status"]
    new_assignee = (b.assignee.strip() or None) if b.assignee is not None else old["assignee"]
    new_priority = b.priority if b.priority is not None else old["priority"]
    new_group = b.group_name if b.group_name is not None else old["group_name"]
    if new_status in ("Resolved", "Closed"):
        new_closed = old["closed"] or now()
    else:
        new_closed = None
    who = f"api:{tok['client_id']}"
    ex(
        "UPDATE tickets SET status=?, assignee=?, priority=?, group_name=?, closed=?, updated_by=? WHERE id=?",
        (new_status, new_assignee, new_priority, new_group, new_closed, who, tid),
    )
    diffs = []
    if old["status"] != new_status:
        diffs.append(f"status {old['status']}->{new_status}")
    if (old["assignee"] or "") != (new_assignee or ""):
        diffs.append(f"assignee {old['assignee'] or 'none'}->{new_assignee or 'none'}")
    if old["priority"] != new_priority:
        diffs.append(f"priority {old['priority']}->{new_priority}")
    if old["group_name"] != new_group:
        diffs.append(f"group {old['group_name']}->{new_group}")
    if diffs:
        ex(
            "INSERT INTO ticket_notes(ticket_id, ts, author, note, kind, visibility) VALUES(?,?,?,?,?,?)",
            (tid, now(), who, "; ".join(diffs), "system", "internal"),
        )
    updated = _ticket_row(tid)
    _audit_write(request, tok, f"patch ticket {tid} ({'; '.join(diffs) or 'no-op'})", oid)
    ev = "ticket.updated"
    if old["status"] != new_status:
        if new_status in ("Closed", "Resolved"):
            ev = "ticket.closed"
        elif old["status"] in ("Closed", "Resolved"):
            ev = "ticket.reopened"
    ten.emit(ev, {"id": tid, "status": new_status, "old_status": old["status"], "priority": new_priority, "assignee": new_assignee, "group_name": new_group}, org_id=oid)
    return JSONResponse(updated, 200, headers={"ETag": ticket_etag(updated)})


@router.post("/api/v1/tickets/{tid}/notes", status_code=201)
async def api_ticket_note_create(tid: int, request: Request):
    tok = apiq.authenticate(request, "tickets:write")
    _check_write_rate(request, tok)
    t = _ticket_row(tid)
    if not t or t["org_id"] not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Ticket not found")
    oid = t["org_id"]
    require_write_enabled(oid, "tickets:write")
    raw = await apiq._json_body(request)
    b = apiq._validate(TicketNoteIn, raw)

    def _run():
        who = f"api:{tok['client_id']}"
        ts = now()
        nid = ex(
            "INSERT INTO ticket_notes(ticket_id, ts, author, note, kind, visibility) VALUES(?,?,?,?,?,?)",
            (tid, ts, who, b.note.strip(), "note", b.visibility),
        )
        _audit_write(request, tok, f"add note {nid} on ticket {tid} ({b.visibility})", oid)
        ten.emit("ticket.note_added", {"id": nid, "ticket_id": tid, "visibility": b.visibility, "author": who}, org_id=oid)
        body = {"id": nid, "ticket_id": tid, "ts": ts, "author": who, "note": b.note.strip(), "visibility": b.visibility, "org_id": oid}
        return 201, body, {"Location": f"/api/v1/tickets/{tid}"}

    return apiq.idempotent(request, tok, raw, _run)


# ---------------------------------------------------------------- changes:read & changes:write
@router.get("/api/v1/changes/{cid}")
def api_change_get(cid: int, request: Request):
    tok = apiq.authenticate(request, "changes:read")
    r = _change_row(cid)
    if not r or r["org_id"] not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Change not found")
    apiq.log_read(tok, f"change {cid}", 1)
    return JSONResponse(r, 200, headers={"ETag": change_etag(r)})


@router.post("/api/v1/changes", status_code=201)
async def api_change_create(request: Request):
    tok = apiq.authenticate(request, "changes:write")
    _check_write_rate(request, tok)
    raw = await apiq._json_body(request)
    b = apiq._validate(ChangeIn, raw)
    oid = apiq._org_for(tok, b.org_id)
    require_write_enabled(oid, "changes:write")
    start_s = _check_dt(b.start, "start")
    end_s = _check_dt(b.end, "end")
    if b.ticket_id is not None:
        tk_row = q("SELECT id, org_id FROM tickets WHERE id=?", (b.ticket_id,), one=True)
        if not tk_row or tk_row["org_id"] not in tok["allowed"]:
            raise apiq.ApiError(422, "ticket_not_found", "ticket_id does not exist or is not visible to this token")

    def _run():
        who = f"api:{tok['client_id']}"
        cid = ex(
            "INSERT INTO changes(title, description, change_type, risk, requester, start, end, status, backout, ticket_id, org_id) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (b.title.strip(), b.description.strip(), b.change_type, b.risk, who, start_s, end_s, "Draft", b.backout.strip(), b.ticket_id, oid),
        )
        row = _change_row(cid)
        _audit_write(request, tok, f"create change {cid} ({b.change_type}/{b.risk})", oid)
        ten.emit("change.created", {"id": cid, "title": row["title"], "change_type": row["change_type"], "risk": row["risk"], "status": row["status"]}, org_id=oid)
        return 201, row, {"Location": f"/api/v1/changes/{cid}", "ETag": change_etag(row)}

    return apiq.idempotent(request, tok, raw, _run)


_CHANGE_API_TRANSITIONS = {
    "Draft": {"Draft", "Cancelled"},
    "Pending Approval": {"Cancelled"},
    "Approved": {"Approved", "Scheduled", "In Progress", "Completed", "Failed - Backed Out", "Cancelled"},
    "Scheduled": {"Scheduled", "In Progress", "Completed", "Failed - Backed Out", "Cancelled"},
    "In Progress": {"In Progress", "Completed", "Failed - Backed Out", "Cancelled"},
    "Completed": {"Completed"},
    "Failed - Backed Out": {"Failed - Backed Out"},
    "Rejected": {"Cancelled"},
    "Cancelled": {"Cancelled"},
}
_STANDARD_DRAFT_ALLOWED = {"Draft", "Scheduled", "In Progress", "Completed", "Failed - Backed Out", "Cancelled"}


@router.patch("/api/v1/changes/{cid}")
async def api_change_patch(cid: int, request: Request):
    tok = apiq.authenticate(request, "changes:write")
    _check_write_rate(request, tok)
    old = _change_row(cid)
    if not old or old["org_id"] not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Change not found")
    oid = old["org_id"]
    require_write_enabled(oid, "changes:write")
    require_if_match(request, change_etag(old))
    b = apiq._validate(ChangePatchIn, await apiq._json_body(request))
    if b.status is None and b.impl_result is None and b.close_code is None and b.start is None and b.end is None:
        raise apiq.ApiError(422, "validation_error", [{"loc": ["body"], "msg": "provide at least one field to update", "type": "value_error"}])
    new_status = b.status if b.status is not None else old["status"]
    if b.status is not None and b.status != old["status"]:
        allowed_next = _STANDARD_DRAFT_ALLOWED if (old["change_type"] == "Standard" and old["status"] == "Draft") else _CHANGE_API_TRANSITIONS.get(old["status"], set())
        if b.status not in allowed_next:
            raise apiq.ApiError(422, "invalid_transition", f"Cannot move {old['change_type']} change from {old['status']} to {b.status} via API (human approval required first)")
    new_start = _check_dt(b.start, "start") if b.start is not None else old["start"]
    new_end = _check_dt(b.end, "end") if b.end is not None else old["end"]
    new_impl = cfgredact.redact(b.impl_result.strip()) if b.impl_result is not None else old.get("impl_result")
    new_cc = b.close_code if b.close_code is not None else old.get("close_code")
    who = f"api:{tok['client_id']}"
    ex(
        "UPDATE changes SET status=?, start=?, end=?, impl_result=?, close_code=? WHERE id=?",
        (new_status, new_start, new_end, new_impl, new_cc, cid),
    )
    diffs = []
    if old["status"] != new_status:
        diffs.append(f"status {old['status']}->{new_status}")
    if b.impl_result is not None:
        diffs.append("impl_result updated")
    if b.close_code is not None and b.close_code != old.get("close_code"):
        diffs.append(f"close_code {old.get('close_code') or 'none'}->{new_cc}")
    if diffs:
        ex("INSERT INTO change_notes(change_id, ts, author, note, kind) VALUES(?,?,?,?,?)", (cid, now(), who, "; ".join(diffs), "system"))
    updated = _change_row(cid)
    _audit_write(request, tok, f"patch change {cid} ({'; '.join(diffs) or 'no-op'})", oid)
    ev = "change.updated"
    if old["status"] != new_status:
        if new_status == "Completed":
            ev = "change.completed"
        elif new_status == "Failed - Backed Out":
            ev = "change.failed"
        elif new_status == "Cancelled":
            ev = "change.cancelled"
    ten.emit(ev, {"id": cid, "status": new_status, "old_status": old["status"], "close_code": new_cc}, org_id=oid)
    if old["status"] != new_status and new_status == "Completed":
        try:
            from . import auto_evidence
            auto_evidence.emit_operational_evidence(
                org_id=int(oid or 1),
                event_type="change_completed",
                source_id=f"change:{cid}",
                title=f"Approved Change #{cid} Completed: {old.get('title') or ''}",
                summary=f"Change #{cid} ({old.get('change_type') or 'Normal'}) completed via API with close code {new_cc or 'Successful'}",
                actor=who,
                controls=("CM-3",),
                payload={
                    "change_id": int(cid),
                    "change_key": old.get("change_key") or "",
                    "change_type": old.get("change_type") or "",
                    "risk": old.get("risk") or "",
                    "close_code": new_cc or "Successful",
                    "status": new_status,
                },
            )
        except Exception:
            pass
    return JSONResponse(updated, 200, headers={"ETag": change_etag(updated)})


@router.post("/api/v1/changes/{cid}/evidence", status_code=201)
async def api_change_evidence_create(cid: int, request: Request):
    tok = apiq.authenticate(request, "changes:write")
    _check_write_rate(request, tok)
    c = _change_row(cid)
    if not c or c["org_id"] not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Change not found")
    oid = c["org_id"]
    require_write_enabled(oid, "changes:write")
    raw = await apiq._json_body(request)
    b = apiq._validate(ChangeEvidenceIn, raw)

    def _run():
        who = f"api:{tok['client_id']}"
        ts = now()
        safe_details = cfgredact.redact(b.details.strip())
        src = (b.source or "").strip()
        prefix = f"[{b.result.upper()}" + (f"/{src}" if src else "") + f"] {b.summary.strip()}"
        note_body = prefix + "\n" + safe_details
        nid = ex(
            "INSERT INTO change_notes(change_id, ts, author, note, kind) VALUES(?,?,?,?,?)",
            (cid, ts, who, note_body, "evidence"),
        )
        _audit_write(request, tok, f"add evidence {nid} on change {cid} ({b.result})", oid)
        ten.emit("change.evidence_added", {"id": nid, "change_id": cid, "summary": b.summary.strip(), "result": b.result, "source": src}, org_id=oid)
        body = {"id": nid, "change_id": cid, "ts": ts, "author": who, "kind": "evidence", "summary": b.summary.strip(), "result": b.result, "source": src, "org_id": oid}
        return 201, body, {"Location": f"/api/v1/changes/{cid}"}

    return apiq.idempotent(request, tok, raw, _run)


# ---------------------------------------------------------------- assets:write
@router.patch("/api/v1/assets/{aid}")
async def api_asset_patch(aid: str, request: Request):
    tok = apiq.authenticate(request, "assets:write")
    _check_write_rate(request, tok)
    old = _resolve_asset(aid, tok["allowed"])
    oid = old["org_id"]
    require_write_enabled(oid, "assets:write")
    require_if_match(request, asset_etag(old))
    b = apiq._validate(AssetPatchIn, await apiq._json_body(request))
    updates = b.model_dump(exclude_unset=True)
    if not updates:
        raise apiq.ApiError(422, "validation_error", [{"loc": ["body"], "msg": "provide at least one field to update", "type": "value_error"}])
    if "ip" in updates and updates["ip"]:
        try:
            ipaddress.ip_address(updates["ip"].strip())
            updates["ip"] = updates["ip"].strip()
        except ValueError:
            raise apiq.ApiError(422, "validation_error", [{"loc": ["body", "ip"], "msg": "not an IPv4 or IPv6 address", "type": "value_error"}])
    if "owner_group" in updates and updates["owner_group"]:
        if updates["owner_group"] not in db.GROUPS or updates["owner_group"] in ("Customer", "HR"):
            raise apiq.ApiError(422, "invalid_group", "owner_group is not a resolver group")
    if "name" in updates:
        nm = updates["name"].strip()
        if nm != old["name"] and q("SELECT 1 FROM assets WHERE name=? AND org_id=? AND id<>?", (nm, oid, old["id"]), one=True):
            raise apiq.ApiError(409, "already_exists", "An asset with that name already exists in this customer")
        updates["name"] = nm
    # Map retired status to lifecycle_state='Retired' while keeping allow-list strict
    new_vals = {k: old.get(k) for k in ("name", "type", "vendor", "model", "os_version", "serial", "external_id", "ip", "site", "owner_group", "criticality", "status", "lifecycle_state")}
    diffs = []
    for k in ("name", "type", "vendor", "model", "os_version", "serial", "external_id", "ip", "site", "owner_group", "criticality"):
        if k in updates:
            v = updates[k].strip() if isinstance(updates[k], str) else updates[k]
            v = v or None
            if (old.get(k) or None) != v:
                diffs.append(f"{k}:{old.get(k) or ''}->{v or ''}")
            new_vals[k] = v
    if "status" in updates and updates["status"] is not None:
        st = updates["status"]
        if st == "retired":
            new_vals["lifecycle_state"] = "Retired"
            diffs.append("status->retired")
        else:
            new_vals["status"] = st
            if old.get("lifecycle_state") in ("Retired", "Wiped", "Disposed"):
                new_vals["lifecycle_state"] = "Active"
            diffs.append(f"status:{old.get('status') or ''}->{st}")
    ex(
        "UPDATE assets SET name=?, type=?, vendor=?, model=?, os_version=?, serial=?, external_id=?, ip=?, site=?, owner_group=?, criticality=?, status=?, lifecycle_state=?, updated_ts=? WHERE id=?",
        (new_vals["name"], new_vals["type"], new_vals["vendor"], new_vals["model"], new_vals["os_version"], new_vals["serial"],
         new_vals["external_id"], new_vals["ip"], new_vals["site"], new_vals["owner_group"], new_vals["criticality"],
         new_vals["status"], new_vals["lifecycle_state"], now(), old["id"]),
    )
    raw_after = _asset_raw_row(old["id"])
    view = _asset_view(old["id"], tok["allowed"])
    _audit_write(request, tok, f"patch asset {old['id']} ({'; '.join(diffs) or 'no-op'})", oid)
    return JSONResponse(view[0], 200, headers={"ETag": asset_etag(raw_after)})


# ---------------------------------------------------------------- findings:read & findings:write
@router.get("/api/v1/findings/{fid}")
def api_finding_get(fid: int, request: Request):
    tok = apiq.authenticate(request, "findings:read")
    r = _finding_row(fid)
    if not r or r["org_id"] not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Finding not found")
    apiq.log_read(tok, f"finding {fid}", 1)
    return JSONResponse(r, 200, headers={"ETag": finding_etag(r)})


@router.post("/api/v1/findings", status_code=201)
async def api_findings_bulk_create(request: Request):
    tok = apiq.authenticate(request, "findings:write")
    _check_write_rate(request, tok)
    raw = await apiq._json_body(request)
    b = apiq._validate(FindingsBulkIn, raw)
    if not _SOURCE_RX.match(b.source.strip()):
        raise apiq.ApiError(422, "validation_error", [{"loc": ["body", "source"], "msg": "source must be 1-40 letters, digits, . _ -", "type": "value_error"}])
    oid = apiq._org_for(tok, b.org_id)
    require_write_enabled(oid, "findings:write")
    src = b.source.strip().lower()
    # Validate all target assets belong to the token's allowed orgs (and target org subtree)
    asset_cache = {}
    for idx, it in enumerate(b.items):
        if it.asset_id not in asset_cache:
            arow = q("SELECT id, org_id FROM assets WHERE id=?", (it.asset_id,), one=True)
            if not arow or arow["org_id"] not in tok["allowed"]:
                raise apiq.ApiError(422, "asset_not_found", f"items[{idx}].asset_id {it.asset_id} does not exist or is not visible to this token")
            asset_cache[it.asset_id] = arow["org_id"]
    for a_oid in set(asset_cache.values()):
        require_write_enabled(a_oid, "findings:write")

    def _run():
        ts = now()
        created = updated = reopened = 0
        ids = []
        for it in b.items:
            a_oid = asset_cache[it.asset_id]
            port_s = (it.port or "").strip()
            fkey = f"api:{src}:{it.asset_id}:{it.ref.strip()}:{port_s}"
            ev_text = cfgredact.redact(it.evidence.strip()) if it.evidence else None
            sol_text = it.solution.strip() if it.solution else None
            cve_s = (it.cve or "").strip() or None
            kind = "cve" if cve_s else "vuln"
            existing = ten.q_raw("SELECT id, status FROM findings WHERE fkey=?", (fkey,))
            if existing:
                fid = existing[0]["id"]
                was_closed = existing[0]["status"] in ("Fixed", "Closed")
                ex(
                    "UPDATE findings SET title=?, severity=?, cve=COALESCE(?, cve), solution=COALESCE(?, solution), "
                    "evidence=COALESCE(?, evidence), last_seen=?, status='Open' WHERE id=?",
                    (it.title.strip(), it.severity, cve_s, sol_text, ev_text, ts, fid),
                )
                if was_closed:
                    reopened += 1
                    ten.emit("finding.reopened", {"id": fid, "asset_id": it.asset_id, "source": src, "ref": it.ref.strip(), "severity": it.severity}, org_id=a_oid)
                else:
                    updated += 1
                ids.append(fid)
            else:
                fid = ex(
                    "INSERT INTO findings(asset_id, source, ref, title, severity, status, cve, solution, ts, kind, fkey, first_seen, last_seen, port, evidence) "
                    "VALUES(?,?,?,?,?,'Open',?,?,?,?,?,?,?,?,?)",
                    (it.asset_id, src, it.ref.strip(), it.title.strip(), it.severity, cve_s, sol_text, ts, kind, fkey, ts, ts, port_s or None, ev_text),
                )
                created += 1
                ids.append(fid)
                ten.emit("finding.created", {"id": fid, "asset_id": it.asset_id, "source": src, "ref": it.ref.strip(), "severity": it.severity, "cve": cve_s}, org_id=a_oid)
        _audit_write(request, tok, f"push findings source={src} created={created} updated={updated} reopened={reopened}", oid)
        body = {"source": src, "org_id": oid, "created": created, "updated": updated, "reopened": reopened, "ids": ids}
        return 201, body, {"Location": "/api/v1/findings"}

    return apiq.idempotent(request, tok, raw, _run)


@router.patch("/api/v1/findings/{fid}")
async def api_finding_patch(fid: int, request: Request):
    tok = apiq.authenticate(request, "findings:write")
    _check_write_rate(request, tok)
    old = _finding_row(fid)
    if not old or old["org_id"] not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Finding not found")
    oid = old["org_id"]
    require_write_enabled(oid, "findings:write")
    require_if_match(request, finding_etag(old))
    b = apiq._validate(FindingPatchIn, await apiq._json_body(request))
    new_status = "Open" if b.status in ("Reopened", "Open") else "Fixed"
    ex("UPDATE findings SET status=?, last_seen=? WHERE id=?", (new_status, now(), fid))
    updated = _finding_row(fid)
    note_s = f" note={b.note.strip()[:120]}" if b.note and b.note.strip() else ""
    _audit_write(request, tok, f"patch finding {fid} (status {old['status']}->{new_status}{note_s})", oid)
    ev = "finding.fixed" if new_status == "Fixed" else "finding.reopened"
    ten.emit(ev, {"id": fid, "asset_id": old["asset_id"], "status": new_status, "old_status": old["status"], "source": old.get("source"), "cve": old.get("cve")}, org_id=oid)
    return JSONResponse(updated, 200, headers={"ETag": finding_etag(updated)})


# ---------------------------------------------------------------- UI: per-tenant write toggles on /apitokens
@router.post("/apitokens/write-toggles/{org_id}")
async def api_write_toggles_save(org_id: int, request: Request, u=Depends(user)):
    oid = ten.require_org_access(u, org_id, write=True)
    if not ten._can(u, oid):
        raise HTTPException(403, "Customer administrators only")
    f = await request.form()
    picked = set(f.getlist("scopes"))
    before = toggles_for_orgs([oid])[oid]
    diffs = []
    for sc, _label in WRITE_TOGGLE_SCOPES:
        want = sc in picked
        if before[sc] != want:
            set_write_toggle(oid, sc, want, u["username"])
            diffs.append(f"{sc}={'on' if want else 'off'}")
    if diffs:
        audit(u, f"write API toggles org={oid}: {', '.join(diffs)}")
    return go("/apitokens", "Write API settings saved")


# ── Pillar 116: API Write-Gate Exposure & Least-Privilege Toggle Hygiene ──────

def audit_api_write_toggle_hygiene(*, top_n: int = 25) -> dict:
    """Audit api_write_toggles for enabled high-risk wildcard/admin write scopes and unattributed toggle modifications."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        toggles = [dict(r) for r in q("SELECT org_id, scope, enabled, updated_by, updated_ts FROM api_write_toggles WHERE enabled=1 LIMIT 500")]
    except Exception:
        toggles = []
    high_risk = [t for t in toggles if any(k in (t.get("scope") or "").lower() for k in ("*", "admin", "delete", "secret", "root"))]
    unattributed = [t for t in toggles if not (t.get("updated_by") or "").strip()]
    findings = []
    for t in high_risk[:top_n]:
        findings.append({
            "severity": "high",
            "category": "high_risk_api_write_toggle_enabled",
            "org_id": t.get("org_id"),
            "detail": f"Org #{t.get('org_id')} has high-risk API write scope '{t.get('scope')}' enabled.",
        })
    for t in unattributed[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "unattributed_api_write_toggle",
            "org_id": t.get("org_id"),
            "detail": f"Org #{t.get('org_id')} enabled API write scope '{t.get('scope')}' without recorded updated_by actor.",
        })
    score = 100
    score -= min(50, len(high_risk) * 20)
    score -= min(35, len(unattributed) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.api_write_toggle_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "enabled_write_toggles": len(toggles),
            "high_risk_write_toggles": len(high_risk),
            "unattributed_write_toggles": len(unattributed),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/api-write-toggle-hygiene-audit")
def api_api_write_toggle_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_api_write_toggle_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# API Write-Gate Exposure & Least-Privilege Toggle Hygiene ({data['grade']} / {data['score']})",
            f"- Enabled Toggles: {sm['enabled_write_toggles']} | High-Risk: {sm['high_risk_write_toggles']} | Unattributed: {sm['unattributed_write_toggles']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
