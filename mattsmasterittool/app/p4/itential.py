"""B-37: Itential Automation Platform integration (off by default).

Capabilities:
- Off by default per customer (`enabled = 0`); zero outbound traffic until explicitly enabled.
- Outbound HMAC-SHA256 signed webhook triggers (`X-MMIT-Signature: t=<unix>,v1=<hex>`) to an
  Itential Operations Manager endpoint trigger on:
  1. Approved change (`change.approved`), and
  2. Failed compliance check (`compliance.failed`).
  Uses MMIT's SSRF- and DNS-rebinding-safe webhook transport (`ten._resolve_webhook_target` +
  `ten._pinned_webhook_request`).
- HMAC-SHA256 verified inbound callback (`POST /api/v1/integrations/itential/callback`) with
  constant-time signature verification, 300s timestamp replay window, signature replay table,
  secret redaction (`cfgredact.redact`), and automatic attachment of execution results as
  change evidence (`change_notes`, `kind='evidence'`) and/or compliance evidence (`itential_runs`).
"""
from __future__ import annotations
import hashlib, hmac, json, re, secrets, time
from typing import Any, Callable, Literal, Optional
import httpx
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from .. import security as sec
from .. import cloud, db
from ..db import q, ex, now
from ..main import audit, render, user
from ..main_p2 import go
from . import apiq, cfgredact, tenancy as ten

router = APIRouter()
MAX_SKEW = 300
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_CHANGE_PATH = "/operations-manager/triggers/endpoint/mmit-change"
_DEFAULT_COMPLIANCE_PATH = "/operations-manager/triggers/endpoint/mmit-compliance"

for _tbl in ("itential_configs", "itential_runs"):
    if _tbl not in ten.ORG_TABLES:
        ten.ORG_TABLES.append(_tbl)

SCHEMA = """
CREATE TABLE IF NOT EXISTS itential_configs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 0,
  base_url TEXT NOT NULL DEFAULT '',
  change_trigger_path TEXT NOT NULL DEFAULT '/operations-manager/triggers/endpoint/mmit-change',
  compliance_trigger_path TEXT NOT NULL DEFAULT '/operations-manager/triggers/endpoint/mmit-compliance',
  trigger_on_approved_change INTEGER NOT NULL DEFAULT 1,
  trigger_on_failed_compliance INTEGER NOT NULL DEFAULT 1,
  outbound_secret_enc TEXT NOT NULL DEFAULT '',
  inbound_secret_enc TEXT NOT NULL DEFAULT '',
  updated_by TEXT DEFAULT '',
  updated_ts TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_itential_cfg_org ON itential_configs(org_id);
CREATE TABLE IF NOT EXISTS itential_runs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  direction TEXT NOT NULL,
  trigger_type TEXT NOT NULL,
  ref_type TEXT NOT NULL DEFAULT '',
  ref_id INTEGER,
  job_id TEXT DEFAULT '',
  endpoint_url TEXT DEFAULT '',
  status TEXT NOT NULL,
  http_code INTEGER DEFAULT 0,
  summary TEXT DEFAULT '',
  evidence_note_id INTEGER,
  payload_json TEXT DEFAULT '{}',
  actor TEXT DEFAULT '',
  ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_itential_runs_org ON itential_runs(org_id, id DESC);
CREATE TABLE IF NOT EXISTS itential_replays(
  org_id INTEGER NOT NULL,
  sig_hash TEXT NOT NULL,
  idem_key TEXT DEFAULT '',
  ts REAL NOT NULL,
  PRIMARY KEY(org_id, sig_hash)
);
CREATE INDEX IF NOT EXISTS ix_itential_rep_ts ON itential_replays(ts);
"""

COLS_ITENTIAL_CONFIG = [
    ("org_id", "Customer ID", "int"),
    ("enabled", "Whether the Itential integration is enabled (off by default)", "bool"),
    ("base_url", "Configured Itential base URL (https://)"),
    ("change_trigger_path", "Endpoint trigger path for approved changes"),
    ("compliance_trigger_path", "Endpoint trigger path for failed compliance checks"),
    ("trigger_on_approved_change", "Trigger workflow when a change is approved", "bool"),
    ("trigger_on_failed_compliance", "Trigger workflow when a compliance check fails", "bool"),
    ("has_outbound_secret", "Whether an outbound HMAC signing secret is configured", "bool"),
    ("has_inbound_secret", "Whether an inbound HMAC verification secret is configured", "bool"),
    ("updated_by", "Last user who updated the configuration"),
    ("updated_ts", "Last configuration update timestamp", "datetime"),
]

COLS_ITENTIAL_RUN = [
    ("id", "Run record ID", "int"),
    ("org_id", "Customer ID", "int"),
    ("direction", "outbound or inbound"),
    ("trigger_type", "change.approved, compliance.failed, manual.test, or callback"),
    ("ref_type", "Linked object type (change, compliance_check, finding)"),
    ("ref_id", "Linked object ID", "int"),
    ("job_id", "Itential workflow job ID"),
    ("endpoint_url", "Target endpoint URL for outbound triggers"),
    ("status", "skipped_disabled, dispatched, failed, blocked, pass, fail, or partial"),
    ("http_code", "HTTP status code from outbound trigger", "int"),
    ("summary", "Short redacted run summary"),
    ("evidence_note_id", "Attached change_notes evidence row ID, if linked to a change", "int"),
    ("actor", "Initiating user, API client, or itential callback"),
    ("ts", "Event timestamp", "datetime"),
]


class ItentialTriggerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    trigger_type: Literal["change.approved", "compliance.failed", "manual.test"] = Field(
        description="Trigger event type"
    )
    change_id: Optional[int] = Field(None, ge=1, description="Approved change ID (for change.approved)")
    check_id: Optional[str] = Field(None, max_length=120, description="Failed compliance check or control ID")
    asset_id: Optional[int] = Field(None, ge=1, description="Optional device ID within the target customer")
    org_id: Optional[int] = Field(None, ge=1, description="Customer ID; defaults to token customer")
    title: str = Field("", max_length=160, description="Short event summary")
    details: str = Field("", max_length=8000, description="Additional redacted context for the workflow")
    severity: Literal["critical", "high", "medium", "low", "info"] = "high"


class ItentialCallbackIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_id: str = Field(min_length=1, max_length=120, description="Itential workflow/job identifier")
    status: Literal["pass", "fail", "partial", "error"] = Field(description="Workflow execution outcome")
    summary: str = Field(min_length=1, max_length=200, description="Short execution result summary")
    details: str = Field("", max_length=12000, description="Masked execution logs or verification output")
    change_id: Optional[int] = Field(None, ge=1, description="Change ID to attach evidence to")
    check_id: Optional[str] = Field(None, max_length=120, description="Compliance check or control ID")
    asset_id: Optional[int] = Field(None, ge=1, description="Optional device ID within the target customer")
    org_id: Optional[int] = Field(None, ge=1, description="Customer ID; defaults to token customer")
    workflow_name: str = Field("", max_length=120, description="Itential workflow name")


def _clean_path(path: str, default: str) -> str:
    p = (path or "").strip()
    if not p:
        return default
    if not p.startswith("/"):
        p = "/" + p
    return p[:200]


def _default_config(org_id: int) -> dict:
    return {
        "org_id": int(org_id),
        "enabled": False,
        "base_url": "",
        "change_trigger_path": _DEFAULT_CHANGE_PATH,
        "compliance_trigger_path": _DEFAULT_COMPLIANCE_PATH,
        "trigger_on_approved_change": True,
        "trigger_on_failed_compliance": True,
        "has_outbound_secret": False,
        "has_inbound_secret": False,
        "updated_by": "",
        "updated_ts": "",
    }


def _row_to_public_config(row: Optional[dict], org_id: int) -> dict:
    if not row:
        return _default_config(org_id)
    return {
        "org_id": int(row["org_id"]),
        "enabled": bool(row.get("enabled")),
        "base_url": row.get("base_url") or "",
        "change_trigger_path": row.get("change_trigger_path") or _DEFAULT_CHANGE_PATH,
        "compliance_trigger_path": row.get("compliance_trigger_path") or _DEFAULT_COMPLIANCE_PATH,
        "trigger_on_approved_change": bool(row.get("trigger_on_approved_change")),
        "trigger_on_failed_compliance": bool(row.get("trigger_on_failed_compliance")),
        "has_outbound_secret": bool(row.get("outbound_secret_enc")),
        "has_inbound_secret": bool(row.get("inbound_secret_enc")),
        "updated_by": row.get("updated_by") or "",
        "updated_ts": row.get("updated_ts") or "",
    }


def get_config_raw(org_id: int) -> Optional[dict]:
    return db.q("SELECT * FROM itential_configs WHERE org_id=?", (int(org_id),), one=True)


def get_config(org_id: int) -> dict:
    return _row_to_public_config(get_config_raw(org_id), org_id)


def _decode_secret(enc_val: str) -> str:
    if not enc_val:
        return ""
    try:
        dec = cloud.dec(enc_val)
        return dec.get("s", "") if isinstance(dec, dict) else ""
    except Exception:
        return ""


def save_config(
    org_id: int,
    *,
    enabled: bool = False,
    base_url: str = "",
    change_trigger_path: str = _DEFAULT_CHANGE_PATH,
    compliance_trigger_path: str = _DEFAULT_COMPLIANCE_PATH,
    trigger_on_approved_change: bool = True,
    trigger_on_failed_compliance: bool = True,
    actor: str = "system",
    rotate_secrets: bool = False,
) -> tuple[dict, dict]:
    """Save per-org Itential config. Returns (public_config, newly_generated_secrets)."""
    oid = int(org_id)
    url = (base_url or "").strip().rstrip("/")
    if url:
        url = ten.validate_webhook_url(url).rstrip("/")
    elif enabled:
        raise ValueError("base_url is required when enabling the Itential integration")
    cp = _clean_path(change_trigger_path, _DEFAULT_CHANGE_PATH)
    cmp = _clean_path(compliance_trigger_path, _DEFAULT_COMPLIANCE_PATH)

    existing = get_config_raw(oid)
    out_enc = existing["outbound_secret_enc"] if existing else ""
    in_enc = existing["inbound_secret_enc"] if existing else ""
    generated: dict[str, str] = {}
    if rotate_secrets or not out_enc:
        s_out = secrets.token_hex(32)
        out_enc = cloud.enc({"s": s_out})
        generated["outbound_secret"] = s_out
    if rotate_secrets or not in_enc:
        s_in = secrets.token_hex(32)
        in_enc = cloud.enc({"s": s_in})
        generated["inbound_secret"] = s_in

    ts = now()
    with db.conn() as c:
        c.execute(
            """INSERT INTO itential_configs(
                 org_id, enabled, base_url, change_trigger_path, compliance_trigger_path,
                 trigger_on_approved_change, trigger_on_failed_compliance,
                 outbound_secret_enc, inbound_secret_enc, updated_by, updated_ts
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(org_id) DO UPDATE SET
                 enabled=excluded.enabled,
                 base_url=excluded.base_url,
                 change_trigger_path=excluded.change_trigger_path,
                 compliance_trigger_path=excluded.compliance_trigger_path,
                 trigger_on_approved_change=excluded.trigger_on_approved_change,
                 trigger_on_failed_compliance=excluded.trigger_on_failed_compliance,
                 outbound_secret_enc=excluded.outbound_secret_enc,
                 inbound_secret_enc=excluded.inbound_secret_enc,
                 updated_by=excluded.updated_by,
                 updated_ts=excluded.updated_ts""",
            (
                oid, 1 if enabled else 0, url, cp, cmp,
                1 if trigger_on_approved_change else 0,
                1 if trigger_on_failed_compliance else 0,
                out_enc, in_enc, actor, ts,
            ),
        )
    return get_config(oid), generated


def _record_run(
    org_id: int,
    direction: str,
    trigger_type: str,
    ref_type: str,
    ref_id: Optional[int],
    status: str,
    *,
    job_id: str = "",
    endpoint_url: str = "",
    http_code: int = 0,
    summary: str = "",
    evidence_note_id: Optional[int] = None,
    payload: Optional[dict] = None,
    actor: str = "system",
) -> dict:
    ts = now()
    raw_json = cfgredact.redact(json.dumps(payload or {}, sort_keys=True))[:4000]
    safe_summary = cfgredact.redact((summary or "").strip())[:240]
    rid = ex(
        """INSERT INTO itential_runs(
             org_id, direction, trigger_type, ref_type, ref_id, job_id, endpoint_url,
             status, http_code, summary, evidence_note_id, payload_json, actor, ts
           ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            int(org_id), direction, trigger_type, ref_type, ref_id, job_id, endpoint_url,
            status, int(http_code or 0), safe_summary, evidence_note_id, raw_json, actor, ts,
        ),
    )
    return db.q("SELECT * FROM itential_runs WHERE id=?", (rid,), one=True)


def dispatch_trigger(
    org_id: int,
    trigger_type: str,
    ref_type: str,
    ref_id: Optional[int],
    payload: dict,
    *,
    actor: str = "system",
    http_post: Optional[Callable[..., Any]] = None,
) -> dict:
    """Send an outbound HMAC-signed webhook to Itential if enabled for this org.

    Never makes any network request when disabled (off by default).
    """
    oid = int(org_id)
    cfg = get_config_raw(oid)
    if not cfg or not cfg.get("enabled"):
        return _record_run(
            oid, "outbound", trigger_type, ref_type, ref_id, "skipped_disabled",
            summary="Itential integration is disabled (off by default)",
            payload=payload, actor=actor,
        )
    if trigger_type == "change.approved" and not cfg.get("trigger_on_approved_change"):
        return _record_run(
            oid, "outbound", trigger_type, ref_type, ref_id, "skipped_disabled",
            summary="Approved-change trigger is disabled",
            payload=payload, actor=actor,
        )
    if trigger_type == "compliance.failed" and not cfg.get("trigger_on_failed_compliance"):
        return _record_run(
            oid, "outbound", trigger_type, ref_type, ref_id, "skipped_disabled",
            summary="Failed-compliance trigger is disabled",
            payload=payload, actor=actor,
        )

    base = (cfg.get("base_url") or "").strip().rstrip("/")
    path = cfg.get("compliance_trigger_path") if trigger_type == "compliance.failed" else cfg.get("change_trigger_path")
    endpoint = base + _clean_path(path or "", _DEFAULT_CHANGE_PATH)

    body_obj = {
        "source": "mmit",
        "event": trigger_type,
        "org_id": oid,
        "ref_type": ref_type,
        "ref_id": ref_id,
        "ts": now(),
        "data": payload or {},
    }
    raw_body = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    secret = _decode_secret(cfg.get("outbound_secret_enc") or "")
    sig = ten.sign_body(secret, raw_body) if secret else ""
    headers = {
        "Content-Type": "application/json",
        "X-MMIT-Event": trigger_type,
        "X-MMIT-Signature": sig,
        "User-Agent": "MMIT-Itential/1.0",
    }

    try:
        target_url, pinned_ip = ten._resolve_webhook_target(endpoint)
        ip_url, pin_headers, pin_ext = ten._pinned_webhook_request(target_url, pinned_ip)
    except ValueError as exc:
        return _record_run(
            oid, "outbound", trigger_type, ref_type, ref_id, "blocked",
            endpoint_url=endpoint, summary=f"Blocked by SSRF guard: {exc}",
            payload=body_obj, actor=actor,
        )

    req_headers = {**headers, **pin_headers}
    code = 0
    job_id = ""
    status = "failed"
    summary = ""
    try:
        if http_post is not None:
            resp = http_post(endpoint, content=raw_body, headers=headers, timeout=8.0)
        else:
            with httpx.Client(timeout=8.0, follow_redirects=False) as cli:
                req = cli.build_request("POST", ip_url, content=raw_body, headers=req_headers, extensions=pin_ext)
                resp = cli.send(req)
        code = int(getattr(resp, "status_code", 0) or 0)
        try:
            rj = resp.json()
            if isinstance(rj, dict):
                job_id = str(rj.get("job_id") or rj.get("_id") or rj.get("id") or "")[:120]
        except Exception:
            pass
        if 200 <= code < 300:
            status = "dispatched"
            summary = f"Triggered Itential endpoint (HTTP {code})"
        else:
            status = "failed"
            summary = f"Itential endpoint returned HTTP {code}"
    except Exception as exc:
        status = "failed"
        summary = f"Outbound dispatch error: {type(exc).__name__}"

    return _record_run(
        oid, "outbound", trigger_type, ref_type, ref_id, status,
        job_id=job_id, endpoint_url=endpoint, http_code=code,
        summary=summary, payload=body_obj, actor=actor,
    )


def trigger_on_change_approved(
    change_id: int,
    *,
    actor: str = "system",
    http_post: Optional[Callable[..., Any]] = None,
) -> Optional[dict]:
    """Hook for approved changes: dispatches to Itential if enabled for the change's org."""
    row = db.q("SELECT * FROM changes WHERE id=?", (int(change_id),), one=True)
    if not row:
        return None
    oid = int(row.get("org_id") or 1)
    payload = {
        "change_id": int(row["id"]),
        "title": row.get("title") or "",
        "status": row.get("status") or "",
        "risk": row.get("risk") or "",
        "requester": row.get("requester") or "",
    }
    return dispatch_trigger(
        oid, "change.approved", "change", int(row["id"]), payload,
        actor=actor, http_post=http_post,
    )


def trigger_on_compliance_failed(
    org_id: int,
    check_id: str,
    title: str,
    details: str = "",
    *,
    asset_id: Optional[int] = None,
    severity: str = "high",
    actor: str = "system",
    http_post: Optional[Callable[..., Any]] = None,
) -> dict:
    """Hook for failed compliance checks: dispatches to Itential if enabled for org_id."""
    payload = {
        "check_id": check_id,
        "asset_id": asset_id,
        "title": title,
        "severity": severity,
        "details": cfgredact.redact(details or "")[:2000],
    }
    return dispatch_trigger(
        int(org_id), "compliance.failed", "compliance_check", asset_id, payload,
        actor=actor, http_post=http_post,
    )


def _parse_sig(header: str) -> tuple[int, str]:
    parts = {}
    for seg in (header or "").split(","):
        if "=" in seg:
            k, v = seg.split("=", 1)
            parts[k.strip()] = v.strip()
    if "t" not in parts or "v1" not in parts:
        raise apiq.ApiError(401, "invalid_signature", "Missing or malformed X-MMIT-Signature header")
    try:
        ts = int(parts["t"])
    except ValueError:
        raise apiq.ApiError(401, "invalid_signature", "Invalid signature timestamp")
    sig = parts["v1"].lower()
    if not _HEX64.match(sig):
        raise apiq.ApiError(401, "invalid_signature", "Invalid signature digest format")
    return ts, sig


def verify_inbound_signature(org_id: int, sig_header: str, raw_body: bytes, idem_key: str = "") -> None:
    """Verify X-MMIT-Signature against the org's encrypted inbound secret with replay protection."""
    ts, provided = _parse_sig(sig_header)
    now_ts = time.time()
    if abs(now_ts - ts) > MAX_SKEW:
        raise apiq.ApiError(401, "signature_expired", "X-MMIT-Signature timestamp outside replay window")
    cfg = get_config_raw(int(org_id))
    if not cfg or not cfg.get("enabled"):
        raise apiq.ApiError(403, "integration_disabled", "Itential integration is disabled for this customer")
    secret = _decode_secret(cfg.get("inbound_secret_enc") or "")
    if not secret:
        raise apiq.ApiError(401, "invalid_signature", "No inbound signing secret configured")
    expected = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, provided):
        raise apiq.ApiError(401, "invalid_signature", "HMAC signature verification failed")

    sig_hash = hashlib.sha256(f"{ts}:{provided}".encode("utf-8")).hexdigest()
    with db.conn() as c:
        c.execute("DELETE FROM itential_replays WHERE ts < ?", (now_ts - MAX_SKEW * 2,))
        prev = c.execute(
            "SELECT idem_key FROM itential_replays WHERE org_id=? AND sig_hash=?",
            (int(org_id), sig_hash),
        ).fetchone()
        if prev and (not idem_key or prev[0] != idem_key):
            raise apiq.ApiError(409, "signature_replay", "Replayed X-MMIT-Signature rejected")
        if not prev:
            c.execute(
                "INSERT INTO itential_replays(org_id, sig_hash, idem_key, ts) VALUES(?,?,?,?)",
                (int(org_id), sig_hash, idem_key or "", now_ts),
            )


def attach_inbound_result(org_id: int, cb: ItentialCallbackIn, *, actor: str = "itential") -> dict:
    """Attach a verified inbound Itential execution result as change/compliance evidence."""
    oid = int(org_id)
    safe_summary = cfgredact.redact(cb.summary.strip())
    safe_details = cfgredact.redact((cb.details or "").strip())
    evidence_note_id: Optional[int] = None
    ref_type = "compliance_check" if cb.check_id else "workflow"
    ref_id = cb.asset_id

    if cb.change_id is not None:
        chg = db.q("SELECT id, org_id FROM changes WHERE id=?", (int(cb.change_id),), one=True)
        if not chg or int(chg.get("org_id") or 0) != oid:
            raise apiq.ApiError(404, "not_found", "Change not found for this customer")
        ref_type = "change"
        ref_id = int(cb.change_id)
        wf_tag = f"/{cb.workflow_name.strip()}" if cb.workflow_name.strip() else ""
        header = f"[{cb.status.upper()}/itential{wf_tag} job:{cb.job_id}] {safe_summary}"
        note_body = header + ("\n" + safe_details if safe_details else "")
        evidence_note_id = ex(
            "INSERT INTO change_notes(change_id, ts, author, note, kind) VALUES(?,?,?,?,?)",
            (int(cb.change_id), now(), actor, note_body, "evidence"),
        )

    run = _record_run(
        oid, "inbound", "callback", ref_type, ref_id, cb.status,
        job_id=cb.job_id,
        summary=safe_summary,
        evidence_note_id=evidence_note_id,
        payload={
            "job_id": cb.job_id,
            "status": cb.status,
            "workflow_name": cb.workflow_name,
            "change_id": cb.change_id,
            "check_id": cb.check_id,
            "asset_id": cb.asset_id,
            "summary": safe_summary,
            "details": safe_details[:2000],
        },
        actor=actor,
    )
    ten.emit(
        "itential.callback_received",
        {
            "run_id": run["id"],
            "job_id": cb.job_id,
            "status": cb.status,
            "change_id": cb.change_id,
            "check_id": cb.check_id,
            "evidence_note_id": evidence_note_id,
        },
        org_id=oid,
    )
    return run


# ------------------------------------------------------------------ UI routes
def _active_org_id(request: Request, u: dict) -> int:
    try:
        oid = ten.current_org_id(request, u)
        if oid:
            return int(oid)
    except Exception:
        pass
    orgs = db.q("SELECT id FROM orgs ORDER BY id LIMIT 1")
    return int(orgs[0]["id"]) if orgs else 1


@router.get("/integrations/itential")
def itential_page(request: Request, u=Depends(user)):
    oid = _active_org_id(request, u)
    cfg = get_config(oid)
    runs = db.q(
        "SELECT * FROM itential_runs WHERE org_id=? ORDER BY id DESC LIMIT 50",
        (oid,),
    )
    new_sec = request.session.pop("itential_new_secrets", None)
    return render(request, "itential.html", u, cfg=cfg, runs=runs, new_secrets=new_sec, org_id=oid)


@router.post("/integrations/itential/save")
def itential_save_ui(
    request: Request,
    enabled: Optional[str] = Form(None),
    base_url: str = Form(""),
    change_trigger_path: str = Form(_DEFAULT_CHANGE_PATH),
    compliance_trigger_path: str = Form(_DEFAULT_COMPLIANCE_PATH),
    trigger_on_approved_change: Optional[str] = Form(None),
    trigger_on_failed_compliance: Optional[str] = Form(None),
    u=Depends(user),
):
    if u.get("role") not in ("admin", "platform_admin", "operator"):
        return go("/integrations/itential", "Admin or operator role required", "err")
    oid = _active_org_id(request, u)
    try:
        cfg, gen = save_config(
            oid,
            enabled=bool(enabled),
            base_url=base_url,
            change_trigger_path=change_trigger_path,
            compliance_trigger_path=compliance_trigger_path,
            trigger_on_approved_change=bool(trigger_on_approved_change),
            trigger_on_failed_compliance=bool(trigger_on_failed_compliance),
            actor=u["username"],
        )
    except ValueError as exc:
        return go("/integrations/itential", str(exc), "err")
    if gen:
        request.session["itential_new_secrets"] = gen
    audit(u, f"itential config updated for org {oid} (enabled={cfg['enabled']})")
    return go("/integrations/itential", "Itential integration settings saved.")


@router.post("/integrations/itential/rotate-secrets")
def itential_rotate_ui(request: Request, u=Depends(user)):
    if u.get("role") not in ("admin", "platform_admin"):
        return go("/integrations/itential", "Admin role required to rotate secrets", "err")
    oid = _active_org_id(request, u)
    cur = get_config(oid)
    _, gen = save_config(
        oid,
        enabled=cur["enabled"],
        base_url=cur["base_url"],
        change_trigger_path=cur["change_trigger_path"],
        compliance_trigger_path=cur["compliance_trigger_path"],
        trigger_on_approved_change=cur["trigger_on_approved_change"],
        trigger_on_failed_compliance=cur["trigger_on_failed_compliance"],
        actor=u["username"],
        rotate_secrets=True,
    )
    request.session["itential_new_secrets"] = gen
    audit(u, f"itential HMAC secrets rotated for org {oid}")
    return go("/integrations/itential", "Rotated Itential outbound and inbound HMAC secrets.")


# ------------------------------------------------------------------ REST API
@router.get("/api/v1/integrations/itential/config")
def api_itential_config(request: Request):
    tok = apiq.authenticate(request, "changes:read")
    oid_q = request.query_params.get("org_id")
    oid = int(oid_q) if (oid_q and oid_q.isdigit()) else int(tok["org_id"])
    if oid not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Customer not found")
    return JSONResponse(get_config(oid))


@router.get("/api/v1/integrations/itential/runs")
def api_itential_runs(request: Request):
    tok = apiq.authenticate(request, "changes:read")
    allowed = sorted(tok["allowed"])
    if not allowed:
        return apiq.list_response_py(request, [], COLS_ITENTIAL_RUN)
    allowed_set = set(allowed)
    rows = [r for r in db.q("SELECT * FROM itential_runs ORDER BY id DESC") if r["org_id"] in allowed_set]
    out = [
        {k: r.get(k) for k, *_ in COLS_ITENTIAL_RUN}
        for r in rows
    ]
    keep = (
        "id", "org_id", "direction", "event_type", "workflow_name",
        "change_id", "compliance_target", "itential_job_id", "status",
        "http_status", "summary", "evidence_note_id", "created",
    )
    return apiq.listing_py(request, tok, "itential_runs", out, COLS_ITENTIAL_RUN, keep)


@router.post("/api/v1/integrations/itential/trigger", status_code=201)
async def api_itential_trigger(request: Request):
    tok = apiq.authenticate(request, "changes:write")
    raw = await apiq._json_body(request)
    b = apiq._validate(ItentialTriggerIn, raw)
    oid = int(b.org_id or tok["org_id"])
    if oid not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Customer not found")

    def _run():
        who = f"api:{tok['client_id']}"
        if b.trigger_type == "change.approved":
            if b.change_id is None:
                raise apiq.ApiError(422, "validation_error", [{"loc": ["body", "change_id"], "msg": "change_id required for change.approved", "type": "value_error"}])
            chg = db.q("SELECT * FROM changes WHERE id=?", (int(b.change_id),), one=True)
            if not chg or int(chg.get("org_id") or 0) != oid:
                raise apiq.ApiError(404, "not_found", "Change not found")
            if (chg.get("status") or "").lower() != "approved":
                raise apiq.ApiError(409, "change_not_approved", "Change must be Approved before triggering Itential")
            run = trigger_on_change_approved(int(b.change_id), actor=who)
        elif b.trigger_type == "compliance.failed":
            run = trigger_on_compliance_failed(
                oid,
                b.check_id or "compliance-check",
                b.title or "Failed compliance check",
                b.details,
                asset_id=b.asset_id,
                severity=b.severity,
                actor=who,
            )
        else:
            run = dispatch_trigger(
                oid, "manual.test", "test", b.asset_id,
                {"title": b.title or "Manual test trigger", "details": cfgredact.redact(b.details)},
                actor=who,
            )
        item = {k: run.get(k) for k, *_ in COLS_ITENTIAL_RUN}
        return 201, item, {"Location": f"/api/v1/integrations/itential/runs"}

    return apiq.idempotent(request, tok, raw, _run)


@router.post("/api/v1/integrations/itential/callback", status_code=201)
async def api_itential_callback(request: Request):
    tok = apiq.authenticate(request, "events:write")
    try:
        raw_bytes = await sec.read_body_limited(request, max_bytes=256 * 1024)
    except HTTPException as exc:
        if exc.status_code == 413:
            raise apiq.ApiError(413, "payload_too_large", "Callback payload exceeds 256 KiB limit")
        raise
    try:
        raw_obj = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        raise apiq.ApiError(400, "invalid_json", "Request body must be valid JSON")
    if not isinstance(raw_obj, dict):
        raise apiq.ApiError(400, "invalid_json", "Request body must be a JSON object")

    b = apiq._validate(ItentialCallbackIn, raw_obj)
    oid = int(b.org_id or tok["org_id"])
    if oid not in tok["allowed"]:
        raise apiq.ApiError(404, "not_found", "Customer not found")

    sig_header = request.headers.get("X-MMIT-Signature", "")
    idem_key = request.headers.get("Idempotency-Key", "")
    verify_inbound_signature(oid, sig_header, raw_bytes, idem_key=idem_key)

    def _run():
        who = f"itential:{tok['client_id']}"
        run = attach_inbound_result(oid, b, actor=who)
        item = {k: run.get(k) for k, *_ in COLS_ITENTIAL_RUN}
        return 201, item, {"Location": "/api/v1/integrations/itential/runs"}

    return apiq.idempotent(request, tok, raw_obj, _run)


# ── Pillar 127: Network & Infrastructure Automation Orchestration Hygiene ─────

def audit_automation_orchestration_hygiene(*, top_n: int = 25) -> dict:
    """Audit itential_configs and itential_runs for cleartext HTTP orchestrator URLs and failed automation trigger runs."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        cfgs = [dict(r) for r in q("SELECT id, org_id, enabled, base_url FROM itential_configs WHERE enabled=1 LIMIT 100")]
    except Exception:
        cfgs = []
    try:
        runs = [dict(r) for r in q("SELECT id, org_id, direction, trigger_type, status, http_code, summary FROM itential_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    insecure_urls = [c for c in cfgs if (c.get("base_url") or "").lower().startswith("http://")]
    failed_runs = [r for r in runs if (r.get("status") or "").lower() in ("failed", "error", "rejected") or int(r.get("http_code") or 0) >= 400]
    findings = []
    for c in insecure_urls[:top_n]:
        findings.append({
            "severity": "high",
            "category": "orchestrator_insecure_http_url",
            "config_id": c.get("id"),
            "detail": f"Enabled automation orchestrator config #{c.get('id')} uses cleartext HTTP base_url ({c.get('base_url')}).",
        })
    for r in failed_runs[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "automation_run_failed",
            "run_id": r.get("id"),
            "detail": f"Automation run #{r.get('id')} ({r.get('trigger_type')}) failed with status='{r.get('status')}' (http={r.get('http_code')}).",
        })
    score = 100
    score -= min(50, len(insecure_urls) * 25)
    score -= min(40, len(failed_runs) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.automation_orchestration_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "enabled_configs": len(cfgs),
            "insecure_http_configs": len(insecure_urls),
            "total_runs": len(runs),
            "failed_runs": len(failed_runs),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/automation-orchestration-hygiene-audit")
def api_automation_orchestration_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_automation_orchestration_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Network & Infrastructure Automation Orchestration Hygiene ({data['grade']} / {data['score']})",
            f"- Enabled Configs: {sm['enabled_configs']} (HTTP {sm['insecure_http_configs']}) | Runs: {sm['total_runs']} (failed {sm['failed_runs']})",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
