"""B-15 / B-55: HMAC-verified inbound webhook receiver (POST /api/v1/events/inbound).

Uses the exact same HMAC-SHA256 signature scheme as outbound webhooks (tenancy.sign_body):
    X-MMIT-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, f"{t}.".encode() + raw_body)>

Security properties:
- Requires Bearer token with scope events:write (via apiq.authenticate), plus Idempotency-Key (via apiq.idempotent).
- Verifies X-MMIT-Signature in constant time against active inbound webhook secrets belonging ONLY to the target customer (org_id).
- Timestamp replay window: rejects signatures older or newer than MAX_SKEW seconds (default 300s).
- Signature replay table: rejects a reused (org_id, signature) with a different Idempotency-Key; same Idempotency-Key falls through
  to apiq.idempotent for safe cached replay.
- Signing secrets are encrypted at rest (cloud.enc), shown once on creation in the UI, and never returned or logged.
- Creates either an alert (alerts.fire) or an Incident ticket (_new_ticket + itsm.after_create) scoped to the target customer."""
from __future__ import annotations
import hashlib, hmac, json, re, secrets, time
from typing import Literal, Optional
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from .. import alerts, cloud, db, security as sec
from ..db import q, ex, now
from ..main import user, audit
from ..main_p2 import go, _new_ticket
from . import apiq, tenancy as ten

router = APIRouter()
MAX_SKEW = 300          # seconds (+/- 5 minutes) for X-MMIT-Signature timestamp replay protection
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

ten.SCOPES["events:write"] = "Send HMAC-signed inbound events (create an alert or incident)"
if "inbound_webhooks" not in ten.ORG_TABLES:
    ten.ORG_TABLES.append("inbound_webhooks")

SCHEMA = """
CREATE TABLE IF NOT EXISTS inbound_webhooks(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  source TEXT DEFAULT '',
  secret_enc TEXT NOT NULL,
  active INTEGER DEFAULT 1,
  created_by TEXT,
  ts TEXT,
  last_used TEXT
);
CREATE INDEX IF NOT EXISTS ix_inwh_org ON inbound_webhooks(org_id, active);
CREATE TABLE IF NOT EXISTS inbound_webhook_replays(
  org_id INTEGER NOT NULL,
  sig_hash TEXT NOT NULL,
  idem_key TEXT,
  ts REAL NOT NULL,
  PRIMARY KEY(org_id, sig_hash)
);
CREATE INDEX IF NOT EXISTS ix_inwh_rep_ts ON inbound_webhook_replays(ts);
"""

COLS_INBOUND_EVENT = [
    ("id", "Created alert or ticket ID", "int"),
    ("action", "Action taken (alert or incident)"),
    ("alert_id", "Created or deduplicated alert ID", "int"),
    ("ticket_id", "Created incident ticket ID", "int"),
    ("ticket_key", "Created incident ticket key"),
    ("source", "Event source tool (e.g. splunk, zabbix, prtg)"),
    ("event_type", "Event type"),
    ("severity", "Severity (critical, high, warning, info)"),
    ("title", "Short event summary"),
    ("org_id", "Customer ID", "int"),
    ("asset_id", "Linked device ID", "int"),
    ("webhook_id", "Matched inbound webhook configuration ID", "int"),
    ("received_at", "Server receipt timestamp", "datetime"),
]

_SEV_PRIORITY = {"critical": "P1", "high": "P2", "warning": "P3", "info": "P4"}


class InboundEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1, max_length=60, description="Sending tool (e.g. splunk, zabbix, prtg)")
    event_type: str = Field(min_length=1, max_length=80, description="Event category or rule name")
    title: str = Field(min_length=1, max_length=150, description="Short event summary")
    message: str = Field("", max_length=10000, description="Event details")
    severity: Literal["critical", "high", "warning", "info"] = "warning"
    action: Literal["alert", "incident"] = Field("alert", description="Create an alert or an incident ticket")
    asset_id: Optional[int] = Field(None, ge=1, description="Optional device ID within the target customer")
    org_id: Optional[int] = Field(None, ge=1, description="Customer ID; defaults to the token's customer")
    dedupe_key: Optional[str] = Field(None, max_length=120, description="Optional alert deduplication key")
    priority: Optional[Literal["P1", "P2", "P3", "P4"]] = Field(None, description="Incident priority (defaults from severity)")
    group_name: Optional[str] = Field(None, max_length=40, description="Resolver group for incidents")


def sign_body(secret: str, body: bytes, t: Optional[int] = None) -> str:
    """Same HMAC-SHA256 scheme as outbound webhooks (tenancy.sign_body)."""
    return ten.sign_body(secret, body, t)


def create_secret(org_id: int, name: str, source: str = "", created_by: str = "system") -> tuple[int, str]:
    """Create an encrypted inbound webhook signing secret for one customer. Returns (id, raw_secret)."""
    sec = "whsec_" + secrets.token_urlsafe(24)
    hid = ex(
        "INSERT INTO inbound_webhooks(org_id, name, source, secret_enc, active, created_by, ts) VALUES(?,?,?,?,1,?,?)",
        (int(org_id), (name or "").strip()[:120] or "Inbound webhook", (source or "").strip()[:60], cloud.enc({"s": sec}), created_by, now()),
    )
    return hid, sec


def _parse_sig(header: str) -> tuple[int, str]:
    if not header or not header.strip():
        raise apiq.ApiError(401, "missing_signature", "X-MMIT-Signature header is required (t=<unix>,v1=<hex>)")
    parts = {}
    for seg in header.split(","):
        if "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        parts[k.strip()] = v.strip()
    ts_s, v1 = parts.get("t", ""), parts.get("v1", "").lower()
    if not ts_s.isdigit() or not _HEX64.match(v1):
        raise apiq.ApiError(401, "invalid_signature", "Malformed X-MMIT-Signature header; expected t=<unix>,v1=<64-hex>")
    return int(ts_s), v1


def _verify_hmac(request: Request, oid: int, raw: bytes, idem_key: str) -> dict:
    """Verify X-MMIT-Signature against active secrets for org_id=oid, enforcing timestamp skew and replay protection."""
    hdr = request.headers.get("x-mmit-signature", "")
    ts_val, sig_hex = _parse_sig(hdr)
    now_s = time.time()
    if abs(now_s - ts_val) > MAX_SKEW:
        apiq.note_fail(request)
        raise apiq.ApiError(401, "stale_timestamp", f"X-MMIT-Signature timestamp is outside the {MAX_SKEW}s window")

    wh_hdr = (request.headers.get("x-mmit-webhook-id") or "").strip()
    if wh_hdr:
        if not wh_hdr.isdigit():
            apiq.note_fail(request)
            raise apiq.ApiError(401, "invalid_signature", "Invalid X-MMIT-Webhook-Id header")
        hooks = ten.q_raw("SELECT id, org_id, name, source, secret_enc FROM inbound_webhooks WHERE id=? AND org_id=? AND active=1", (int(wh_hdr), oid))
    else:
        hooks = ten.q_raw("SELECT id, org_id, name, source, secret_enc FROM inbound_webhooks WHERE org_id=? AND active=1 ORDER BY id", (oid,))

    if not hooks:
        apiq.note_fail(request)
        raise apiq.ApiError(403, "webhook_not_configured", "No active inbound webhook signing secret is configured for this customer")

    msg = f"{ts_val}.".encode() + raw
    matched = None
    for h in hooks:
        try:
            sec = cloud.dec(h["secret_enc"])["s"]
        except Exception:
            continue
        expected = hmac.new(sec.encode(), msg, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, sig_hex):
            matched = h
            break

    if not matched:
        apiq.note_fail(request)
        raise apiq.ApiError(401, "invalid_signature", "HMAC signature verification failed")

    # Replay protection: prune old entries, then reject a reused signature unless it's an idempotent retry with the same Idempotency-Key
    if not idem_key or not apiq.KEY_RX.match(idem_key):
        raise apiq.ApiError(400, "idempotency_key_required" if not idem_key else "invalid_idempotency_key",
                            "Send an Idempotency-Key header (8-128 characters: letters, digits and . _ : -) with every create request")
    sig_hash = hashlib.sha256(f"{ts_val}:{sig_hex}".encode()).hexdigest()
    cutoff = now_s - (MAX_SKEW + 60)
    with db.conn() as c:
        c.execute("DELETE FROM inbound_webhook_replays WHERE ts < ?", (cutoff,))
        prev = c.execute("SELECT idem_key FROM inbound_webhook_replays WHERE org_id=? AND sig_hash=?", (oid, sig_hash)).fetchone()
        if prev:
            if not idem_key or prev[0] != idem_key:
                apiq.note_fail(request)
                raise apiq.ApiError(401, "signature_replayed", "This signed webhook payload was already processed")
        else:
            c.execute(
                "INSERT INTO inbound_webhook_replays(org_id, sig_hash, idem_key, ts) VALUES(?,?,?,?)",
                (oid, sig_hash, idem_key or "", now_s),
            )
    try:
        with db.conn() as c:
            c.execute("UPDATE inbound_webhooks SET last_used=? WHERE id=?", (now(), matched["id"]))
    except Exception:
        pass
    return matched


def _ingest_event(tok: dict, b: InboundEventIn, oid: int, wh: dict):
    from . import itsm
    a = None
    if b.asset_id:
        a = q("SELECT id, name, owner_group, org_id FROM assets WHERE id=?", (b.asset_id,), one=True)
        if not a or (a["org_id"] is not None and a["org_id"] != oid and a["org_id"] not in (tok.get("allowed") or apiq.allowed_orgs(tok))):
            raise apiq.ApiError(422, "asset_not_found", "asset_id does not exist or is not visible to this token")
    if b.group_name and (b.group_name not in db.GROUPS or b.group_name in ("Admin", "Customer", "HR")):
        raise apiq.ApiError(422, "invalid_group", "group_name is not a resolver group")

    ts_now = now()
    kind = f"WEBHOOK_{re.sub(r'[^A-Za-z0-9]+', '_', b.source.upper()).strip('_')[:24]}"
    full_msg = f"[{b.source}/{b.event_type}] {b.title.strip()}" + (f": {b.message.strip()}" if b.message.strip() else "")
    alert_id = None
    ticket_id = None
    ticket_key = None

    if b.action == "incident":
        prio = b.priority or _SEV_PRIORITY[b.severity]
        grp = b.group_name or ((a or {}).get("owner_group") or "Network")
        who = f"api:{tok['client_id']}"
        desc = (f"Inbound webhook ({b.source} / {b.event_type}, severity {b.severity})\n\n" + b.message.strip()).strip()
        ticket_id = _new_ticket(b.title.strip(), desc, prio, grp, who, a["id"] if a else None, None, org_id=oid)
        itsm.after_create(ticket_id, ticket_type="Incident", source="webhook", who=who)
        row = q("SELECT id, ticket_key, title, priority FROM tickets WHERE id=?", (ticket_id,), one=True)
        ticket_key = itsm.key(row)
        if prio == "P1":
            alerts.fire("P1", "critical", f"P1 incident #{ticket_id} ({b.source}): {b.title.strip()[:120]}", org_id=oid, asset_id=a["id"] if a else None)
        rec_id = ticket_id
        loc = f"/api/v1/tickets/{ticket_id}"
    else:
        dk = b.dedupe_key.strip() if b.dedupe_key and b.dedupe_key.strip() else None
        alerts.fire(kind, b.severity, full_msg[:500], org_id=oid, asset_id=a["id"] if a else None, dedupe_key=dk)
        ar = ten.q_raw(
            "SELECT id FROM alerts WHERE kind=? AND org_id IS ? ORDER BY id DESC LIMIT 1",
            (kind, oid),
        )
        alert_id = ar[0]["id"] if ar else None
        rec_id = alert_id or 0
        loc = "/api/v1/alerts"

    apiq.log_write(tok, f"inbound webhook #{wh['id']} ({b.source}/{b.event_type}) -> {b.action} #{rec_id}", oid)
    body = {
        "id": rec_id,
        "action": b.action,
        "alert_id": alert_id,
        "ticket_id": ticket_id,
        "ticket_key": ticket_key,
        "source": b.source,
        "event_type": b.event_type,
        "severity": b.severity,
        "title": b.title.strip(),
        "org_id": oid,
        "asset_id": a["id"] if a else None,
        "webhook_id": wh["id"],
        "received_at": ts_now,
    }
    return 201, body, {"Location": loc}


@router.post("/api/v1/events/inbound", status_code=201)
async def api_inbound_event(request: Request):
    tok = apiq.authenticate(request, "events:write")
    _ts, _sig = _parse_sig(request.headers.get("x-mmit-signature", ""))
    if abs(time.time() - _ts) > MAX_SKEW:
        apiq.note_fail(request)
        raise apiq.ApiError(401, "stale_timestamp", f"X-MMIT-Signature timestamp is outside the {MAX_SKEW}s window")
    try:
        raw = await sec.read_body_limited(request, max_bytes=262144)
    except HTTPException as exc:
        raise apiq.ApiError(413, "payload_too_large", "Request body is limited to 256 KiB") from exc
    try:
        data = json.loads(raw or b"")
    except ValueError:
        raise apiq.ApiError(400, "invalid_json", "Request body must be a JSON object")
    if not isinstance(data, dict):
        raise apiq.ApiError(400, "invalid_json", "Request body must be a JSON object")
    b = apiq._validate(InboundEventIn, data)
    oid = apiq._org_for(tok, b.org_id)
    idem_key = (request.headers.get("idempotency-key") or "").strip()
    wh = _verify_hmac(request, oid, raw, idem_key)
    return apiq.idempotent(request, tok, b.model_dump(), lambda: _ingest_event(tok, b, oid, wh))


# ---------------- admin UI management (on /orgs alongside outbound webhooks) ----------------
@router.post("/orgs/inbound-webhooks/new")
def inbound_webhook_new(request: Request, name: str = Form(...), org_id: int = Form(...), source: str = Form(""), u=Depends(user)):
    oid = ten.require_org_access(u, org_id, write=True)
    if not ten._can(u, oid): raise HTTPException(403)
    hid, sec = create_secret(oid, name, source, created_by=u["username"])
    audit(u, f"inbound webhook #{hid} created for org {oid} ({name.strip()[:80]})")
    request.session["new_secret"] = {"what": f"inbound webhook #{hid} signing secret", "id": str(hid), "secret": sec}
    return go("/orgs", "Inbound webhook secret created")


@router.post("/orgs/inbound-webhooks/{hid}/delete")
def inbound_webhook_del(hid: int, u=Depends(user)):
    h = ten.q_raw("SELECT id, org_id, name FROM inbound_webhooks WHERE id=?", (hid,))
    if not h:
        raise HTTPException(404)
    if not ten._can(u, h[0]["org_id"]): raise HTTPException(403)
    ex("UPDATE inbound_webhooks SET active=0 WHERE id=?", (hid,))
    audit(u, f"inbound webhook #{hid} disabled")
    return go("/orgs", "Inbound webhook disabled")


def audit_inbound_webhook_security(
    max_secret_age_days: int = 180,
    max_unused_days: int = 90,
    max_stale_replays: int = 5000,
) -> dict:
    """NIST SP 800-53 IA-3 / SC-8 / SI-10 / AU-12 & OWASP API2/API4 Inbound HMAC Webhook Security & Secret Hygiene Auditor."""
    from datetime import datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_secret_age_days = max(1, min(int(max_secret_age_days or 180), 3650))
    max_unused_days = max(1, min(int(max_unused_days or 90), 3650))
    max_stale_replays = max(1, min(int(max_stale_replays or 5000), 1000000))

    try:
        hooks = q(
            "SELECT id, org_id, name, source, secret_enc, active, ts, last_used FROM inbound_webhooks WHERE COALESCE(active, 1) = 1"
        )
    except Exception:
        hooks = []

    try:
        cutoff = time.time() - 86400.0
        r_rep = q("SELECT COUNT(*) AS c FROM inbound_webhook_replays WHERE ts < ?", (cutoff,), one=True)
        stale_replays = int((r_rep or {}).get("c") or 0)
    except Exception:
        stale_replays = 0

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    def _parse_iso(val: str):
        s = str(val or "").strip().replace("Z", "+00:00")
        if not s:
            return None
        try:
            dt = datetime.fromisoformat(s)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    for h in hooks:
        hid = h.get("id")
        name = str(h.get("name") or f"hook-{hid}")
        secret_enc = str(h.get("secret_enc") or "").strip()
        source = str(h.get("source") or "").strip()
        dt_created = _parse_iso(h.get("ts") or "")
        dt_used = _parse_iso(h.get("last_used") or "")

        if not secret_enc:
            _add(
                "critical",
                "NIST IA-3 / SC-8",
                "INWH_MISSING_SECRET",
                f"inbound_webhook:{hid}:{name}",
                f"Active inbound webhook '{name}' has no stored HMAC signing secret.",
                "Rotate or revoke this webhook immediately so unsigned requests cannot be accepted.",
            )

        if not source:
            _add(
                "low",
                "NIST AU-12 / CM-8",
                "INWH_MISSING_SOURCE_ATTRIBUTION",
                f"inbound_webhook:{hid}:{name}",
                f"Active inbound webhook '{name}' has no documented upstream source system.",
                "Record the sending system name in the source field for incident triage and ownership.",
            )

        if dt_created is not None:
            age_d = (now_dt - dt_created).total_seconds() / 86400.0
            if age_d > max_secret_age_days:
                _add(
                    "medium",
                    "NIST IA-5 / SC-12",
                    "INWH_SECRET_ROTATION_OVERDUE",
                    f"inbound_webhook:{hid}:{name}",
                    f"Active inbound webhook '{name}' HMAC secret is {round(age_d, 1)} days old (max {max_secret_age_days} days).",
                    "Rotate the HMAC-SHA256 signing secret and update the upstream event sender.",
                )

        ref_dt = dt_used or dt_created
        if ref_dt is not None:
            idle_d = (now_dt - ref_dt).total_seconds() / 86400.0
            if idle_d > max_unused_days:
                _add(
                    "low",
                    "NIST AC-2 / OWASP API2",
                    "INWH_DORMANT_ACTIVE_HOOK",
                    f"inbound_webhook:{hid}:{name}",
                    f"Active inbound webhook '{name}' has been unused for {round(idle_d, 1)} days (max {max_unused_days} days).",
                    "Disable or delete unused inbound webhooks to reduce event-ingestion attack surface.",
                )

    if stale_replays > max_stale_replays:
        _add(
            "medium",
            "NIST SI-10 / AU-4",
            "INWH_REPLAY_TABLE_UNPRUNED",
            "inbound_webhook_replays",
            f"{stale_replays} expired HMAC replay-cache entries (>24h old) exceed threshold {max_stale_replays}.",
            "Verify scheduled replay-table pruning to prevent unbounded SQLite growth.",
        )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 IA-3 / SC-8 / SI-10 / AU-12",
            "OWASP API Security API2 & API4",
            "SOC 2 CC6.1 & CC7.2 Event Ingestion Integrity",
        ],
        "thresholds": {
            "max_secret_age_days": max_secret_age_days,
            "max_unused_days": max_unused_days,
            "max_stale_replays": max_stale_replays,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "active_webhooks": len(hooks),
            "stale_replay_entries": stale_replays,
            "max_skew_seconds": MAX_SKEW,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _inbound_webhook_security_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Inbound HMAC Webhook Security & Secret Hygiene Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Webhooks:** active={s['active_webhooks']}, replay_skew={s['max_skew_seconds']}s, stale_replays={s['stale_replay_entries']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | IA-3 / SC-8 | CLEAN | inbound_webhooks | Zero inbound HMAC webhook secret hygiene or replay-cache findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/inbound-webhook-security-audit")
def api_inbound_webhook_security_audit(
    request: Request,
    max_secret_age_days: int = 180,
    max_unused_days: int = 90,
    max_stale_replays: int = 5000,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_inbound_webhook_security(
        max_secret_age_days=max_secret_age_days,
        max_unused_days=max_unused_days,
        max_stale_replays=max_stale_replays,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_inbound_webhook_security_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
