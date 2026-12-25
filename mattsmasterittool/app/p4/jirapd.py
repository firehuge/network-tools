"""Jira Cloud & PagerDuty integrations (B-38, beta, opt-in, OFF by default): /integrations/jira-pagerduty.

One Jira Cloud connection (kind='jira') and one PagerDuty connection (kind='pagerduty') per customer organization
(plus one platform connection for records that belong to no customer). Configured by that customer's tenant admin
or a global admin:
* Secrets (Jira API token, PagerDuty REST API token, PagerDuty Events v2 routing key) are encrypted at rest via
  app.keyvault (AES-256-GCM / Fernet) and never returned in HTML, JSON, or audit logs.
* Read-only sync by default: Jira Cloud pulls project issues via REST API v3 (/rest/api/3/search/jql); PagerDuty
  pulls services and active incidents via REST API v2 (/services, /incidents).
* Optional alert routing (alerts_on=1, off by default): idempotent Jira issue creation (POST /rest/api/3/issue)
  and PagerDuty Events API v2 trigger/resolve (POST https://events.pagerduty.com/v2/enqueue) with deterministic
  dedup_key so repeats never duplicate and recoveries resolve cleanly.
ISO/IEC 20000-1 8.6.1 incident management; NIST 800-53 AU-2 / AU-12 audit records, IR-5 / IR-6 incident tracking,
SC-28 protection of information at rest."""
from __future__ import annotations
import base64, ipaddress, json, logging, re, urllib.parse
import httpx
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import conn, q, now
from ..main import user, render, audit
from ..main_p2 import go
from .. import keyvault
from . import tenancy as ten
from . import apiq

router = APIRouter()
log = logging.getLogger("mmit.jirapd")

KINDS = ("jira", "pagerduty")
KIND_LABEL = {"jira": "Jira Cloud", "pagerduty": "PagerDuty"}
POLL_MINUTES = (5, 15, 30, 60)
PROJ_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,19}$")
ROUTING_RE = re.compile(r"^[0-9a-fA-F]{32}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS jp_connections(
  id INTEGER PRIMARY KEY,
  scope_key TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL,
  org_id INTEGER,
  enabled INTEGER DEFAULT 0,
  base_url TEXT DEFAULT '',
  email TEXT DEFAULT '',
  project_key TEXT DEFAULT '',
  issue_type TEXT DEFAULT 'Incident',
  secret_enc TEXT DEFAULT '',
  routing_key_enc TEXT DEFAULT '',
  alerts_on INTEGER DEFAULT 0,
  poll_minutes INTEGER DEFAULT 15,
  last_test_ts TEXT DEFAULT '',
  last_test_ok INTEGER,
  last_test_msg TEXT DEFAULT '',
  last_sync_ts TEXT DEFAULT '',
  last_sync_msg TEXT DEFAULT '',
  updated TEXT DEFAULT '',
  updated_by TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_jp_conn_org ON jp_connections(org_id, kind);
CREATE TABLE IF NOT EXISTS jp_items(
  id INTEGER PRIMARY KEY,
  conn_id INTEGER NOT NULL,
  org_id INTEGER,
  kind TEXT NOT NULL,
  external_key TEXT NOT NULL,
  title TEXT DEFAULT '',
  status TEXT DEFAULT '',
  priority TEXT DEFAULT '',
  service_or_project TEXT DEFAULT '',
  assignee TEXT DEFAULT '',
  url TEXT DEFAULT '',
  updated_remote TEXT DEFAULT '',
  synced_at TEXT DEFAULT '',
  UNIQUE(conn_id, external_key)
);
CREATE INDEX IF NOT EXISTS ix_jp_items_org ON jp_items(org_id, kind, id);
CREATE TABLE IF NOT EXISTS jp_links(
  id INTEGER PRIMARY KEY,
  conn_id INTEGER NOT NULL,
  org_id INTEGER,
  kind TEXT NOT NULL,
  local_kind TEXT NOT NULL,
  local_id INTEGER NOT NULL,
  external_key TEXT NOT NULL,
  external_url TEXT DEFAULT '',
  state TEXT DEFAULT 'open',
  created TEXT DEFAULT '',
  updated TEXT DEFAULT '',
  UNIQUE(conn_id, local_kind, local_id)
);
CREATE TABLE IF NOT EXISTS jp_log(
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  conn_id INTEGER,
  org_id INTEGER,
  kind TEXT NOT NULL,
  who TEXT DEFAULT '',
  action TEXT NOT NULL,
  ok INTEGER DEFAULT 1,
  status INTEGER DEFAULT 0,
  message TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_jp_log_org ON jp_log(org_id, id);
"""

COLS_CONN = (
    ("id", "Connection id", "int"),
    ("kind", "Connector kind: jira or pagerduty", "text"),
    ("org_id", "Customer organization id (null for platform scope)", "int"),
    ("enabled", "Whether the connector is enabled", "bool"),
    ("base_url", "Configured HTTPS API base URL", "text"),
    ("project_key", "Jira project key (blank for PagerDuty)", "text"),
    ("alerts_on", "Whether opt-in alert escalation is enabled", "bool"),
    ("poll_minutes", "Scheduled sync interval in minutes", "int"),
    ("secret_set", "True when an API token is stored (never returned)", "bool"),
    ("routing_key_set", "True when a PagerDuty Events v2 routing key is stored (never returned)", "bool"),
    ("last_test_ts", "Timestamp of last connection test", "text"),
    ("last_test_ok", "Result of last connection test", "bool"),
    ("last_test_msg", "Summary of last connection test", "text"),
    ("last_sync_ts", "Timestamp of last read-only sync", "text"),
    ("last_sync_msg", "Summary of last read-only sync", "text"),
)

COLS_ITEM = (
    ("id", "Synced item id", "int"),
    ("conn_id", "Connection id", "int"),
    ("org_id", "Customer organization id", "int"),
    ("kind", "Connector kind: jira or pagerduty", "text"),
    ("external_key", "Jira issue key or PagerDuty incident id", "text"),
    ("title", "Issue summary or incident title", "text"),
    ("status", "Remote status", "text"),
    ("priority", "Priority or urgency", "text"),
    ("service_or_project", "Jira project key or PagerDuty service name", "text"),
    ("assignee", "Assigned user if present", "text"),
    ("url", "Remote web URL", "text"),
    ("updated_remote", "Remote last-updated timestamp", "text"),
    ("synced_at", "MMIT sync timestamp", "text"),
)

def migrate():
    pass


def tick():
    pass


# ---------------------------------------------------------------- helpers
def _enc(raw: str) -> str:
    raw = (raw or "").strip()
    return keyvault.encrypt_bytes(raw.encode("utf-8")) if raw else ""


def _dec(tok: str) -> str:
    if not tok:
        return ""
    try:
        return keyvault.decrypt_bytes(tok).decode("utf-8")
    except Exception:
        return ""


def _scope_key(kind: str, org_id: int | None) -> str:
    return f"{kind}:{org_id if org_id is not None else 'platform'}"


def _validate_base_url(kind: str, url: str, allow_test: bool = False) -> str:
    u = (url or "").strip().rstrip("/")
    if not u:
        return "https://api.pagerduty.com" if kind == "pagerduty" else ""
    p = urllib.parse.urlparse(u)
    if p.scheme != "https" or not p.hostname:
        raise ValueError("Base URL must use https:// with a valid hostname")
    host = p.hostname.lower()
    if not allow_test:
        if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
            raise ValueError("Base URL must not target localhost or .local")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise ValueError("Base URL must not target private, loopback, or link-local IP addresses")
        except ValueError as e:
            if "Base URL" in str(e):
                raise
    return u


def _log(conn_id: int | None, org_id: int | None, kind: str, who: str, action: str, ok: bool, status: int, msg: str):
    with conn() as c:
        c.execute(
            "INSERT INTO jp_log(ts,conn_id,org_id,kind,who,action,ok,status,message) VALUES(?,?,?,?,?,?,?,?,?)",
            (now(), conn_id, org_id, kind, who or "", action, 1 if ok else 0, int(status or 0), (msg or "")[:300]),
        )


def _get_conn(kind: str, org_id: int | None) -> dict | None:
    with conn() as c:
        r = c.execute("SELECT * FROM jp_connections WHERE scope_key=?", (_scope_key(kind, org_id),)).fetchone()
    return dict(r) if r else None


def _public_conn(row: dict) -> dict:
    return {
        "id": row["id"],
        "kind": row["kind"],
        "org_id": row["org_id"],
        "enabled": bool(row.get("enabled")),
        "base_url": row.get("base_url") or "",
        "project_key": row.get("project_key") or "",
        "alerts_on": bool(row.get("alerts_on")),
        "poll_minutes": int(row.get("poll_minutes") or 15),
        "secret_set": bool(row.get("secret_enc")),
        "routing_key_set": bool(row.get("routing_key_enc")),
        "last_test_ts": row.get("last_test_ts") or "",
        "last_test_ok": None if row.get("last_test_ok") is None else bool(row.get("last_test_ok")),
        "last_test_msg": row.get("last_test_msg") or "",
        "last_sync_ts": row.get("last_sync_ts") or "",
        "last_sync_msg": row.get("last_sync_msg") or "",
    }


def _authorize_web(u: dict, org_id: int | None, write: bool = False) -> int | None:
    if not u:
        raise HTTPException(401, "Login required")
    role = (u.get("role") or "").lower()
    is_global = role == "admin" and not u.get("org_id")
    if write:
        if not (is_global or role in ("admin", "tenant_admin")):
            raise HTTPException(403, "Administrator role required")
    if is_global:
        return org_id
    u_org = u.get("org_id")
    if org_id is not None and org_id != u_org:
        raise HTTPException(403, "Cross-tenant access denied")
    return u_org


def _client(base_url: str, headers: dict, transport=None) -> httpx.Client:
    kw = {"transport": transport} if transport is not None else {}
    return httpx.Client(base_url=base_url, headers=headers, timeout=20.0, **kw)


def _jira_headers(email: str, token: str) -> dict:
    raw = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {raw}", "Accept": "application/json", "Content-Type": "application/json"}


def _pd_headers(token: str) -> dict:
    return {
        "Authorization": f"Token token={token}",
        "Accept": "application/vnd.pagerduty+json;version=2",
        "Content-Type": "application/json",
    }


# ---------------------------------------------------------------- connector operations (test / sync / alert escalation)
def test_connection(kind: str, org_id: int | None, who: str = "", transport=None) -> tuple[bool, int, str]:
    row = _get_conn(kind, org_id)
    if not row:
        return False, 0, "Connection is not configured yet"
    token = _dec(row.get("secret_enc") or "")
    rkey = _dec(row.get("routing_key_enc") or "")
    base_url = row.get("base_url") or ("https://api.pagerduty.com" if kind == "pagerduty" else "")
    ok, status, msg = False, 0, ""
    try:
        base_url = _validate_base_url(kind, base_url, allow_test=transport is not None)
        if kind == "jira":
            if not base_url or not row.get("email") or not token:
                raise ValueError("Jira Cloud requires base URL, account email, and API token")
            with _client(base_url, _jira_headers(row["email"], token), transport=transport) as cl:
                r = cl.get("/rest/api/3/myself")
                status = r.status_code
                if r.status_code == 200:
                    me = r.json()
                    ok = True
                    msg = f"Connected as {me.get('displayName') or me.get('emailAddress') or 'Jira user'}"
                else:
                    msg = f"Jira returned HTTP {r.status_code}"
        else:
            if token:
                with _client(base_url, _pd_headers(token), transport=transport) as cl:
                    r = cl.get("/abilities")
                    status = r.status_code
                    if r.status_code == 200:
                        r2 = cl.get("/services", params={"limit": 1})
                        svc_note = f"; services API HTTP {r2.status_code}"
                        ok = r2.status_code == 200
                        msg = f"Connected to PagerDuty REST API ({len(r.json().get('abilities') or [])} abilities{svc_note})"
                    else:
                        msg = f"PagerDuty returned HTTP {r.status_code}"
            elif rkey:
                if ROUTING_RE.match(rkey):
                    ok, status, msg = True, 200, "Events API v2 routing key stored (Events-only mode; add REST API token for read-only sync)"
                else:
                    msg = "Routing key format looks invalid (expected 32 hex characters)"
            else:
                raise ValueError("PagerDuty requires a REST API token or an Events v2 routing key")
    except Exception as e:
        msg = str(e)[:240]
    with conn() as c:
        c.execute(
            "UPDATE jp_connections SET last_test_ts=?, last_test_ok=?, last_test_msg=? WHERE id=?",
            (now(), 1 if ok else 0, msg, row["id"]),
        )
    _log(row["id"], row["org_id"], kind, who, "test", ok, status, msg)
    return ok, status, msg


def sync_connection(kind: str, org_id: int | None, who: str = "", transport=None) -> tuple[bool, int, str]:
    row = _get_conn(kind, org_id)
    if not row or not row.get("enabled"):
        return False, 0, "Connection is disabled or not configured"
    token = _dec(row.get("secret_enc") or "")
    base_url = row.get("base_url") or ("https://api.pagerduty.com" if kind == "pagerduty" else "")
    ok, status, count, msg = False, 0, 0, ""
    try:
        base_url = _validate_base_url(kind, base_url, allow_test=transport is not None)
        if not token:
            raise ValueError(f"{KIND_LABEL[kind]} read-only sync requires an API token")
        ts = now()
        rows_out = []
        if kind == "jira":
            jql = f"project = {row['project_key']} ORDER BY updated DESC" if row.get("project_key") else "ORDER BY updated DESC"
            with _client(base_url, _jira_headers(row.get("email") or "", token), transport=transport) as cl:
                r = cl.get("/rest/api/3/search/jql", params={"jql": jql, "maxResults": 50, "fields": "summary,status,priority,assignee,project,updated"})
                if r.status_code == 404:
                    r = cl.get("/rest/api/3/search", params={"jql": jql, "maxResults": 50, "fields": "summary,status,priority,assignee,project,updated"})
                status = r.status_code
                if r.status_code != 200:
                    raise RuntimeError(f"Jira search returned HTTP {r.status_code}")
                for iss in r.json().get("issues") or []:
                    f = iss.get("fields") or {}
                    key = iss.get("key") or str(iss.get("id") or "")
                    if not key:
                        continue
                    rows_out.append((
                        row["id"], row["org_id"], "jira", key,
                        (f.get("summary") or "")[:240],
                        ((f.get("status") or {}).get("name") or "")[:60],
                        ((f.get("priority") or {}).get("name") or "")[:40],
                        ((f.get("project") or {}).get("key") or row.get("project_key") or "")[:40],
                        ((f.get("assignee") or {}).get("displayName") or "")[:100],
                        f"{base_url}/browse/{key}",
                        (f.get("updated") or "")[:40],
                        ts,
                    ))
        else:
            with _client(base_url, _pd_headers(token), transport=transport) as cl:
                r = cl.get("/incidents", params={"limit": 50, "statuses[]": ["triggered", "acknowledged"]})
                status = r.status_code
                if r.status_code != 200:
                    raise RuntimeError(f"PagerDuty incidents returned HTTP {r.status_code}")
                for inc in r.json().get("incidents") or []:
                    key = inc.get("id") or str(inc.get("incident_number") or "")
                    if not key:
                        continue
                    asgn = ""
                    if inc.get("assignments"):
                        asgn = ((inc["assignments"][0].get("assignee") or {}).get("summary") or "")[:100]
                    rows_out.append((
                        row["id"], row["org_id"], "pagerduty", key,
                        (inc.get("title") or inc.get("summary") or "")[:240],
                        (inc.get("status") or "")[:60],
                        (inc.get("urgency") or "")[:40],
                        ((inc.get("service") or {}).get("summary") or "")[:120],
                        asgn,
                        (inc.get("html_url") or "")[:300],
                        (inc.get("last_status_change_at") or inc.get("created_at") or "")[:40],
                        ts,
                    ))
        with conn() as c:
            for item in rows_out:
                c.execute(
                    """INSERT INTO jp_items(conn_id,org_id,kind,external_key,title,status,priority,service_or_project,assignee,url,updated_remote,synced_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(conn_id,external_key) DO UPDATE SET
                         title=excluded.title, status=excluded.status, priority=excluded.priority,
                         service_or_project=excluded.service_or_project, assignee=excluded.assignee,
                         url=excluded.url, updated_remote=excluded.updated_remote, synced_at=excluded.synced_at""",
                    item,
                )
        count = len(rows_out)
        ok = True
        msg = f"Synced {count} {KIND_LABEL[kind]} item(s)"
    except Exception as e:
        msg = str(e)[:240]
    with conn() as c:
        c.execute("UPDATE jp_connections SET last_sync_ts=?, last_sync_msg=? WHERE id=?", (now(), msg, row["id"]))
    _log(row["id"], row["org_id"], kind, who, "sync", ok, status, msg)
    return ok, count, msg


def escalate_alert_to_jira(org_id: int | None, alert_id: int, summary: str, description: str, who: str = "system", transport=None) -> dict:
    """Idempotently open one Jira Cloud issue for an MMIT alert when Jira alerts_on=1."""
    row = _get_conn("jira", org_id)
    if not row or not row.get("enabled") or not row.get("alerts_on"):
        return {"ok": False, "skipped": True, "reason": "Jira alert escalation is disabled"}
    with conn() as c:
        existing = c.execute(
            "SELECT * FROM jp_links WHERE conn_id=? AND local_kind='alert' AND local_id=?",
            (row["id"], int(alert_id)),
        ).fetchone()
    if existing:
        return {"ok": True, "duplicate": True, "external_key": existing["external_key"], "url": existing["external_url"]}
    token = _dec(row.get("secret_enc") or "")
    base_url = _validate_base_url("jira", row.get("base_url") or "", allow_test=transport is not None)
    if not row.get("project_key") or not token:
        return {"ok": False, "reason": "Jira project_key and API token are required"}
    payload = {
        "fields": {
            "project": {"key": row["project_key"]},
            "summary": (summary or f"MMIT alert #{alert_id}")[:240],
            "issuetype": {"name": row.get("issue_type") or "Incident"},
            "description": {
                "type": "doc",
                "version": 1,
                "content": [{"type": "paragraph", "content": [{"type": "text", "text": (description or summary or "")[:2000]}]}],
            },
        }
    }
    with _client(base_url, _jira_headers(row.get("email") or "", token), transport=transport) as cl:
        r = cl.post("/rest/api/3/issue", json=payload)
    if r.status_code not in (200, 201):
        _log(row["id"], row["org_id"], "jira", who, "escalate", False, r.status_code, f"HTTP {r.status_code}")
        return {"ok": False, "status": r.status_code}
    key = r.json().get("key") or str(r.json().get("id") or "")
    ext_url = f"{base_url}/browse/{key}"
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR IGNORE INTO jp_links(conn_id,org_id,kind,local_kind,local_id,external_key,external_url,state,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (row["id"], row["org_id"], "jira", "alert", int(alert_id), key, ext_url, "open", ts, ts),
        )
    _log(row["id"], row["org_id"], "jira", who, "escalate", True, r.status_code, f"Opened {key} for alert #{alert_id}")
    return {"ok": True, "external_key": key, "url": ext_url}


def send_pagerduty_event(org_id: int | None, alert_id: int, action: str, summary: str, severity: str = "error", source: str = "mmit", who: str = "system", transport=None) -> dict:
    """Trigger or resolve a PagerDuty Events API v2 incident with deterministic dedup_key."""
    if action not in ("trigger", "resolve"):
        raise ValueError("action must be trigger or resolve")
    row = _get_conn("pagerduty", org_id)
    if not row or not row.get("enabled") or not row.get("alerts_on"):
        return {"ok": False, "skipped": True, "reason": "PagerDuty alert routing is disabled"}
    rkey = _dec(row.get("routing_key_enc") or "")
    if not rkey:
        return {"ok": False, "reason": "PagerDuty Events v2 routing key not configured"}
    dedup = f"mmit-{org_id if org_id is not None else 'platform'}-alert-{int(alert_id)}"
    sev = severity if severity in ("critical", "error", "warning", "info") else "error"
    body = {"routing_key": rkey, "event_action": action, "dedup_key": dedup}
    if action == "trigger":
        body["payload"] = {"summary": (summary or f"MMIT alert #{alert_id}")[:1024], "source": source[:120], "severity": sev}
    with _client("https://events.pagerduty.com", {"Content-Type": "application/json"}, transport=transport) as cl:
        r = cl.post("/v2/enqueue", json=body)
    ok = r.status_code in (200, 202)
    ts = now()
    if ok:
        with conn() as c:
            c.execute(
                """INSERT INTO jp_links(conn_id,org_id,kind,local_kind,local_id,external_key,external_url,state,created,updated)
                   VALUES(?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(conn_id,local_kind,local_id) DO UPDATE SET state=excluded.state, updated=excluded.updated""",
                (row["id"], row["org_id"], "pagerduty", "alert", int(alert_id), dedup, "", "resolved" if action == "resolve" else "open", ts, ts),
            )
    _log(row["id"], row["org_id"], "pagerduty", who, f"event:{action}", ok, r.status_code, f"{action} {dedup} -> HTTP {r.status_code}")
    return {"ok": ok, "status": r.status_code, "dedup_key": dedup}


# ---------------------------------------------------------------- Web UI (/integrations/jira-pagerduty)
@router.get("/integrations/jira-pagerduty", response_class=HTMLResponse)
def jira_pd_page(request: Request, org_id: int | None = None, u=Depends(user)):
    eff_org = _authorize_web(u, org_id, write=False)
    jira = _get_conn("jira", eff_org) or {"kind": "jira", "enabled": 0, "base_url": "", "email": "", "project_key": "", "issue_type": "Incident", "alerts_on": 0, "poll_minutes": 15}
    pd = _get_conn("pagerduty", eff_org) or {"kind": "pagerduty", "enabled": 0, "base_url": "https://api.pagerduty.com", "alerts_on": 0, "poll_minutes": 15}
    with conn() as c:
        if eff_org is None:
            items = [dict(r) for r in c.execute("SELECT * FROM jp_items WHERE org_id IS NULL ORDER BY synced_at DESC, id DESC LIMIT 100").fetchall()]
            logs = [dict(r) for r in c.execute("SELECT * FROM jp_log WHERE org_id IS NULL ORDER BY id DESC LIMIT 30").fetchall()]
        else:
            items = [dict(r) for r in c.execute("SELECT * FROM jp_items WHERE org_id=? ORDER BY synced_at DESC, id DESC LIMIT 100", (eff_org,)).fetchall()]
            logs = [dict(r) for r in c.execute("SELECT * FROM jp_log WHERE org_id=? ORDER BY id DESC LIMIT 30", (eff_org,)).fetchall()]
    return render(
        request,
        "jira_pagerduty.html",
        u=u,
        org=eff_org if eff_org is not None else "",
        jira=_public_conn(jira) if "id" in jira else {**jira, "secret_set": False, "routing_key_set": False},
        jira_email=jira.get("email") or "",
        jira_issue_type=jira.get("issue_type") or "Incident",
        pd=_public_conn(pd) if "id" in pd else {**pd, "secret_set": False, "routing_key_set": False},
        poll_minutes=POLL_MINUTES,
        items=items,
        logs=logs,
    )


@router.post("/integrations/jira-pagerduty/save")
def jira_pd_save(
    request: Request,
    kind: str = Form(...),
    org_id: str = Form(""),
    enabled: str = Form(""),
    base_url: str = Form(""),
    email: str = Form(""),
    project_key: str = Form(""),
    issue_type: str = Form("Incident"),
    api_token: str = Form(""),
    routing_key: str = Form(""),
    alerts_on: str = Form(""),
    poll_minutes: int = Form(15),
    u=Depends(user),
):
    if kind not in KINDS:
        raise HTTPException(400, "Unknown connector kind")
    eff_org = _authorize_web(u, int(org_id) if str(org_id).strip().isdigit() else None, write=True)
    clean_url = _validate_base_url(kind, base_url)
    pkey = project_key.strip().upper()
    if kind == "jira" and pkey and not PROJ_RE.match(pkey):
        raise HTTPException(400, "Invalid Jira project key")
    pm = poll_minutes if poll_minutes in POLL_MINUTES else 15
    existing = _get_conn(kind, eff_org)
    sec_enc = _enc(api_token) if api_token.strip() else (existing["secret_enc"] if existing else "")
    rk_enc = _enc(routing_key) if routing_key.strip() else (existing["routing_key_enc"] if existing else "")
    sk = _scope_key(kind, eff_org)
    ts = now()
    with conn() as c:
        c.execute(
            """INSERT INTO jp_connections(scope_key,kind,org_id,enabled,base_url,email,project_key,issue_type,secret_enc,routing_key_enc,alerts_on,poll_minutes,updated,updated_by)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(scope_key) DO UPDATE SET
                 enabled=excluded.enabled, base_url=excluded.base_url, email=excluded.email,
                 project_key=excluded.project_key, issue_type=excluded.issue_type,
                 secret_enc=excluded.secret_enc, routing_key_enc=excluded.routing_key_enc,
                 alerts_on=excluded.alerts_on, poll_minutes=excluded.poll_minutes,
                 updated=excluded.updated, updated_by=excluded.updated_by""",
            (sk, kind, eff_org, 1 if enabled else 0, clean_url, email.strip()[:160], pkey, (issue_type or "Incident").strip()[:40], sec_enc, rk_enc, 1 if alerts_on else 0, pm, ts, u["username"]),
        )
    audit(u["username"], f"jirapd.save.{kind}", f"org={eff_org} enabled={bool(enabled)} alerts_on={bool(alerts_on)}")
    return go(f"/integrations/jira-pagerduty?msg={KIND_LABEL[kind]}+settings+saved")


@router.post("/integrations/jira-pagerduty/test")
def jira_pd_test(request: Request, kind: str = Form(...), org_id: str = Form(""), u=Depends(user)):
    if kind not in KINDS:
        raise HTTPException(400, "Unknown connector kind")
    eff_org = _authorize_web(u, int(org_id) if str(org_id).strip().isdigit() else None, write=True)
    ok, _st, msg = test_connection(kind, eff_org, who=u["username"])
    audit(u["username"], f"jirapd.test.{kind}", f"org={eff_org} ok={ok}")
    return go(f"/integrations/jira-pagerduty?msg={urllib.parse.quote(msg)}")


@router.post("/integrations/jira-pagerduty/sync")
def jira_pd_sync(request: Request, kind: str = Form(...), org_id: str = Form(""), u=Depends(user)):
    if kind not in KINDS:
        raise HTTPException(400, "Unknown connector kind")
    eff_org = _authorize_web(u, int(org_id) if str(org_id).strip().isdigit() else None, write=True)
    ok, _cnt, msg = sync_connection(kind, eff_org, who=u["username"])
    audit(u["username"], f"jirapd.sync.{kind}", f"org={eff_org} ok={ok}")
    return go(f"/integrations/jira-pagerduty?msg={urllib.parse.quote(msg)}")


@router.post("/integrations/jira-pagerduty/delete")
def jira_pd_delete(request: Request, kind: str = Form(...), org_id: str = Form(""), u=Depends(user)):
    if kind not in KINDS:
        raise HTTPException(400, "Unknown connector kind")
    eff_org = _authorize_web(u, int(org_id) if str(org_id).strip().isdigit() else None, write=True)
    with conn() as c:
        c.execute(
            "UPDATE jp_connections SET enabled=0, alerts_on=0, secret_enc='', routing_key_enc='', updated=?, updated_by=? WHERE scope_key=?",
            (now(), u["username"], _scope_key(kind, eff_org)),
        )
    audit(u["username"], f"jirapd.disconnect.{kind}", f"org={eff_org}")
    return go(f"/integrations/jira-pagerduty?msg={KIND_LABEL[kind]}+disconnected+and+credentials+cleared")


# ---------------------------------------------------------------- REST API (/api/v1/integrations/jira-pagerduty)
@router.get("/api/v1/integrations/jira-pagerduty")
def api_list_connections(request: Request, kind: str = ""):
    tok = apiq.authenticate(request, "alerts:read")
    where, args = ["1=1"], []
    if tok.get("org_id") is not None:
        where.append("org_id = ?")
        args.append(int(tok["org_id"]))
    if kind in KINDS:
        where.append("kind = ?")
        args.append(kind)
    rows = q(f"SELECT * FROM jp_connections WHERE {' AND '.join(where)} ORDER BY id", tuple(args))
    items = [_public_conn(r) for r in rows]
    return apiq.listing_py(request, tok, "integrations/jira-pagerduty", items, COLS_CONN, tuple(c[0] for c in COLS_CONN))


@router.get("/api/v1/integrations/jira-pagerduty/items")
def api_list_items(request: Request, kind: str = "", status: str = ""):
    tok = apiq.authenticate(request, "alerts:read")
    where, args = ["1=1"], []
    if tok.get("org_id") is not None:
        where.append("org_id = ?")
        args.append(int(tok["org_id"]))
    if kind in KINDS:
        where.append("kind = ?")
        args.append(kind)
    if status.strip():
        where.append("LOWER(status) = LOWER(?)")
        args.append(status.strip())
    rows = q(
        f"SELECT id,conn_id,org_id,kind,external_key,title,status,priority,service_or_project,assignee,url,updated_remote,synced_at FROM jp_items WHERE {' AND '.join(where)} ORDER BY id",
        tuple(args),
    )
    return apiq.listing_py(request, tok, "integrations/jira-pagerduty/items", rows, COLS_ITEM, tuple(c[0] for c in COLS_ITEM))


# ── Pillar 109: ITSM Jira & PagerDuty Connector Sync Reliability Auditor ──────

def audit_itsm_jira_pd_sync(*, top_n: int = 25) -> dict:
    """Audit jp_connections and jp_log for insecure HTTP base URLs, missing credentials on enabled connectors, and failed sync log events."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        conns = [dict(r) for r in q("SELECT id, scope_key, kind, enabled, base_url, secret_enc, routing_key_enc FROM jp_connections WHERE enabled=1 LIMIT 200")]
    except Exception:
        conns = []
    try:
        failed_logs = [dict(r) for r in q("SELECT id, ts, conn_id, kind, action, ok, status, message FROM jp_log WHERE ok=0 ORDER BY id DESC LIMIT 500")]
    except Exception:
        failed_logs = []
    insecure_urls = [c for c in conns if (c.get("base_url") or "").lower().startswith("http://")]
    missing_creds = [c for c in conns if not (c.get("secret_enc") or "").strip() and not (c.get("routing_key_enc") or "").strip()]
    findings = []
    for c in insecure_urls[:top_n]:
        findings.append({
            "severity": "high",
            "category": "insecure_itsm_connector_url",
            "conn_id": c.get("id"),
            "detail": f"Enabled {c.get('kind')} connector #{c.get('id')} uses cleartext HTTP base_url ({c.get('base_url')}).",
        })
    for c in missing_creds[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "itsm_connector_missing_credentials",
            "conn_id": c.get("id"),
            "detail": f"Enabled {c.get('kind')} connector #{c.get('id')} has no encrypted secret or routing key configured.",
        })
    for lg in failed_logs[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "failed_itsm_sync_event",
            "log_id": lg.get("id"),
            "detail": f"{lg.get('kind')} action '{lg.get('action')}' failed (http={lg.get('status')}): {lg.get('message')}.",
        })
    score = 100
    score -= min(40, len(insecure_urls) * 25)
    score -= min(30, len(missing_creds) * 15)
    score -= min(30, len(failed_logs) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.itsm_jira_pd_sync.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "enabled_connections": len(conns),
            "insecure_http_connections": len(insecure_urls),
            "missing_credential_connections": len(missing_creds),
            "failed_sync_events": len(failed_logs),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/itsm-jira-pd-sync-audit")
def api_itsm_jira_pd_sync_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_itsm_jira_pd_sync(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# ITSM Jira & PagerDuty Connector Sync Reliability ({data['grade']} / {data['score']})",
            f"- Enabled Connections: {sm['enabled_connections']} | Insecure HTTP: {sm['insecure_http_connections']} | Missing Creds: {sm['missing_credential_connections']} | Failed Events: {sm['failed_sync_events']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
