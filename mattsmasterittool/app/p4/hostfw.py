"""Native host-based firewall controller (server side).

Agent-managed host firewall rules requested through the Service Catalog ("Host Firewall Rule Request"), approved on a
Change Request (ISSO step), delivered to the host agent as a signed desired-state bundle, and reported back by the agent.

Per-host modes:
  * monitor_only (default): the agent only reports a read-only inventory of the host firewall. Nothing is queued or enforced.
  * managed (explicit admin / Server / ISSO opt-in): approved rules are delivered and applied inside the dedicated
    namespace only (Linux table inet mmit_managed, Windows group "MMIT-Managed", macOS pf anchor mmit_managed).

Guardrails are shared with the agent: agent/hostfw_guard.py.
"""
from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import os
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from ..db import ex, now, q
from ..main import audit, render, require, user
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()

ITEM_NAME = "Host Firewall Rule Request"
ITEM_KEY = "hostfw_rule"
HANDLER_KEY = "hostfw.rule"
STATUSES = ("pending_approval", "approved", "applied", "revoked", "expired", "failed")
ACTIVE = ("approved", "applied")

SCHEMA = """
CREATE TABLE IF NOT EXISTS host_fw_rules(
  id INTEGER PRIMARY KEY,
  asset_id INTEGER NOT NULL,
  org_id INTEGER,
  direction TEXT NOT NULL,
  action TEXT NOT NULL,
  protocol TEXT NOT NULL,
  port TEXT NOT NULL,
  remote_cidr TEXT NOT NULL,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'pending_approval',
  change_id INTEGER,
  ticket_id INTEGER,
  expires_at TEXT,
  requested_by TEXT,
  approved_by TEXT,
  applied_at TEXT,
  applied_output TEXT,
  ruleset_hash TEXT,
  created_ts TEXT,
  updated_ts TEXT
);
CREATE INDEX IF NOT EXISTS idx_hostfw_rules_asset ON host_fw_rules(asset_id, status);
CREATE INDEX IF NOT EXISTS idx_hostfw_rules_org ON host_fw_rules(org_id);
CREATE TABLE IF NOT EXISTS host_fw_sync_runs(
  id INTEGER PRIMARY KEY,
  asset_id INTEGER NOT NULL,
  org_id INTEGER,
  ts TEXT,
  mode TEXT,
  backend TEXT,
  ruleset_hash TEXT,
  expected_hash TEXT,
  drift INTEGER NOT NULL DEFAULT 0,
  status TEXT,
  output TEXT,
  inventory_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_hostfw_sync_asset ON host_fw_sync_runs(asset_id, id);
CREATE TABLE IF NOT EXISTS host_fw_hosts(
  asset_id INTEGER PRIMARY KEY,
  org_id INTEGER,
  mode TEXT NOT NULL DEFAULT 'monitor_only',
  mode_by TEXT,
  mode_ts TEXT,
  backend TEXT,
  inventory_json TEXT,
  inventory_ts TEXT,
  last_sync_ts TEXT,
  last_status TEXT,
  ruleset_hash TEXT,
  drift INTEGER NOT NULL DEFAULT 0
);
"""

_GUARD = None


def guard():
    """Shared guardrail module (agent/hostfw_guard.py), loaded from the repository's agent directory."""
    global _GUARD
    if _GUARD is None:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "agent", "hostfw_guard.py")
        spec = importlib.util.spec_from_file_location("mmit_hostfw_guard", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _GUARD = mod
    return _GUARD


def server_url() -> str:
    for k in ("MMIT_PUBLIC_URL", "MMIT_SERVER_URL", "MMIT_BASE_URL"):
        v = os.environ.get(k)
        if v:
            return v
    row = q("SELECT v FROM settings WHERE k IN ('public_url','base_url','server_url') AND v != '' ORDER BY k LIMIT 1", one=True)
    return (row or {}).get("v") or ""


def _today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


# ------------------------------------------------------------------ catalog item
def form_fields():
    from .. import forms as fm
    return [
        fm.F("server", "Target Server", "asset", asset_types=["Server", "Linux", "Windows", "macOS"], required=True),
        fm.F("action", "Action", "dropdown", options=["Allow", "Deny"], required=True),
        fm.F("direction", "Direction", "dropdown", options=["Inbound", "Outbound"], required=True),
        fm.F("protocol", "Protocol", "dropdown", options=["TCP", "UDP"], required=True),
        fm.F("port", "Port(s)", "port", required=True, placeholder="8443 or 8000-8010"),
        fm.F("remote", "Source/Destination IP or CIDR", "ipcidr", required=True, placeholder="192.0.2.0/24",
             help="Source for inbound rules, destination for outbound rules."),
        fm.F("expires_at", "Expiration date", "date", help="Optional. The rule is removed automatically after this date."),
        fm.F("justification", "Business justification", "textarea", required=True),
    ]


def seed_item() -> None:
    if ten.q_raw("SELECT id FROM catalog WHERE item_key=? OR name=?", (ITEM_KEY, ITEM_NAME)):
        ex("UPDATE catalog SET item_key=?, handler_key=?, fulfillment_mode='auto_after_approval', security_sensitive=1, needs_change=1 "
           "WHERE (item_key=? OR name=?) AND (COALESCE(handler_key,'') != ? OR COALESCE(security_sensitive,0) != 1 OR COALESCE(needs_change,0) != 1)",
           (ITEM_KEY, HANDLER_KEY, ITEM_KEY, ITEM_NAME, HANDLER_KEY))
        return
    if not ten.q_raw("SELECT id FROM catalog LIMIT 1"):
        return
    ex("INSERT INTO catalog(name,icon,description,group_name,priority,fields,needs_change,fulfillment_mode,handler_key,enabled,security_sensitive,item_key)"
       " VALUES(?,?,?,?,?,?,?,?,?,1,?,?)",
       (ITEM_NAME, "🧱", "Allow or deny one port on a server's own host firewall (agent-managed, ISSO approved)", "Server", "P3",
        json.dumps(form_fields()), 1, "auto_after_approval", HANDLER_KEY, 1, ITEM_KEY))


def is_hostfw_item(item) -> bool:
    return bool(item) and ((item.get("item_key") or "") == ITEM_KEY or (item.get("name") or "") == ITEM_NAME
                           or (item.get("handler_key") or "") == HANDLER_KEY)


def rule_from_form(data: dict) -> dict:
    remote = data.get("remote")
    if isinstance(remote, list):
        if len(remote) > 1:
            raise guard().GuardError("enter one IP or CIDR per request")
        remote = remote[0] if remote else ""
    return {"direction": data.get("direction"), "action": data.get("action"), "protocol": data.get("protocol"),
            "port": data.get("port"), "remote_cidr": remote, "expires_at": data.get("expires_at") or None,
            "description": data.get("justification") or ""}


def validate_submission(item, data: dict) -> Optional[str]:
    """Server-side guard on catalog submission. Returns an error message or None."""
    if not is_hostfw_item(item):
        return None
    try:
        n = guard().normalize_rule(rule_from_form(data or {}), server_url())
    except guard().GuardError as e:
        return str(e)
    if n.get("expires_at") and guard().is_expired(n["expires_at"]):
        return "expiration date is in the past"
    srv = data.get("server")
    if isinstance(srv, list):
        srv = srv[0] if srv else None
    if not str(srv or "").isdigit():
        return "pick a target server"
    return None


def _asset_id(data: dict, asset=None) -> Optional[int]:
    if asset and asset.get("id"):
        return int(asset["id"])
    srv = (data or {}).get("server")
    if isinstance(srv, list):
        srv = srv[0] if srv else None
    return int(srv) if str(srv or "").isdigit() else None


def _os_family(asset) -> str:
    blob = " ".join(str((asset or {}).get(k) or "") for k in ("os_version", "os", "type", "vendor", "model")).lower()
    if "windows" in blob:
        return "windows"
    if "mac" in blob or "darwin" in blob:
        return "macos"
    if any(x in blob for x in ("linux", "ubuntu", "rhel", "rocky", "debian", "centos", "fedora", "alma")):
        return "linux"
    return ""


def host_mode(asset_id: int) -> str:
    rows = ten.q_raw("SELECT mode FROM host_fw_hosts WHERE asset_id=?", (int(asset_id),))
    mode = rows[0]["mode"] if rows else guard().DEFAULT_MODE
    return mode if mode in guard().MODES else guard().DEFAULT_MODE


def _asset_org(asset_id: int) -> Optional[int]:
    rows = ten.q_raw("SELECT org_id FROM assets WHERE id=?", (int(asset_id),))
    return rows[0]["org_id"] if rows else None


def _ensure_host(asset_id: int, org_id=None) -> None:
    if not ten.q_raw("SELECT asset_id FROM host_fw_hosts WHERE asset_id=?", (int(asset_id),)):
        ex("INSERT INTO host_fw_hosts(asset_id,org_id,mode) VALUES(?,?,?)", (int(asset_id), org_id if org_id is not None else _asset_org(asset_id), guard().DEFAULT_MODE))


# ------------------------------------------------------------------ fulfillment handler
def _active_rules_for(asset_id: int, extra: Optional[dict] = None) -> list:
    prune()
    rows = ten.q_raw("SELECT * FROM host_fw_rules WHERE asset_id=? AND status IN ('approved','applied') ORDER BY id", (int(asset_id),))
    out = []
    for r in rows:
        try:
            n = guard().normalize_rule(dict(r), server_url())
        except guard().GuardError:
            continue
        n["id"] = r["id"]
        out.append(n)
    if extra:
        out.append(extra)
    return out


def preview(ctx: dict) -> dict:
    data = ctx.get("data") or {}
    asset = ctx.get("asset")
    try:
        n = guard().normalize_rule(rule_from_form(data), server_url())
    except guard().GuardError as e:
        return {"summary": "Host firewall rule refused by guardrails: %s" % e, "guardrail": "refused", "error": str(e),
                "commands": [], "management_mode": "agent", "push_target": "Host agent (mmit_managed)"}
    aid = _asset_id(data, asset)
    mode = host_mode(aid) if aid else guard().DEFAULT_MODE
    rules = _active_rules_for(aid, n) if aid else [n]
    cmds = guard().planned_commands(rules, _os_family(asset))
    flat = []
    for fam, lines in cmds.items():
        flat.append("# %s" % fam)
        flat += lines
    return {"summary": "Host firewall %s %s %s/%s %s on server #%s (host mode: %s). Lockout guard passed." % (
                n["action"], n["direction"], n["protocol"], n["port"], n["remote_cidr"], aid, mode),
            "guardrail": "passed", "normalized_rule": guard().canonical_rule(n), "host_mode": mode,
            "commands": flat, "planned": cmds, "management_mode": "agent",
            "push_target": "Host agent on server #%s (dedicated mmit_managed namespace)" % aid}


def execute(ctx: dict) -> dict:
    data = ctx.get("data") or {}
    aid = _asset_id(data, ctx.get("asset"))
    if not aid:
        return {"ok": False, "summary": "Host firewall rule has no target server", "error": "no target server"}
    try:
        n = guard().normalize_rule(rule_from_form(data), server_url())
    except guard().GuardError as e:
        return {"ok": False, "summary": "Host firewall rule refused by guardrails: %s" % e, "error": str(e)}
    org_id = ctx.get("org_id")
    _ensure_host(aid, org_id)
    rows = ten.q_raw("SELECT id FROM host_fw_rules WHERE change_id=? AND change_id IS NOT NULL ORDER BY id DESC LIMIT 1", (ctx.get("change_id"),)) \
        if ctx.get("change_id") else []
    if rows:
        rid = rows[0]["id"]
        ex("UPDATE host_fw_rules SET status='approved', approved_by=?, updated_ts=? WHERE id=? AND status='pending_approval'",
           (ctx.get("actor") or "system", now(), rid))
    else:
        rid = ex("INSERT INTO host_fw_rules(asset_id,org_id,direction,action,protocol,port,remote_cidr,description,status,change_id,ticket_id,"
                 "expires_at,requested_by,approved_by,created_ts,updated_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (aid, org_id if org_id is not None else _asset_org(aid), n["direction"], n["action"], n["protocol"], n["port"], n["remote_cidr"],
                  n["description"], "approved", ctx.get("change_id"), ctx.get("ticket_id"), n.get("expires_at"),
                  ctx.get("actor") or "", ctx.get("actor") or "system", now(), now()))
    mode = host_mode(aid)
    rules = _active_rules_for(aid)
    planned = guard().planned_commands(rules, _os_family(ctx.get("asset")))
    if mode == "managed":
        queue = "queued for the host agent on server #%s; applied on its next host firewall sync" % aid
    else:
        queue = "held: server #%s is in monitor_only mode, so nothing is queued or enforced until an admin switches it to managed" % aid
    return {"ok": True, "summary": "Host firewall rule #%s approved. %s" % (rid, queue),
            "output": {"rule_id": rid, "rule_status": "approved", "host_mode": mode, "queue_status": queue, "planned_commands": planned},
            "management_mode": "agent", "push_target": "Host agent on server #%s" % aid}


def register_handler() -> None:
    from . import catfulfill
    catfulfill.register_catalog_handler(HANDLER_KEY, preview, execute, label="Host firewall rule (agent-managed)")


def record_submission(item, data, *, ticket_id, change_id, org_id, actor) -> Optional[int]:
    """Create the pending_approval rule row when the catalog request is submitted."""
    if not is_hostfw_item(item):
        return None
    try:
        n = guard().normalize_rule(rule_from_form(data or {}), server_url())
    except guard().GuardError:
        return None
    aid = _asset_id(data or {})
    if not aid:
        return None
    if change_id and ten.q_raw("SELECT id FROM host_fw_rules WHERE change_id=?", (change_id,)):
        return None
    _ensure_host(aid, org_id)
    return ex("INSERT INTO host_fw_rules(asset_id,org_id,direction,action,protocol,port,remote_cidr,description,status,change_id,ticket_id,"
              "expires_at,requested_by,created_ts,updated_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (aid, org_id if org_id is not None else _asset_org(aid), n["direction"], n["action"], n["protocol"], n["port"], n["remote_cidr"],
               n["description"], "pending_approval", change_id, ticket_id, n.get("expires_at"), actor or "", now(), now()))


# ------------------------------------------------------------------ lifecycle
def prune() -> None:
    today = _today()
    ex("UPDATE host_fw_rules SET status='expired', updated_ts=? WHERE status IN ('approved','applied','pending_approval') "
       "AND expires_at IS NOT NULL AND expires_at != '' AND substr(expires_at,1,10) < ?", (now(), today))
    ex("UPDATE host_fw_rules SET status='revoked', updated_ts=? WHERE status IN ('approved','applied','pending_approval') AND change_id IN "
       "(SELECT id FROM changes WHERE status IN ('Rejected','Cancelled'))", (now(),))


def migrate() -> None:
    seed_item()
    register_handler()


def start() -> None:
    register_handler()


def tick() -> None:
    try:
        prune()
    except Exception:
        pass


# ------------------------------------------------------------------ agent auth
def _agent(key: str):
    from .. import agents as ag
    key = (key or "").strip()
    if not key:
        raise HTTPException(401, "agent key required")
    g, aid = ag.auth(key, None, None)
    if not aid:
        raise HTTPException(401, "bad or revoked agent key")
    if g:
        signing = g["key_hash"]
    else:
        signing = hashlib.sha256(key.encode()).hexdigest()
    return int(aid), signing


def _agent_key(x_agent_token, authorization):
    if x_agent_token:
        return x_agent_token.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return ""


def desired_bundle(asset_id: int, signing_hex: str) -> dict:
    prune()
    mode = host_mode(asset_id)
    enforce = mode == "managed"
    rules = []
    if enforce:
        for r in ten.q_raw("SELECT * FROM host_fw_rules WHERE asset_id=? AND status IN ('approved','applied') ORDER BY id", (int(asset_id),)):
            try:
                n = guard().normalize_rule(dict(r), server_url())
            except guard().GuardError:
                continue
            n["id"] = r["id"]
            rules.append(n)
    payload = {"asset_id": int(asset_id), "mode": mode, "enforce": enforce, "rules": rules,
               "ruleset_hash": guard().ruleset_hash(rules), "server_url": server_url(),
               "guardrails": guard().GUARDRAIL_METADATA, "generated_at": now()}
    if not enforce:
        payload["held_rules"] = len(ten.q_raw("SELECT id FROM host_fw_rules WHERE asset_id=? AND status IN ('approved','applied')", (int(asset_id),)))
    payload["signature_alg"] = "HMAC-SHA256"
    payload["signature"] = guard().sign(payload, signing_hex, hashed=True)
    return payload


@router.get("/api/agent/hostfw/desired")
def agent_desired(x_agent_token: str = Header(""), authorization: str = Header("")):
    aid, signing = _agent(_agent_key(x_agent_token, authorization))
    return JSONResponse(desired_bundle(aid, signing), headers={"Cache-Control": "no-store"})


def _note_change(change_id, text):
    if not change_id:
        return
    try:
        from . import chgctl
        chgctl.sysnote(int(change_id), "host firewall agent", text[:4000])
    except Exception:
        pass


@router.post("/api/agent/hostfw/report")
async def agent_report(request: Request, x_agent_token: str = Header(""), authorization: str = Header("")):
    aid, _signing = _agent(_agent_key(x_agent_token, authorization))
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "JSON body required")
    if not isinstance(body, dict):
        raise HTTPException(400, "JSON object required")
    prune()
    _ensure_host(aid)
    mode = host_mode(aid)
    backend = str(body.get("backend") or "")[:40]
    status = str(body.get("status") or "")[:40]
    output = str(body.get("output") or "")[:20000]
    inv = body.get("inventory") if isinstance(body.get("inventory"), dict) else None
    expected = None
    drift = 0
    reported = body.get("ruleset_hash")
    reported = str(reported)[:128] if reported else None
    if mode == "managed":
        rules = []
        for r in ten.q_raw("SELECT * FROM host_fw_rules WHERE asset_id=? AND status IN ('approved','applied') ORDER BY id", (aid,)):
            try:
                n = guard().normalize_rule(dict(r), server_url())
            except guard().GuardError:
                continue
            n["id"] = r["id"]
            rules.append(n)
        expected = guard().ruleset_hash(rules)
        drift = 1 if (reported and reported != expected) or status in ("rolled_back", "failed") else 0
    org_id = _asset_org(aid)
    sid = ex("INSERT INTO host_fw_sync_runs(asset_id,org_id,ts,mode,backend,ruleset_hash,expected_hash,drift,status,output,inventory_json)"
             " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
             (aid, org_id, now(), mode, backend, reported, expected, drift, status, output, json.dumps(inv, default=str)[:200000] if inv else None))
    ex("UPDATE host_fw_hosts SET backend=COALESCE(NULLIF(?,''), backend), inventory_json=COALESCE(?, inventory_json), "
       "inventory_ts=CASE WHEN ? IS NULL THEN inventory_ts ELSE ? END, last_sync_ts=?, last_status=?, ruleset_hash=COALESCE(?, ruleset_hash), drift=? "
       "WHERE asset_id=?",
       (backend, json.dumps(inv, default=str)[:200000] if inv else None, json.dumps(inv) if inv else None, now(), now(), status, reported, drift, aid))
    applied = []
    if mode == "managed" and status == "applied" and not drift:
        ids = body.get("rule_ids") if isinstance(body.get("rule_ids"), list) else []
        ids = [int(i) for i in ids if str(i).isdigit()]
        for r in ten.q_raw("SELECT id, change_id, status FROM host_fw_rules WHERE asset_id=? AND status='approved'", (aid,)):
            if ids and r["id"] not in ids:
                continue
            ex("UPDATE host_fw_rules SET status='applied', applied_at=?, applied_output=?, ruleset_hash=?, updated_ts=? WHERE id=?",
               (now(), output, reported, now(), r["id"]))
            applied.append(r["id"])
            _note_change(r["change_id"], "Host firewall rule #%s applied by the agent on server #%s (drift: %s).\n%s" % (
                r["id"], aid, "yes" if drift else "no", output))
    elif mode == "managed" and status in ("rolled_back", "failed"):
        for r in ten.q_raw("SELECT id, change_id FROM host_fw_rules WHERE asset_id=? AND status='approved'", (aid,)):
            ex("UPDATE host_fw_rules SET status='failed', applied_output=?, updated_ts=? WHERE id=?", (output, now(), r["id"]))
            _note_change(r["change_id"], "Host firewall rule #%s NOT applied on server #%s: %s (commit-confirm rollback).\n%s" % (
                r["id"], aid, status, output))
    if mode == "managed" and status in ("applied", "rolled_back", "failed"):
        try:
            from . import auto_evidence
            auto_evidence.emit_operational_evidence(
                org_id=int(org_id or 1),
                event_type="host_fw_push",
                source_id=f"hostfw-sync:{sid}",
                title=f"Host Firewall Push on Asset #{aid} ({status})",
                summary=f"Backend={backend or 'unknown'} status={status} applied_rules={len(applied)} drift={bool(drift)}",
                actor=f"agent:{aid}",
                controls=("CM-3",),
                payload={
                    "sync_id": int(sid),
                    "asset_id": int(aid),
                    "mode": mode,
                    "backend": backend,
                    "status": status,
                    "drift": bool(drift),
                    "ruleset_hash": reported or "",
                    "expected_hash": expected or "",
                    "applied_rule_ids": applied,
                },
            )
        except Exception:
            pass
    return {"status": "ok", "sync_id": sid, "mode": mode, "drift": bool(drift), "applied_rules": applied}


# ------------------------------------------------------------------ web UI
def _visible_orgs(u) -> Optional[set]:
    if u.get("is_platform_admin"):
        return None
    sc = ten.scope_for_user(u["username"])
    if sc is None:
        return None
    return {int(o) for o in (sc.get("allowed") or ())}


def _can_toggle(u) -> bool:
    if u.get("is_admin") or u.get("is_platform_admin"):
        return True
    groups = u.get("groups") or ""
    if isinstance(groups, str):
        groups = [g.strip() for g in groups.split(",")]
    return bool({"Server", "ISSO", "Admin"} & set(groups))


def overview(u) -> dict:
    prune()
    allowed = _visible_orgs(u)
    assets = {a["id"]: a for a in ten.q_raw("SELECT id, name, ip, os_version, type, org_id FROM assets")}
    agent_assets = {r["asset_id"] for r in ten.q_raw("SELECT DISTINCT asset_id FROM agents WHERE COALESCE(revoked,0)=0")}
    hosts = {h["asset_id"]: h for h in ten.q_raw("SELECT * FROM host_fw_hosts")}
    rules = ten.q_raw("SELECT * FROM host_fw_rules ORDER BY id DESC")
    syncs = ten.q_raw("SELECT id, asset_id, org_id, ts, mode, backend, drift, status FROM host_fw_sync_runs ORDER BY id DESC LIMIT 500")

    def visible(aid, org):
        if allowed is None:
            return True
        a = assets.get(aid)
        o = a["org_id"] if a else org
        return o in allowed

    ids = set(hosts) | agent_assets | {r["asset_id"] for r in rules}
    out_hosts = []
    for aid in sorted(ids):
        a = assets.get(aid)
        if not a or not visible(aid, None):
            continue
        h = hosts.get(aid) or {}
        inv = None
        if h.get("inventory_json"):
            try:
                inv = json.loads(h["inventory_json"])
            except ValueError:
                inv = None
        mine = [r for r in rules if r["asset_id"] == aid]
        out_hosts.append({"asset_id": aid, "name": a["name"], "ip": a.get("ip"), "os": a.get("os_version"),
                          "mode": h.get("mode") or guard().DEFAULT_MODE, "backend": h.get("backend") or (inv or {}).get("backend"),
                          "drift": bool(h.get("drift")), "last_sync": h.get("last_sync_ts"), "last_status": h.get("last_status"),
                          "inventory": inv, "rules": mine, "has_agent": aid in agent_assets})
    item = ten.q_raw("SELECT id FROM catalog WHERE item_key=? OR name=?", (ITEM_KEY, ITEM_NAME))
    vis_syncs = [s for s in syncs if visible(s["asset_id"], s.get("org_id"))][:50]
    return {"hosts": out_hosts, "syncs": vis_syncs, "catalog_id": item[0]["id"] if item else None, "can_toggle": _can_toggle(u)}


@router.get("/host-firewall", response_class=HTMLResponse)
def host_firewall_page(request: Request, u=Depends(user)):
    return render(request, "host_firewall.html", u, msg=request.query_params.get("msg", ""), **overview(u))


@router.post("/host-firewall/{aid}/mode")
def host_firewall_mode(aid: int, mode: str = Form(...), u=Depends(user)):
    if not _can_toggle(u):
        raise HTTPException(403, "Only admins, Server and ISSO can change a host firewall mode")
    if mode not in guard().MODES:
        raise HTTPException(400, "mode must be monitor_only or managed")
    a = q("SELECT id, name, org_id FROM assets WHERE id=?", (aid,), one=True)
    allowed = _visible_orgs(u)
    if not a or (allowed is not None and a["org_id"] not in allowed):
        raise HTTPException(404, "server not found")
    _ensure_host(aid, a["org_id"])
    before = host_mode(aid)
    ex("UPDATE host_fw_hosts SET mode=?, mode_by=?, mode_ts=? WHERE asset_id=?", (mode, u["username"], now(), aid))
    audit(u, "host firewall: server #%s (%s) mode %s -> %s" % (aid, a["name"], before, mode))
    return go("/host-firewall", "Server %s is now %s" % (a["name"], "Managed" if mode == "managed" else "Monitor-Only"))


# ------------------------------------------------------------------ API v1
COLS_RULES = [("id", "Rule number", "int"), ("asset_id", "Server (asset) number", "int"), ("org_id", "Customer", "int"),
              ("direction", "inbound or outbound"), ("action", "allow or deny"), ("protocol", "tcp or udp"), ("port", "Port or port range"),
              ("remote_cidr", "Remote IP or CIDR"), ("description", "Business justification"), ("status", "pending_approval, approved, applied, revoked, expired or failed"),
              ("change_id", "Linked change", "int"), ("ticket_id", "Linked ticket", "int"), ("expires_at", "Expiration date"),
              ("requested_by", "Requester"), ("approved_by", "Approver"), ("applied_at", "Applied at"), ("ruleset_hash", "Ruleset hash when applied")]
COLS_SYNCS = [("id", "Sync number", "int"), ("asset_id", "Server (asset) number", "int"), ("org_id", "Customer", "int"), ("ts", "Reported at"),
              ("mode", "monitor_only or managed"), ("backend", "Detected host firewall backend"), ("ruleset_hash", "Reported managed ruleset hash"),
              ("expected_hash", "Expected managed ruleset hash"), ("drift", "1 when the host differs from the desired ruleset", "int"),
              ("status", "Agent result"), ("output", "Applied command output")]
COLS_INVENTORY = [("asset_id", "Server (asset) number", "int"), ("org_id", "Customer", "int"), ("mode", "monitor_only or managed"),
                  ("backend", "Detected host firewall backend"), ("inventory_ts", "Inventory reported at"), ("drift", "1 when drifted", "int"),
                  ("inventory", "Read-only host firewall inventory (JSON text)")]


def _api_rows(tok, sql, cols):
    allowed = {int(i) for i in (tok.get("allowed") or ())}
    rows = [{k: r.get(k) for k, *_ in cols} for r in ten.q_raw(sql) if r.get("org_id") in allowed]
    return tok, rows


@router.get("/api/v1/host-firewall/rules")
def api_hostfw_rules(request: Request):
    from . import apiq
    prune()
    tok = ten.api_auth(request, "compliance:read")
    _tok, rows = _api_rows(tok, "SELECT * FROM host_fw_rules ORDER BY id", COLS_RULES)
    return apiq.listing_py(request, tok, "host firewall rules", rows, COLS_RULES, tuple(c[0] for c in COLS_RULES))


@router.get("/api/v1/host-firewall/syncs")
def api_hostfw_syncs(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "compliance:read")
    _tok, rows = _api_rows(tok, "SELECT * FROM host_fw_sync_runs ORDER BY id", COLS_SYNCS)
    return apiq.listing_py(request, tok, "host firewall syncs", rows, COLS_SYNCS, tuple(c[0] for c in COLS_SYNCS))


@router.get("/api/v1/host-firewall/inventory")
def api_hostfw_inventory(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "compliance:read")
    _tok, rows = _api_rows(tok,
                          "SELECT asset_id, org_id, mode, backend, inventory_ts, drift, inventory_json AS inventory FROM host_fw_hosts ORDER BY asset_id",
                          COLS_INVENTORY)
    return apiq.listing_py(request, tok, "host firewall inventory", rows, COLS_INVENTORY, tuple(c[0] for c in COLS_INVENTORY))


# ── Pillar 142: Host-Based Firewall Sync & Rule Governance Hygiene ────────────

def audit_host_firewall_governance(*, top_n: int = 25) -> dict:
    """Audit host_fw_hosts and host_fw_rules for drifted hosts, monitor_only hosts, and wide-open inbound allow rules (0.0.0.0/0 or ::/0)."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        hosts = [dict(r) for r in q("SELECT asset_id, mode, backend, drift, last_status FROM host_fw_hosts LIMIT 500")]
    except Exception:
        hosts = []
    try:
        rules = [dict(r) for r in q("SELECT id, asset_id, direction, action, protocol, port, remote_cidr, status FROM host_fw_rules LIMIT 500")]
    except Exception:
        rules = []
    drifted = [h for h in hosts if int(h.get("drift") or 0) == 1]
    monitor_only = [h for h in hosts if (h.get("mode") or "").lower() == "monitor_only"]
    wide_open = [
        r for r in rules
        if (r.get("direction") or "").lower() in ("in", "inbound")
        and (r.get("action") or "").lower() in ("allow", "accept")
        and (r.get("remote_cidr") or "").strip() in ("0.0.0.0/0", "::/0", "any")
        and (r.get("status") or "").lower() not in ("rejected", "revoked", "removed")
    ]
    findings = []
    for h in drifted[:top_n]:
        findings.append({
            "severity": "high",
            "category": "host_firewall_ruleset_drift",
            "asset_id": h.get("asset_id"),
            "detail": f"Host firewall on asset #{h.get('asset_id')} ({h.get('backend')}) has ruleset drift=1.",
        })
    for r in wide_open[:top_n]:
        findings.append({
            "severity": "high",
            "category": "host_firewall_wide_open_inbound",
            "rule_id": r.get("id"),
            "detail": f"Host firewall rule #{r.get('id')} on asset #{r.get('asset_id')} allows inbound {r.get('protocol')}/{r.get('port')} from {r.get('remote_cidr')}.",
        })
    for h in monitor_only[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "host_firewall_monitor_only",
            "asset_id": h.get("asset_id"),
            "detail": f"Host firewall on asset #{h.get('asset_id')} is in monitor_only mode rather than enforcing.",
        })
    score = 100
    score -= min(40, len(drifted) * 15)
    score -= min(40, len(wide_open) * 15)
    score -= min(20, len(monitor_only) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.host_firewall_governance.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_hosts": len(hosts),
            "drifted_hosts": len(drifted),
            "monitor_only_hosts": len(monitor_only),
            "total_rules": len(rules),
            "wide_open_inbound_rules": len(wide_open),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/host-firewall-governance-audit")
def api_host_firewall_governance_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_host_firewall_governance(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Host-Based Firewall Sync & Rule Governance Hygiene ({data['grade']} / {data['score']})",
            f"- Hosts: {sm['total_hosts']} (drifted {sm['drifted_hosts']}, monitor_only {sm['monitor_only_hosts']}) | Wide-Open Inbound Rules: {sm['wide_open_inbound_rules']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
