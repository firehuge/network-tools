"""B-81 Phase 1: Service Catalog Framework (Auto vs Manual honesty, per-tenant enable/hide,
asset-driven vendor/OS form hook, standalone vs controller-managed guardrail, pluggable
approval-gated fulfillment registry, and full /api/v1 parity)."""
from __future__ import annotations
import datetime as dt
import json
import re
from typing import Any, Callable, Optional
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from .. import alerts, db, forms as fm
from ..db import ex, now, q
from ..main import SLA_HOURS, audit, require, user
from ..main_p2 import go
from .. import nav as _nav
from . import apiq, chgctl, tenancy as ten
from .apiq import ApiError

router = APIRouter()

ten.SCOPES.update({
    "catalog:read": "Service catalog items, asset vendor/OS form schemas, and fulfillment status",
    "catalog:write": "Submit service catalog requests, toggle item visibility, and run approved fulfillments",
})

SCHEMA = """
CREATE TABLE IF NOT EXISTS catalog_org_settings(
  org_id INTEGER NOT NULL,
  catalog_id INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  updated_by TEXT,
  updated_ts TEXT,
  PRIMARY KEY(org_id, catalog_id)
);
CREATE TABLE IF NOT EXISTS catalog_fulfillments(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  catalog_id INTEGER NOT NULL,
  item_key TEXT,
  handler_key TEXT,
  vendor_or_os TEXT,
  asset_id INTEGER,
  ticket_id INTEGER,
  change_id INTEGER,
  management_mode TEXT,
  push_target TEXT,
  requested_mode TEXT NOT NULL DEFAULT 'manual',
  status TEXT NOT NULL DEFAULT 'pending',
  idempotency_key TEXT UNIQUE,
  preview_json TEXT,
  input_json TEXT,
  output_json TEXT,
  summary TEXT,
  error TEXT,
  actor TEXT,
  created_ts TEXT,
  started_ts TEXT,
  finished_ts TEXT
);
CREATE INDEX IF NOT EXISTS idx_catful_chg ON catalog_fulfillments(change_id);
CREATE INDEX IF NOT EXISTS idx_catful_tkt ON catalog_fulfillments(ticket_id);
CREATE INDEX IF NOT EXISTS idx_catful_org ON catalog_fulfillments(org_id, status);
CREATE TABLE IF NOT EXISTS change_org_policy(
  org_id INTEGER PRIMARY KEY,
  require_customer_approval INTEGER NOT NULL DEFAULT 0,
  customer_approval_risks TEXT NOT NULL DEFAULT 'Medium,High',
  updated_by TEXT,
  updated_ts TEXT
);
"""

# Built-in catalog metadata keyed by canonical item name.
# Keeps original 8 item IDs untouched while adding New Certificate Request and DNS Change Request.
BUILTIN_META: dict[str, dict[str, Any]] = {
    "Firewall Rule Request": {
        "item_key": "fw_rule", "handler_key": "fw_rule",
        "fulfillment_mode": "auto_after_approval", "security_sensitive": 1,
        "seed": ("Firewall Rule Request", "🧱", "Open a port / allow traffic between systems", "Network", "P3", 1),
    },
    "New Server (VM)": {
        "item_key": "new_server", "handler_key": None,
        "fulfillment_mode": "manual", "security_sensitive": 0,
        "seed": ("New Server (VM)", "🖥️", "Linux or Windows virtual server", "Server", "P3", 1),
    },
    "Load Balancer VIP": {
        "item_key": "lb_vip", "handler_key": "lb_vip",
        "fulfillment_mode": "auto_after_approval", "security_sensitive": 0,
        "seed": ("Load Balancer VIP", "⚖️", "New virtual IP / pool on F5", "Network", "P3", 1),
    },
    "Database": {
        "item_key": "database", "handler_key": None,
        "fulfillment_mode": "manual", "security_sensitive": 0,
        "seed": ("Database", "🗄️", "PostgreSQL / SQL Server instance", "Server", "P3", 0),
    },
    "Application Build / Deploy": {
        "item_key": "app_deploy", "handler_key": None,
        "fulfillment_mode": "manual", "security_sensitive": 0,
        "seed": ("Application Build / Deploy", "🚀", "Build and deploy an application release", "Server", "P3", 1),
    },
    "Switch Port Change": {
        "item_key": "switch_port", "handler_key": "switch_port",
        "fulfillment_mode": "auto_after_approval", "security_sensitive": 0,
        "seed": ("Switch Port Change", "🔌", "VLAN / enable / disable a switch port", "Network", "P4", 1),
    },
    "Account / Access": {
        "item_key": "account_access", "handler_key": "account_access",
        "fulfillment_mode": "auto_after_approval", "security_sensitive": 1,
        "seed": ("Account / Access", "🔑", "New user, group, or access request", "ISSO", "P4", 1),
    },
    "Report a Problem": {
        "item_key": "report_problem", "handler_key": None,
        "fulfillment_mode": "manual", "security_sensitive": 0,
        "seed": ("Report a Problem", "🚨", "Something is broken", "Server", "P2", 0),
    },
    "New Certificate Request": {
        "item_key": "cert_request", "handler_key": "cert_request",
        "fulfillment_mode": "auto_after_approval", "security_sensitive": 1,
        "seed": ("New Certificate Request", "🔐", "Request a new internal CA or public ACME TLS certificate", "Server", "P3", 1),
    },
    "DNS Change Request": {
        "item_key": "dns_change", "handler_key": "dns_change",
        "fulfillment_mode": "auto_after_approval", "security_sensitive": 1,
        "seed": ("DNS Change Request", "🌐", "Add or update an internal or public DNS record (with optional reverse PTR)", "Network", "P3", 1),
    },
}

VALID_MODES = ("manual", "auto_after_approval")
VALID_MGMT_MODES = ("standalone", "controller_managed")
CONTROLLER_LABELS = {
    "panorama": "Panorama",
    "fortimanager": "FortiManager",
    "cisco_fmc": "Cisco FMC",
    "meraki": "Meraki Dashboard",
    "mist": "Juniper Mist",
    "security_director": "Juniper Security Director",
}


def migrate():
    ten._ensure_col("catalog", "fulfillment_mode", "TEXT NOT NULL DEFAULT 'manual'")
    ten._ensure_col("catalog", "handler_key", "TEXT")
    ten._ensure_col("catalog", "enabled", "INTEGER NOT NULL DEFAULT 1")
    ten._ensure_col("catalog", "security_sensitive", "INTEGER NOT NULL DEFAULT 0")
    ten._ensure_col("catalog", "item_key", "TEXT")
    ten._ensure_col("assets", "mgmt_mode", "TEXT DEFAULT 'standalone'")
    ten._ensure_col("assets", "controller_asset_id", "INTEGER")
    ten._ensure_col("assets", "controller_type", "TEXT")
    ten._ensure_col("assets", "controller_scope", "TEXT")

    with db.conn() as c:
        existing = {r["name"]: dict(r) for r in c.execute("SELECT * FROM catalog").fetchall()}
        for name, meta in BUILTIN_META.items():
            row = existing.get(name)
            if row:
                if not row.get("item_key"):
                    c.execute(
                        "UPDATE catalog SET item_key=?, handler_key=COALESCE(handler_key, ?), "
                        "fulfillment_mode=?, security_sensitive=? WHERE id=?",
                        (meta["item_key"], meta["handler_key"], meta["fulfillment_mode"], meta["security_sensitive"], row["id"]),
                    )
            elif "seed" in meta and (not existing or name in ("New Certificate Request", "DNS Change Request")):
                # Only seed new built-in items into a database that already has catalog rows (seeded DB)
                s_name, icon, desc, grp, prio, needs_chg = meta["seed"]
                default_fields = fm.DEFAULTS.get(s_name, [])
                c.execute(
                    "INSERT INTO catalog(name,icon,description,group_name,priority,fields,needs_change,"
                    "fulfillment_mode,handler_key,enabled,security_sensitive,item_key) VALUES(?,?,?,?,?,?,?,?,?,1,?,?)",
                    (s_name, icon, desc, grp, prio, json.dumps(default_fields), needs_chg,
                     meta["fulfillment_mode"], meta["handler_key"], meta["security_sensitive"], meta["item_key"]),
                )
        # Admin ruling (B-81): Account / Access always opens a Change so it goes through the full
        # approval chain incl. ISSO. Idempotent: brings existing databases in line on every start.
        c.execute(
            "UPDATE catalog SET needs_change=1 WHERE (item_key='account_access' OR name='Account / Access') "
            "AND COALESCE(needs_change, 0) != 1"
        )


def tick():
    pass


def start():
    pass


# ------------------------------------------------------------------ pluggable fulfillment registry
_HANDLERS: dict[tuple[str, Optional[str]], dict[str, Any]] = {}


def register_catalog_handler(
    key: str,
    preview_fn: Optional[Callable[[dict[str, Any]], dict[str, Any]]] = None,
    execute_fn: Optional[Callable[[dict[str, Any]], dict[str, Any]]] = None,
    *,
    vendor_or_os: Optional[str] = None,
    validate_fn: Optional[Callable[[dict[str, Any]], Any]] = None,
    form_fields: Optional[list[dict[str, Any]]] = None,
    label: Optional[str] = None,
) -> None:
    """Register a Phase 2/3/4 catalog fulfillment handler.

    Parameters
    ----------
    key:
        Canonical handler_key (e.g. 'fw_rule', 'switch_port', 'lb_vip', 'linux_action',
        'windows_action', 'account_access', 'cert_request', 'dns_change').
    preview_fn(ctx) -> dict:
        Generates a pre-approval preview/plan dict (may include 'summary', 'diff', 'commands',
        'management_mode', 'push_target').
    execute_fn(ctx) -> dict:
        Executes the approved change. Only ever called AFTER the change is Approved.
        Returns {'ok': True/False, 'summary': str, 'output': Any, 'error': str | None}.
    vendor_or_os:
        Optional vendor/OS discriminator (e.g. 'paloalto', 'fortigate', 'pfsense', 'junos',
        'cisco_iosxe', 'f5', 'linux', 'windows', 'route53', 'cloudflare'). None = wildcard.
    """
    k = (key or "").strip().lower()
    if not k:
        raise ValueError("handler key is required")
    v = (vendor_or_os or "").strip().lower() or None
    _HANDLERS[(k, v)] = {
        "key": k,
        "vendor_or_os": v,
        "preview_fn": preview_fn,
        "execute_fn": execute_fn,
        "validate_fn": validate_fn,
        "form_fields": list(form_fields) if form_fields is not None else None,
        "label": label or (f"{k}:{v}" if v else k),
    }


def unregister_catalog_handler(key: str, vendor_or_os: Optional[str] = None) -> None:
    k = (key or "").strip().lower()
    v = (vendor_or_os or "").strip().lower() or None
    _HANDLERS.pop((k, v), None)


def get_catalog_handler(key: Optional[str], vendor_or_os: Optional[str] = None) -> Optional[dict[str, Any]]:
    k = (key or "").strip().lower()
    if not k:
        return None
    v = (vendor_or_os or "").strip().lower() or None
    if v and (k, v) in _HANDLERS:
        return _HANDLERS[(k, v)]
    if (k, None) in _HANDLERS:
        return _HANDLERS[(k, None)]
    return None


def list_registered_handlers(key: Optional[str] = None) -> list[dict[str, Any]]:
    k = (key or "").strip().lower() if key else None
    out = []
    for (hk, hv), h in sorted(_HANDLERS.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        if k and hk != k:
            continue
        out.append({"key": hk, "vendor_or_os": hv, "label": h["label"],
                    "has_preview": h["preview_fn"] is not None, "has_execute": h["execute_fn"] is not None})
    return out


# ------------------------------------------------------------------ vendor/OS detection & form schemas
VENDOR_SCHEMAS: dict[tuple[str, str], list[dict[str, Any]]] = {
    # Firewall Rule Request vendor-specific fields
    ("fw_rule", "paloalto"): [
        {"name": "source_zone", "label": "Source security zone", "type": "text", "required": True, "placeholder": "trust"},
        {"name": "dest_zone", "label": "Destination security zone", "type": "text", "required": True, "placeholder": "dmz"},
        {"name": "application", "label": "App-ID (application)", "type": "text", "required": False, "placeholder": "ssl, web-browsing (or any)"},
        {"name": "log_end", "label": "Log at session end", "type": "checkbox", "required": False},
    ],
    ("fw_rule", "fortigate"): [
        {"name": "srcintf", "label": "Incoming interface (srcintf)", "type": "text", "required": True, "placeholder": "port1"},
        {"name": "dstintf", "label": "Outgoing interface (dstintf)", "type": "text", "required": True, "placeholder": "port2"},
        {"name": "nat", "label": "Enable NAT", "type": "checkbox", "required": False},
        {"name": "logtraffic", "label": "Log traffic", "type": "dropdown", "options": ["all", "utm", "disable"], "required": True},
    ],
    ("fw_rule", "pfsense"): [
        {"name": "interface", "label": "pfSense interface", "type": "text", "required": True, "placeholder": "lan / wan / opt1"},
        {"name": "gateway", "label": "Policy gateway (optional)", "type": "text", "required": False, "placeholder": "default"},
        {"name": "log", "label": "Log matching packets", "type": "checkbox", "required": False},
    ],
    ("fw_rule", "junos"): [
        {"name": "from_zone", "label": "From security zone", "type": "text", "required": True, "placeholder": "trust"},
        {"name": "to_zone", "label": "To security zone", "type": "text", "required": True, "placeholder": "untrust"},
        {"name": "application", "label": "Junos application", "type": "text", "required": False, "placeholder": "junos-https"},
        {"name": "log_session", "label": "Log session close", "type": "checkbox", "required": False},
    ],
    ("fw_rule", "cisco"): [
        {"name": "acl_name", "label": "ACL / Access Policy name", "type": "text", "required": True, "placeholder": "INSIDE_IN"},
        {"name": "interface", "label": "Interface / zone", "type": "text", "required": False, "placeholder": "GigabitEthernet0/1"},
    ],
    # Switch Port Change vendor-specific fields
    ("switch_port", "cisco_iosxe"): [
        {"name": "interface", "label": "IOS XE interface", "type": "text", "required": True, "placeholder": "GigabitEthernet1/0/12"},
        {"name": "portfast", "label": "Enable spanning-tree portfast", "type": "checkbox", "required": False},
    ],
    ("switch_port", "mist"): [
        {"name": "port_profile", "label": "Mist port profile", "type": "text", "required": False, "placeholder": "access-corp"},
    ],
    ("switch_port", "meraki"): [
        {"name": "port_type", "label": "Meraki port type", "type": "dropdown", "options": ["access", "trunk"], "required": True},
    ],
    # Load Balancer VIP vendor-specific fields
    ("lb_vip", "f5"): [
        {"name": "partition", "label": "BIG-IP partition", "type": "text", "required": False, "placeholder": "Common"},
        {"name": "snat_pool", "label": "SNAT mode / pool", "type": "dropdown", "options": ["automap", "none", "snatpool"], "required": True},
    ],
    # Server OS-specific fields (Phase 3 ready)
    ("linux_action", "linux"): [
        {"name": "linux_action", "label": "Linux action", "type": "dropdown", "options": ["service_restart", "service_enable", "firewalld_port", "package_patch"], "required": True},
        {"name": "target_unit", "label": "Service / package / port", "type": "text", "required": True, "placeholder": "nginx or 443/tcp"},
    ],
    ("windows_action", "windows"): [
        {"name": "windows_action", "label": "Windows action", "type": "dropdown", "options": ["service_restart", "firewall_port", "local_group_check", "patch_check"], "required": True},
        {"name": "target_unit", "label": "Service / port / group", "type": "text", "required": True, "placeholder": "W3SVC or 443/tcp"},
    ],
}


def supported_vendors_for(handler_key: Optional[str]) -> list[str]:
    k = (handler_key or "").strip().lower()
    if not k:
        return []
    vs = {hv for (hk, hv) in VENDOR_SCHEMAS if hk == k}
    vs.update(hv for (hk, hv) in _HANDLERS if hk == k and hv)
    return sorted(vs)


def detect_asset_profile(asset: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Detect vendor, OS family, and standalone vs controller-managed routing for an asset.

    Hard guardrail: if an asset is marked controller_managed, MMIT NEVER pushes directly to
    the device. When the linked controller is connected, management_mode='controller' and
    push_target identifies the controller + scope. When the controller is missing or
    disconnected, management_mode='manual' and force_manual=True.
    """
    if not asset:
        return {
            "vendor": "generic", "os_family": "unknown", "vendor_or_os": "generic",
            "management_mode": "standalone", "push_target": None,
            "direct_push_blocked": False, "force_manual": False, "manual_reason": None,
            "controller": None,
        }
    blob = " ".join(str(asset.get(k) or "") for k in ("vendor", "model", "os_version", "type")).lower()
    atype = (asset.get("type") or "").lower()

    if any(t in blob for t in ("palo alto", "paloalto", "pan-os", "panos", "pa-", "panorama")):
        vendor = "paloalto"
    elif any(t in blob for t in ("fortinet", "fortigate", "fortios", "fortimanager")):
        vendor = "fortigate"
    elif "pfsense" in blob or "netgate" in blob:
        vendor = "pfsense"
    elif "mist" in blob:
        vendor = "mist"
    elif "meraki" in blob:
        vendor = "meraki"
    elif any(t in blob for t in ("juniper", "junos", "srx", "vsrx", "ex-", "qfx")):
        vendor = "junos"
    elif any(t in blob for t in ("f5", "big-ip", "bigip")):
        vendor = "f5"
    elif any(t in blob for t in ("ios-xe", "ios xe", "iosxe", "catalyst")):
        vendor = "cisco_iosxe" if "switch" in atype or "router" in atype else "cisco"
    elif "cisco" in blob or "ftd" in blob or "asa" in blob:
        vendor = "cisco"
    else:
        vendor = "generic"

    if any(t in blob for t in ("windows", "win20", "server 201", "server 202")):
        os_family = "windows"
    elif any(t in blob for t in ("linux", "ubuntu", "rhel", "rocky", "debian", "centos", "fedora", "alma", "suse")):
        os_family = "linux"
    else:
        os_family = "unknown"

    vendor_or_os = os_family if ("server" in atype and os_family != "unknown") else vendor

    # Standalone vs Controller-managed routing guardrail
    mgmt_raw = (asset.get("mgmt_mode") or "standalone").strip().lower()
    ctrl_id = asset.get("controller_asset_id")
    ctrl_type = (asset.get("controller_type") or "").strip().lower()
    ctrl_scope = (asset.get("controller_scope") or "").strip()
    is_controller_managed = (mgmt_raw == "controller_managed") or bool(ctrl_id) or bool(ctrl_type)

    if is_controller_managed:
        ctrl_row = None
        if ctrl_id:
            rows = ten.q_raw("SELECT id, name, vendor, model, status, org_id FROM assets WHERE id=?", (int(ctrl_id),))
            if rows and (asset.get("org_id") is None or rows[0]["org_id"] == asset.get("org_id")):
                ctrl_row = rows[0]
        ctrl_label = CONTROLLER_LABELS.get(ctrl_type) or (ctrl_row["name"] if ctrl_row else None) or (ctrl_type or "Controller")
        connected = bool(ctrl_row and (ctrl_row.get("status") or "").lower() == "up")
        scope_part = f" ({ctrl_scope})" if ctrl_scope else ""
        if connected:
            return {
                "vendor": vendor, "os_family": os_family, "vendor_or_os": vendor_or_os,
                "management_mode": "controller",
                "push_target": f"{ctrl_label}{scope_part}",
                "direct_push_blocked": True,
                "force_manual": False,
                "manual_reason": None,
                "controller": {
                    "asset_id": ctrl_row["id"], "name": ctrl_row["name"],
                    "type": ctrl_type or "controller", "scope": ctrl_scope or None, "connected": True,
                },
            }
        return {
            "vendor": vendor, "os_family": os_family, "vendor_or_os": vendor_or_os,
            "management_mode": "manual",
            "push_target": f"Manual — managed by {ctrl_label} (controller not connected)",
            "direct_push_blocked": True,
            "force_manual": True,
            "manual_reason": f"Managed by {ctrl_label} — apply via controller, not directly to the firewall",
            "controller": {
                "asset_id": ctrl_row["id"] if ctrl_row else ctrl_id,
                "name": ctrl_row["name"] if ctrl_row else None,
                "type": ctrl_type or "controller", "scope": ctrl_scope or None, "connected": False,
            },
        }

    dev_label = asset.get("name") or "device"
    model_part = f" ({asset['model']})" if asset.get("model") else ""
    return {
        "vendor": vendor, "os_family": os_family, "vendor_or_os": vendor_or_os,
        "management_mode": "standalone",
        "push_target": f"Standalone {dev_label}{model_part}",
        "direct_push_blocked": False,
        "force_manual": False,
        "manual_reason": None,
        "controller": None,
    }


def resolve_asset_schema(item: dict[str, Any], asset: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Resolve vendor/OS fields, effective fulfillment mode, and push target for (catalog item, asset)."""
    prof = detect_asset_profile(asset)
    hkey = (item.get("handler_key") or item.get("item_key") or "").strip().lower() or None
    vo = prof["vendor_or_os"]
    handler = get_catalog_handler(hkey, vo) if hkey else None

    vfields = None
    if handler and handler.get("form_fields") is not None:
        vfields = handler["form_fields"]
    elif hkey:
        vfields = VENDOR_SCHEMAS.get((hkey, vo)) or VENDOR_SCHEMAS.get((hkey, prof["vendor"])) or []
    else:
        vfields = []

    item_mode = item.get("fulfillment_mode") or "manual"
    manual_reason = prof["manual_reason"]
    if prof["force_manual"]:
        eff_mode = "manual"
    elif item_mode == "auto_after_approval":
        if handler is not None:
            eff_mode = "auto_after_approval"
        elif vfields:
            # Known vendor/OS supported by B-81; stays auto_after_approval when handler is registered,
            # or honestly reports manual fallback if no runtime driver is registered yet.
            eff_mode = "manual"
            manual_reason = f"No auto-fulfiller registered for {hkey} ({vo}); will be fulfilled manually"
        else:
            eff_mode = "manual"
            manual_reason = f"Unsupported vendor/OS ({vo}) for {item.get('name')}; falling back to Manual"
    else:
        eff_mode = "manual"
        manual_reason = manual_reason or "Manual fulfillment item"

    return {
        "catalog_id": item["id"],
        "item_key": item.get("item_key"),
        "handler_key": hkey,
        "asset_id": asset["id"] if asset else None,
        "asset_name": asset.get("name") if asset else None,
        "vendor": prof["vendor"],
        "os_family": prof["os_family"],
        "vendor_or_os": vo,
        "management_mode": prof["management_mode"],
        "push_target": prof["push_target"],
        "direct_push_blocked": prof["direct_push_blocked"],
        "controller": prof["controller"],
        "item_fulfillment_mode": item_mode,
        "effective_mode": eff_mode,
        "handler_registered": handler is not None,
        "manual_reason": manual_reason,
        "vendor_fields": vfields,
    }


# ------------------------------------------------------------------ per-tenant visibility (enable/hide)
def _org_setting_map(org_id: Optional[int]) -> dict[int, int]:
    if org_id is None:
        return {}
    rows = ten.q_raw("SELECT catalog_id, enabled FROM catalog_org_settings WHERE org_id=?", (int(org_id),))
    return {int(r["catalog_id"]): int(r["enabled"]) for r in rows}


def is_item_enabled(item: dict[str, Any], org_id: Optional[int]) -> bool:
    if org_id is not None:
        rows = ten.q_raw("SELECT enabled FROM catalog_org_settings WHERE org_id=? AND catalog_id=?", (int(org_id), int(item["id"])))
        if rows:
            return bool(rows[0]["enabled"])
    return bool(item.get("enabled", 1))


def set_item_enabled(catalog_id: int, org_id: Optional[int], enabled: bool, actor: str) -> None:
    val = 1 if enabled else 0
    if org_id is None:
        ex("UPDATE catalog SET enabled=? WHERE id=?", (val, int(catalog_id)))
    else:
        ex(
            "INSERT INTO catalog_org_settings(org_id,catalog_id,enabled,updated_by,updated_ts) VALUES(?,?,?,?,?) "
            "ON CONFLICT(org_id,catalog_id) DO UPDATE SET enabled=excluded.enabled, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts",
            (int(org_id), int(catalog_id), val, actor, now()),
        )


def user_active_org(u: dict[str, Any]) -> Optional[int]:
    """Primary org_id for a non-platform user (used for catalog visibility filtering)."""
    if u.get("is_platform_admin"):
        return None
    sc = ten.scope_for_user(u["username"]) or {}
    roles = sc.get("roles") or {}
    if len(roles) == 1:
        return int(next(iter(roles)))
    allowed = sorted(sc.get("allowed") or ())
    return int(allowed[0]) if len(allowed) == 1 else None


def list_catalog_items(org_id: Optional[int], *, include_disabled: bool = False) -> list[dict[str, Any]]:
    rows = ten.q_raw("SELECT * FROM catalog ORDER BY id")
    omap = _org_setting_map(org_id)
    out = []
    for r in rows:
        en = bool(omap[r["id"]]) if r["id"] in omap else bool(r.get("enabled", 1))
        if not en and not include_disabled:
            continue
        item = dict(r)
        item["effective_enabled"] = en
        item["fulfillment_mode"] = item.get("fulfillment_mode") or "manual"
        item["supported_vendors"] = supported_vendors_for(item.get("handler_key"))
        out.append(item)
    return out


# ------------------------------------------------------------------ fulfillment record + approval-gated execution
class ApprovalRequiredError(RuntimeError):
    pass


def _extract_vendor_inputs(form_like: Any) -> dict[str, Any]:
    out = {}
    if not form_like:
        return out
    items = form_like.multi_items() if hasattr(form_like, "multi_items") else form_like.items()
    for k, v in items:
        if isinstance(k, str) and k.startswith("vf__"):
            out[k[4:]] = v.strip() if isinstance(v, str) else v
    return out


def _security_sensitive_for(item: dict[str, Any], data: dict[str, Any]) -> bool:
    if item.get("security_sensitive"):
        # For DNS Change Request, public scope is always security-sensitive; internal DNS can still be flagged
        if (item.get("item_key") or "") == "dns_change":
            scope = str(data.get("scope") or "").lower()
            if scope and "internal" in scope:
                return False
            return True
        return True
    return False


def create_fulfillment_record(
    item: dict[str, Any],
    data: dict[str, Any],
    *,
    org_id: Optional[int],
    ticket_id: Optional[int],
    change_id: Optional[int],
    asset_id: Optional[int] = None,
    vendor_inputs: Optional[dict[str, Any]] = None,
    actor: str = "",
) -> dict[str, Any]:
    """Create a pending/manual fulfillment record with pre-approval preview. NEVER executes."""
    asset = None
    if asset_id:
        rows = ten.q_raw("SELECT * FROM assets WHERE id=?", (int(asset_id),))
        if rows:
            asset = rows[0]

    schema = resolve_asset_schema(item, asset)
    hkey = schema["handler_key"]
    vo = schema["vendor_or_os"]
    handler = get_catalog_handler(hkey, vo) if hkey else None

    full_input = dict(data or {})
    if vendor_inputs:
        full_input["_vendor"] = dict(vendor_inputs)

    preview: dict[str, Any] = {
        "item": item.get("name"),
        "handler_key": hkey,
        "vendor_or_os": vo,
        "management_mode": schema["management_mode"],
        "push_target": schema["push_target"],
        "effective_mode": schema["effective_mode"],
        "manual_reason": schema["manual_reason"],
    }
    mgmt_mode = schema["management_mode"]
    push_target = schema["push_target"]

    if handler and handler.get("preview_fn") and not schema["direct_push_blocked"] or (
        handler and handler.get("preview_fn") and mgmt_mode == "controller"
    ):
        ctx = {
            "item": item, "data": full_input, "asset": asset,
            "profile": schema, "org_id": org_id, "ticket_id": ticket_id, "change_id": change_id,
        }
        try:
            res = handler["preview_fn"](ctx) or {}
            if isinstance(res, dict):
                preview.update(res)
                if res.get("management_mode"):
                    mgmt_mode = str(res["management_mode"])
                if res.get("push_target"):
                    push_target = str(res["push_target"])
        except Exception as e:
            preview["preview_error"] = str(e)

    status = "pending" if (schema["effective_mode"] == "auto_after_approval" and mgmt_mode != "manual") else "manual"
    ikey = f"chg:{change_id}" if change_id else f"tkt:{ticket_id}"
    fid = ex(
        "INSERT INTO catalog_fulfillments(org_id,catalog_id,item_key,handler_key,vendor_or_os,asset_id,"
        "ticket_id,change_id,management_mode,push_target,requested_mode,status,idempotency_key,"
        "preview_json,input_json,summary,actor,created_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            org_id, item["id"], item.get("item_key"), hkey, vo, asset_id,
            ticket_id, change_id, mgmt_mode, push_target, schema["effective_mode"], status, ikey,
            json.dumps(preview, default=str), json.dumps(full_input, default=str),
            preview.get("summary") or schema.get("manual_reason") or ("Awaiting approval" if status == "pending" else "Manual fulfillment"),
            actor, now(),
        ),
    )
    if (item.get("handler_key") or "") == "hostfw.rule" or (item.get("item_key") or "") == "hostfw_rule":
        try:
            from . import hostfw as _hfw
            _hfw.record_submission(item, full_input, ticket_id=ticket_id, change_id=change_id, org_id=org_id, actor=actor)
        except Exception:
            pass
    return ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (fid,))[0]


def _record_notes_and_audit(rec: dict[str, Any], actor: str, msg: str) -> None:
    if rec.get("change_id"):
        try:
            chgctl.sysnote(int(rec["change_id"]), actor or "system", msg)
        except Exception:
            pass
    if rec.get("ticket_id"):
        try:
            ex("INSERT INTO ticket_notes(ticket_id,ts,author,note) VALUES(?,?,?,?)",
               (int(rec["ticket_id"]), now(), actor or "system", msg))
        except Exception:
            pass
    try:
        audit({"username": actor or "system"}, f"catalog fulfillment #{rec['id']} (chg={rec.get('change_id')} tkt={rec.get('ticket_id')}): {msg[:200]}")
    except Exception:
        pass


def execute_fulfillment(
    fulfillment_id: Optional[int] = None,
    *,
    change_id: Optional[int] = None,
    actor: str = "system",
) -> dict[str, Any]:
    """Execute an approved catalog fulfillment.

    Guarantees:
    - Refuses execution if linked Change is not Approved (raises ApprovalRequiredError).
    - Enforces standalone vs controller-managed guardrail (never pushes directly to controller-managed firewall).
    - Idempotent: an already-succeeded or running fulfillment is never executed twice.
    - Cleanly falls back to 'manual' when no handler is registered.
    """
    if fulfillment_id is not None:
        rows = ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (int(fulfillment_id),))
    elif change_id is not None:
        rows = ten.q_raw("SELECT * FROM catalog_fulfillments WHERE change_id=? ORDER BY id DESC LIMIT 1", (int(change_id),))
    else:
        raise ValueError("fulfillment_id or change_id is required")
    if not rows:
        raise HTTPException(404, "Fulfillment record not found")
    rec = rows[0]

    # 1. Strict approval gate
    if rec.get("change_id"):
        crows = ten.q_raw("SELECT * FROM changes WHERE id=?", (int(rec["change_id"]),))
        if not crows:
            raise ApprovalRequiredError("Linked change not found")
        chg = crows[0]
        if chg["status"] != "Approved":
            raise ApprovalRequiredError(
                f"Fulfillment refused: change #{chg['id']} is '{chg['status']}' (must be Approved)"
            )
    else:
        # Non-change items require explicit staff approval before running
        if not actor or actor == "system":
            raise ApprovalRequiredError("Explicit staff approval is required before executing non-change fulfillment")

    # 2. Idempotency: if already succeeded or manual, return as-is without re-running
    if rec["status"] in ("succeeded", "running"):
        return rec

    # 3. Re-check asset controller-managed guardrail before touching any device
    asset = None
    if rec.get("asset_id"):
        arows = ten.q_raw("SELECT * FROM assets WHERE id=?", (int(rec["asset_id"]),))
        asset = arows[0] if arows else None
    prof = detect_asset_profile(asset) if asset else None
    if prof and prof["force_manual"]:
        summary = prof["manual_reason"] or "Managed by controller — apply via controller, not directly to the device"
        ex(
            "UPDATE catalog_fulfillments SET status='manual', management_mode='manual', push_target=?, "
            "summary=?, actor=?, finished_ts=? WHERE id=?",
            (prof["push_target"], summary, actor, now(), rec["id"]),
        )
        updated = ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (rec["id"],))[0]
        _record_notes_and_audit(updated, actor, f"Fulfillment set to Manual (guardrail): {summary}")
        return updated

    # 4. Look up registered handler; cleanly fall back to 'manual' if none registered
    vo_exec = rec.get("vendor_or_os")
    if asset and rec.get("handler_key") and get_catalog_handler(rec.get("handler_key"), vo_exec) is None:
        # Switch Port Change has no asset picker on its form: resolve the vendor from the linked asset now.
        vo_exec = prof["vendor_or_os"] if prof else vo_exec
    handler = get_catalog_handler(rec.get("handler_key"), vo_exec)
    if not handler or not handler.get("execute_fn"):
        summary = f"Manual fulfillment (no auto-fulfiller registered for {rec.get('handler_key') or 'item'}/{rec.get('vendor_or_os') or 'generic'})"
        ex(
            "UPDATE catalog_fulfillments SET status='manual', summary=?, actor=?, finished_ts=? WHERE id=?",
            (summary, actor, now(), rec["id"]),
        )
        updated = ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (rec["id"],))[0]
        _record_notes_and_audit(updated, actor, summary)
        return updated

    # 5. Atomic claim to prevent concurrent double execution
    with db.conn() as c:
        cur = c.execute(
            "UPDATE catalog_fulfillments SET status='running', started_ts=?, actor=? "
            "WHERE id=? AND status IN ('pending', 'manual')",
            (now(), actor, rec["id"]),
        )
        claimed = cur.rowcount == 1
    if not claimed:
        return ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (rec["id"],))[0]

    # 6. Execute registered fulfiller
    item_rows = ten.q_raw("SELECT * FROM catalog WHERE id=?", (int(rec["catalog_id"]),))
    item = item_rows[0] if item_rows else {"id": rec["catalog_id"]}
    try:
        inp = json.loads(rec.get("input_json") or "{}")
    except ValueError:
        inp = {}
    ctx = {
        "fulfillment_id": rec["id"],
        "item": item,
        "data": inp,
        "asset": asset,
        "profile": prof,
        "org_id": rec.get("org_id"),
        "ticket_id": rec.get("ticket_id"),
        "change_id": rec.get("change_id"),
        "actor": actor,
    }
    try:
        res = handler["execute_fn"](ctx)
        if not isinstance(res, dict):
            res = {"ok": True, "summary": str(res), "output": res}
        ok = bool(res.get("ok", True))
        summary = str(res.get("summary") or ("Fulfillment succeeded" if ok else "Fulfillment failed"))
        err = None if ok else str(res.get("error") or summary)
        new_status = "manual" if (not ok and res.get("manual")) else ("succeeded" if ok else "failed")
        mgmt_mode = res.get("management_mode") or rec.get("management_mode")
        push_target = res.get("push_target") or rec.get("push_target")
        ex(
            "UPDATE catalog_fulfillments SET status=?, management_mode=?, push_target=?, "
            "output_json=?, summary=?, error=?, finished_ts=? WHERE id=?",
            (new_status, mgmt_mode, push_target, json.dumps(res, default=str), summary, err, now(), rec["id"]),
        )
        updated = ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (rec["id"],))[0]
        _record_notes_and_audit(updated, actor, f"Catalog fulfillment {new_status}: {summary}")
        return updated
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
        ex(
            "UPDATE catalog_fulfillments SET status='failed', error=?, summary=?, finished_ts=? WHERE id=?",
            (err, f"Fulfillment failed: {err}", now(), rec["id"]),
        )
        updated = ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (rec["id"],))[0]
        _record_notes_and_audit(updated, actor, f"Catalog fulfillment failed: {err}")
        return updated


def on_change_approved(change_id: int, actor: str = "system") -> Optional[dict[str, Any]]:
    """Hook called when a change transitions to Approved. Runs pending fulfillment once."""
    rows = ten.q_raw("SELECT id, status FROM catalog_fulfillments WHERE change_id=? ORDER BY id DESC LIMIT 1", (int(change_id),))
    if not rows:
        return None
    if rows[0]["status"] == "succeeded":
        return ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (rows[0]["id"],))[0]
    try:
        return execute_fulfillment(fulfillment_id=rows[0]["id"], actor=actor)
    except ApprovalRequiredError:
        return None


def fulfillment_for_change(change_id: int) -> Optional[dict[str, Any]]:
    r = q("SELECT * FROM catalog_fulfillments WHERE change_id=? ORDER BY id DESC LIMIT 1", (int(change_id),), one=True)
    if not r:
        return None
    out = dict(r)
    for k in ("preview_json", "output_json"):
        try:
            out[k[:-5]] = json.loads(out.get(k) or "null")
        except ValueError:
            out[k[:-5]] = None
    return out


def fulfillment_for_ticket(ticket_id: int) -> Optional[dict[str, Any]]:
    r = q("SELECT * FROM catalog_fulfillments WHERE ticket_id=? ORDER BY id DESC LIMIT 1", (int(ticket_id),), one=True)
    if not r:
        return None
    out = dict(r)
    for k in ("preview_json", "output_json"):
        try:
            out[k[:-5]] = json.loads(out.get(k) or "null")
        except ValueError:
            out[k[:-5]] = None
    return out


# ------------------------------------------------------------------ web routes (CSRF + RBAC)
@router.get("/catalog/asset-schema")
def web_asset_schema(item_id: int = Query(...), asset_id: int = Query(...), u=Depends(user)):
    """Asset-driven vendor/OS form hook for /catalog UI. Strictly tenant-scoped."""
    item = ten.q_raw("SELECT * FROM catalog WHERE id=?", (item_id,))
    if not item:
        raise HTTPException(404, "Catalog item not found")
    # Use scoped q() so cross-tenant assets return 404 (no existence leak)
    asset = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True)
    if not asset:
        raise HTTPException(404, "Asset not found")
    return JSONResponse(resolve_asset_schema(item[0], asset))


@router.post("/catalog/admin/{cid}/toggle")
def web_catalog_toggle(
    cid: int,
    enabled: int = Form(...),
    org_id: str = Form(""),
    u=Depends(user),
):
    """Enable or hide a catalog item (platform admin: global or specific org; tenant admin: own org)."""
    item = ten.q_raw("SELECT * FROM catalog WHERE id=?", (cid,))
    if not item:
        raise HTTPException(404, "Catalog item not found")
    if u.get("is_platform_admin"):
        target_org = int(org_id) if str(org_id or "").isdigit() else None
    else:
        # Must be a tenant admin for the target org
        sc = ten.scope_for_user(u["username"]) or {}
        roles = sc.get("roles") or {}
        if str(org_id or "").isdigit():
            target_org = int(org_id)
        elif len(roles) == 1:
            target_org = int(next(iter(roles)))
        else:
            raise HTTPException(403, "Admin role required")
        if roles.get(target_org) != "tenant_admin" and not u.get("is_admin"):
            raise HTTPException(403, "Admin role required")
        ten.require_org_access(u, target_org, write=True)
    set_item_enabled(cid, target_org, bool(enabled), u["username"])
    audit(u, f"catalog item #{cid} ({item[0]['name']}) {'enabled' if enabled else 'hidden'} (org={target_org})")
    return go("/catalog/admin", f"{item[0]['name']} {'enabled' if enabled else 'hidden'}")


@router.post("/changes/{cid}/fulfill")
def web_change_fulfill(cid: int, u=Depends(user)):
    """Explicit staff trigger for an Approved change's catalog fulfillment."""
    if _nav.is_customer_only(u):
        raise HTTPException(403, "Staff only")
    c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    if not c:
        raise HTTPException(404, "Change not found")
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, c["org_id"], write=True)
    try:
        rec = execute_fulfillment(change_id=cid, actor=u["username"])
        return go(f"/changes/{cid}", f"Fulfillment {rec['status']}: {rec.get('summary') or ''}")
    except ApprovalRequiredError as e:
        return go(f"/changes/{cid}", str(e))


# ------------------------------------------------------------------ /api/v1 models & endpoints
class CatalogVisibilityIn(BaseModel):
    enabled: bool = Field(..., description="True to show the catalog item to requesters in this org; False to hide it")


class CatalogExecuteIn(BaseModel):
    note: str = Field(default="", max_length=500, description="Optional operator note recorded with execution")


class CatalogOrderIn(BaseModel):
    title: str = Field(..., min_length=1, max_length=200, description="Short title for the request")
    fields: dict[str, Any] = Field(default_factory=dict, description="Form field values keyed by field name")
    vendor_fields: dict[str, Any] = Field(default_factory=dict, description="Optional vendor/OS-specific field values")
    org_id: Optional[int] = Field(None, description="Target organization ID (defaults to token org)")


COLS_CATALOG = (
    ("id", "Catalog item ID", "int"),
    ("item_key", "Canonical item key"),
    ("name", "Display name"),
    ("description", "Short description"),
    ("group_name", "Routing team"),
    ("priority", "SLA priority"),
    ("needs_change", "Creates a Change record", "bool"),
    ("fulfillment_mode", "Fulfillment mode (manual | auto_after_approval)"),
    ("handler_key", "Registered fulfillment handler key"),
    ("security_sensitive", "Always requires ISSO approval", "bool"),
    ("enabled", "Enabled for this organization", "bool"),
    ("supported_vendors", "Supported vendor/OS keys"),
)

COLS_FULFILLMENT = (
    ("id", "Fulfillment ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("catalog_id", "Catalog item ID", "int"),
    ("item_key", "Catalog item key"),
    ("handler_key", "Fulfillment handler key"),
    ("vendor_or_os", "Detected vendor or OS"),
    ("asset_id", "Target asset ID", "int"),
    ("ticket_id", "Linked ticket ID", "int"),
    ("change_id", "Linked change ID", "int"),
    ("management_mode", "Management mode (standalone | controller | manual)"),
    ("push_target", "Exact push target summary"),
    ("requested_mode", "Resolved fulfillment mode"),
    ("status", "Status (pending | running | succeeded | failed | manual)"),
    ("summary", "Human-readable summary"),
    ("error", "Error message when failed"),
    ("actor", "Executing user"),
    ("created_ts", "Created timestamp"),
    ("started_ts", "Execution start timestamp"),
    ("finished_ts", "Execution finish timestamp"),
)

COLS_VISIBILITY = (
    ("id", "Catalog item ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("enabled", "Enabled for this organization", "bool"),
)

COLS_ASSET_SCHEMA = (
    ("catalog_id", "Catalog item ID", "int"),
    ("item_key", "Canonical item key"),
    ("handler_key", "Fulfillment handler key"),
    ("asset_id", "Target asset ID", "int"),
    ("asset_name", "Target asset name"),
    ("vendor", "Detected vendor"),
    ("os_family", "Detected OS family"),
    ("vendor_or_os", "Normalized vendor or OS key"),
    ("management_mode", "Management mode (standalone | controller | manual)"),
    ("push_target", "Exact push target summary"),
    ("direct_push_blocked", "True if direct device push is blocked by controller guardrail", "bool"),
    ("item_fulfillment_mode", "Catalog item fulfillment mode"),
    ("effective_mode", "Effective fulfillment mode (auto_after_approval | manual)"),
    ("handler_registered", "Whether a runtime fulfiller is registered", "bool"),
    ("manual_reason", "Plain-language explanation when falling back to Manual"),
)

COLS_ORDER_OUT = (
    ("ticket_id", "Created ticket ID", "int"),
    ("change_id", "Created change ID (null if no change required)", "int"),
    ("fulfillment_id", "Created fulfillment ID", "int"),
    ("status", "Initial fulfillment status (pending | manual)"),
    ("management_mode", "Management mode (standalone | controller | manual)"),
    ("push_target", "Resolved push target summary"),
)


def _page_bounds(request: Request) -> tuple[int, int]:
    try:
        lim = max(1, min(int(request.query_params.get("limit") or apiq.DEFAULT_PAGE), apiq.MAX_PAGE))
    except ValueError:
        raise ApiError(400, "invalid_param", "limit must be an integer")
    try:
        aid = int(request.query_params.get("after_id") or 0)
    except ValueError:
        raise ApiError(400, "invalid_param", "after_id must be an integer")
    return lim, aid


def _fulfillment_dict(r: dict[str, Any], *, include_blobs: bool = False) -> dict[str, Any]:
    out = {k: r.get(k) for k, *_ in COLS_FULFILLMENT}
    if include_blobs:
        for k in ("preview_json", "output_json"):
            try:
                out[k[:-5]] = json.loads(r.get(k) or "null")
            except ValueError:
                out[k[:-5]] = None
    return out


@router.get("/api/v1/catalog")
def api_catalog_list(request: Request, include_disabled: bool = False):
    tok = ten.api_auth(request, "catalog:read")
    lim, aid = _page_bounds(request)
    items = list_catalog_items(tok["org_id"], include_disabled=include_disabled)
    paged = [i for i in items if i["id"] > aid][:lim]
    rows = [
        {
            "id": i["id"],
            "item_key": i.get("item_key"),
            "name": i["name"],
            "description": i.get("description") or "",
            "group_name": i["group_name"],
            "priority": i["priority"],
            "needs_change": bool(i.get("needs_change")),
            "fulfillment_mode": i.get("fulfillment_mode") or "manual",
            "handler_key": i.get("handler_key"),
            "security_sensitive": bool(i.get("security_sensitive")),
            "enabled": bool(i.get("effective_enabled", True)),
            "supported_vendors": i.get("supported_vendors") or [],
        }
        for i in paged
    ]
    apiq.log_read(tok, "catalog", len(rows))
    return JSONResponse(
        {"items": rows, "count": len(rows), "next_after_id": rows[-1]["id"] if len(rows) == lim else None},
        headers={"X-Page-Limit": str(lim)},
    )


@router.patch("/api/v1/catalog/{cid}/visibility")
def api_catalog_visibility(request: Request, cid: int, body: CatalogVisibilityIn):
    tok = ten.api_auth(request, "catalog:write")
    item = ten.q_raw("SELECT * FROM catalog WHERE id=?", (cid,))
    if not item:
        raise ApiError(404, "not_found", "Catalog item not found")
    set_item_enabled(cid, tok["org_id"], body.enabled, f"api:{tok['client_id']}")
    audit({"username": f"api:{tok['client_id']}"}, f"api catalog #{cid} enabled={body.enabled} org={tok['org_id']}")
    return JSONResponse({"id": cid, "org_id": tok["org_id"], "enabled": bool(body.enabled)})


@router.get("/api/v1/catalog/{cid}/asset-schema")
def api_catalog_asset_schema(request: Request, cid: int, asset_id: int = Query(...)):
    tok = ten.api_auth(request, "catalog:read")
    item = ten.q_raw("SELECT * FROM catalog WHERE id=?", (cid,))
    if not item:
        raise ApiError(404, "not_found", "Catalog item not found")
    allowed = ten.subtree([tok["org_id"]])
    arows = ten.q_raw("SELECT * FROM assets WHERE id=?", (asset_id,))
    if not arows or arows[0].get("org_id") not in allowed:
        raise ApiError(404, "not_found", "Asset not found")
    apiq.log_read(tok, f"catalog/{cid}/asset-schema", 1)
    return JSONResponse(resolve_asset_schema(item[0], arows[0]))


@router.post("/api/v1/catalog/{cid}/order")
def api_catalog_order(request: Request, cid: int, body: CatalogOrderIn):
    tok = ten.api_auth(request, "catalog:write")
    org_id = int(body.org_id) if body.org_id is not None else int(tok["org_id"])
    allowed = ten.subtree([tok["org_id"]])
    if org_id not in allowed:
        raise ApiError(403, "forbidden", "Target organization is outside this token's scope")

    item_rows = ten.q_raw("SELECT * FROM catalog WHERE id=?", (cid,))
    if not item_rows:
        raise ApiError(404, "not_found", "Catalog item not found")
    item = item_rows[0]
    if not is_item_enabled(item, org_id):
        raise ApiError(403, "catalog_item_disabled", f"Catalog item '{item['name']}' is disabled for this organization")

    def _run():
        fields = fm.load(item)
        aids = sorted(fm.asset_ids(fields, body.fields))
        for a in aids:
            arows = ten.q_raw("SELECT org_id FROM assets WHERE id=?", (int(a),))
            if not arows or arows[0]["org_id"] not in allowed:
                raise ApiError(404, "asset_not_found", f"Asset #{a} not found")

        from . import hostfw as _hfw
        _herr = _hfw.validate_submission(item, body.fields or {})
        if _herr:
            raise ApiError(422, "validation_failed", _herr)
        details = fm.to_text(fields, body.fields) if body.fields else body.title
        created = dt.datetime.now().replace(microsecond=0)
        due = created + dt.timedelta(hours=SLA_HOURS.get(item["priority"], 24))
        actor = f"api:{tok['client_id']}"
        tid = ex(
            "INSERT INTO tickets(title,description,requester,group_name,priority,status,created,due,catalog_id,form_data,org_id) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (f"{item['name']}: {body.title}", details, actor, item["group_name"], item["priority"], "New",
             str(created), str(due), cid, json.dumps(body.fields), org_id),
        )
        chg = None
        if item.get("needs_change"):
            chg = ex(
                "INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,ticket_id,org_id) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (f"{item['name']}: {body.title}", details, "Normal", "Medium", actor, None, None, "Draft", "", tid, org_id),
            )
            ex("UPDATE tickets SET change_id=? WHERE id=?", (chg, tid))
            ex("INSERT OR IGNORE INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (tid, chg))
            for a in aids:
                ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (chg, "asset", a))
            chgctl.set_steps(chg, item["group_name"], security_sensitive=_security_sensitive_for(item, body.fields))

        rec = create_fulfillment_record(
            item, body.fields, org_id=org_id, ticket_id=tid, change_id=chg,
            asset_id=aids[0] if aids else None, vendor_inputs=body.vendor_fields, actor=actor,
        )
        payload = {
            "ticket_id": tid,
            "change_id": chg,
            "fulfillment_id": rec["id"],
            "status": rec["status"],
            "management_mode": rec.get("management_mode"),
            "push_target": rec.get("push_target"),
        }
        audit({"username": actor}, f"api ordered catalog #{cid} ({item['name']}) -> ticket={tid} change={chg} fulfillment={rec['id']}")
        return 201, payload, {"Location": f"/api/v1/catalog/fulfillments/{rec['id']}"}

    return apiq.idempotent(request, tok, body.model_dump(), _run)


@router.get("/api/v1/catalog/fulfillments")
def api_fulfillments_list(request: Request, change_id: Optional[int] = None, ticket_id: Optional[int] = None, status: Optional[str] = None):
    tok = ten.api_auth(request, "catalog:read")
    lim, aid = _page_bounds(request)
    allowed = sorted(ten.subtree([tok["org_id"]]))
    if not allowed:
        return JSONResponse({"items": [], "count": 0, "next_after_id": None}, headers={"X-Page-Limit": str(lim)})
    rows = ten.q_raw(
        "SELECT * FROM catalog_fulfillments "
        "WHERE org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) AND id > ? "
        "AND (? IS NULL OR change_id = ?) AND (? IS NULL OR ticket_id = ?) AND (? = '' OR status = ?) "
        "ORDER BY id LIMIT ?",
        (
            json.dumps([int(o) for o in allowed]), aid,
            int(change_id) if change_id is not None else None, int(change_id) if change_id is not None else None,
            int(ticket_id) if ticket_id is not None else None, int(ticket_id) if ticket_id is not None else None,
            status or "", status or "", lim,
        ),
    )
    out = [_fulfillment_dict(r) for r in rows]
    apiq.log_read(tok, "catalog/fulfillments", len(out))
    return JSONResponse(
        {"items": out, "count": len(out), "next_after_id": out[-1]["id"] if len(out) == lim else None},
        headers={"X-Page-Limit": str(lim)},
    )


@router.get("/api/v1/catalog/fulfillments/{fid}")
def api_fulfillment_get(request: Request, fid: int):
    tok = ten.api_auth(request, "catalog:read")
    allowed = ten.subtree([tok["org_id"]])
    rows = ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (fid,))
    if not rows or rows[0].get("org_id") not in allowed:
        raise ApiError(404, "not_found", "Fulfillment record not found")
    apiq.log_read(tok, f"catalog/fulfillments/{fid}", 1)
    return JSONResponse(_fulfillment_dict(rows[0], include_blobs=True))


@router.post("/api/v1/catalog/fulfillments/{fid}/execute")
def api_fulfillment_execute(request: Request, fid: int, body: CatalogExecuteIn = CatalogExecuteIn()):
    tok = ten.api_auth(request, "catalog:write")
    allowed = ten.subtree([tok["org_id"]])
    rows = ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (fid,))
    if not rows or rows[0].get("org_id") not in allowed:
        raise ApiError(404, "not_found", "Fulfillment record not found")

    def _run():
        try:
            rec = execute_fulfillment(fulfillment_id=fid, actor=f"api:{tok['client_id']}")
        except ApprovalRequiredError as e:
            raise ApiError(409, "approval_required", str(e))
        return 200, _fulfillment_dict(rec, include_blobs=True), {}

    return apiq.idempotent(request, tok, body.model_dump(), _run)


# ── Pillar 152: Service Catalog Fulfillment & Customer-Approval Policy Hygiene ─

def audit_catalog_fulfillment_governance(*, top_n: int = 25) -> dict:
    """Audit catalog_fulfillments and change_org_policy for failed fulfillments, auto-push fulfillments missing change_id, and orgs with customer approval disabled."""
    from ..db import q as _q
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        ful = [dict(r) for r in _q("SELECT id, org_id, item_key, requested_mode, status, change_id, error FROM catalog_fulfillments ORDER BY id DESC LIMIT 500")]
    except Exception:
        ful = []
    try:
        pols = [dict(r) for r in _q("SELECT org_id, require_customer_approval, customer_approval_risks FROM change_org_policy LIMIT 500")]
    except Exception:
        pols = []
    failed = [x for x in ful if (x.get("status") or "").lower() in ("failed", "error") or (x.get("error") or "").strip()]
    no_chg = [x for x in ful if (x.get("requested_mode") or "").lower() in ("auto", "push", "apply") and x.get("change_id") is None]
    no_approval = [pl for pl in pols if int(pl.get("require_customer_approval") or 0) == 0]
    findings = []
    for x in failed[:top_n]:
        findings.append({
            "severity": "high",
            "category": "catalog_fulfillment_failed",
            "fulfillment_id": x.get("id"),
            "detail": f"Catalog fulfillment #{x.get('id')} ('{x.get('item_key')}') failed (status='{x.get('status')}').",
        })
    for x in no_chg[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "catalog_fulfillment_missing_change_id",
            "fulfillment_id": x.get("id"),
            "detail": f"Automated catalog fulfillment #{x.get('id')} ('{x.get('item_key')}') has no linked change_id.",
        })
    for pl in no_approval[:top_n]:
        findings.append({
            "severity": "low",
            "category": "change_org_policy_customer_approval_off",
            "org_id": pl.get("org_id"),
            "detail": f"Org #{pl.get('org_id')} change policy has require_customer_approval=0.",
        })
    score = 100
    score -= min(45, len(failed) * 15)
    score -= min(35, len(no_chg) * 15)
    score -= min(20, len(no_approval) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.catalog_fulfillment_governance.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_fulfillments": len(ful),
            "failed_fulfillments": len(failed),
            "missing_change_id": len(no_chg),
            "orgs_without_customer_approval": len(no_approval),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/catalog-fulfillment-governance-audit")
def api_catalog_fulfillment_governance_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_catalog_fulfillment_governance(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Service Catalog Fulfillment & Customer-Approval Policy ({data['grade']} / {data['score']})",
            f"- Fulfillments: {sm['total_fulfillments']} (failed {sm['failed_fulfillments']}, missing change_id {sm['missing_change_id']}) | Orgs Without Approval: {sm['orgs_without_customer_approval']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
