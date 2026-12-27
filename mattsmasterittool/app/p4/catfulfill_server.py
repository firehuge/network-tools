"""Server, Account/Access, Certificate and DNS catalog fulfillment handlers.

Dedicated module for the server-side catalog fulfillment handlers. It plugs into the generic
fulfillment registry (register_catalog_handler) and never executes anything itself: the framework
calls preview_fn when the request is submitted and execute_fn ONLY after the linked change is
Approved (atomic single-run claim in the framework).

Handlers
  dns_change                     verified zone dropdown, strict record validation, optional forward + reverse PTR
  cert_request                   internal CA / PQC CA or public ACME DNS-01; issued certs registered in cert tracking
  account_access                 MMIT org-role / application-role assignment + SCIM provisioning hook
  linux_action  (linux)          allowlisted Linux actions over the existing SSH path
  windows_action (windows)       allowlisted Windows actions over the existing WinRM path
  server_action (linux|windows)  one "Server / OS Action" catalog item that routes by the picked asset's OS

Provider hooks (module-level dicts) let deployments or tests plug in backends:
  DNS_EXECUTORS[provider], CERT_ISSUERS[issuer], SCIM_HOOKS["provision"], SERVER_EXECUTORS[os]
Secrets are stored encrypted (cloud.enc) and are never logged, previewed or returned.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
from typing import Any, Callable, Optional

from fastapi import APIRouter

from .. import db
from ..db import ex, now, q
from . import catfulfill, tenancy as ten

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS catfulfill_dns_zones(
  id INTEGER PRIMARY KEY, org_id INTEGER, provider TEXT NOT NULL, scope TEXT NOT NULL,
  zone TEXT NOT NULL, zone_id TEXT, reverse INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 1,
  read_only INTEGER NOT NULL DEFAULT 0, is_dc INTEGER NOT NULL DEFAULT 0, cred_enc TEXT, config TEXT,
  created_by TEXT, ts TEXT
);
CREATE INDEX IF NOT EXISTS idx_cfdns_org ON catfulfill_dns_zones(org_id, zone);
CREATE TABLE IF NOT EXISTS catfulfill_dns_internal(
  id INTEGER PRIMARY KEY, zone_row_id INTEGER NOT NULL, name TEXT NOT NULL, rtype TEXT NOT NULL,
  value TEXT NOT NULL, ttl INTEGER, ts TEXT, UNIQUE(zone_row_id, name, rtype, value)
);
CREATE TABLE IF NOT EXISTS catfulfill_ca_profiles(
  id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, kind TEXT NOT NULL, endpoint TEXT, cred_enc TEXT,
  enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS catfulfill_server_creds(
  asset_id INTEGER PRIMARY KEY, cred_id INTEGER NOT NULL, org_id INTEGER, ts TEXT
);
CREATE TABLE IF NOT EXISTS catfulfill_access_grants(
  id INTEGER PRIMARY KEY, org_id INTEGER, username TEXT NOT NULL, system TEXT NOT NULL, role TEXT NOT NULL,
  duration TEXT, until TEXT, fulfillment_id INTEGER, granted_by TEXT, ts TEXT,
  UNIQUE(org_id, username, system, role)
);
"""

PROVIDER_LABELS = {"route53": "AWS Route 53", "cloudflare": "Cloudflare", "internal": "Internal DNS"}
SCOPE_PROVIDERS = {"internal dns": "internal", "public dns (aws route 53)": "route53", "public dns (cloudflare)": "cloudflare"}
def _env_ip_set(var: str) -> set[str]:
    return {x.strip() for x in os.environ.get(var, "").split(",") if x.strip()}


def _dc_ips() -> set[str]:
    return _env_ip_set("MMIT_PROTECTED_DC_IPS")


def _protected_ips() -> set[str]:
    return _env_ip_set("MMIT_PROTECTED_TARGET_IPS")


def migrate():
    _pqc_migrate()
    _seed_server_item()
    _zone_dropdown()


def tick():
    pass


def start():
    register_all()


# ====================================================================== helpers
def _s(v: Any) -> str:
    return "" if v is None else str(v).strip()


def _truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return _s(v).lower() in ("1", "true", "yes", "on", "y", "checked")


def _inputs(ctx: dict[str, Any]) -> dict[str, Any]:
    data = dict(ctx.get("data") or {})
    vend = data.pop("_vendor", None) or {}
    if isinstance(vend, dict):
        for k, v in vend.items():
            data.setdefault(k, v)
    if data.get("zone") == "__other__":   # DNS Change Request: "Other (enter domain manually)"
        data["zone"] = data.get("custom_zone") or ""
    return data


def _org_ok(org_id: Optional[int], row_org: Optional[int]) -> bool:
    """A config row is usable by a request of org_id when it is global (NULL) or belongs to that org."""
    return row_org is None or (org_id is not None and int(row_org) == int(org_id))


def _subtree(org_id: Optional[int]) -> set[int]:
    if org_id is None:
        return set()
    try:
        return set(ten.subtree([int(org_id)]))
    except Exception:
        return {int(org_id)}


def _enc(obj: dict[str, Any]) -> str:
    from ..cloud import enc
    return enc(obj)


def _dec(blob: Optional[str]) -> dict[str, Any]:
    if not blob:
        return {}
    from ..cloud import dec
    try:
        return dec(blob) or {}
    except Exception:
        return {}


def _fail(msg: str, **extra: Any) -> dict[str, Any]:
    return dict({"ok": False, "summary": msg, "error": msg}, **extra)


def _scrub(text: Any, secrets: list[str]) -> str:
    out = str(text)
    for s in secrets:
        if s and len(s) >= 4:
            out = out.replace(s, "***")
    return out


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ====================================================================== DNS
RECORD_TYPES = ("A", "AAAA", "CNAME", "TXT", "MX", "PTR", "SRV")
TTL_MIN, TTL_MAX = 60, 86400
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_RE = re.compile(r"^(?:" + _LABEL + r"\.)*" + _LABEL + r"$")
_BAD_CHARS = re.compile(r"[\s;|&$" + chr(96) + r"<>\\\"'(){}!?*\x00-\x1f]")

DNS_FIELDS = [
    {"name": "action", "label": "Change", "type": "dropdown", "options": ["create_or_update", "delete"], "required": False},
]


def norm_zone(z: str) -> str:
    return _s(z).lower().rstrip(".")


def valid_hostname(name: str, *, wildcard: bool = False, underscore: bool = True) -> bool:
    n = _s(name).lower().rstrip(".")
    if not n or len(n) > 253 or _BAD_CHARS.search(n):
        return False
    if wildcard and n.startswith("*."):
        n = n[2:]
    if "*" in n or not _HOST_RE.match(n):
        return False
    if not underscore and "_" in n:
        return False
    return True


def ptr_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer


def reverse_zone_candidates(ip: str) -> list[str]:
    """Possible reverse zones for an address, most specific first (v4 octet boundaries, v6 nibble boundaries)."""
    parts = ipaddress.ip_address(ip).reverse_pointer.split(".")
    return [".".join(parts[cut:]) for cut in range(len(parts) - 3, -1, -1)]


def _zone_rows(org_id: Optional[int]) -> list[dict[str, Any]]:
    rows = ten.q_raw("SELECT * FROM catfulfill_dns_zones ORDER BY zone, provider")
    return [r for r in rows if _org_ok(org_id, r.get("org_id"))]


def list_zones(org_id: Optional[int], provider: Optional[str] = None, *, verified_only: bool = True) -> list[dict[str, Any]]:
    out = []
    for r in _zone_rows(org_id):
        if provider and r["provider"] != provider:
            continue
        if verified_only and not r.get("verified"):
            continue
        out.append({k: r.get(k) for k in ("id", "org_id", "provider", "scope", "zone", "reverse", "verified", "read_only", "is_dc")})
    return out


def add_dns_zone(org_id: Optional[int], provider: str, zone: str, *, zone_id: str = "", credentials: Optional[dict] = None,
                 config: Optional[dict] = None, reverse: Optional[bool] = None, verified: bool = True,
                 read_only: bool = False, is_dc: bool = False, created_by: str = "") -> int:
    provider = provider.strip().lower()
    if provider not in PROVIDER_LABELS:
        raise ValueError("unknown DNS provider")
    z = norm_zone(zone)
    if reverse is None:
        reverse = z.endswith(".in-addr.arpa") or z.endswith(".ip6.arpa") or z in ("in-addr.arpa", "ip6.arpa")
    if not valid_hostname(z):
        raise ValueError("invalid zone name")
    scope = "internal" if provider == "internal" else "public"
    return ex(
        "INSERT INTO catfulfill_dns_zones(org_id,provider,scope,zone,zone_id,reverse,verified,read_only,is_dc,cred_enc,config,created_by,ts)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (org_id, provider, scope, z, zone_id or None, int(bool(reverse)), int(bool(verified)), int(bool(read_only)), int(bool(is_dc)),
         _enc(credentials) if credentials else None, json.dumps(config or {}), created_by, now()),
    )


def _provider_for_scope(scope: str) -> Optional[str]:
    s = _s(scope).lower()
    if s in SCOPE_PROVIDERS:
        return SCOPE_PROVIDERS[s]
    if s in PROVIDER_LABELS:
        return s
    return None


def _fqdn(name: str, zone: str) -> str:
    n = _s(name).lower().rstrip(".")
    if n in ("", "@"):
        return zone
    if n == zone or n.endswith("." + zone):
        return n
    # A dotted name ending in the zone's own suffix but not inside the zone is a foreign FQDN, not a label.
    if "." in n and "." in zone and n.rsplit(".", 1)[1] == zone.rsplit(".", 1)[1] and not zone.endswith(".arpa"):
        return n
    return f"{n}.{zone}"


def _find_zone(org_id: Optional[int], provider: str, zone: str, *, reverse: bool = False) -> Optional[dict[str, Any]]:
    z = norm_zone(zone)
    for r in _zone_rows(org_id):
        if r["provider"] == provider and r["zone"] == z and bool(r["reverse"]) == reverse:
            return r
    return None


def _reverse_zone_for(org_id: Optional[int], provider: str, ip: str) -> Optional[dict[str, Any]]:
    managed = {r["zone"]: r for r in _zone_rows(org_id) if r["provider"] == provider and r.get("reverse")}
    for cand in reverse_zone_candidates(ip):
        if cand in managed:
            return managed[cand]
    return None


def validate_dns(ctx: dict[str, Any]) -> tuple[Optional[dict[str, Any]], list[str]]:
    d = _inputs(ctx)
    org_id = ctx.get("org_id")
    errs: list[str] = []
    provider = _provider_for_scope(d.get("scope"))
    if not provider:
        errs.append("DNS scope must be Internal DNS, Public DNS (AWS Route 53) or Public DNS (Cloudflare)")
    zone_in = norm_zone(d.get("zone"))
    zrow = None
    want_reverse_zone = _s(d.get("record_type")).upper() == "PTR"
    if provider and zone_in:
        zrow = _find_zone(org_id, provider, zone_in, reverse=want_reverse_zone)
        if not zrow:
            errs.append(f"Zone '{zone_in[:100]}' is not a verified {PROVIDER_LABELS[provider]} zone for this organization")
        elif not zrow.get("verified"):
            errs.append(f"Zone '{zone_in}' is not verified")
    elif not zone_in:
        errs.append("Zone / Domain is required (pick one from the verified zones)")
    rtype = _s(d.get("record_type")).upper()
    if rtype not in RECORD_TYPES:
        errs.append("Record type must be one of " + ", ".join(RECORD_TYPES))
    action = _s(d.get("action") or "create_or_update").lower()
    if action not in ("create_or_update", "delete"):
        errs.append("Change must be create_or_update or delete")
    try:
        ttl = int(_s(d.get("ttl") or "300"))
    except ValueError:
        ttl = -1
    if not (TTL_MIN <= ttl <= TTL_MAX):
        errs.append(f"TTL must be between {TTL_MIN} and {TTL_MAX} seconds")

    zone = zrow["zone"] if zrow else zone_in
    name_in = _s(d.get("record_name"))
    fqdn = _fqdn(name_in, zone) if zone else name_in.lower()
    if not name_in:
        errs.append("Record name is required")
    elif rtype in RECORD_TYPES:
        wild = fqdn.startswith("*.")
        base = fqdn[2:] if wild else fqdn
        wild_ok = rtype in ("A", "AAAA", "CNAME", "TXT")
        if not valid_hostname(base) or (wild and not wild_ok):
            errs.append(f"Record name '{name_in[:80]}' is not a valid DNS name")
        elif zone and not (base == zone or base.endswith("." + zone)):
            errs.append(f"Record name '{name_in[:80]}' is outside zone {zone}")
        if rtype == "PTR" and not fqdn.endswith(".arpa"):
            errs.append("PTR record names must be in in-addr.arpa or ip6.arpa")

    value_in = _s(d.get("record_value"))
    value = value_in
    ip_obj = None
    if not value_in and action != "delete":
        errs.append("Value / IP address is required")
    elif value_in and rtype in RECORD_TYPES:
        try:
            if rtype == "A":
                ip_obj = ipaddress.IPv4Address(value_in)
                value = str(ip_obj)
            elif rtype == "AAAA":
                ip_obj = ipaddress.IPv6Address(value_in)
                value = str(ip_obj)
            elif rtype in ("CNAME", "PTR"):
                if not valid_hostname(value_in, underscore=False):
                    raise ValueError
                value = value_in.lower().rstrip(".") + "."
            elif rtype == "MX":
                m = re.fullmatch(r"(\d{1,5})\s+(\S+)", value_in)
                if not m or int(m.group(1)) > 65535 or not valid_hostname(m.group(2), underscore=False):
                    raise ValueError
                value = f"{int(m.group(1))} {m.group(2).lower().rstrip('.')}."
            elif rtype == "SRV":
                m = re.fullmatch(r"(\d{1,5})\s+(\d{1,5})\s+(\d{1,5})\s+(\S+)", value_in)
                if not m or any(int(x) > 65535 for x in m.groups()[:3]) or not valid_hostname(m.group(4), underscore=False):
                    raise ValueError
                value = " ".join(str(int(x)) for x in m.groups()[:3]) + f" {m.group(4).lower().rstrip('.')}."
                if not re.fullmatch(r"_[a-z0-9-]+\._(?:tcp|udp)\..+", fqdn):
                    errs.append("SRV record names must look like _service._tcp.name")
            elif rtype == "TXT":
                if len(value_in) > 1024 or re.search(r"[\x00-\x1f\x7f]", value_in) or value_in.count('"') % 2:
                    raise ValueError
                value = value_in
        except ValueError:
            errs.append(f"Value '{value_in[:80]}' is not valid for a {rtype} record")

    fwd_rev = _truthy(d.get("forward_and_reverse"))
    reverse = None
    if fwd_rev:
        if rtype not in ("A", "AAAA"):
            errs.append("Forward + Reverse (PTR) applies only to A and AAAA records")
        elif ip_obj is not None and provider:
            rz = _reverse_zone_for(org_id, provider, str(ip_obj))
            if not rz:
                errs.append(f"No managed reverse zone for {ip_obj} on {PROVIDER_LABELS[provider]}")
            elif not rz.get("verified"):
                errs.append(f"Reverse zone {rz['zone']} is not verified")
            else:
                reverse = {"zone": rz["zone"], "zone_row_id": rz["id"], "name": ptr_name(str(ip_obj)),
                           "type": "PTR", "value": fqdn + ".", "ttl": ttl}
    if errs:
        return None, errs
    plan = {
        "provider": provider, "provider_label": PROVIDER_LABELS[provider], "zone": zone, "zone_row_id": zrow["id"],
        "action": action, "record": {"name": fqdn, "type": rtype, "value": value, "ttl": ttl},
        "reverse": reverse,
    }
    return plan, []


def _zone_guard(zrow: dict[str, Any]) -> Optional[str]:
    if zrow.get("read_only"):
        return f"Zone {zrow['zone']} is configured read-only; refusing to change it"
    if zrow.get("is_dc"):
        return f"Zone {zrow['zone']} is hosted on a domain controller; refusing to change it"
    try:
        cfg = json.loads(zrow.get("config") or "{}")
    except ValueError:
        cfg = {}
    host = _s(cfg.get("server") or cfg.get("host"))
    if host in _dc_ips() or (zrow["provider"] == "internal" and host in _protected_ips()):
        return f"Zone {zrow['zone']} targets a protected host; refusing to change it"
    return None


def _diff_line(action: str, rec: dict[str, Any]) -> str:
    sign = "-" if action == "delete" else "+"
    return f"{sign} {rec['name']}. {rec['ttl']} IN {rec['type']} {rec['value']}"


def preview_dns(ctx: dict[str, Any]) -> dict[str, Any]:
    plan, errs = validate_dns(ctx)
    if errs:
        return {"summary": "DNS change request is invalid: " + "; ".join(errs), "valid": False, "errors": errs, "diff": ""}
    rec = plan["record"]
    lines = [f"; Forward zone {plan['zone']} ({plan['provider_label']})", _diff_line(plan["action"], rec)]
    if plan["reverse"]:
        rv = plan["reverse"]
        lines += [f"; Reverse zone {rv['zone']} ({plan['provider_label']})", _diff_line(plan["action"], rv)]
    zrow = ten.q_raw("SELECT * FROM catfulfill_dns_zones WHERE id=?", (plan["zone_row_id"],))[0]
    return {
        "summary": f"{plan['provider_label']}: {plan['action'].replace('_', ' ')} {rec['type']} {rec['name']}"
                   + (f" + PTR {plan['reverse']['name']}" if plan["reverse"] else ""),
        "valid": True, "errors": [], "diff": "\n".join(lines), "plan": plan,
        "push_target": f"{plan['provider_label']} zone {plan['zone']}",
        "guardrail": _zone_guard(zrow),
    }


# ---- provider adapters -------------------------------------------------------------
def _route53_client(zrow: dict[str, Any]):
    import boto3
    creds = _dec(zrow.get("cred_enc"))
    if not creds.get("access_key") or not creds.get("secret_key"):
        raise RuntimeError("Route 53 zone has no stored credentials")
    sess = boto3.Session(aws_access_key_id=creds["access_key"], aws_secret_access_key=creds["secret_key"],
                         region_name=creds.get("region") or "us-east-1")
    return sess.client("route53"), creds


def _r53_value(rec: dict[str, Any]) -> str:
    if rec["type"] == "TXT":
        v = rec["value"]
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            return v
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return rec["value"]


def exec_route53(zrow: dict[str, Any], action: str, rec: dict[str, Any]) -> dict[str, Any]:
    cl, creds = _route53_client(zrow)
    secrets = [creds.get("secret_key", ""), creds.get("access_key", "")]
    zid = zrow.get("zone_id")
    if not zid:
        raise RuntimeError("Route 53 hosted zone id is not configured")
    name = rec["name"].rstrip(".") + "."
    try:
        if action == "delete":
            cur = cl.list_resource_record_sets(HostedZoneId=zid, StartRecordName=name, StartRecordType=rec["type"], MaxItems="1")
            sets = [s for s in cur.get("ResourceRecordSets", [])
                    if s["Name"].rstrip(".").replace("\\052", "*") == rec["name"] and s["Type"] == rec["type"]]
            if not sets:
                return {"changed": False, "detail": f"{rec['type']} {rec['name']} not present"}
            change = {"Action": "DELETE", "ResourceRecordSet": sets[0]}
        else:
            change = {"Action": "UPSERT", "ResourceRecordSet": {"Name": name, "Type": rec["type"], "TTL": int(rec["ttl"]),
                                                               "ResourceRecords": [{"Value": _r53_value(rec)}]}}
        r = cl.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={"Comment": "MMIT approved DNS change", "Changes": [change]})
    except Exception as e:
        raise RuntimeError(_scrub(f"Route 53 change failed: {type(e).__name__}: {e}", secrets))
    info = r.get("ChangeInfo", {}) or {}
    return {"changed": True, "change_id": info.get("Id"), "status": info.get("Status")}


CF_API = "https://api.cloudflare.com/client/v4"


def _cf_call(method: str, path: str, token: str, **kw) -> dict[str, Any]:
    import httpx
    try:
        r = httpx.request(method, CF_API + path, headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                          timeout=20, **kw)
        body = r.json()
    except Exception as e:
        raise RuntimeError(_scrub(f"Cloudflare request failed: {type(e).__name__}", [token]))
    if r.status_code >= 400 or not body.get("success", False):
        errs = "; ".join(str(e.get("message")) for e in body.get("errors", []) or []) or f"HTTP {r.status_code}"
        raise RuntimeError(_scrub(f"Cloudflare error: {errs}", [token]))
    return body


def exec_cloudflare(zrow: dict[str, Any], action: str, rec: dict[str, Any]) -> dict[str, Any]:
    token = _dec(zrow.get("cred_enc")).get("token", "")
    if not token:
        raise RuntimeError("Cloudflare zone has no stored DNS token")
    zid = zrow.get("zone_id")
    if not zid:
        raise RuntimeError("Cloudflare zone id is not configured")
    name = rec["name"].rstrip(".")
    found = _cf_call("GET", f"/zones/{zid}/dns_records", token, params={"type": rec["type"], "name": name}).get("result") or []
    payload: dict[str, Any] = {"type": rec["type"], "name": name, "ttl": int(rec["ttl"])}
    if rec["type"] == "MX":
        pri, host = rec["value"].split(" ", 1)
        payload.update(content=host.rstrip("."), priority=int(pri))
    elif rec["type"] == "SRV":
        pri, weight, port, target = rec["value"].split(" ", 3)
        svc, proto, rest = name.split(".", 2)
        payload["data"] = {"priority": int(pri), "weight": int(weight), "port": int(port), "target": target.rstrip("."),
                           "service": svc, "proto": proto, "name": rest}
    else:
        payload["content"] = rec["value"]
    if action == "delete":
        for f in found:
            _cf_call("DELETE", f"/zones/{zid}/dns_records/{f['id']}", token)
        return {"changed": bool(found), "deleted": len(found)}
    if found:
        r = _cf_call("PUT", f"/zones/{zid}/dns_records/{found[0]['id']}", token, json=payload)
        return {"changed": True, "record_id": (r.get("result") or {}).get("id"), "mode": "updated"}
    r = _cf_call("POST", f"/zones/{zid}/dns_records", token, json=payload)
    return {"changed": True, "record_id": (r.get("result") or {}).get("id"), "mode": "created"}


def exec_internal(zrow: dict[str, Any], action: str, rec: dict[str, Any]) -> dict[str, Any]:
    """Internal DNS: MMIT-held zone store. Any other internal backend must be wired explicitly (never a DC)."""
    try:
        cfg = json.loads(zrow.get("config") or "{}")
    except ValueError:
        cfg = {}
    if _s(cfg.get("backend") or "store") != "store":
        raise RuntimeError("Internal DNS backend is not configured for automatic changes; fulfill manually")
    name = rec["name"].rstrip(".")
    if action == "delete":
        if rec.get("value"):
            ex("DELETE FROM catfulfill_dns_internal WHERE zone_row_id=? AND name=? AND rtype=? AND value=?",
               (zrow["id"], name, rec["type"], rec["value"]))
        else:
            ex("DELETE FROM catfulfill_dns_internal WHERE zone_row_id=? AND name=? AND rtype=?", (zrow["id"], name, rec["type"]))
        return {"changed": True, "backend": "store"}
    if rec["type"] in ("A", "AAAA", "TXT", "MX", "SRV"):
        ex("DELETE FROM catfulfill_dns_internal WHERE zone_row_id=? AND name=? AND rtype=? AND value<>?",
           (zrow["id"], name, rec["type"], rec["value"])) if rec["type"] == "CNAME" else None
    if rec["type"] == "CNAME":
        ex("DELETE FROM catfulfill_dns_internal WHERE zone_row_id=? AND name=?", (zrow["id"], name))
    ex("INSERT OR REPLACE INTO catfulfill_dns_internal(zone_row_id,name,rtype,value,ttl,ts) VALUES(?,?,?,?,?,?)",
       (zrow["id"], name, rec["type"], rec["value"], int(rec["ttl"]), now()))
    rows = ten.q_raw("SELECT name, rtype, value, ttl FROM catfulfill_dns_internal WHERE zone_row_id=? AND name=? AND rtype=?",
                     (zrow["id"], name, rec["type"]))
    return {"changed": True, "backend": "store", "readback": rows}


DNS_EXECUTORS: dict[str, Callable[[dict[str, Any], str, dict[str, Any]], dict[str, Any]]] = {
    "route53": exec_route53, "cloudflare": exec_cloudflare, "internal": exec_internal,
}


def execute_dns(ctx: dict[str, Any]) -> dict[str, Any]:
    plan, errs = validate_dns(ctx)
    if errs:
        return _fail("DNS change refused (validation failed): " + "; ".join(errs))
    org_id = ctx.get("org_id")
    zrow = ten.q_raw("SELECT * FROM catfulfill_dns_zones WHERE id=?", (plan["zone_row_id"],))
    if not zrow or not _org_ok(org_id, zrow[0].get("org_id")):
        return _fail("DNS zone is not available to this organization")
    targets = [(zrow[0], plan["record"])]
    if plan["reverse"]:
        rz = ten.q_raw("SELECT * FROM catfulfill_dns_zones WHERE id=?", (plan["reverse"]["zone_row_id"],))
        if not rz or not _org_ok(org_id, rz[0].get("org_id")):
            return _fail("Reverse zone is not available to this organization")
        targets.append((rz[0], plan["reverse"]))
    for zr, _ in targets:
        g = _zone_guard(zr)
        if g:
            return _fail(g)
    fn = DNS_EXECUTORS.get(plan["provider"])
    if not fn:
        return _fail(f"No DNS adapter for {plan['provider']}")
    results = []
    for zr, rec in targets:
        try:
            results.append({"zone": zr["zone"], "record": rec, "result": fn(zr, plan["action"], rec)})
        except Exception as e:
            done = ", ".join(r["record"]["name"] for r in results) or "none"
            return _fail(f"{plan['provider_label']} change failed on {zr['zone']}: {e} (applied: {done})", output=results)
    names = " and ".join(f"{r['record']['type']} {r['record']['name']}" for r in results)
    return {"ok": True, "summary": f"{plan['provider_label']}: {plan['action'].replace('_', ' ')} applied for {names}",
            "output": results, "push_target": f"{plan['provider_label']} zone {plan['zone']}"}


# ====================================================================== Certificates
CERT_ISSUER_LABELS = {
    "internal_ca": "Internal CA", "pqc_ca": "PQC CA (internal)",
    "acme_route53": "Public ACME DNS-01 (AWS Route 53)", "acme_cloudflare": "Public ACME DNS-01 (Cloudflare)",
}
KEY_TYPES = {"ecdsa p-256": ("EC", 256), "ecdsa p-384": ("EC", 384), "rsa 2048": ("RSA", 2048), "rsa 4096": ("RSA", 4096)}


def _issuer_for(d: dict[str, Any]) -> Optional[str]:
    it = _s(d.get("issuer_target")).lower().replace("-", "_").replace(" ", "_")
    if it in CERT_ISSUER_LABELS:
        return it
    scope = _s(d.get("scope")).lower()
    if scope.startswith("internal"):
        return "pqc_ca" if ("pqc" in it or "pqc" in scope) else "internal_ca"
    if scope.startswith("public"):
        dp = (_s(d.get("dns_provider")) + " " + it).lower()
        return "acme_cloudflare" if "cloudflare" in dp else "acme_route53"
    return None


def _asset_for(ctx: dict[str, Any], d: dict[str, Any]) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    aid = (ctx.get("asset") or {}).get("id")
    if not aid and _s(d.get("asset")).isdigit():
        aid = int(_s(d.get("asset")))
    if not aid:
        return None, None
    rows = ten.q_raw("SELECT * FROM assets WHERE id=?", (int(aid),))
    if not rows:
        return None, "Target asset not found"
    a = rows[0]
    org_id = ctx.get("org_id")
    if org_id is not None and a.get("org_id") is not None and int(a["org_id"]) not in _subtree(org_id):
        return None, "Target asset belongs to another organization"
    return a, None


def validate_cert(ctx: dict[str, Any]) -> tuple[Optional[dict[str, Any]], list[str]]:
    d = _inputs(ctx)
    errs: list[str] = []
    cn = _s(d.get("common_name")).lower().rstrip(".")
    if not cn:
        errs.append("Common Name is required")
    elif len(cn) > 64 or (not valid_hostname(cn, wildcard=True, underscore=False) and not _is_ip(cn)):
        errs.append(f"Common Name '{cn[:80]}' is not a valid DNS name")
    sans = [s.strip().lower().rstrip(".") for s in re.split(r"[,;\s]+", _s(d.get("sans"))) if s.strip()]
    for s in sans:
        if not valid_hostname(s, wildcard=True, underscore=False) and not _is_ip(s):
            errs.append(f"SAN '{s[:80]}' is not a valid DNS name or IP address")
    if len(sans) > 100:
        errs.append("At most 100 SANs are allowed")
    issuer = _issuer_for(d)
    if not issuer:
        errs.append("Certificate scope must be Internal CA or Public ACME")
    kt = _s(d.get("key_algorithm") or "ECDSA P-384").lower()
    if kt not in KEY_TYPES:
        errs.append("Key algorithm must be one of ECDSA P-256, ECDSA P-384, RSA 2048, RSA 4096")
    try:
        days = int(_s(d["validity_days"]) if d.get("validity_days") not in (None, "") else "90")
    except ValueError:
        days = -1
    if not (1 <= days <= 825):
        errs.append("Validity must be between 1 and 825 days")
    elif issuer in ("internal_ca", "pqc_ca") and days > 825:
        pass
    tier = _s(d.get("tier") or d.get("ca_tier")).lower()
    if tier and tier not in PQC_TIERS:
        errs.append("CA tier must be one of " + ", ".join(PQC_TIERS))
    asset, aerr = _asset_for(ctx, d)
    if aerr:
        errs.append(aerr)
    if errs:
        return None, errs
    names = [cn] + [s for s in sans if s != cn]
    internal = issuer in ("internal_ca", "pqc_ca")
    return {
        "subject": f"CN={cn}", "common_name": cn, "sans": list(dict.fromkeys(names)), "issuer": issuer,
        "issuer_label": CERT_ISSUER_LABELS[issuer],
        "method": "Internal CA signing (CSR)" if internal else f"ACME DNS-01 via {PROVIDER_LABELS[issuer[5:]]}",
        "key_algorithm": kt, "key": KEY_TYPES[kt], "validity_days": min(days, 397) if internal else days,
        "requested_days": days,
        "asset_id": asset["id"] if asset else None, "asset_name": asset.get("name") if asset else None,
    }, []


def preview_cert(ctx: dict[str, Any]) -> dict[str, Any]:
    plan, errs = validate_cert(ctx)
    if errs:
        return {"summary": "Certificate request is invalid: " + "; ".join(errs), "valid": False, "errors": errs}
    lines = [
        f"Subject: {plan['subject']}",
        "SANs: " + ", ".join(plan["sans"]),
        f"Issuer: {plan['issuer_label']}",
        f"Challenge / method: {plan['method']}",
        f"Key: {plan['key_algorithm']}   Validity: {plan['validity_days']} days",
        "After issuance: registered in certificate tracking (Expiring soon) for this organization"
        + (f", linked to asset {plan['asset_name']}" if plan["asset_name"] else ""),
    ]
    return {"summary": f"Issue {plan['common_name']} from {plan['issuer_label']}", "valid": True, "errors": [],
            "diff": "\n".join(lines), "plan": plan, "push_target": plan["issuer_label"]}


def _new_key(kind: str, size: int):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if kind == "EC":
        return ec.generate_private_key(ec.SECP384R1() if size == 384 else ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=size)


def _make_csr(plan: dict[str, Any]):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    from .. import certs as mcerts
    k = _new_key(*plan["key"])
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, plan["common_name"])]))
           .add_extension(x509.SubjectAlternativeName(mcerts._sans(plan["common_name"], ",".join(plan["sans"][1:]))), False)
           .sign(k, hashes.SHA256()))
    return k, csr.public_bytes(serialization.Encoding.PEM)


def _ca_profile(org_id: Optional[int], kind: str) -> Optional[dict[str, Any]]:
    rows = [r for r in ten.q_raw("SELECT * FROM catfulfill_ca_profiles WHERE enabled=1 ORDER BY id") if _org_ok(org_id, r.get("org_id"))]
    exact = [r for r in rows if r["kind"] == kind]
    if exact:   # prefer the org's own profile over a global one
        exact.sort(key=lambda r: 0 if r.get("org_id") is not None else 1)
        return exact[0]
    return None


def _profile_lab_ca(p: dict[str, Any]):
    """Per-profile internal CA (ECDSA P-384); private key encrypted at rest under DATA_DIR."""
    from ..cloud import enc, dec
    from ..certauto import signing
    from .. import certs as mcerts
    d = os.path.join(db.DATA_DIR, "catfulfill_ca")
    os.makedirs(d, mode=0o700, exist_ok=True)
    kp, cp = os.path.join(d, f"ca_{p['id']}.key.enc"), os.path.join(d, f"ca_{p['id']}.pem")
    if not (os.path.exists(kp) and os.path.exists(cp)):
        key_pem, cert_pem = signing.new_ca(f"MMIT Internal CA - {p.get('name') or p['id']}"[:64])
        mcerts._w(kp, enc({"key": key_pem.decode()}).encode())
        mcerts._w(cp, cert_pem, 0o644)
    return dec(open(kp, "rb").read().decode())["key"].encode(), open(cp, "rb").read()


def issue_internal(plan: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    """Internal CA: signs with the org's CA profile. PQC CA: structured hook to the configured PQC CA."""
    from ..certauto import signing
    p = _ca_profile(ctx.get("org_id"), plan["issuer"])
    if not p:
        raise RuntimeError(f"No {plan['issuer_label']} profile is configured for this organization")
    ep = _s(p.get("endpoint"))
    if any(ip in ep for ip in _dc_ips()):
        raise RuntimeError("Refusing to use a domain controller / AD CS as the certificate issuer")
    k, csr = _make_csr(plan)
    if plan["issuer"] == "pqc_ca" or ep:
        hook = CERT_ISSUERS.get(plan["issuer"] + "_remote")
        if not hook:
            raise RuntimeError(f"{plan['issuer_label']} remote issuance hook is not configured; fulfill manually")
        res = hook(p, csr, plan)
        return dict(res, key=k, source=res.get("source") or plan["issuer"])
    key, ca = _profile_lab_ca(p)
    leaf, chain = signing.sign_csr(key, ca, csr, plan["validity_days"])
    return {"leaf_pem": leaf, "chain_pem": chain, "key": k, "source": "internal-ca"}


def issue_acme(plan: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    hook = CERT_ISSUERS.get(plan["issuer"] + "_remote")
    if not hook:
        raise RuntimeError(f"{plan['issuer_label']} issuance is not configured; fulfill manually")
    k, csr = _make_csr(plan)
    res = hook(None, csr, plan)
    return dict(res, key=k, source=res.get("source") or "acme")


CERT_ISSUERS: dict[str, Callable[..., dict[str, Any]]] = {
    "internal_ca": issue_internal, "pqc_ca": lambda plan, ctx: issue_pqc_winrm(plan, ctx),
    "acme_route53": issue_acme, "acme_cloudflare": issue_acme,
}


def _register_cert(plan: dict[str, Any], issued: dict[str, Any], org_id: Optional[int]) -> dict[str, Any]:
    from .. import certs as mcerts
    leaf = issued.get("leaf_pem")
    if not leaf:
        raise RuntimeError("issuer returned no certificate")
    leaf_b = leaf if isinstance(leaf, bytes) else leaf.encode()
    chain = issued.get("chain_pem") or b""
    chain_b = chain if isinstance(chain, bytes) else chain.encode()
    try:
        parsed = mcerts.parse(leaf_b + chain_b)
    except Exception:
        # PQC (e.g. ML-DSA) certificates the cryptography parser cannot read: use the openssl fallback facts.
        facts = issued.get("facts") or parse_issued_cert(leaf_b)
        parsed = [{k: facts.get(k) for k in mcerts.CERT_COLS}]
        if not parsed[0].get("sans"):
            parsed[0]["sans"] = ", ".join(plan["sans"])
    cid = mcerts.upsert(parsed[0], parsed, name=plan["common_name"], source=issued.get("source") or plan["issuer"],
                        asset_id=plan.get("asset_id"),
                        note=f"Issued by approved certificate request ({plan['issuer_label']})")
    k = issued.get("key")
    if k is not None:
        ex("UPDATE certs SET key_pem=? WHERE id=?", (mcerts.save_key(cid, k), cid))
    if org_id is not None:
        ex("UPDATE certs SET org_id=? WHERE id=?", (int(org_id), cid))
    kt, ks = plan["key"]
    ex("UPDATE certs SET key_type=COALESCE(NULLIF(key_type,''),?), key_size=COALESCE(key_size,?) WHERE id=?", (kt, ks, cid))
    return ten.q_raw("SELECT id, org_id, name, subject, sans, issuer, not_after, source, asset_id FROM certs WHERE id=?", (cid,))[0]


def execute_cert(ctx: dict[str, Any]) -> dict[str, Any]:
    plan, errs = validate_cert(ctx)
    if errs:
        return _fail("Certificate request refused (validation failed): " + "; ".join(errs))
    try:
        issued = CERT_ISSUERS[plan["issuer"]](plan, ctx)
        row = _register_cert(plan, issued, ctx.get("org_id"))
    except Exception as e:
        return _fail(f"Certificate issuance failed: {e}")
    return {"ok": True,
            "summary": f"Issued {plan['common_name']} from {plan['issuer_label']}; registered certificate #{row['id']} for expiry tracking",
            "output": {"certificate_id": row["id"], "org_id": row.get("org_id"), "subject": row.get("subject"),
                       "issuer": row.get("issuer"), "not_after": row.get("not_after"), "sans": plan["sans"]},
            "push_target": plan["issuer_label"]}


def add_ca_profile(org_id: Optional[int], kind: str, name: str = "", endpoint: str = "", credentials: Optional[dict] = None,
                   created_by: str = "") -> int:
    if kind not in CERT_ISSUER_LABELS:
        raise ValueError("unknown CA kind")
    return ex("INSERT INTO catfulfill_ca_profiles(org_id,name,kind,endpoint,cred_enc,enabled,created_by,ts) VALUES(?,?,?,?,?,1,?,?)",
              (org_id, name or CERT_ISSUER_LABELS[kind], kind, endpoint or None, _enc(credentials) if credentials else None, created_by, now()))


# ====================================================================== Account / Access
ORG_ROLE_RANK = {"readonly": 0, "operator": 1, "isso": 2, "tenant_admin": 3}
SCIM_HOOKS: dict[str, Callable[..., dict[str, Any]]] = {}
_USER_RE = re.compile(r"^[A-Za-z0-9._@\\-]{1,128}$")


def _users_list(v: Any) -> list[str]:
    items = [str(x) for x in v] if isinstance(v, (list, tuple)) else re.split(r"[,;\n]+", _s(v))
    return list(dict.fromkeys(x.strip() for x in items if x.strip()))


def _system_kind(system: str) -> tuple[str, Optional[dict[str, Any]]]:
    s = _s(system)
    low = s.lower()
    if low in ("mmit", "app:mmit", "mmit organization role") or low.startswith("mmit:"):
        return "mmit", None
    if low == "scim" or low.startswith("scim:"):
        return "scim", None
    if low.startswith("app:"):
        rows = ten.q_raw("SELECT * FROM applications WHERE name=?", (s[4:],))
        if rows:
            return "app", rows[0]
    return "external", None


def validate_account(ctx: dict[str, Any]) -> tuple[Optional[dict[str, Any]], list[str]]:
    d = _inputs(ctx)
    errs: list[str] = []
    users = _users_list(d.get("users"))
    if not users:
        errs.append("At least one user is required")
    for u in users:
        if not _USER_RE.match(u):
            errs.append(f"User '{u[:60]}' contains invalid characters")
    system = _s(d.get("system"))
    if not system:
        errs.append("System / application is required")
    role = _s(d.get("role"))
    if not role:
        errs.append("Role / access level is required")
    elif not re.fullmatch(r"[A-Za-z0-9 _.\-]{1,64}", role):
        errs.append("Role contains invalid characters")
    kind, app = _system_kind(system)
    if kind == "mmit" and role:
        r = ten.ROLE_ALIASES.get(role.lower(), role.lower())
        if r not in ten.TENANT_ROLES:
            errs.append("Organization role must be one of " + ", ".join(ten.TENANT_ROLES))
        role = r
    elif kind == "app" and role:
        allowed = [x.strip() for x in (app.get("roles") or "").split(",") if x.strip()]
        if allowed and role not in allowed:
            errs.append(f"Role '{role}' is not defined for application {app['name']}")
    if errs:
        return None, errs
    return {"users": users, "system": system, "kind": kind, "role": role, "app": app["name"] if app else None,
            "duration": _s(d.get("duration")), "until": _s(d.get("until"))}, []


def preview_account(ctx: dict[str, Any]) -> dict[str, Any]:
    plan, errs = validate_account(ctx)
    if errs:
        return {"summary": "Account / access request is invalid: " + "; ".join(errs), "valid": False, "errors": errs}
    if plan["kind"] == "external":
        return {"summary": f"External system {plan['system']}: fulfilled manually by IT staff", "valid": True, "errors": [],
                "management_mode": "manual", "plan": plan,
                "diff": f"Manual: grant {plan['role']} on {plan['system']} to " + ", ".join(plan["users"])}
    what = {"mmit": "organization role", "app": "application role", "scim": "SCIM group"}[plan["kind"]]
    lines = [f"+ {u}: {what} '{plan['role']}' on {plan['system']}" + (f" ({plan['duration']})" if plan["duration"] else "")
             for u in plan["users"]]
    lines.append("Runs only after the linked change is Approved (ISSO approval required); requester cannot approve.")
    return {"summary": f"Grant {plan['role']} on {plan['system']} to " + ", ".join(plan["users"]), "valid": True, "errors": [],
            "diff": "\n".join(lines), "plan": plan}


def _change_requester(ctx: dict[str, Any]) -> Optional[str]:
    if ctx.get("change_id"):
        r = ten.q_raw("SELECT requester FROM changes WHERE id=?", (int(ctx["change_id"]),))
        return r[0]["requester"] if r else None
    if ctx.get("ticket_id"):
        r = ten.q_raw("SELECT requester FROM tickets WHERE id=?", (int(ctx["ticket_id"]),))
        return r[0]["requester"] if r else None
    return None


def execute_account(ctx: dict[str, Any]) -> dict[str, Any]:
    plan, errs = validate_account(ctx)
    if errs:
        return _fail("Account / access request refused (validation failed): " + "; ".join(errs))
    org_id = ctx.get("org_id")
    if org_id is None:
        return _fail("Account / access fulfillment needs an owning organization")
    org_id = int(org_id)
    if plan["kind"] == "external":
        return _fail(f"External system {plan['system']}: manual fulfillment (no automated provisioning)", management_mode="manual")
    requester = _change_requester(ctx)
    # Pre-flight every user before changing anything (all-or-nothing).
    prepared = []
    for uname in plan["users"]:
        urows = ten.q_raw("SELECT id, username, active, source FROM users WHERE username=?", (uname,))
        if not urows:
            return _fail(f"User '{uname}' does not exist")
        mem = ten.q_raw("SELECT role FROM org_members WHERE username=? AND org_id=?", (uname, org_id))
        cur = ten.ROLE_ALIASES.get((mem[0]["role"] or "").lower(), (mem[0]["role"] or "").lower()) if mem else None
        if plan["kind"] in ("app",) and not mem:
            return _fail(f"User '{uname}' is not a member of this organization")
        if plan["kind"] == "mmit" and requester and requester == uname and (cur is None or ORG_ROLE_RANK[plan["role"]] > ORG_ROLE_RANK.get(cur, 0)):
            return _fail(f"Refused: requester '{uname}' cannot be granted a higher role through their own request")
        prepared.append((uname, cur))
    if plan["kind"] == "scim" and not SCIM_HOOKS.get("provision"):
        return _fail("SCIM provisioning is not configured; fulfill manually", management_mode="manual")
    results = []
    for uname, cur in prepared:
        if plan["kind"] == "mmit":
            want = plan["role"]
            if cur is not None and ORG_ROLE_RANK.get(cur, 0) > ORG_ROLE_RANK[want]:
                results.append({"user": uname, "role": cur, "changed": False, "note": "existing higher role kept"})
                continue
            ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?) ON CONFLICT(username, org_id) DO UPDATE SET role=excluded.role",
               (uname, org_id, want))
            results.append({"user": uname, "role": want, "previous": cur, "changed": cur != want})
        elif plan["kind"] == "scim":
            try:
                r = SCIM_HOOKS["provision"](org_id=org_id, username=uname, group=plan["system"], role=plan["role"]) or {}
                results.append(dict(r, user=uname))
            except Exception as e:
                return _fail(f"SCIM provisioning failed for {uname}: {e}", output=results)
        else:
            ex("INSERT INTO catfulfill_access_grants(org_id,username,system,role,duration,until,fulfillment_id,granted_by,ts) VALUES(?,?,?,?,?,?,?,?,?) "
               "ON CONFLICT(org_id,username,system,role) DO UPDATE SET duration=excluded.duration, until=excluded.until, ts=excluded.ts",
               (org_id, uname, plan["app"], plan["role"], plan["duration"] or None, plan["until"] or None,
                ctx.get("fulfillment_id"), ctx.get("actor"), now()))
            results.append({"user": uname, "system": plan["app"], "role": plan["role"], "changed": True})
    return {"ok": True, "summary": f"Granted {plan['role']} on {plan['system']} to " + ", ".join(plan["users"]), "output": results}


# ====================================================================== Linux / Windows server actions
_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:\-]{0,127}$")
_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.:\-]{0,127}$")
_WINSVC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")
_WINGRP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$")
_PORT_RE = re.compile(r"^(\d{1,5})/(tcp|udp)$")

LINUX_ACTIONS = ("service_restart", "service_enable", "firewalld_port", "package_patch", "ssh_remediation", "auditd_remediation")
WINDOWS_ACTIONS = ("service_restart", "firewall_port", "local_group_check", "patch_check")

LINUX_FIELDS = [
    {"name": "linux_action", "label": "Linux action", "type": "dropdown", "options": list(LINUX_ACTIONS), "required": True},
    {"name": "target_unit", "label": "Service / package / port", "type": "text", "required": False, "placeholder": "nginx or 443/tcp"},
]
WINDOWS_FIELDS = [
    {"name": "windows_action", "label": "Windows action", "type": "dropdown", "options": list(WINDOWS_ACTIONS), "required": True},
    {"name": "target_unit", "label": "Service / port / group", "type": "text", "required": False, "placeholder": "W3SVC or 443/tcp"},
]


def _port_ok(v: str) -> bool:
    m = _PORT_RE.match(v)
    return bool(m) and 1 <= int(m.group(1)) <= 65535


def build_linux_command(action: str, target: str) -> tuple[Optional[list[str]], Optional[str]]:
    if action in ("service_restart", "service_enable"):
        if not _UNIT_RE.match(target):
            return None, "Service unit is missing or contains invalid characters"
        verb = "restart" if action == "service_restart" else "enable"
        u = shlex.quote(target)
        return [f"sudo -n systemctl {verb} -- {u}", f"systemctl is-active -- {u}"], None
    if action == "firewalld_port":
        if not _port_ok(target):
            return None, "Port must look like 443/tcp or 53/udp (1-65535)"
        p = shlex.quote(target)
        return [f"sudo -n firewall-cmd --permanent --add-port={p}", "sudo -n firewall-cmd --reload", f"firewall-cmd --query-port={p}"], None
    if action == "package_patch":
        if target and target.lower() != "all" and not _PKG_RE.match(target):
            return None, "Package name contains invalid characters"
        if not target or target.lower() == "all":
            return ["sudo -n dnf -y upgrade --security || sudo -n apt-get -y upgrade"], None
        p = shlex.quote(target)
        return [f"sudo -n dnf -y upgrade {p} || sudo -n apt-get -y install --only-upgrade {p}"], None
    return None, f"Linux action '{action[:40]}' is not allowlisted"


def build_windows_command(action: str, target: str) -> tuple[Optional[str], Optional[str]]:
    if action == "service_restart":
        if not _WINSVC_RE.match(target):
            return None, "Service name is missing or contains invalid characters"
        s = "'" + target + "'"
        return (f"Restart-Service -Name {s} -ErrorAction Stop; Get-Service -Name {s} | Select-Object Name,Status | Format-List", None)
    if action == "firewall_port":
        if not _port_ok(target):
            return None, "Port must look like 443/tcp or 53/udp (1-65535)"
        port, proto = target.split("/")
        name = f"'MMIT allow {port} {proto}'"
        return (f"if (-not (Get-NetFirewallRule -DisplayName {name} -ErrorAction SilentlyContinue)) {{ "
                f"New-NetFirewallRule -DisplayName {name} -Direction Inbound -Protocol {proto.upper()} -LocalPort {port} -Action Allow | Out-Null }}; "
                f"Get-NetFirewallRule -DisplayName {name} | Select-Object DisplayName,Enabled,Action | Format-List", None)
    if action == "local_group_check":
        if not _WINGRP_RE.match(target):
            return None, "Group name is missing or contains invalid characters"
        return (f"Get-LocalGroupMember -Group '{target}' | Select-Object Name,ObjectClass,PrincipalSource | Format-Table -AutoSize", None)
    if action == "patch_check":
        return ("Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID,Description,InstalledOn | Format-Table -AutoSize", None)
    return None, f"Windows action '{action[:40]}' is not allowlisted"


def _linux_remediation(action: str, asset: dict[str, Any]) -> tuple[Optional[list[str]], Optional[str]]:
    kind = "ssh" if action == "ssh_remediation" else "auditd"
    try:
        rows = ten.q_raw("SELECT rule, bash, gate FROM linux_fixes WHERE asset_id=? ORDER BY rule", (asset["id"],))
    except Exception:
        rows = []
    fixes = [r for r in rows if (r["rule"] or "").lower().startswith(kind) or ("sshd" in (r["rule"] or "").lower() and kind == "ssh")]
    fixes = [r for r in fixes if (r.get("bash") or "").strip() and (r.get("gate") or "") != "blocked"]
    if not fixes:
        return None, f"No stored {kind} remediation fix for this server (run a Linux compliance scan first); fulfill manually"
    cmds = []
    for r in fixes:
        body = r["bash"].strip()
        tag = "MMIT_FIX_" + re.sub(r"[^A-Za-z0-9_]", "_", r["rule"])
        if tag in body:
            return None, f"Stored {kind} remediation fix contains an unexpected delimiter; fulfill manually"
        cmds.append("sudo -n bash -s <<'MMIT_FIX_" + re.sub(r"[^A-Za-z0-9_]", "_", r["rule"]) + "'\n" + body + "\nMMIT_FIX_"
                    + re.sub(r"[^A-Za-z0-9_]", "_", r["rule"]) + "")
    return cmds, None


def _server_os(ctx: dict[str, Any]) -> str:
    prof = ctx.get("profile") or {}
    for k in ("os_family", "vendor_or_os"):
        v = (prof.get(k) or "").lower()
        if v in ("linux", "windows"):
            return v
    return ""


def _pick_action(d: dict[str, Any], osname: str) -> str:
    keys = ("linux_action", "action", "server_action") if osname == "linux" else ("windows_action", "action", "server_action")
    for k in keys:
        if _s(d.get(k)):
            return _s(d.get(k)).lower()
    return ""


def validate_server(ctx: dict[str, Any], osname: str) -> tuple[Optional[dict[str, Any]], list[str]]:
    d = _inputs(ctx)
    errs: list[str] = []
    asset = ctx.get("asset")
    if not asset:
        return None, ["A target server asset is required"]
    org_id = ctx.get("org_id")
    if org_id is not None and asset.get("org_id") is not None and int(asset["org_id"]) not in _subtree(org_id):
        errs.append("Target server belongs to another organization")
    detected = _server_os(ctx)
    if detected and detected != osname:
        errs.append(f"Target server is {detected}, not {osname}")
    if _s(asset.get("ip")) in _dc_ips() | _protected_ips():
        errs.append("Target server is protected; refusing automated changes")
    action = _pick_action(d, osname)
    target = _s(d.get("target_unit") or d.get("target"))
    allowed = LINUX_ACTIONS if osname == "linux" else WINDOWS_ACTIONS
    if action not in allowed:
        errs.append(f"{osname.capitalize()} action must be one of " + ", ".join(allowed))
        return None, errs
    if osname == "linux" and action in ("ssh_remediation", "auditd_remediation"):
        c, e = _linux_remediation(action, asset)
        cmds = c or []
    elif osname == "linux":
        c, e = build_linux_command(action, target)
        cmds = c or []
    else:
        c, e = build_windows_command(action, target)
        cmds = [c] if c else []
    if e:
        errs.append(e)
    if errs:
        return None, errs
    return {"os": osname, "action": action, "target": target, "commands": cmds,
            "asset_id": asset["id"], "asset_name": asset.get("name"), "asset_ip": asset.get("ip")}, []


def _preview_server(ctx: dict[str, Any], osname: str) -> dict[str, Any]:
    plan, errs = validate_server(ctx, osname)
    if errs:
        return {"summary": f"{osname.capitalize()} action is invalid: " + "; ".join(errs), "valid": False, "errors": errs}
    prompt = "$ " if osname == "linux" else "PS> "
    return {"summary": f"{osname.capitalize()} {plan['action']} on {plan['asset_name']}" + (f" ({plan['target']})" if plan["target"] else ""),
            "valid": True, "errors": [], "commands": plan["commands"], "diff": "\n".join(prompt + c for c in plan["commands"]),
            "plan": {k: v for k, v in plan.items() if k != "commands"},
            "push_target": f"{plan['asset_name']} ({osname}, {'SSH' if osname == 'linux' else 'WinRM'})"}


def _cred_for(asset: dict[str, Any], kinds: tuple[str, ...]) -> Optional[dict[str, Any]]:
    from .. import scanner
    rows = ten.q_raw("SELECT cred_id FROM catfulfill_server_creds WHERE asset_id=?", (asset["id"],))
    if not rows:
        return None
    c = scanner.cred_get(int(rows[0]["cred_id"]))
    if not c or c.get("kind") not in kinds:
        return None
    if c.get("org_id") is not None and asset.get("org_id") is not None and int(c["org_id"]) != int(asset["org_id"]):
        return None
    return c


def run_linux(asset: dict[str, Any], commands: list[str]) -> dict[str, Any]:
    from .. import scanner
    cred = _cred_for(asset, ("ssh_password", "ssh_key"))
    if not cred:
        raise RuntimeError("No SSH credential is linked to this server; fulfill manually")
    out = []
    for cmd in commands:
        rc, so, se = scanner.ssh_exec(asset["ip"], cred, cmd, timeout=600)
        out.append({"command": cmd, "rc": rc, "stdout": so[-4000:], "stderr": se[-2000:]})
        if rc != 0:
            raise RuntimeError(f"command failed (rc={rc}): {cmd}")
    return {"steps": out}


def run_windows(asset: dict[str, Any], commands: list[str]) -> dict[str, Any]:
    from .. import scanner
    cred = _cred_for(asset, ("winrm",))
    if not cred:
        raise RuntimeError("No WinRM credential is linked to this server; fulfill manually")
    out = []
    for cmd in commands:
        rc, so, se = scanner.winrm_run(asset, cred, cmd)
        out.append({"command": cmd, "rc": rc, "stdout": so[-4000:], "stderr": se[-2000:]})
        if rc != 0:
            raise RuntimeError(f"PowerShell failed (rc={rc})")
    return {"steps": out}


SERVER_EXECUTORS: dict[str, Callable[[dict[str, Any], list[str]], dict[str, Any]]] = {"linux": run_linux, "windows": run_windows}


def _execute_server(ctx: dict[str, Any], osname: str) -> dict[str, Any]:
    plan, errs = validate_server(ctx, osname)
    if errs:
        return _fail(f"{osname.capitalize()} action refused: " + "; ".join(errs))
    try:
        res = SERVER_EXECUTORS[osname](ctx["asset"], plan["commands"])
    except Exception as e:
        return _fail(f"{osname.capitalize()} {plan['action']} on {plan['asset_name']} failed: {e}")
    return {"ok": True, "summary": f"{osname.capitalize()} {plan['action']} completed on {plan['asset_name']}", "output": res,
            "commands": plan["commands"]}


def _route_os(ctx: dict[str, Any]) -> str:
    vo = _server_os(ctx)
    if vo:
        return vo
    d = _inputs(ctx)
    return "windows" if _s(d.get("windows_action")) else "linux"


def preview_linux(ctx):
    return _preview_server(ctx, "linux")


def preview_windows(ctx):
    return _preview_server(ctx, "windows")


def execute_linux(ctx):
    return _execute_server(ctx, "linux")


def execute_windows(ctx):
    return _execute_server(ctx, "windows")


def preview_server_action(ctx):
    osname = _route_os(ctx)
    if osname not in ("linux", "windows"):
        return {"summary": "Target server OS could not be detected as Linux or Windows; fulfill manually", "valid": False}
    return _preview_server(ctx, osname)


def execute_server_action(ctx):
    osname = _route_os(ctx)
    if osname not in ("linux", "windows"):
        return _fail("Target server OS could not be detected as Linux or Windows; fulfill manually")
    return _execute_server(ctx, osname)


def validate_server_action(ctx):
    return validate_server(ctx, _route_os(ctx))


# ====================================================================== registration & seeding
def register_all() -> None:
    reg = catfulfill.register_catalog_handler
    reg("dns_change", preview_dns, execute_dns, validate_fn=validate_dns, form_fields=DNS_FIELDS, label="DNS Change Request")
    reg("cert_request", preview_cert, execute_cert, validate_fn=validate_cert, label="New Certificate Request")
    reg("account_access", preview_account, execute_account, validate_fn=validate_account, label="Account / Access")
    reg("linux_action", preview_linux, execute_linux, vendor_or_os="linux", validate_fn=lambda c: validate_server(c, "linux"),
        form_fields=LINUX_FIELDS, label="Linux server action")
    reg("windows_action", preview_windows, execute_windows, vendor_or_os="windows", validate_fn=lambda c: validate_server(c, "windows"),
        form_fields=WINDOWS_FIELDS, label="Windows server action")
    for osname, fields in (("linux", LINUX_FIELDS), ("windows", WINDOWS_FIELDS)):
        reg("server_action", preview_server_action, execute_server_action, vendor_or_os=osname, validate_fn=validate_server_action,
            form_fields=fields, label=f"Server / OS action ({osname.capitalize()})")


SERVER_ITEM = "Server / OS Action"


def _seed_server_item() -> None:
    from .. import forms as fm
    if ten.q_raw("SELECT id FROM catalog WHERE item_key='server_action' OR name=?", (SERVER_ITEM,)):
        return
    if not ten.q_raw("SELECT id FROM catalog LIMIT 1"):
        return
    fields = [
        fm.F("server", "Target server", "asset", asset_types=["Server", "Linux", "Windows"], required=True),
        fm.F("action", "Action", "dropdown", options=sorted(set(LINUX_ACTIONS) | set(WINDOWS_ACTIONS)), required=True,
             help="Linux: service restart/enable, firewalld port, package patch, SSH/auditd remediation. "
                  "Windows: service restart, firewall port, local group check, patch check."),
        fm.F("target_unit", "Service / package / port / group", "text", placeholder="nginx, 443/tcp, Administrators"),
        fm.F("justification", "Business justification", "textarea", required=True),
    ]
    ex("INSERT INTO catalog(name,icon,description,group_name,priority,fields,needs_change,fulfillment_mode,handler_key,enabled,security_sensitive,item_key)"
       " VALUES(?,?,?,?,?,?,?,?,?,1,?,?)",
       (SERVER_ITEM, "🛠️", "Allowlisted Linux or Windows server action (the picked server decides the OS)", "Server", "P3",
        json.dumps(fields), 1, "auto_after_approval", "server_action", 0, "server_action"))


def _zone_dropdown() -> None:
    """Upgrade an untouched legacy DNS Change Request form to the dynamic zone picker (see forms.upgrade_dns_form).
    Admin-edited forms are kept as they are."""
    from .. import forms as fm
    fm.upgrade_dns_form()


def dns_zone_options() -> list[tuple]:
    from .. import forms as fm
    return fm.dns_zone_options()


def _install_zone_source() -> None:
    from .. import forms as fm
    if "dns_zones" not in fm.SOURCES:
        fm.SOURCES.append("dns_zones")
    if getattr(fm.source_options, "_dns_zones", False):
        return
    orig = fm.source_options

    def source_options(src, asset_types=None):
        if src == "dns_zones":
            return dns_zone_options()
        return orig(src, asset_types)

    source_options._dns_zones = True  # type: ignore[attr-defined]
    fm.source_options = source_options


_install_zone_source()
register_all()


# ====================================================================== PQC CA issuer over WinRM HTTPS
PQC_TIERS = ("default", "rsa2048", "rsa4096", "ecdsa256", "ecdsa384", "mldsa44", "mldsa65", "mldsa87")
PQC_TIER_SECTION = {"rsa2048": "tier-rsa2048", "rsa4096": "tier-rsa4096", "ecdsa256": "tier-ec256", "ecdsa384": "tier-ec384",
                    "mldsa44": "tier-mldsa44", "mldsa65": "tier-mldsa65", "mldsa87": "tier-mldsa87"}
PQC_SCHEMA = """
CREATE TABLE IF NOT EXISTS catfulfill_pqc_ca(
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, name TEXT, host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 5986,
  use_https INTEGER NOT NULL DEFAULT 1, username TEXT, password_enc TEXT, credential_id INTEGER,
  ca_dir TEXT NOT NULL, openssl_bin TEXT NOT NULL DEFAULT 'openssl', ca_config TEXT, tier TEXT NOT NULL DEFAULT 'default',
  sections TEXT, extensions TEXT, passin_enc TEXT, chain TEXT, modules TEXT, verify_tls INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT, ts TEXT
);
"""
_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:)?[\\/]?(?:[A-Za-z0-9_.\- ]+[\\/]?)*[A-Za-z0-9_.\- ]*$")
_HOST_CFG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
_USER_CFG_RE = re.compile(r"^[A-Za-z0-9_.\-\\@]{1,128}$")
_SECTION_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_PASSIN_RE = re.compile(r"^(?:file|env|pass):[A-Za-z0-9_.:/\\\-]{1,240}$")


def _pqc_migrate() -> None:
    with db.conn() as c:
        c.executescript(PQC_SCHEMA)


def _safe_win_path(p: str, what: str) -> str:
    p = _s(p)
    if not p or len(p) > 240 or ".." in p or not _WIN_PATH_RE.match(p):
        raise ValueError(f"{what} is not a safe path")
    return p


def _psq(v: str) -> str:
    """PowerShell single-quoted literal."""
    return "'" + str(v).replace("'", "''") + "'"


def add_pqc_ca_provider(org_id: int, host: str, *, ca_dir: str, username: str = "", password: Optional[str] = None,
                        credential_id: Optional[int] = None, port: int = 5986, use_https: bool = True,
                        openssl_bin: str = "openssl", ca_config: str = "", tier: str = "default",
                        sections: Optional[dict] = None, extensions: Optional[dict] = None, passin: Optional[str] = None,
                        chain: Optional[list] = None, modules: str = "", verify_tls: bool = False,
                        name: str = "", created_by: str = "") -> int:
    if org_id is None:
        raise ValueError("PQC CA provider must belong to an organization")
    host = _s(host)
    if not _HOST_CFG_RE.match(host):
        raise ValueError("PQC CA host is not a valid host name or IP address")
    if host in _dc_ips() or host in _protected_ips():
        raise ValueError("PQC CA host is a protected target")
    port = int(port)
    if not (1 <= port <= 65535):
        raise ValueError("PQC CA port out of range")
    if username and not _USER_CFG_RE.match(username):
        raise ValueError("PQC CA username contains invalid characters")
    ca_dir = _safe_win_path(ca_dir, "CA directory")
    openssl_bin = _s(openssl_bin) or "openssl"
    if openssl_bin != "openssl":
        openssl_bin = _safe_win_path(openssl_bin, "OpenSSL path")
    ca_config = _safe_win_path(ca_config, "OpenSSL CA config") if _s(ca_config) else ca_dir.rstrip("\\/") + "\\tiers.cnf"
    tier = _s(tier or "default").lower()
    if tier not in PQC_TIERS:
        raise ValueError("PQC CA tier must be one of " + ", ".join(PQC_TIERS))
    for k, v in (sections or {}).items():
        if k not in PQC_TIERS or not _SECTION_RE.match(str(v)):
            raise ValueError("invalid CA section mapping")
    for k, v in (extensions or {}).items():
        if not _SECTION_RE.match(str(k)) or not _SECTION_RE.match(str(v)):
            raise ValueError("invalid extension mapping")
    if passin and not _PASSIN_RE.match(passin):
        raise ValueError("passin must be a file:, env: or pass: reference without unsafe characters")
    for c in chain or []:
        _safe_win_path(c, "Chain file")
    if modules:
        _safe_win_path(modules, "OpenSSL modules directory")
    if password is None and credential_id is None:
        raise ValueError("PQC CA provider needs a password or a linked credential")
    return ex(
        "INSERT INTO catfulfill_pqc_ca(org_id,name,host,port,use_https,username,password_enc,credential_id,ca_dir,openssl_bin,ca_config,"
        "tier,sections,extensions,passin_enc,chain,modules,verify_tls,enabled,created_by,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)",
        (int(org_id), name or "PQC CA", host, port, int(bool(use_https)), username or None,
         _enc({"password": password}) if password is not None else None, credential_id, ca_dir, openssl_bin, ca_config, tier,
         json.dumps(sections or {}), json.dumps(extensions or {}), _enc({"passin": passin}) if passin else None,
         json.dumps(chain or []), modules or None, int(bool(verify_tls)), created_by, now()),
    )


def _pqc_provider(org_id: Optional[int]) -> Optional[dict[str, Any]]:
    """Tenant-scoped: only a provider owned by the requesting organization (never another org's, never global)."""
    if org_id is None:
        return None
    try:
        rows = ten.q_raw("SELECT * FROM catfulfill_pqc_ca WHERE enabled=1 AND org_id=? ORDER BY id", (int(org_id),))
    except Exception:
        return None
    return rows[0] if rows else None


def _pqc_credentials(p: dict[str, Any]) -> tuple[str, str]:
    if p.get("credential_id"):
        from .. import scanner
        c = scanner.cred_get(int(p["credential_id"]))
        if not c:
            raise RuntimeError("PQC CA linked credential was not found")
        if c.get("org_id") is not None and int(c["org_id"]) != int(p["org_id"]):
            raise RuntimeError("PQC CA linked credential belongs to another organization")
        return c.get("username") or p.get("username") or "", c.get("secret") or ""
    return p.get("username") or "", _dec(p.get("password_enc")).get("password", "")


def _pqc_tier(plan: dict[str, Any], ctx: dict[str, Any], p: dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
    d = _inputs(ctx)
    t = _s(d.get("tier") or d.get("ca_tier") or p.get("tier") or "default").lower()
    if t not in PQC_TIERS:
        return None, "PQC CA tier must be one of " + ", ".join(PQC_TIERS)
    return t, None


def build_pqc_script(p: dict[str, Any], csr_pem: bytes, tier: str, days: int, key_kind: str, tag: str) -> str:
    import base64
    if not re.fullmatch(r"[0-9a-f]{8,64}", tag):
        raise ValueError("invalid temp tag")
    b64 = base64.b64encode(csr_pem).decode()
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", b64):
        raise ValueError("CSR encoding failed")
    sections = json.loads(p.get("sections") or "{}")
    section = sections.get(tier) or PQC_TIER_SECTION.get(tier)
    ext_map = json.loads(p.get("extensions") or "{}")
    ext = ext_map.get("rsa" if key_kind == "RSA" else "default") or ("v3_tls_rsa" if key_kind == "RSA" else "v3_tls")
    args = ["ca", "-batch", "-config", p["ca_config"], "-notext", "-days", str(int(days))]
    if section:
        args += ["-name", section]
    args += ["-extensions", ext]
    passin = _dec(p.get("passin_enc")).get("passin")
    if passin:
        args += ["-passin", passin]
    argstr = " ".join(a if re.fullmatch(r"-[a-z]+", a) else _psq(a) for a in args)
    chain = json.loads(p.get("chain") or "[]")
    mods = f"$env:OPENSSL_MODULES={_psq(p['modules'])}\n" if p.get("modules") else ""
    chain_lines = "\n".join(f"  if (Test-Path {_psq(c)}) {{ 'CHAIN ' + [Convert]::ToBase64String([IO.File]::ReadAllBytes({_psq(c)})) }}" for c in chain)
    return mods + f"""$d = Join-Path $env:TEMP 'mmit-pqc-{tag}'
New-Item -ItemType Directory -Path $d -Force | Out-Null
try {{
  [IO.File]::WriteAllBytes((Join-Path $d 'req.csr'), [Convert]::FromBase64String('{b64}'))
  $ErrorActionPreference = 'Continue'
  $o = & {_psq(p['openssl_bin'])} {argstr} -in (Join-Path $d 'req.csr') -out (Join-Path $d 'out.pem') 2>&1 | Out-String
  if (-not (Test-Path (Join-Path $d 'out.pem'))) {{ 'MMIT-ERR ' + $o }}
  else {{
    'CERT ' + [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $d 'out.pem')))
{chain_lines}
  }}
}} finally {{ Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }}"""


def pqc_winrm_run(p: dict[str, Any], username: str, password: str, script: str) -> tuple[int, str, str]:
    import winrm
    scheme = "https" if p.get("use_https", 1) else "http"
    s = winrm.Session(f"{scheme}://{p['host']}:{int(p.get('port') or 5986)}/wsman", auth=(username, password), transport="ntlm",
                      server_cert_validation="validate" if p.get("verify_tls") else "ignore")
    r = s.run_ps(script)
    return r.status_code, r.std_out.decode(errors="replace"), r.std_err.decode(errors="replace")


PQC_WINRM_RUNNER: Callable[..., tuple[int, str, str]] = pqc_winrm_run


def _pem_blocks(data: bytes) -> list[bytes]:
    return re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.S)


def parse_issued_cert(pem: bytes) -> dict[str, Any]:
    """Certificate facts; falls back to the openssl CLI for algorithms the cryptography library cannot parse (some PQC certs)."""
    import hashlib
    from .. import certs as mcerts
    blocks = _pem_blocks(pem)
    if not blocks:
        raise RuntimeError("PQC CA returned no PEM certificate")
    leaf = blocks[0] + b"\n"
    try:
        d = dict(mcerts.parse(leaf)[0])
        d["parsed_by"] = "cryptography"
        return d
    except Exception:
        pass
    import base64
    import datetime as _dt
    import subprocess
    import tempfile
    fd, path = tempfile.mkstemp(prefix="mmit-pqc-", suffix=".pem")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(leaf)
        r = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-subject", "-issuer", "-serial", "-enddate", "-startdate",
                            "-fingerprint", "-sha256", "-nameopt", "RFC2253"], capture_output=True, text=True, timeout=30)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    if r.returncode != 0:
        raise RuntimeError("Issued certificate could not be parsed")
    kv = {}
    for line in r.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip().lower()] = v.strip()

    def _t(v):
        return _dt.datetime.strptime(v.replace(" GMT", ""), "%b %d %H:%M:%S %Y").isoformat(sep=" ") if v else None
    fp = next((v for k, v in kv.items() if "fingerprint" in k), "")
    subj = kv.get("subject", "")
    m = re.search(r"(?:^|,)CN=([^,]+)", subj)
    der = base64.b64decode(re.sub(rb"-----[^-]+-----|\s", b"", leaf))
    return {"subject": subj, "issuer": kv.get("issuer", ""), "serial": kv.get("serial", ""), "sans": "",
            "key_type": "", "key_size": None, "sig_alg": "", "not_before": _t(kv.get("notbefore", "")),
            "not_after": _t(kv.get("notafter", "")), "pem": leaf.decode(), "cn": m.group(1) if m else subj,
            "sha256": fp.replace(":", "").lower() or hashlib.sha256(der).hexdigest(), "parsed_by": "openssl"}


def issue_pqc_winrm(plan: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    import base64
    import uuid
    org_id = ctx.get("org_id")
    p = _pqc_provider(org_id)
    if not p:
        hook = CERT_ISSUERS.get("pqc_ca_remote")
        if hook:
            prof = _ca_profile(org_id, "pqc_ca")
            if not prof:
                raise RuntimeError("No PQC CA profile is configured for this organization")
            k, csr = _make_csr(plan)
            res = hook(prof, csr, plan)
            return dict(res, key=k, source=res.get("source") or "pqc_ca")
        raise RuntimeError("No PQC CA provider is configured for this organization; fulfill manually")
    if p["host"] in _dc_ips() or p["host"] in _protected_ips():
        raise RuntimeError("Refusing to use a protected host as the certificate issuer")
    tier, terr = _pqc_tier(plan, ctx, p)
    if terr:
        raise RuntimeError(terr)
    username, password = _pqc_credentials(p)
    if not username or not password:
        raise RuntimeError("PQC CA provider has no usable credential; fulfill manually")
    secrets = [password, _dec(p.get("passin_enc")).get("passin", "")]
    k, csr = _make_csr(plan)
    script = build_pqc_script(p, csr, tier, int(plan["validity_days"]), plan["key"][0], uuid.uuid4().hex)
    try:
        rc, out, err = PQC_WINRM_RUNNER(p, username, password, script)
    except Exception as e:
        raise RuntimeError(_scrub(f"WinRM connection to the PQC CA failed: {type(e).__name__}", secrets + [username]))
    if "MMIT-ERR" in out:
        msg = out.split("MMIT-ERR", 1)[1]
        raise RuntimeError(_scrub("PQC CA signing failed: " + " ".join(msg.split())[-300:], secrets))
    if rc != 0 or "CERT " not in out:
        raise RuntimeError(_scrub(f"PQC CA WinRM returned an error (rc={rc}): " + " ".join((err or out).split())[-300:], secrets))
    try:
        leaf = b"".join(base64.b64decode(l.strip()[5:]) for l in out.splitlines() if l.strip().startswith("CERT "))
        chain = b"\n".join(base64.b64decode(l.strip()[6:]).strip() for l in out.splitlines() if l.strip().startswith("CHAIN "))
    except Exception:
        raise RuntimeError("PQC CA returned an unreadable certificate")
    facts = parse_issued_cert(leaf)
    return {"leaf_pem": leaf, "chain_pem": chain, "key": k, "source": "pqc-ca", "facts": facts, "tier": tier}


# ---------------------------------------------------------------------------
# Pillar 77: Self-Service Server Provisioning, CA Profile & Access Grant Auditor
# ---------------------------------------------------------------------------
def audit_server_catalog_provisioning(org_id=None) -> dict:
    """Audit catalog CA profile transport, PQC CA TLS verification, DNS zone verification, and access grants."""
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)
    today_iso = now.date().isoformat()
    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    if org_id is not None:
        zones = _safe("SELECT id, zone, provider, verified FROM catfulfill_dns_zones WHERE org_id=?", (org_id,))
        cas = _safe("SELECT id, name, kind, endpoint, enabled FROM catfulfill_ca_profiles WHERE org_id=?", (org_id,))
        pqc_cas = _safe("SELECT id, name, host, use_https, verify_tls FROM catfulfill_pqc_ca WHERE org_id=?", (org_id,))
        grants = _safe("SELECT id, username, system, role, until, granted_by FROM catfulfill_access_grants WHERE org_id=?", (org_id,))
    else:
        zones = _safe("SELECT id, zone, provider, verified FROM catfulfill_dns_zones")
        cas = _safe("SELECT id, name, kind, endpoint, enabled FROM catfulfill_ca_profiles")
        pqc_cas = _safe("SELECT id, name, host, use_https, verify_tls FROM catfulfill_pqc_ca")
        grants = _safe("SELECT id, username, system, role, until, granted_by FROM catfulfill_access_grants")

    findings = []
    score = 100

    unverified_zones = 0
    for z in zones:
        if int(z.get("verified") if z.get("verified") is not None else 1) == 0:
            unverified_zones += 1
            score -= 8
            findings.append({
                "severity": "medium",
                "code": "CATALOG_DNS_ZONE_UNVERIFIED",
                "zone": z.get("zone"),
                "detail": f"Provisioning DNS zone '{z.get('zone')}' ({z.get('provider')}) is not verified.",
                "remediation": "Verify DNS zone ownership and credentials before automated record fulfillment.",
            })

    for ca in cas:
        if not int(ca.get("enabled") or 0):
            continue
        ep = (ca.get("endpoint") or "").strip().lower()
        if ep and not ep.startswith("https://"):
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "CATALOG_CA_INSECURE_ENDPOINT",
                "ca": ca.get("name"),
                "detail": f"Enabled CA profile '{ca.get('name')}' uses non-HTTPS endpoint.",
                "remediation": "Require HTTPS TLS 1.2+ for all certificate authority enrollment endpoints.",
            })

    for pca in pqc_cas:
        if int(pca.get("use_https") if pca.get("use_https") is not None else 1) == 0 or int(pca.get("verify_tls") or 0) == 0:
            score -= 18
            findings.append({
                "severity": "high",
                "code": "CATALOG_PQC_CA_TLS_WEAK",
                "ca": pca.get("name"),
                "detail": f"PQC CA '{pca.get('name') or pca.get('host')}' has use_https={pca.get('use_https')} / verify_tls={pca.get('verify_tls')}.",
                "remediation": "Enable HTTPS and strict TLS certificate verification for PQC CA WinRM/API transport.",
            })

    expired_grants = 0
    sod_grants = 0
    for g in grants:
        until = (g.get("until") or "").strip()[:10]
        if until and until < today_iso:
            expired_grants += 1
            score -= 15
            findings.append({
                "severity": "high",
                "code": "CATALOG_ACCESS_GRANT_EXPIRED",
                "grant_id": g.get("id"),
                "detail": f"Access grant for '{g.get('username')}' on '{g.get('system')}' ({g.get('role')}) expired on {until} and remains active.",
                "remediation": "Revoke expired JIT/catalog access grant immediately (NIST AC-2).",
            })
        u = (g.get("username") or "").strip().lower()
        gb = (g.get("granted_by") or "").strip().lower()
        if u and gb and u == gb:
            sod_grants += 1
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "CATALOG_ACCESS_GRANT_SELF_APPROVED",
                "grant_id": g.get("id"),
                "detail": f"Access grant #{g.get('id')} for '{g.get('username')}' on '{g.get('system')}' was self-granted.",
                "remediation": "Enforce independent approver separation of duties for server access grants.",
            })

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["NIST SP 800-53 CM-2", "NIST SP 800-53 AC-2", "NIST SP 800-53 IA-5", "SOC 2 CC6.2"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "dns_zones": len(zones),
            "unverified_zones": unverified_zones,
            "ca_profiles": len(cas),
            "pqc_cas": len(pqc_cas),
            "access_grants": len(grants),
            "expired_grants": expired_grants,
            "sod_violations": sod_grants,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


from fastapi import Request

@router.get("/api/v1/compliance/server-catalog-provisioning-audit")
def api_v1_server_catalog_provisioning_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_server_catalog_provisioning(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# Self-Service Server Provisioning, CA Profile & Access Grant Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **DNS Zones:** {s['dns_zones']} (Unverified: {s['unverified_zones']}) | **CA Profiles:** {s['ca_profiles']} | **PQC CAs:** {s['pqc_cas']}",
            f"- **Access Grants:** {s['access_grants']} (Expired: {s['expired_grants']}, SoD Violations: {s['sod_violations']})",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)
