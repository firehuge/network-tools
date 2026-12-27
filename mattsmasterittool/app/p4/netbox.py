"""NetBox CMDB / IPAM read-only connector (beta, off by default).

Settings live on the Device sources page (Admin > Connections > Device sources) as a
"NetBox CMDB / IPAM (beta, read-only)" card, one connection per customer plus one platform
connection for records with no customer. No new menu page or tab is added.

* Authentication supports NetBox v3 / v4 v1 tokens (Authorization: Token <key>) and
  NetBox v4.5+ v2 tokens (Authorization: Bearer nbt_<key>), auto-detected from the token
  prefix or selected explicitly.
* GET only: /api/status/, /api/dcim/sites/, /api/dcim/devices/, /api/ipam/prefixes/, and
  optionally /api/ipam/ip-addresses/. Nothing here sends POST, PUT, PATCH or DELETE to NetBox.
* Synced devices go into the selected customer's asset inventory (assets) with CMDB provenance
  (cmdb_facts / cmdb_field_src, source 'netbox'), preserving manual overrides. Synced prefixes
  and optional IP addresses go into the selected customer's IPAM (subnets / ip_addrs).
* The API token is encrypted at rest with MMIT's key ring (cloud.enc / keyvault). It is never
  echoed in HTML, JSON, logs or audit entries.
"""
import ipaddress
import json
import logging
import os
import re
import threading
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request

from ..db import now
from ..main import audit, user
from . import cisco_dnac as cd

router = APIRouter()
log = logging.getLogger("mmit.netbox")

SCHEMA = """
CREATE TABLE IF NOT EXISTS netbox_connections(
  id INTEGER PRIMARY KEY,
  scope_key TEXT NOT NULL UNIQUE,
  org_id INTEGER,
  enabled INTEGER DEFAULT 0,
  base_url TEXT,
  auth_scheme TEXT DEFAULT 'auto',
  secret_enc TEXT,
  verify_tls INTEGER DEFAULT 1,
  sync_ips INTEGER DEFAULT 1,
  last_test_ts TEXT,
  last_test_ok INTEGER,
  last_test_msg TEXT,
  last_sync_ts TEXT,
  last_sync_msg TEXT,
  summary TEXT,
  updated TEXT,
  updated_by TEXT
);
CREATE TABLE IF NOT EXISTS netbox_sites(
  conn_id INTEGER NOT NULL,
  remote_id TEXT NOT NULL,
  org_id INTEGER,
  name TEXT,
  slug TEXT,
  status TEXT,
  region TEXT,
  facility TEXT,
  description TEXT,
  device_count INTEGER DEFAULT 0,
  present INTEGER DEFAULT 1,
  updated TEXT,
  PRIMARY KEY(conn_id, remote_id)
);
CREATE TABLE IF NOT EXISTS netbox_devices(
  conn_id INTEGER NOT NULL,
  remote_id TEXT NOT NULL,
  org_id INTEGER,
  asset_id INTEGER,
  name TEXT,
  serial TEXT,
  device_type TEXT,
  manufacturer TEXT,
  role TEXT,
  site_name TEXT,
  primary_ip TEXT,
  status TEXT,
  present INTEGER DEFAULT 1,
  updated TEXT,
  PRIMARY KEY(conn_id, remote_id)
);
CREATE INDEX IF NOT EXISTS ix_netbox_dev_asset ON netbox_devices(asset_id);
CREATE TABLE IF NOT EXISTS netbox_prefixes(
  conn_id INTEGER NOT NULL,
  remote_id TEXT NOT NULL,
  org_id INTEGER,
  subnet_id INTEGER,
  prefix TEXT,
  site_name TEXT,
  vrf TEXT,
  vlan_id INTEGER,
  vlan_name TEXT,
  status TEXT,
  role TEXT,
  description TEXT,
  present INTEGER DEFAULT 1,
  updated TEXT,
  PRIMARY KEY(conn_id, remote_id)
);
CREATE INDEX IF NOT EXISTS ix_netbox_pfx_subnet ON netbox_prefixes(subnet_id);
CREATE TABLE IF NOT EXISTS netbox_ip_addresses(
  conn_id INTEGER NOT NULL,
  remote_id TEXT NOT NULL,
  org_id INTEGER,
  ip_addr_id INTEGER,
  address TEXT,
  ip TEXT,
  dns_name TEXT,
  status TEXT,
  vrf TEXT,
  description TEXT,
  present INTEGER DEFAULT 1,
  updated TEXT,
  PRIMARY KEY(conn_id, remote_id)
);
"""

LABEL = "NetBox CMDB / IPAM (beta, read-only)"
SOURCE = "netbox"
TAG = "netbox"
PAGE = "/integrations/device-sources"
AUTH_SCHEMES = {
    "auto": "Auto-detect (Bearer for nbt_ tokens, Token for v3/v4 v1)",
    "bearer": "Bearer (NetBox v4.5+ v2 API token)",
    "token": "Token (NetBox v3 / v4 v1 API token)",
}
SUPPORTED_ROWS = (
    {
        "label": "NetBox (CMDB / IPAM: sites, devices, prefixes; REST API, read-only beta)",
        "monitoring": "REST API",
        "backup": "",
        "rules": "",
        "harden": "",
        "certs": "",
    },
)
_RUN = threading.Lock()
PAGE_SIZE = 100
MAX_PAGES = 20

_q, _one, _x, _clean, scope_key = cd._q, cd._one, cd._x, cd._clean, cd.scope_key


class NetBoxError(RuntimeError):
    """A failed call. status 0 = network / TLS / timeout. The message is safe to show: the token is scrubbed."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = int(status or 0)
        self.message = message


def migrate():
    pass


def get_conn(org_id):
    return _one("SELECT * FROM netbox_connections WHERE scope_key=?", (scope_key(org_id),))


def secrets_of(c):
    if not c or not c.get("secret_enc"):
        return {}
    from .. import cloud
    try:
        return cloud.dec(c["secret_enc"])
    except Exception:
        return {}


def _allow_loopback():
    return os.environ.get("MMIT_NETBOX_ALLOW_LOOPBACK") == "1" or cd.allow_loopback()


def normalize_base(url):
    """Validate and normalize NetBox base URL -> 'https://host[:port]'. Raises ValueError with a plain reason."""
    u = (url or "").strip().rstrip("/")
    if not u:
        raise ValueError("Server URL is required")
    if "://" not in u:
        u = "https://" + u
    p = urlsplit(u)
    host = (p.hostname or "").lower()
    if not host:
        raise ValueError("Server URL has no host name")
    if p.username or p.password:
        raise ValueError("Do not put a user name or password in the URL")
    if p.path not in ("", "/") or p.query or p.fragment:
        raise ValueError("Server URL must be only the scheme, host and optional port")
    if not re.match(r"^[a-z0-9.:-]+$", host):
        raise ValueError("Server URL host name is not valid")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None and (ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved):
        raise ValueError("Server URL points at a link-local, multicast or reserved address, which is not allowed")
    is_lb = host == "localhost" or (ip is not None and ip.is_loopback)
    if p.scheme == "http":
        if not (is_lb and _allow_loopback()):
            raise ValueError("Server URL must use https://")
    elif p.scheme != "https":
        raise ValueError("Server URL must use https://")
    try:
        port = p.port
    except ValueError:
        raise ValueError("Server URL port is not valid")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Server URL port is not valid")
    host_out = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{p.scheme}://{host_out}" + (f":{port}" if port else "")


def auth_header(token, scheme="auto"):
    """Build Authorization header value supporting both NetBox v3 (Token) and v4.5+ (Bearer nbt_)."""
    tok = (token or "").strip()
    if not tok:
        return ""
    sch = (scheme or "auto").strip().lower()
    if sch not in AUTH_SCHEMES:
        sch = "auto"
    if sch == "bearer" or (sch == "auto" and tok.startswith("nbt_")):
        return f"Bearer {tok}"
    return f"Token {tok}"


# ---------------------------------------------------------------- HTTP client (GET only)
class NetBoxClient:
    label = "NetBox"

    def __init__(self, base_url, token, auth_scheme="auto", verify=True, timeout=20, transport=None):
        self.base = normalize_base(base_url)
        self._tok = (token or "").strip()
        self.auth_scheme = (auth_scheme or "auto").strip().lower()
        if self.auth_scheme not in AUTH_SCHEMES:
            self.auth_scheme = "auto"
        self.verify = bool(verify)
        kw = {"transport": transport} if transport is not None else {}
        self._c = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            verify=self.verify,
            headers={"Accept": "application/json", "User-Agent": "MMIT-NetBox-ReadOnly/1"},
            **kw,
        )

    def __repr__(self):
        return f"<{type(self).__name__} {self.base}>"

    def close(self):
        try:
            self._c.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def scrub(self, text):
        t = str(text or "")
        if self._tok and len(self._tok) >= 3:
            t = t.replace(self._tok, "***")
        return t

    def get(self, path, params=None):
        """The only request method: HTTP GET with the Authorization header."""
        hdr = auth_header(self._tok, self.auth_scheme)
        if not hdr:
            raise NetBoxError(401, "NetBox: no API token is saved")
        if not path.startswith("/api/"):
            raise NetBoxError(0, "NetBox: unexpected API path")
        try:
            r = self._c.request("GET", self.base + path, params=params, headers={"Authorization": hdr})
        except httpx.TimeoutException:
            raise NetBoxError(0, f"{self.label} timed out")
        except httpx.ConnectError as e:
            msg = str(e)
            why = (
                "TLS certificate check failed (turn off verification only for a known self-signed lab server)"
                if "certificate verify failed" in msg.lower()
                else f"unreachable ({type(e).__name__})"
            )
            raise NetBoxError(0, f"{self.label} {why}")
        except Exception as e:
            raise NetBoxError(0, f"{self.label} connection error ({type(e).__name__})")
        if r.status_code in (301, 302, 303, 307, 308):
            raise NetBoxError(
                r.status_code,
                f"{self.label} redirected the request (check the server URL); redirects are not followed",
            )
        if r.status_code in (401, 403):
            raise NetBoxError(
                r.status_code,
                f"{self.label} refused access to {path} (HTTP {r.status_code}): check the API token, auth scheme and permissions",
            )
        if r.status_code == 429:
            raise NetBoxError(429, f"{self.label} rate limit reached (HTTP 429); try again later")
        if r.status_code >= 400:
            raise NetBoxError(r.status_code, f"{self.label} {path} failed (HTTP {r.status_code})")
        try:
            return r.json()
        except ValueError:
            raise NetBoxError(r.status_code, f"{self.label} {path} returned non-JSON")

    def get_all(self, path, params=None, page_size=PAGE_SIZE, max_pages=MAX_PAGES):
        """Bounded offset pagination over DRF {count, next, results} endpoints."""
        out = []
        limit = max(1, min(int(page_size), 500))
        pages = max(1, min(int(max_pages), MAX_PAGES))
        for page in range(pages):
            q = {**(params or {}), "limit": limit, "offset": page * limit}
            d = self.get(path, q)
            if isinstance(d, list):
                out.extend(d)
                break
            if not isinstance(d, dict):
                break
            rows = d.get("results")
            if not isinstance(rows, list) or not rows:
                break
            out.extend(rows)
            if not d.get("next") or len(rows) < limit:
                break
        return out

    def status(self):
        return self.get("/api/status/")

    def sites(self):
        return self.get_all("/api/dcim/sites/")

    def devices(self):
        return self.get_all("/api/dcim/devices/")

    def prefixes(self):
        return self.get_all("/api/ipam/prefixes/")

    def ip_addresses(self):
        return self.get_all("/api/ipam/ip-addresses/")


# ---------------------------------------------------------------- pure parsers
def _nested_name(obj, *keys):
    if isinstance(obj, dict):
        for k in keys:
            v = obj.get(k)
            if isinstance(v, str) and v.strip():
                return _clean(v, 120)
            if isinstance(v, dict):
                for sk in ("name", "display", "label", "value", "model"):
                    sv = v.get(sk)
                    if isinstance(sv, str) and sv.strip():
                        return _clean(sv, 120)
    elif isinstance(obj, str):
        return _clean(obj, 120)
    return ""


def _strip_cidr(addr):
    s = _clean(addr, 64)
    if not s:
        return ""
    ip_part = s.split("/", 1)[0].strip()
    try:
        return str(ipaddress.ip_address(ip_part))
    except ValueError:
        return ""


def _map_asset_type(role_name, device_type_name=""):
    blob = f"{role_name} {device_type_name}".lower()
    if "firewall" in blob or "fw" in blob:
        return "Firewall"
    if "switch" in blob or "leaf" in blob or "spine" in blob:
        return "Switch"
    if "router" in blob or "wan" in blob or "edge" in blob:
        return "Router"
    if "access point" in blob or "wireless" in blob or "wifi" in blob or "ap" == role_name.lower():
        return "Access Point"
    if "server" in blob or "compute" in blob or "host" in blob or "esxi" in blob:
        return "Server"
    if "pdu" in blob or "ups" in blob or "power" in blob:
        return "Power"
    if "patch" in blob or "console" in blob:
        return "Infrastructure"
    return "Network Device"


def _map_status(status_obj):
    st = _nested_name(status_obj, "value", "label").lower()
    if st in ("active", "online", "up"):
        return "up"
    if st in ("offline", "failed", "decommissioning", "down"):
        return "down"
    return "unknown"


def parse_sites(rows):
    out, seen = [], set()
    for s in rows or ():
        if not isinstance(s, dict):
            continue
        rid = _clean(s.get("id"), 40)
        name = _clean(s.get("name") or s.get("display"), 120)
        if not rid or not name or rid in seen:
            continue
        seen.add(rid)
        out.append(
            {
                "remote_id": rid,
                "name": name,
                "slug": _clean(s.get("slug"), 80),
                "status": _nested_name(s.get("status"), "value", "label") or "active",
                "region": _nested_name(s.get("region"), "name", "display"),
                "facility": _clean(s.get("facility"), 80),
                "description": _clean(s.get("description"), 200),
                "device_count": int(s.get("device_count") or 0),
            }
        )
    out.sort(key=lambda x: x["name"].casefold())
    return out


def parse_devices(rows):
    out, seen = [], set()
    for d in rows or ():
        if not isinstance(d, dict):
            continue
        rid = _clean(d.get("id"), 40)
        if not rid or rid in seen:
            continue
        seen.add(rid)
        name = _clean(d.get("name") or d.get("display"), 120) or f"netbox-device-{rid}"
        dt = d.get("device_type") if isinstance(d.get("device_type"), dict) else {}
        model = _clean(dt.get("model") or dt.get("display"), 80)
        vendor = _nested_name(dt.get("manufacturer"), "name", "display") or "NetBox"
        role = _nested_name(d.get("role") or d.get("device_role"), "name", "display")
        site = _nested_name(d.get("site"), "name", "display")
        platform = _nested_name(d.get("platform"), "name", "display")
        rack = _nested_name(d.get("rack"), "name", "display")
        tenant = _nested_name(d.get("tenant"), "name", "display")
        pip = d.get("primary_ip") or d.get("primary_ip4") or d.get("primary_ip6")
        ip_str = _strip_cidr(pip.get("address") if isinstance(pip, dict) else pip)
        serial = _clean(d.get("serial"), 80)
        status_raw = _nested_name(d.get("status"), "value", "label")
        status = _map_status(d.get("status"))
        facts = {
            "netbox_device_id": rid,
            "netbox_role": role,
            "netbox_site": site,
            "netbox_status": status_raw,
            "netbox_platform": platform,
            "netbox_rack": rack,
            "netbox_tenant": tenant,
            "asset_tag": _clean(d.get("asset_tag"), 60),
        }
        out.append(
            {
                "remote_id": rid,
                "name": name,
                "type": _map_asset_type(role, model),
                "vendor": vendor,
                "model": model,
                "serial": serial,
                "ip": ip_str,
                "site": site,
                "os_version": platform,
                "role": role,
                "status": status,
                "status_raw": status_raw,
                "facts": facts,
            }
        )
    out.sort(key=lambda x: x["name"].casefold())
    return out


def parse_prefixes(rows):
    out, seen = [], set()
    for p in rows or ():
        if not isinstance(p, dict):
            continue
        rid = _clean(p.get("id"), 40)
        cidr_raw = _clean(p.get("prefix"), 64)
        if not rid or not cidr_raw or rid in seen:
            continue
        try:
            cidr = str(ipaddress.ip_network(cidr_raw, strict=False))
        except ValueError:
            continue
        seen.add(rid)
        site = _nested_name(p.get("site"), "name", "display")
        if not site and isinstance(p.get("scope"), dict):
            site = _nested_name(p.get("scope"), "name", "display")
        vrf = _nested_name(p.get("vrf"), "name", "display") or "global"
        vlan = p.get("vlan") if isinstance(p.get("vlan"), dict) else {}
        vid = vlan.get("vid")
        try:
            vid = int(vid) if vid is not None else None
        except (TypeError, ValueError):
            vid = None
        vname = _clean(vlan.get("name") or vlan.get("display"), 80)
        out.append(
            {
                "remote_id": rid,
                "prefix": cidr,
                "site_name": site,
                "vrf": vrf,
                "vlan_id": vid,
                "vlan_name": vname,
                "status": _nested_name(p.get("status"), "value", "label") or "active",
                "role": _nested_name(p.get("role"), "name", "display"),
                "description": _clean(p.get("description"), 200),
            }
        )
    out.sort(key=lambda x: x["prefix"])
    return out


def parse_ip_addresses(rows):
    out, seen = [], set()
    for r in rows or ():
        if not isinstance(r, dict):
            continue
        rid = _clean(r.get("id"), 40)
        addr = _clean(r.get("address"), 64)
        ip_str = _strip_cidr(addr)
        if not rid or not ip_str or rid in seen:
            continue
        seen.add(rid)
        vrf = _nested_name(r.get("vrf"), "name", "display") or "global"
        st_raw = _nested_name(r.get("status"), "value", "label").lower()
        st = "Reserved" if st_raw == "reserved" else "DHCP" if st_raw == "dhcp" else "Deprecated" if st_raw == "deprecated" else "Allocated"
        out.append(
            {
                "remote_id": rid,
                "address": addr,
                "ip": ip_str,
                "dns_name": _clean(r.get("dns_name"), 120),
                "status": st,
                "vrf": vrf,
                "description": _clean(r.get("description"), 200),
            }
        )
    out.sort(key=lambda x: x["ip"])
    return out


# ---------------------------------------------------------------- DB upserts
def upsert_site(c, s):
    oid = c.get("org_id")
    existing = _one("SELECT remote_id FROM netbox_sites WHERE conn_id=? AND remote_id=?", (c["id"], s["remote_id"]))
    _x(
        "INSERT INTO netbox_sites(conn_id,remote_id,org_id,name,slug,status,region,facility,description,device_count,present,updated) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,1,?) "
        "ON CONFLICT(conn_id,remote_id) DO UPDATE SET org_id=excluded.org_id, name=excluded.name, slug=excluded.slug, "
        "status=excluded.status, region=excluded.region, facility=excluded.facility, description=excluded.description, "
        "device_count=excluded.device_count, present=1, updated=excluded.updated",
        (
            c["id"], s["remote_id"], oid, s["name"], s["slug"], s["status"],
            s["region"], s["facility"], s["description"], s["device_count"], now(),
        ),
    )
    return existing is None


def upsert_device(c, d):
    from . import cmdbsync as cs

    oid = c.get("org_id")
    row = _one("SELECT asset_id FROM netbox_devices WHERE conn_id=? AND remote_id=?", (c["id"], d["remote_id"]))
    a = _one("SELECT * FROM assets WHERE id=?", (row["asset_id"],)) if row and row.get("asset_id") else None
    if a and a.get("org_id") != oid:
        a = None  # never reuse another customer's asset
    if not a and d.get("serial"):
        a = _one(
            "SELECT * FROM assets WHERE serial=? AND org_id IS ? AND COALESCE(serial,'')!='' ORDER BY id LIMIT 1",
            (d["serial"], oid),
        )
    fields = ("model", "os_version", "serial", "ip")
    if not a:
        aid, _ = _x(
            "INSERT INTO assets(name,type,vendor,model,serial,ip,site,os_version,status,org_id,tags,last_seen) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                d["name"], d["type"], d["vendor"], d["model"] or None, d["serial"] or None,
                d["ip"] or None, d["site"] or None, d["os_version"] or None, d["status"],
                oid, TAG, now() if d["status"] == "up" else None,
            ),
        )
        for f in fields:
            if d.get(f):
                cs.record_auto(aid, f, d[f][:80], SOURCE)
        created = True
    else:
        aid, created = a["id"], False
        for f in fields:
            if d.get(f):
                cs.set_field(aid, f, d[f][:80], SOURCE)
        if not (a.get("vendor") or "").strip() and d.get("vendor"):
            _x("UPDATE assets SET vendor=? WHERE id=?", (d["vendor"], aid))
        if not (a.get("site") or "").strip() and d.get("site"):
            _x("UPDATE assets SET site=? WHERE id=?", (d["site"], aid))
        tags = [t for t in (a.get("tags") or "").split(",") if t.strip()]
        if TAG not in tags:
            _x("UPDATE assets SET tags=? WHERE id=?", (",".join(tags + [TAG]), aid))
        _x(
            "UPDATE assets SET status=?, last_seen=CASE WHEN ?='up' THEN ? ELSE last_seen END WHERE id=?",
            (d["status"], d["status"], now(), aid),
        )
    for k, v in (d.get("facts") or {}).items():
        if v not in (None, ""):
            cs.set_fact(aid, SOURCE, k, _clean(v, 200))
    cs.set_fact(aid, SOURCE, "name", d["name"])
    _x(
        "INSERT INTO netbox_devices(conn_id,remote_id,org_id,asset_id,name,serial,device_type,manufacturer,role,site_name,primary_ip,status,present,updated) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?) "
        "ON CONFLICT(conn_id,remote_id) DO UPDATE SET org_id=excluded.org_id, asset_id=excluded.asset_id, name=excluded.name, "
        "serial=excluded.serial, device_type=excluded.device_type, manufacturer=excluded.manufacturer, role=excluded.role, "
        "site_name=excluded.site_name, primary_ip=excluded.primary_ip, status=excluded.status, present=1, updated=excluded.updated",
        (
            c["id"], d["remote_id"], oid, aid, d["name"], d["serial"] or None, d["model"] or None,
            d["vendor"] or None, d["role"] or None, d["site"] or None, d["ip"] or None,
            d["status_raw"] or d["status"], now(),
        ),
    )
    return aid, created


def upsert_prefix(c, p):
    oid = c.get("org_id")
    row = _one("SELECT subnet_id FROM netbox_prefixes WHERE conn_id=? AND remote_id=?", (c["id"], p["remote_id"]))
    sub = _one("SELECT * FROM subnets WHERE id=?", (row["subnet_id"],)) if row and row.get("subnet_id") else None
    if sub and sub.get("org_id") != oid:
        sub = None
    if not sub:
        sub = _one(
            "SELECT * FROM subnets WHERE cidr=? AND COALESCE(vrf,'global')=? AND org_id IS ? ORDER BY id LIMIT 1",
            (p["prefix"], p["vrf"], oid),
        )
    if not sub:
        sid, _ = _x(
            "INSERT INTO subnets(site,vlan_id,vlan_name,cidr,description,vrf,org_id) VALUES(?,?,?,?,?,?,?)",
            (
                p["site_name"] or None, p["vlan_id"], p["vlan_name"] or None, p["prefix"],
                p["description"] or "Synced from NetBox", p["vrf"], oid,
            ),
        )
        created = True
    else:
        sid, created = sub["id"], False
        if not (sub.get("site") or "").strip() and p["site_name"]:
            _x("UPDATE subnets SET site=? WHERE id=?", (p["site_name"], sid))
        if sub.get("vlan_id") is None and p["vlan_id"] is not None:
            _x("UPDATE subnets SET vlan_id=?, vlan_name=COALESCE(vlan_name,?) WHERE id=?", (p["vlan_id"], p["vlan_name"] or None, sid))
    _x(
        "INSERT INTO netbox_prefixes(conn_id,remote_id,org_id,subnet_id,prefix,site_name,vrf,vlan_id,vlan_name,status,role,description,present,updated) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?) "
        "ON CONFLICT(conn_id,remote_id) DO UPDATE SET org_id=excluded.org_id, subnet_id=excluded.subnet_id, prefix=excluded.prefix, "
        "site_name=excluded.site_name, vrf=excluded.vrf, vlan_id=excluded.vlan_id, vlan_name=excluded.vlan_name, "
        "status=excluded.status, role=excluded.role, description=excluded.description, present=1, updated=excluded.updated",
        (
            c["id"], p["remote_id"], oid, sid, p["prefix"], p["site_name"] or None, p["vrf"],
            p["vlan_id"], p["vlan_name"] or None, p["status"], p["role"] or None,
            p["description"] or None, now(),
        ),
    )
    return sid, created


def _find_subnet_for_ip(ip_str, vrf, subnets):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    best = None
    best_len = -1
    for sid, net, svrf in subnets:
        if svrf != vrf or ip_obj.version != net.version:
            continue
        if ip_obj in net and net.prefixlen > best_len:
            best = sid
            best_len = net.prefixlen
    return best


def upsert_ip_address(c, ipd, subnets):
    oid = c.get("org_id")
    sid = _find_subnet_for_ip(ipd["ip"], ipd["vrf"], subnets)
    ip_id = None
    created = False
    if sid is not None:
        ex_row = _one("SELECT id FROM ip_addrs WHERE subnet_id=? AND ip=?", (sid, ipd["ip"]))
        if ex_row:
            ip_id = ex_row["id"]
            if ipd["dns_name"]:
                _x("UPDATE ip_addrs SET hostname=COALESCE(NULLIF(hostname,''),?) WHERE id=?", (ipd["dns_name"], ip_id))
        else:
            ip_id, _ = _x(
                "INSERT INTO ip_addrs(subnet_id,ip,hostname,status,note) VALUES(?,?,?,?,?)",
                (sid, ipd["ip"], ipd["dns_name"] or None, ipd["status"], ipd["description"] or "Synced from NetBox"),
            )
            created = True
    _x(
        "INSERT INTO netbox_ip_addresses(conn_id,remote_id,org_id,ip_addr_id,address,ip,dns_name,status,vrf,description,present,updated) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,1,?) "
        "ON CONFLICT(conn_id,remote_id) DO UPDATE SET org_id=excluded.org_id, ip_addr_id=excluded.ip_addr_id, "
        "address=excluded.address, ip=excluded.ip, dns_name=excluded.dns_name, status=excluded.status, "
        "vrf=excluded.vrf, description=excluded.description, present=1, updated=excluded.updated",
        (
            c["id"], ipd["remote_id"], oid, ip_id, ipd["address"], ipd["ip"],
            ipd["dns_name"] or None, ipd["status"], ipd["vrf"], ipd["description"] or None, now(),
        ),
    )
    return ip_id, created


_MARK_MISSING_SEEN_SQL = {
    "netbox_sites": "UPDATE netbox_sites SET present=0 WHERE conn_id=? AND remote_id NOT IN (SELECT value FROM json_each(?))",
    "netbox_devices": "UPDATE netbox_devices SET present=0 WHERE conn_id=? AND remote_id NOT IN (SELECT value FROM json_each(?))",
    "netbox_prefixes": "UPDATE netbox_prefixes SET present=0 WHERE conn_id=? AND remote_id NOT IN (SELECT value FROM json_each(?))",
    "netbox_ip_addresses": "UPDATE netbox_ip_addresses SET present=0 WHERE conn_id=? AND remote_id NOT IN (SELECT value FROM json_each(?))",
}
_MARK_MISSING_ALL_SQL = {
    "netbox_sites": "UPDATE netbox_sites SET present=0 WHERE conn_id=?",
    "netbox_devices": "UPDATE netbox_devices SET present=0 WHERE conn_id=?",
    "netbox_prefixes": "UPDATE netbox_prefixes SET present=0 WHERE conn_id=?",
    "netbox_ip_addresses": "UPDATE netbox_ip_addresses SET present=0 WHERE conn_id=?",
}


def _mark_missing(table, conn_id, seen_ids):
    if table not in _MARK_MISSING_ALL_SQL:
        raise ValueError(f"Unsupported NetBox table: {table}")
    if seen_ids:
        _x(_MARK_MISSING_SEEN_SQL[table], (conn_id, json.dumps(list(seen_ids))))
    else:
        _x(_MARK_MISSING_ALL_SQL[table], (conn_id,))


# ---------------------------------------------------------------- connection / sync
def client_for(c, transport=None):
    return NetBoxClient(
        c.get("base_url") or "",
        secrets_of(c).get("token", ""),
        auth_scheme=c.get("auth_scheme") or "auto",
        verify=bool(c.get("verify_tls", 1)),
        transport=transport,
    )


def test_connection(c, transport=None):
    try:
        with client_for(c, transport) as cl:
            st = cl.status() or {}
            ver = _clean(st.get("netbox-version") or st.get("version"), 40) or "unknown"
            sites = cl.get("/api/dcim/sites/", {"limit": 1}) or {}
            devs = cl.get("/api/dcim/devices/", {"limit": 1}) or {}
            pfxs = cl.get("/api/ipam/prefixes/", {"limit": 1}) or {}
            sc = sites.get("count", len(sites.get("results", []))) if isinstance(sites, dict) else 0
            dc = devs.get("count", len(devs.get("results", []))) if isinstance(devs, dict) else 0
            pc = pfxs.get("count", len(pfxs.get("results", []))) if isinstance(pfxs, dict) else 0
            return True, f"NetBox {ver} OK; {sc} site(s), {dc} device(s), {pc} prefix(es) visible"
    except (NetBoxError, ValueError) as e:
        return False, getattr(e, "message", str(e))
    except Exception as e:
        return False, f"connection failed ({type(e).__name__})"


def _opt_list(fn):
    try:
        return fn()
    except NetBoxError as e:
        if e.status in (0, 401, 429):
            raise
        return []


def sync(c, transport=None, who="system"):
    """Read NetBox sites, devices, prefixes (and optional IP addresses) and upsert into MMIT CMDB/IPAM."""
    counts = {
        "sites": 0,
        "devices": 0,
        "devices_created": 0,
        "devices_updated": 0,
        "prefixes": 0,
        "prefixes_created": 0,
        "prefixes_updated": 0,
        "ip_addresses": 0,
        "ip_addresses_created": 0,
    }
    try:
        with client_for(c, transport) as cl:
            st = cl.status() or {}
            ver = _clean(st.get("netbox-version") or st.get("version"), 40)
            raw_sites = cl.sites()
            raw_devs = cl.devices()
            raw_pfxs = cl.prefixes()
            raw_ips = _opt_list(cl.ip_addresses) if c.get("sync_ips", 1) else []
    except Exception as e:
        msg = e.message if isinstance(e, NetBoxError) else str(e) if isinstance(e, ValueError) else f"sync failed ({type(e).__name__})"
        _x("UPDATE netbox_connections SET last_sync_ts=?, last_sync_msg=? WHERE id=?", (now(), ("failed: " + msg)[:400], c["id"]))
        return False, msg, counts

    sites = parse_sites(raw_sites)
    devs = parse_devices(raw_devs)
    pfxs = parse_prefixes(raw_pfxs)
    ips = parse_ip_addresses(raw_ips)

    for s in sites:
        upsert_site(c, s)
        counts["sites"] += 1
    _mark_missing("netbox_sites", c["id"], [s["remote_id"] for s in sites])

    for d in devs:
        _, created = upsert_device(c, d)
        counts["devices"] += 1
        counts["devices_created" if created else "devices_updated"] += 1
    _mark_missing("netbox_devices", c["id"], [d["remote_id"] for d in devs])

    for p in pfxs:
        _, created = upsert_prefix(c, p)
        counts["prefixes"] += 1
        counts["prefixes_created" if created else "prefixes_updated"] += 1
    _mark_missing("netbox_prefixes", c["id"], [p["remote_id"] for p in pfxs])

    if c.get("sync_ips", 1):
        oid = c.get("org_id")
        sub_rows = _q("SELECT id, cidr, COALESCE(vrf,'global') vrf FROM subnets WHERE org_id IS ?", (oid,))
        sub_nets = []
        for sr in sub_rows:
            try:
                sub_nets.append((sr["id"], ipaddress.ip_network(sr["cidr"], strict=False), sr["vrf"]))
            except ValueError:
                pass
        for ipd in ips:
            _, created = upsert_ip_address(c, ipd, sub_nets)
            counts["ip_addresses"] += 1
            if created:
                counts["ip_addresses_created"] += 1
        _mark_missing("netbox_ip_addresses", c["id"], [i["remote_id"] for i in ips])

    msg = (
        f"{counts['sites']} site(s), {counts['devices']} device(s) "
        f"({counts['devices_created']} new, {counts['devices_updated']} updated), "
        f"{counts['prefixes']} prefix(es) ({counts['prefixes_created']} new, {counts['prefixes_updated']} updated)"
    )
    if c.get("sync_ips", 1):
        msg += f", {counts['ip_addresses']} IP address(es)"
    extra = {**counts, "netbox_version": ver}
    _x(
        "UPDATE netbox_connections SET last_sync_ts=?, last_sync_msg=?, summary=? WHERE id=?",
        (now(), msg, json.dumps(extra), c["id"]),
    )
    return True, msg, counts


# ---------------------------------------------------------------- settings UI (card on Device sources)
def panel(org):
    try:
        oid = None if int(org or 0) == 0 else int(org)
    except (TypeError, ValueError):
        return None
    c = get_conn(oid)
    v = {kk: vv for kk, vv in (c or {}).items() if kk != "secret_enc"}
    v["has_token"] = bool(secrets_of(c).get("token")) if c else False
    sites = (
        _q("SELECT name, slug, status, region, device_count, present FROM netbox_sites WHERE conn_id=? ORDER BY name", (c["id"],))
        if c
        else []
    )
    devs = (
        _q(
            "SELECT d.name, d.serial, d.device_type, d.manufacturer, d.role, d.site_name, d.primary_ip, d.status, d.present, d.asset_id "
            "FROM netbox_devices d WHERE d.conn_id=? ORDER BY d.name",
            (c["id"],),
        )
        if c
        else []
    )
    pfxs = (
        _q(
            "SELECT prefix, site_name, vrf, vlan_id, status, role, description, present, subnet_id "
            "FROM netbox_prefixes WHERE conn_id=? ORDER BY prefix",
            (c["id"],),
        )
        if c
        else []
    )
    return {
        "c": v if c else None,
        "schemes": list(AUTH_SCHEMES.items()),
        "sites": sites,
        "devices": devs,
        "prefixes": pfxs,
    }


def _save_secret(c, token):
    from .. import cloud
    s = secrets_of(c)
    if token:
        s["token"] = token
    return cloud.enc(s) if s else None


@router.post("/integrations/netbox/save")
def netbox_save(
    u=Depends(user),
    org_id: str = Form("0"),
    enabled: str = Form(""),
    base_url: str = Form(""),
    auth_scheme: str = Form("auto"),
    api_token: str = Form(""),
    verify_tls: str = Form(""),
    sync_ips: str = Form(""),
):
    oid = cd._authorize(u, org_id)
    sch = (auth_scheme or "auto").strip().lower()
    if sch not in AUTH_SCHEMES:
        return cd._back(org_id, "Not saved: unknown NetBox authentication scheme")
    try:
        base = normalize_base(base_url) if base_url.strip() else ""
    except ValueError as e:
        return cd._back(org_id, "Not saved: " + str(e))
    c = get_conn(oid)
    if enabled and not base:
        return cd._back(org_id, "Not saved: a NetBox server URL is required to turn the connection on")
    sec = _save_secret(c, api_token.strip())
    if enabled and not sec:
        return cd._back(org_id, "Not saved: an API token is required to turn the connection on")
    vals = (
        1 if enabled else 0,
        base or None,
        sch,
        sec,
        1 if verify_tls else 0,
        1 if sync_ips else 0,
        now(),
        u["username"],
    )
    if c:
        _x(
            "UPDATE netbox_connections SET enabled=?, base_url=?, auth_scheme=?, secret_enc=?, verify_tls=?, sync_ips=?, updated=?, updated_by=? WHERE id=?",
            vals + (c["id"],),
        )
    else:
        _x(
            "INSERT INTO netbox_connections(enabled,base_url,auth_scheme,secret_enc,verify_tls,sync_ips,updated,updated_by,scope_key,org_id) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            vals + (scope_key(oid), oid),
        )
    audit(
        u,
        f"netbox: settings saved for {scope_key(oid)} (on={1 if enabled else 0}, scheme={sch}, verify_tls={1 if verify_tls else 0}{', token changed' if api_token.strip() else ''})",
    )
    return cd._back(org_id, "NetBox settings saved")


@router.post("/integrations/netbox/test")
def netbox_test(u=Depends(user), org_id: str = Form("0")):
    oid = cd._authorize(u, org_id)
    c = get_conn(oid)
    if not c or not c.get("base_url"):
        return cd._back(org_id, "Save the NetBox connection first")
    ok, m = test_connection(c)
    _x(
        "UPDATE netbox_connections SET last_test_ts=?, last_test_ok=?, last_test_msg=? WHERE id=?",
        (now(), 1 if ok else 0, m[:300], c["id"]),
    )
    audit(u, f"netbox: test connection for {scope_key(oid)} {'ok' if ok else 'failed'}")
    return cd._back(org_id, ("NetBox test OK: " if ok else "NetBox test FAILED: ") + m)


@router.post("/integrations/netbox/sync")
def netbox_sync(u=Depends(user), org_id: str = Form("0")):
    oid = cd._authorize(u, org_id)
    c = get_conn(oid)
    if not c or not c.get("enabled"):
        return cd._back(org_id, "Turn the NetBox connection on first")
    if not _RUN.acquire(timeout=60):
        return cd._back(org_id, "A NetBox sync is already running; try again in a minute")
    try:
        ok, m, _ = sync(c, who=u["username"])
    finally:
        _RUN.release()
    audit(u, f"netbox: sync for {scope_key(oid)} {'ok' if ok else 'failed'}")
    return cd._back(org_id, ("NetBox sync done: " if ok else "NetBox sync failed: ") + m)


@router.post("/integrations/netbox/delete")
def netbox_delete(u=Depends(user), org_id: str = Form("0")):
    oid = cd._authorize(u, org_id)
    c = get_conn(oid)
    if not c:
        return cd._back(org_id, "Nothing to remove")
    _x(
        "UPDATE netbox_connections SET enabled=0, secret_enc=NULL, updated=?, updated_by=? WHERE id=?",
        (now(), u["username"], c["id"]),
    )
    audit(u, f"netbox: disconnected {scope_key(oid)} (API token erased; synced assets and subnets kept)")
    return cd._back(
        org_id,
        "NetBox disconnected: the connection is off and the saved API token was erased (synced assets and subnets are kept)",
    )


# ---------------------------------------------------------------- read-only /api/v1 endpoints
COLS_SITES = [
    ("id", "Row number", "int"),
    ("remote_id", "NetBox site ID"),
    ("org_id", "Customer ID", "int"),
    ("name", "Site name"),
    ("slug", "Slug"),
    ("status", "Status"),
    ("region", "Region"),
    ("facility", "Facility"),
    ("device_count", "Devices", "int"),
    ("present", "Present in last sync", "bool"),
    ("updated", "Last synced", "datetime"),
]
COLS_DEVICES = [
    ("id", "Row number", "int"),
    ("remote_id", "NetBox device ID"),
    ("org_id", "Customer ID", "int"),
    ("asset_id", "MMIT asset ID", "int"),
    ("name", "Device name"),
    ("serial", "Serial"),
    ("device_type", "Model"),
    ("manufacturer", "Vendor"),
    ("role", "Role"),
    ("site_name", "Site"),
    ("primary_ip", "Primary IP"),
    ("status", "Status"),
    ("present", "Present in last sync", "bool"),
    ("updated", "Last synced", "datetime"),
]
COLS_PREFIXES = [
    ("id", "Row number", "int"),
    ("remote_id", "NetBox prefix ID"),
    ("org_id", "Customer ID", "int"),
    ("subnet_id", "MMIT subnet ID", "int"),
    ("prefix", "CIDR prefix"),
    ("site_name", "Site"),
    ("vrf", "VRF"),
    ("vlan_id", "VLAN ID", "int"),
    ("vlan_name", "VLAN name"),
    ("status", "Status"),
    ("role", "Role"),
    ("description", "Description"),
    ("present", "Present in last sync", "bool"),
    ("updated", "Last synced", "datetime"),
]


def _allowed_orgs(tok):
    return sorted({int(i) for i in (tok.get("allowed") or [])})


@router.get("/api/v1/netbox/sites")
def api_netbox_sites(request: Request):
    from . import apiq, tenancy as ten

    tok = ten.api_auth(request, "inventory:read")
    ids = _allowed_orgs(tok)
    if not ids:
        rows = []
    else:
        raw = _q("SELECT * FROM netbox_sites WHERE org_id IS NOT NULL AND org_id IN (SELECT value FROM json_each(?)) ORDER BY name, remote_id", (json.dumps(list(ids)),))
        rows = [
            {
                "id": idx,
                "remote_id": r["remote_id"],
                "org_id": r["org_id"],
                "name": r["name"],
                "slug": r["slug"],
                "status": r["status"],
                "region": r["region"],
                "facility": r["facility"],
                "device_count": r["device_count"],
                "present": bool(r["present"]),
                "updated": r["updated"],
            }
            for idx, r in enumerate(raw, 1)
        ]
    return apiq.listing_py(request, tok, "NetBox sites", rows, COLS_SITES, tuple(c[0] for c in COLS_SITES))


@router.get("/api/v1/netbox/devices")
def api_netbox_devices(request: Request):
    from . import apiq, tenancy as ten

    tok = ten.api_auth(request, "inventory:read")
    ids = _allowed_orgs(tok)
    if not ids:
        rows = []
    else:
        raw = _q("SELECT * FROM netbox_devices WHERE org_id IS NOT NULL AND org_id IN (SELECT value FROM json_each(?)) ORDER BY name, remote_id", (json.dumps(list(ids)),))
        rows = [
            {
                "id": idx,
                "remote_id": r["remote_id"],
                "org_id": r["org_id"],
                "asset_id": r["asset_id"],
                "name": r["name"],
                "serial": r["serial"],
                "device_type": r["device_type"],
                "manufacturer": r["manufacturer"],
                "role": r["role"],
                "site_name": r["site_name"],
                "primary_ip": r["primary_ip"],
                "status": r["status"],
                "present": bool(r["present"]),
                "updated": r["updated"],
            }
            for idx, r in enumerate(raw, 1)
        ]
    return apiq.listing_py(request, tok, "NetBox devices", rows, COLS_DEVICES, tuple(c[0] for c in COLS_DEVICES))


@router.get("/api/v1/netbox/prefixes")
def api_netbox_prefixes(request: Request):
    from . import apiq, tenancy as ten

    tok = ten.api_auth(request, "ipam:read")
    ids = _allowed_orgs(tok)
    if not ids:
        rows = []
    else:
        raw = _q("SELECT * FROM netbox_prefixes WHERE org_id IS NOT NULL AND org_id IN (SELECT value FROM json_each(?)) ORDER BY prefix, remote_id", (json.dumps(list(ids)),))
        rows = [
            {
                "id": idx,
                "remote_id": r["remote_id"],
                "org_id": r["org_id"],
                "subnet_id": r["subnet_id"],
                "prefix": r["prefix"],
                "site_name": r["site_name"],
                "vrf": r["vrf"],
                "vlan_id": r["vlan_id"],
                "vlan_name": r["vlan_name"],
                "status": r["status"],
                "role": r["role"],
                "description": r["description"],
                "present": bool(r["present"]),
                "updated": r["updated"],
            }
            for idx, r in enumerate(raw, 1)
        ]
    return apiq.listing_py(request, tok, "NetBox prefixes", rows, COLS_PREFIXES, tuple(c[0] for c in COLS_PREFIXES))


# ── Pillar 111: NetBox DCIM/IPAM Source-of-Truth Sync Hygiene Auditor ─────────

def audit_netbox_sync_hygiene(*, top_n: int = 25) -> dict:
    """Audit netbox_connections and netbox_devices for disabled TLS verification, failed connectivity tests, and unlinked present devices."""
    from datetime import datetime, timezone
    from ..db import q as _q
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        conns = [dict(r) for r in _q("SELECT id, scope_key, base_url, verify_tls, last_test_ok, last_sync_ts FROM netbox_connections WHERE enabled=1 LIMIT 100")]
    except Exception:
        conns = []
    try:
        unlinked = [dict(r) for r in _q("SELECT conn_id, remote_id, name, site_name, primary_ip FROM netbox_devices WHERE present=1 AND asset_id IS NULL LIMIT 500")]
    except Exception:
        unlinked = []
    no_tls = [c for c in conns if int(c.get("verify_tls") or 0) == 0]
    failed_test = [c for c in conns if c.get("last_test_ok") is not None and int(c.get("last_test_ok") or 0) == 0]
    never_synced = [c for c in conns if not (c.get("last_sync_ts") or "").strip()]
    findings = []
    for c in no_tls[:top_n]:
        findings.append({
            "severity": "high",
            "category": "netbox_tls_verify_disabled",
            "conn_id": c.get("id"),
            "detail": f"NetBox connection #{c.get('id')} ({c.get('base_url')}) has TLS verification disabled.",
        })
    for c in failed_test[:top_n]:
        findings.append({
            "severity": "high",
            "category": "netbox_connectivity_test_failed",
            "conn_id": c.get("id"),
            "detail": f"NetBox connection #{c.get('id')} failed its last connectivity test.",
        })
    for c in never_synced[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "netbox_never_synced",
            "conn_id": c.get("id"),
            "detail": f"Enabled NetBox connection #{c.get('id')} has never completed a sync.",
        })
    if unlinked:
        findings.append({
            "severity": "low",
            "category": "netbox_unlinked_devices",
            "detail": f"{len(unlinked)} present NetBox device(s) are not linked to an MMIT asset_id.",
        })
    score = 100
    score -= min(35, len(no_tls) * 20)
    score -= min(35, len(failed_test) * 20)
    score -= min(20, len(never_synced) * 10)
    score -= min(10, 10 if unlinked else 0)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.netbox_sync_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "enabled_connections": len(conns),
            "tls_verify_disabled": len(no_tls),
            "failed_test_connections": len(failed_test),
            "never_synced_connections": len(never_synced),
            "unlinked_devices": len(unlinked),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/netbox-sync-hygiene-audit")
def api_netbox_sync_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_netbox_sync_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# NetBox DCIM/IPAM Source-of-Truth Sync Hygiene ({data['grade']} / {data['score']})",
            f"- Enabled Connections: {sm['enabled_connections']} | TLS Unverified: {sm['tls_verify_disabled']} | Failed Tests: {sm['failed_test_connections']} | Unlinked Devices: {sm['unlinked_devices']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
