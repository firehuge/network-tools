"""Cisco Catalyst Center (DNA Center) and Cisco SD-WAN (vManage) read-only connectors.

Settings live on the Device sources page (Admin > Connections > Device sources), one connection per customer per kind plus one
platform connection for records with no customer. No new menu page or tab is added.

* Catalyst Center: token login (POST /dna/system/api/v1/auth/token, Basic auth), then GET only: network devices, sites,
  interfaces and device compliance.
* SD-WAN vManage: session login (POST /j_security_check) plus the XSRF token (GET /dataservice/client/token), then GET only:
  devices, controllers, WAN edges, templates, certificate list and certificate summary.
* Synced devices go into the existing asset inventory (assets) of the connection's customer, matched on the stored mapping, then
  serial, inside that customer only. Source metadata goes to cmdb_facts / cmdb_field_src, so values typed by hand are kept.
* SD-WAN certificate expiry is stored in the monitored certificates table (source 'sdwan'), so it shows in Expiring soon and
  raises the normal CERT_EXPIRING / CERT_EXPIRED alerts for the owning customer.
* Credentials are encrypted at rest with MMIT's key ring (cloud.enc / keyvault). Passwords are never shown, logged or audited.
* URL policy: https only, no credentials in the URL, no link-local / metadata addresses. Plain http only for a loopback test mock
  when MMIT_CISCO_ALLOW_LOOPBACK=1. Redirects are never followed. TLS verification is on unless explicitly turned off.
Nothing here writes to Catalyst Center or vManage: the only POSTs are the two login calls."""
import base64, datetime as dt, ipaddress, json, logging, re, threading
from urllib.parse import urlsplit, urlencode
import httpx
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse
from ..db import conn, now
from ..main import user, audit
from ..main_p2 import go

router = APIRouter()
log = logging.getLogger("mmit.cisco")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cisco_connections(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, scope_key TEXT NOT NULL, org_id INTEGER,
  enabled INTEGER DEFAULT 0, base_url TEXT, username TEXT, secret_enc TEXT, verify_tls INTEGER DEFAULT 1,
  last_test_ts TEXT, last_test_ok INTEGER, last_test_msg TEXT, last_sync_ts TEXT, last_sync_msg TEXT, summary TEXT,
  updated TEXT, updated_by TEXT, UNIQUE(kind, scope_key));
CREATE TABLE IF NOT EXISTS cisco_devices(conn_id INTEGER NOT NULL, remote_id TEXT NOT NULL, asset_id INTEGER, serial TEXT, name TEXT,
  present INTEGER DEFAULT 1, updated TEXT, PRIMARY KEY(conn_id, remote_id));
CREATE INDEX IF NOT EXISTS ix_cisco_dev_asset ON cisco_devices(asset_id);
"""
KINDS = {"dnac": "Cisco Catalyst Center", "sdwan": "Cisco SD-WAN (vManage)"}
# About > Supported devices (controller APIs, read-only; SD-WAN certificate expiry feeds Expiring soon)
SUPPORTED_ROWS = ({"label": "Cisco Catalyst Center (DNA Center; controller API, read-only)", "monitoring": "REST API", "backup": "", "rules": "",
                   "harden": "", "certs": ""},
                  {"label": "Cisco SD-WAN (vManage; controller API, read-only)", "monitoring": "REST API", "backup": "", "rules": "", "harden": "",
                   "certs": "Yes"})
_RUN = threading.Lock()


class CiscoError(RuntimeError):
    """A failed call. status 0 = network / TLS / timeout. The message is safe to show: secrets are scrubbed."""
    def __init__(self, status, message):
        super().__init__(message); self.status = int(status or 0); self.message = message


def migrate():
    pass


# ---------------------------------------------------------------- database (raw: callers authorize first, background has no scope)
def _q(sql, args=()):
    with conn() as c: return [dict(r) for r in c.execute(sql, args).fetchall()]


def _one(sql, args=()):
    r = _q(sql, args); return r[0] if r else None


def _x(sql, args=()):
    with conn() as c:
        cur = c.execute(sql, args); return cur.lastrowid, cur.rowcount


def scope_key(org_id): return "platform" if org_id is None else f"org:{int(org_id)}"


def get_conn(kind, org_id):
    if kind not in KINDS: raise ValueError("unknown connector")
    return _one("SELECT * FROM cisco_connections WHERE kind=? AND scope_key=?", (kind, scope_key(org_id)))


def secrets_of(c):
    if not c or not c.get("secret_enc"): return {}
    from .. import cloud
    try: return cloud.dec(c["secret_enc"])
    except Exception: return {}


def _clean(v, n=200):
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(v if v is not None else "")).strip()[:n]


# ---------------------------------------------------------------- URL policy (SSRF)
def _loopback(host):
    if host == "localhost": return True
    try: return ipaddress.ip_address(host).is_loopback
    except ValueError: return False


def allow_loopback():
    import os
    return os.environ.get("MMIT_CISCO_ALLOW_LOOPBACK") == "1"


def normalize_base(url):
    """-> 'https://host[:port]'. Raises ValueError with a plain reason."""
    u = (url or "").strip().rstrip("/")
    if not u: raise ValueError("Server URL is required")
    if "://" not in u: u = "https://" + u
    p = urlsplit(u)
    host = (p.hostname or "").lower()
    if not host: raise ValueError("Server URL has no host name")
    if p.username or p.password: raise ValueError("Do not put a user name or password in the URL")
    if p.path not in ("", "/") or p.query or p.fragment: raise ValueError("Server URL must be only the scheme, host and optional port")
    if not re.match(r"^[a-z0-9.\-:]+$", host): raise ValueError("Server URL host name is not valid")
    try: ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError: ip = None
    if ip is not None and (ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved):
        raise ValueError("Server URL points at a link-local, multicast or reserved address, which is not allowed")
    if p.scheme == "http":
        if not (_loopback(host) and allow_loopback()): raise ValueError("Server URL must use https://")
    elif p.scheme != "https":
        raise ValueError("Server URL must use https://")
    try: port = p.port
    except ValueError: raise ValueError("Server URL port is not valid")
    h = f"[{host}]" if ":" in host else host
    return f"{p.scheme}://{h}" + (f":{port}" if port else "")


# ---------------------------------------------------------------- HTTP base
class _Base:
    label = "Cisco"

    def __init__(self, base_url, username, password, verify=True, timeout=20, transport=None):
        self.base = normalize_base(base_url)
        self._user, self._pw = username or "", password or ""
        self.verify = bool(verify)
        kw = {"transport": transport} if transport is not None else {}
        self._c = httpx.Client(timeout=timeout, follow_redirects=False, verify=self.verify,
                               headers={"Accept": "application/json", "User-Agent": "MMIT-Cisco-ReadOnly/1"}, **kw)
        self.logged_in = False

    def __repr__(self): return f"<{type(self).__name__} {self.base}>"
    def close(self):
        try: self._c.close()
        except Exception: pass
    def __enter__(self): return self
    def __exit__(self, *a): self.close()

    def scrub(self, text):
        t = str(text or "")
        for s in (self._pw, getattr(self, "token", None), getattr(self, "xsrf", None)):
            if s and len(s) >= 3: t = t.replace(s, "***")
        return t

    def _send(self, method, path, **kw):
        url = self.base + path
        try: r = self._c.request(method, url, **kw)
        except httpx.TimeoutException: raise CiscoError(0, f"{self.label} timed out")
        except httpx.ConnectError as e:
            msg = str(e)
            why = "TLS certificate check failed (turn off verification only for a known self-signed lab server)" if "CERTIFICATE_VERIFY_FAILED" in msg or "certificate verify failed" in msg else f"unreachable ({type(e).__name__})"
            raise CiscoError(0, f"{self.label} {why}")
        except httpx.HTTPError as e: raise CiscoError(0, f"{self.label} connection error ({type(e).__name__})")
        except Exception as e: raise CiscoError(0, f"{self.label} connection error ({type(e).__name__})")
        if r.status_code in (301, 302, 303, 307, 308):
            raise CiscoError(r.status_code, f"{self.label} redirected the request (usually a login page or a wrong URL); redirects are not followed")
        return r

    def _json(self, r, what):
        if r.status_code in (401, 403): raise CiscoError(r.status_code, f"{self.label} refused access to {what} (HTTP {r.status_code})")
        if r.status_code >= 400: raise CiscoError(r.status_code, f"{self.label} {what} failed (HTTP {r.status_code})")
        try: return r.json()
        except ValueError: raise CiscoError(r.status_code, f"{self.label} {what} returned non-JSON (usually a login page)")

    def get(self, path, params=None):
        if not self.logged_in: self.login()
        return self._get(path, params)


# ---------------------------------------------------------------- Catalyst Center
class DnacClient(_Base):
    label = "Catalyst Center"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw); self.token = None

    def login(self):
        basic = base64.b64encode(f"{self._user}:{self._pw}".encode()).decode()
        r = self._send("POST", "/dna/system/api/v1/auth/token", headers={"Authorization": "Basic " + basic})
        if r.status_code in (401, 403): raise CiscoError(r.status_code, f"Catalyst Center refused the login (HTTP {r.status_code}): check the user name and password")
        tok = (self._json(r, "token login") or {}).get("Token") if r.status_code < 400 else None
        if not tok: raise CiscoError(r.status_code, "Catalyst Center login returned no token")
        self.token = tok; self.logged_in = True

    def _get(self, path, params=None):
        r = self._send("GET", path, params=params, headers={"X-Auth-Token": self.token})
        if r.status_code == 401:   # token expired: log in once more
            self.logged_in = False; self.login()
            r = self._send("GET", path, params=params, headers={"X-Auth-Token": self.token})
        return self._json(r, path)

    def _resp(self, path, params=None):
        d = self.get(path, params)
        v = d.get("response") if isinstance(d, dict) else d
        return v if isinstance(v, list) else []

    def devices(self): return self._resp("/dna/intent/api/v1/network-device")
    def sites(self): return self._resp("/dna/intent/api/v1/site")
    def interfaces(self): return self._resp("/dna/intent/api/v1/interface")

    def site_members(self, site_id):
        """Device ids assigned to one site (GET /dna/intent/api/v1/membership/<site id>)."""
        d = self.get(f"/dna/intent/api/v1/membership/{site_id}")
        out = []
        for grp in (d.get("device") or []) if isinstance(d, dict) else []:
            for x in (grp.get("response") or []) if isinstance(grp, dict) else []:
                if x.get("instanceUuid") or x.get("id"): out.append(x.get("instanceUuid") or x.get("id"))
        return out

    def compliance(self):
        try: return self._resp("/dna/intent/api/v1/compliance")
        except CiscoError as e:
            if e.status in (0, 401, 403): raise
            return []


MAX_SITES = 200
DNAC_TYPES = (("switch", "Switch"), ("router", "Router"), ("wireless controller", "Wireless Controller"), ("unified ap", "Access Point"),
              ("access point", "Access Point"), ("firewall", "Firewall"))


def dnac_type(d):
    t = " ".join(str(d.get(k) or "") for k in ("family", "type")).lower()
    for k, v in DNAC_TYPES:
        if k in t: return v
    return "Network Device"


def dnac_status(d):
    s = str(d.get("reachabilityStatus") or "").lower()
    return "up" if s == "reachable" else "down" if s in ("unreachable", "ping unreachable") else "unknown"


def dnac_assets(devices, sites=(), interfaces=(), compliance=(), members=None):
    """Raw Catalyst Center lists -> normalized device dicts (pure; no network, no DB)."""
    site_of = {}
    for s in sites or ():
        for did in ((s.get("additionalInfo") or [{}])[0].get("attributes", {}) or {}).get("deviceIds", []) if isinstance(s.get("additionalInfo"), list) else []:
            site_of[did] = s.get("name")
    ifc = {}
    for i in interfaces or ():
        did = i.get("deviceId")
        if not did: continue
        up = str(i.get("status") or "").lower() == "up" and str(i.get("adminStatus") or "up").lower() == "up"
        a = ifc.setdefault(did, [0, 0]); a[0 if up else 1] += 1
    for sid, ids in (members or {}).items():
        for did in ids: site_of.setdefault(did, sid)
    comp = {}
    for c in compliance or ():
        if c.get("deviceUuid"): comp[c["deviceUuid"]] = _clean(c.get("complianceStatus"), 40)
    out = []
    for d in devices or ():
        rid = _clean(d.get("id") or d.get("instanceUuid"), 80)
        if not rid: continue
        facts = {"catalyst_center_id": rid, "role": _clean(d.get("role"), 40), "family": _clean(d.get("family"), 60),
                 "platform": _clean(d.get("platformId"), 80), "mac": _clean(d.get("macAddress"), 20),
                 "reachability": _clean(d.get("reachabilityStatus"), 40), "uptime": _clean(d.get("upTime"), 60),
                 "software_type": _clean(d.get("softwareType"), 40)}
        if rid in comp: facts["compliance"] = comp[rid]
        if rid in ifc: facts["interfaces_up_down"] = f"{ifc[rid][0]}/{ifc[rid][1]}"
        out.append({"remote_id": rid, "name": _clean(d.get("hostname"), 80) or rid, "type": dnac_type(d), "vendor": "Cisco",
                    "model": _clean(d.get("platformId"), 60), "os_version": _clean(d.get("softwareVersion"), 80),
                    "serial": _clean(d.get("serialNumber"), 60).split(",")[0].strip(), "ip": _clean(d.get("managementIpAddress"), 45),
                    "site": _clean(site_of.get(rid) or d.get("location"), 80), "status": dnac_status(d), "facts": facts,
                    "ifaces": ifc.get(rid)})
    return out


def dnac_collect(cl):
    devs = cl.devices()
    def opt(fn):
        try: return fn()
        except CiscoError: return []
    sites = opt(cl.sites); members = {}
    for s in sites[:MAX_SITES]:
        sid = s.get("id")
        if not sid or not re.fullmatch(r"[0-9A-Za-z-]{1,64}", str(sid)): continue
        try: members[s.get("siteNameHierarchy") or s.get("name")] = cl.site_members(sid)
        except CiscoError: pass
    return dnac_assets(devs, sites, opt(cl.interfaces), opt(cl.compliance), members), {"devices": len(devs), "sites": len(sites)}


# ---------------------------------------------------------------- asset upsert (shared)
def upsert_asset(c, d, source, tag, who="system"):
    """Upsert one device into assets of the connection's customer. -> (asset id, created)"""
    from . import cmdbsync as cs
    oid = c.get("org_id")
    row = _one("SELECT asset_id FROM cisco_devices WHERE conn_id=? AND remote_id=?", (c["id"], d["remote_id"]))
    a = _one("SELECT * FROM assets WHERE id=?", (row["asset_id"],)) if row and row.get("asset_id") else None
    if a and a.get("org_id") != oid: a = None                      # never reuse another customer's asset
    if not a and d.get("serial"):
        a = _one("SELECT * FROM assets WHERE serial=? AND org_id IS ? AND COALESCE(serial,'')!='' ORDER BY id LIMIT 1", (d["serial"], oid))
    fields = ("model", "os_version", "serial", "ip")
    if not a:
        aid, _ = _x("INSERT INTO assets(name,type,vendor,model,serial,ip,site,os_version,status,org_id,tags,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (d["name"], d["type"], d["vendor"], d["model"] or None, d["serial"] or None, d["ip"] or None, d.get("site") or None,
                     d["os_version"] or None, d["status"], oid, tag, now() if d["status"] == "up" else None))
        for f in fields:
            if d.get(f): cs.record_auto(aid, f, d[f][:80], source)
        created = True
    else:
        aid, created = a["id"], False
        for f in fields:
            if d.get(f): cs.set_field(aid, f, d[f][:80], source)
        if not (a.get("vendor") or "").strip(): _x("UPDATE assets SET vendor=? WHERE id=?", (d["vendor"], aid))
        if not (a.get("site") or "").strip() and d.get("site"): _x("UPDATE assets SET site=? WHERE id=?", (d["site"], aid))
        tags = [t for t in (a.get("tags") or "").split(",") if t.strip()]
        if tag not in tags: _x("UPDATE assets SET tags=? WHERE id=?", (",".join(tags + [tag]), aid))
        _x("UPDATE assets SET status=?, last_seen=CASE WHEN ?='up' THEN ? ELSE last_seen END WHERE id=?", (d["status"], d["status"], now(), aid))
    if d.get("ifaces"):
        _x("UPDATE assets SET iface_up=?, iface_down=? WHERE id=?", (d["ifaces"][0], d["ifaces"][1], aid))
    for k, v in (d.get("facts") or {}).items():
        if v not in (None, ""): cs.set_fact(aid, source, k, _clean(v, 200))
    cs.set_fact(aid, source, "hostname", d["name"])
    _x("INSERT INTO cisco_devices(conn_id,remote_id,asset_id,serial,name,present,updated) VALUES(?,?,?,?,?,1,?) ON CONFLICT(conn_id,remote_id) DO UPDATE SET "
       "asset_id=excluded.asset_id, serial=excluded.serial, name=excluded.name, present=1, updated=excluded.updated",
       (c["id"], d["remote_id"], aid, d.get("serial") or None, d["name"], now()))
    return aid, created


def mark_missing(c, seen):
    if seen:
        _x("UPDATE cisco_devices SET present=0 WHERE conn_id=? AND remote_id NOT IN (SELECT value FROM json_each(?))", (c["id"], json.dumps(list(seen))))
    else:
        _x("UPDATE cisco_devices SET present=0 WHERE conn_id=?", (c["id"],))


# ---------------------------------------------------------------- client factory / sync
def client_for(c, transport=None):
    from . import cisco_sdwan
    s = secrets_of(c)
    cls = DnacClient if c["kind"] == "dnac" else cisco_sdwan.VManageClient
    return cls(c.get("base_url") or "", c.get("username") or "", s.get("password", ""), verify=bool(c.get("verify_tls", 1)), transport=transport)


def test_connection(c, transport=None):
    try:
        with client_for(c, transport) as cl:
            cl.login()
            if c["kind"] == "dnac": n = len(cl.devices()); msg = f"login OK; {n} network device(s) visible"
            else: n = len(cl.devices()); msg = f"login OK; {n} device(s) visible"
        return True, msg
    except (CiscoError, ValueError) as e:
        return False, getattr(e, "message", str(e))
    except Exception as e:
        return False, f"connection failed ({type(e).__name__})"


def sync(c, transport=None, who="system"):
    """Read the controller and upsert assets (and SD-WAN certificates). -> (ok, message, counts)"""
    from . import cisco_sdwan
    counts = {"seen": 0, "created": 0, "updated": 0, "certs": 0}
    try:
        with client_for(c, transport) as cl:
            if c["kind"] == "dnac":
                devs, extra = dnac_collect(cl); certs = []
            else:
                devs, extra = cisco_sdwan.sdwan_collect(cl); certs = cisco_sdwan.certificates(cl)
    except Exception as e:
        msg = e.message if isinstance(e, CiscoError) else str(e) if isinstance(e, ValueError) else f"sync failed ({type(e).__name__})"
        _x("UPDATE cisco_connections SET last_sync_ts=?, last_sync_msg=? WHERE id=?", (now(), ("failed: " + msg)[:400], c["id"]))
        return False, msg, counts
    src, tag = ("catalyst-center", "catalyst-center") if c["kind"] == "dnac" else ("sdwan", "sdwan")
    ids = {}
    for d in devs:
        aid, created = upsert_asset(c, d, src, tag, who)
        ids[d["remote_id"]] = aid
        for k in ("uuid", "system_ip", "serial"):
            if d.get(k): ids.setdefault(str(d[k]), aid)
        counts["seen"] += 1; counts["created" if created else "updated"] += 1
    mark_missing(c, [d["remote_id"] for d in devs])
    if c["kind"] == "sdwan":
        counts["certs"] = cisco_sdwan.store_certs(c, certs, ids)
    msg = f"{counts['seen']} device(s): {counts['created']} new, {counts['updated']} updated" + (f"; {counts['certs']} certificate(s)" if c["kind"] == "sdwan" else "")
    _x("UPDATE cisco_connections SET last_sync_ts=?, last_sync_msg=?, summary=? WHERE id=?", (now(), msg, json.dumps({**counts, **extra}), c["id"]))
    return True, msg, counts


# ---------------------------------------------------------------- settings UI (section on the existing External ticket sync page)
def _orgs_for(u):
    from . import tenancy as ten
    out = [(0, "Platform (records with no customer)")] if u.get("is_platform_admin") else []
    ids = ten.admin_orgs(u)
    names = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    out += sorted(((i, names.get(i, f"org {i}")) for i in ids if i in names), key=lambda x: x[1].casefold())
    return out


def _authorize(u, org):
    from . import tenancy as ten
    try: org = int(org or 0)
    except (TypeError, ValueError): raise HTTPException(400, "Bad organization")
    oid = None if org == 0 else org
    if not ten._can(u, oid): raise HTTPException(403, "Cisco connector settings are for that customer's tenant admin or a global admin")
    if oid is not None and not _one("SELECT id FROM orgs WHERE id=?", (oid,)): raise HTTPException(404, "No such customer")
    return oid


def _kind(kind):
    if kind not in KINDS: raise HTTPException(404, "Unknown connector")
    return kind


def panel(org):
    """View data for the Cisco cards on the Device sources page (the page authorizes the user first)."""
    try: oid = None if int(org or 0) == 0 else int(org)
    except (TypeError, ValueError): return []
    out = []
    for k, label in KINDS.items():
        c = get_conn(k, oid)
        v = {kk: vv for kk, vv in (c or {}).items() if kk != "secret_enc"}
        v["has_password"] = bool(secrets_of(c).get("password")) if c else False
        v["devices"] = _q("SELECT d.name, d.serial, d.present, d.asset_id FROM cisco_devices d WHERE d.conn_id=? ORDER BY d.name", (c["id"],)) if c else []
        out.append({"kind": k, "label": label, "c": v if c else None, "devices": v["devices"]})
    return out


PAGE = "/integrations/device-sources"


def _back(org, msg):
    try: o = int(org or 0)
    except (TypeError, ValueError): o = 0
    return go(f"{PAGE}?org={o}", msg)


@router.get(PAGE, response_class=HTMLResponse)
def device_sources_page(request: Request, org: str = "", msg: str = "", u=Depends(user)):
    """Device sources (Admin > Connections): Catalyst Center and SD-WAN today; other controller sources can join later.
    Tenant admin of the selected customer or a global admin, same as the connector POST routes."""
    from ..main import render
    orgs = _orgs_for(u)
    if not orgs: raise HTTPException(403, "Device sources are for tenant admins and global admins")
    if org in ("", None): org = str(orgs[0][0])
    oid = _authorize(u, org)
    from . import juniper_mist
    return render(request, "device_sources.html", u, orgs=orgs, org=0 if oid is None else oid, sources=panel(oid if oid is not None else 0),
                  mist=juniper_mist.panel(oid if oid is not None else 0),
                  meraki=__import__("app.p4.meraki", fromlist=["panel"]).panel(oid if oid is not None else 0, request),
                  netbox=__import__("app.p4.netbox", fromlist=["panel"]).panel(oid if oid is not None else 0), msg=msg)


def _save_secret(c, password):
    from .. import cloud
    s = secrets_of(c)
    if password: s["password"] = password
    return cloud.enc(s) if s else None


@router.post("/integrations/cisco/{kind}/save")
def cisco_save(kind: str, u=Depends(user), org_id: str = Form("0"), enabled: str = Form(""), base_url: str = Form(""),
               username: str = Form(""), password: str = Form(""), verify_tls: str = Form("")):
    _kind(kind); oid = _authorize(u, org_id)
    try: base = normalize_base(base_url) if base_url.strip() else ""
    except ValueError as e: return _back(org_id, "Not saved: " + str(e))
    c = get_conn(kind, oid)
    if enabled and not base: return _back(org_id, "Not saved: a server URL is required to turn the connection on")
    sec = _save_secret(c, password.strip())
    if enabled and (not username.strip() or not sec): return _back(org_id, "Not saved: a user name and password are required to turn the connection on")
    vals = (1 if enabled else 0, base or None, _clean(username, 120) or None, sec, 1 if verify_tls else 0, now(), u["username"])
    if c: _x("UPDATE cisco_connections SET enabled=?, base_url=?, username=?, secret_enc=?, verify_tls=?, updated=?, updated_by=? WHERE id=?", vals + (c["id"],))
    else: _x("INSERT INTO cisco_connections(enabled,base_url,username,secret_enc,verify_tls,updated,updated_by,kind,scope_key,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)", vals + (kind, scope_key(oid), oid))
    audit(u, f"cisco {kind}: settings saved for {scope_key(oid)} (on={1 if enabled else 0}, verify_tls={1 if verify_tls else 0}{', password changed' if password.strip() else ''})")
    return _back(org_id, f"{KINDS[kind]} settings saved")


def _conn_or_back(kind, u, org_id):
    _kind(kind); oid = _authorize(u, org_id); c = get_conn(kind, oid)
    return oid, c


@router.post("/integrations/cisco/{kind}/test")
def cisco_test(kind: str, u=Depends(user), org_id: str = Form("0")):
    oid, c = _conn_or_back(kind, u, org_id)
    if not c or not c.get("base_url"): return _back(org_id, "Save the connection first")
    ok, m = test_connection(c)
    _x("UPDATE cisco_connections SET last_test_ts=?, last_test_ok=?, last_test_msg=? WHERE id=?", (now(), 1 if ok else 0, m[:300], c["id"]))
    audit(u, f"cisco {kind}: test connection for {scope_key(oid)} {'ok' if ok else 'failed'}")
    return _back(org_id, ("Test connection OK: " if ok else "Test connection FAILED: ") + m)


@router.post("/integrations/cisco/{kind}/sync")
def cisco_sync(kind: str, u=Depends(user), org_id: str = Form("0")):
    oid, c = _conn_or_back(kind, u, org_id)
    if not c or not c.get("enabled"): return _back(org_id, "Turn the connection on first")
    if not _RUN.acquire(timeout=60):
        return _back(org_id, "A sync is already running; try again in a minute")
    try: ok, m, _ = sync(c, who=u["username"])
    finally: _RUN.release()
    audit(u, f"cisco {kind}: sync for {scope_key(oid)} {'ok' if ok else 'failed'}")
    return _back(org_id, ("Sync done: " if ok else "Sync failed: ") + m)


@router.post("/integrations/cisco/{kind}/delete")
def cisco_delete(kind: str, u=Depends(user), org_id: str = Form("0")):
    oid, c = _conn_or_back(kind, u, org_id)
    if not c: return _back(org_id, "Nothing to remove")
    _x("UPDATE cisco_connections SET enabled=0, secret_enc=NULL, updated=?, updated_by=? WHERE id=?", (now(), u["username"], c["id"]))
    audit(u, f"cisco {kind}: disconnected {scope_key(oid)} (password erased; synced assets kept)")
    return _back(org_id, f"{KINDS[kind]} disconnected: the connection is off and the saved password was erased (synced assets are kept)")



# ── Pillar 131: Cisco Catalyst Center / DNAC Inventory & Sync Hygiene ─────────

def audit_cisco_dnac_sync_hygiene(*, top_n: int = 25) -> dict:
    """Audit cisco_connections and cisco_devices for disabled TLS verification, failed tests, and unlinked present devices."""
    from datetime import datetime, timezone
    from ..db import q as _q
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        conns = [dict(r) for r in _q("SELECT id, kind, scope_key, base_url, verify_tls, last_test_ok, last_sync_ts FROM cisco_connections WHERE enabled=1 LIMIT 100")]
    except Exception:
        conns = []
    try:
        unlinked = [dict(r) for r in _q("SELECT conn_id, remote_id, name, serial FROM cisco_devices WHERE present=1 AND asset_id IS NULL LIMIT 500")]
    except Exception:
        unlinked = []
    no_tls = [c for c in conns if int(c.get("verify_tls") or 0) == 0]
    failed_test = [c for c in conns if c.get("last_test_ok") is not None and int(c.get("last_test_ok") or 0) == 0]
    findings = []
    for c in no_tls[:top_n]:
        findings.append({
            "severity": "high",
            "category": "cisco_dnac_tls_verify_disabled",
            "conn_id": c.get("id"),
            "detail": f"Cisco {c.get('kind')} connection #{c.get('id')} ({c.get('base_url')}) has TLS verification disabled.",
        })
    for c in failed_test[:top_n]:
        findings.append({
            "severity": "high",
            "category": "cisco_dnac_test_failed",
            "conn_id": c.get("id"),
            "detail": f"Cisco {c.get('kind')} connection #{c.get('id')} failed its last connectivity test.",
        })
    if unlinked:
        findings.append({
            "severity": "low",
            "category": "cisco_dnac_unlinked_devices",
            "detail": f"{len(unlinked)} present Cisco controller device(s) are unlinked to an MMIT asset_id.",
        })
    score = 100
    score -= min(40, len(no_tls) * 20)
    score -= min(40, len(failed_test) * 20)
    score -= min(15, 15 if unlinked else 0)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.cisco_dnac_sync_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "enabled_connections": len(conns),
            "tls_verify_disabled": len(no_tls),
            "failed_test_connections": len(failed_test),
            "unlinked_devices": len(unlinked),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/cisco-dnac-sync-hygiene-audit")
def api_cisco_dnac_sync_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_cisco_dnac_sync_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Cisco Catalyst Center / DNAC Inventory & Sync Hygiene ({data['grade']} / {data['score']})",
            f"- Enabled: {sm['enabled_connections']} | TLS Unverified: {sm['tls_verify_disabled']} | Failed Tests: {sm['failed_test_connections']} | Unlinked Devices: {sm['unlinked_devices']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
