"""Juniper Mist read-only connector.

Settings live on the Device sources page (Admin > Connections > Device sources) as a "Juniper Mist (read-only)" card, one
connection per customer plus one platform connection for records with no customer. No new menu page or tab is added.

* Authentication is an API token only (Authorization: Token <api_token>). Mist no longer accepts user name / password API logins.
* Cloud region selector: Global 01 (api.mist.com), Global 02 (api.gc1.mist.com), Global 03 (api.ac2.mist.com),
  Global 04 (api.gc2.mist.com), EU (api.eu.mist.com), APAC (api.ac5.mist.com), or a custom HTTPS URL checked with the same
  policy as the Cisco connectors (https only, no credentials in the URL, no link-local / metadata addresses, redirects never
  followed, TLS verification on unless explicitly turned off).
* GET only: /api/v1/self, /api/v1/orgs/{org}/sites, /inventory, /stats/devices?type=all, /cert (org CA) and /ssl_proxy_cert,
  plus the RADSec CA certificates in /setting. Nothing here sends POST, PUT, PATCH or DELETE to Mist.
* Synced APs, switches and gateways go into the existing asset inventory (assets) of the connection's customer, matched on the
  stored mapping, then serial, inside that customer only. Source metadata goes to cmdb_facts / cmdb_field_src, so values typed
  by hand are kept.
* Org CA, SSL proxy and RADSec CA certificates are parsed with cryptography and stored in the monitored certificates table
  (source 'mist'), owned by the connection's customer, so they show in Expiring soon and raise the normal CERT_EXPIRING /
  CERT_EXPIRED alerts.
* The API token is encrypted at rest with MMIT's key ring (cloud.enc / keyvault). It is never shown, logged or audited.
"""
import datetime as dt, hashlib, json, logging, re, threading
import httpx
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from ..db import conn, now
from ..main import user, audit
from . import cisco_dnac as cd

router = APIRouter()
log = logging.getLogger("mmit.mist")

SCHEMA = """
CREATE TABLE IF NOT EXISTS mist_connections(id INTEGER PRIMARY KEY, scope_key TEXT NOT NULL UNIQUE, org_id INTEGER,
  enabled INTEGER DEFAULT 0, region TEXT, base_url TEXT, mist_org_id TEXT, secret_enc TEXT, verify_tls INTEGER DEFAULT 1,
  last_test_ts TEXT, last_test_ok INTEGER, last_test_msg TEXT, last_sync_ts TEXT, last_sync_msg TEXT, summary TEXT,
  updated TEXT, updated_by TEXT);
CREATE TABLE IF NOT EXISTS mist_devices(conn_id INTEGER NOT NULL, remote_id TEXT NOT NULL, asset_id INTEGER, serial TEXT, name TEXT,
  present INTEGER DEFAULT 1, updated TEXT, PRIMARY KEY(conn_id, remote_id));
CREATE INDEX IF NOT EXISTS ix_mist_dev_asset ON mist_devices(asset_id);
"""
LABEL = "Juniper Mist (read-only)"
REGIONS = {"global01": ("Global 01", "https://api.mist.com"), "global02": ("Global 02", "https://api.gc1.mist.com"),
           "global03": ("Global 03", "https://api.ac2.mist.com"), "global04": ("Global 04", "https://api.gc2.mist.com"),
           "eu": ("EU", "https://api.eu.mist.com"), "apac": ("APAC", "https://api.ac5.mist.com"), "custom": ("Custom HTTPS URL", "")}
SOURCE, TAG = "mist", "mist"
PAGE = "/integrations/device-sources"
# About > Supported devices (cloud-managed, read-only REST API; org certificates feed Expiring soon)
SUPPORTED_ROWS = ({"label": "Juniper Mist (APs, switches, gateways; cloud API, read-only)", "monitoring": "REST API", "backup": "", "rules": "", "harden": "",
                   "certs": "Yes"},)
_RUN = threading.Lock()
ORG_RE = re.compile(r"^[0-9A-Za-z-]{1,64}$")
PAGE_SIZE = 1000
MAX_PAGES = 50


class MistError(RuntimeError):
    """A failed call. status 0 = network / TLS / timeout. The message is safe to show: the token is scrubbed."""
    def __init__(self, status, message):
        super().__init__(message); self.status = int(status or 0); self.message = message


def migrate():
    pass


_q, _one, _x, _clean, scope_key = cd._q, cd._one, cd._x, cd._clean, cd.scope_key


def get_conn(org_id):
    return _one("SELECT * FROM mist_connections WHERE scope_key=?", (scope_key(org_id),))


def secrets_of(c):
    if not c or not c.get("secret_enc"): return {}
    from .. import cloud
    try: return cloud.dec(c["secret_enc"])
    except Exception: return {}


def resolve_base(region, custom_url=""):
    """Region key (+ custom URL) -> normalized https base URL. Raises ValueError with a plain reason."""
    region = (region or "global01").strip().lower()
    if region not in REGIONS: raise ValueError("Unknown Mist cloud region")
    if region == "custom":
        if not (custom_url or "").strip(): raise ValueError("A custom Mist URL is required when the region is Custom")
        return cd.normalize_base(custom_url)
    return REGIONS[region][1]


def check_org_id(v):
    v = (v or "").strip()
    if v and not ORG_RE.match(v): raise ValueError("Mist organization ID may only contain letters, digits and dashes")
    return v


# ---------------------------------------------------------------- HTTP client (GET only)
class MistClient:
    label = "Juniper Mist"

    def __init__(self, base_url, token, verify=True, timeout=20, transport=None):
        self.base = cd.normalize_base(base_url)
        self._tok = (token or "").strip()
        self.verify = bool(verify)
        kw = {"transport": transport} if transport is not None else {}
        self._c = httpx.Client(timeout=timeout, follow_redirects=False, verify=self.verify,
                               headers={"Accept": "application/json", "User-Agent": "MMIT-Mist-ReadOnly/1"}, **kw)

    def __repr__(self): return f"<{type(self).__name__} {self.base}>"
    def close(self):
        try: self._c.close()
        except Exception: pass
    def __enter__(self): return self
    def __exit__(self, *a): self.close()

    def scrub(self, text):
        t = str(text or "")
        if self._tok and len(self._tok) >= 3: t = t.replace(self._tok, "***")
        return t

    def get(self, path, params=None):
        """The only request method: HTTP GET with the token header."""
        if not self._tok: raise MistError(401, "Juniper Mist: no API token is saved")
        if not path.startswith("/api/v1/"): raise MistError(0, "Juniper Mist: unexpected API path")
        try:
            r = self._c.request("GET", self.base + path, params=params, headers={"Authorization": "Token " + self._tok})
        except httpx.TimeoutException: raise MistError(0, f"{self.label} timed out")
        except httpx.ConnectError as e:
            msg = str(e)
            why = "TLS certificate check failed (turn off verification only for a known self-signed lab server)" if "certificate verify failed" in msg.lower() else f"unreachable ({type(e).__name__})"
            raise MistError(0, f"{self.label} {why}")
        except Exception as e: raise MistError(0, f"{self.label} connection error ({type(e).__name__})")
        if r.status_code in (301, 302, 303, 307, 308):
            raise MistError(r.status_code, f"{self.label} redirected the request (usually a wrong region or URL); redirects are not followed")
        if r.status_code in (401, 403): raise MistError(r.status_code, f"{self.label} refused access to {path} (HTTP {r.status_code}): check the API token and its permissions")
        if r.status_code == 429: raise MistError(429, f"{self.label} rate limit reached (HTTP 429); try again later")
        if r.status_code >= 400: raise MistError(r.status_code, f"{self.label} {path} failed (HTTP {r.status_code})")
        try: return r.json()
        except ValueError: raise MistError(r.status_code, f"{self.label} {path} returned non-JSON")

    def get_all(self, path, params=None):
        out = []
        for page in range(1, MAX_PAGES + 1):
            d = self.get(path, {**(params or {}), "limit": PAGE_SIZE, "page": page})
            rows = d if isinstance(d, list) else (d.get("results") if isinstance(d, dict) else None)
            rows = rows if isinstance(rows, list) else []
            out += rows
            if len(rows) < PAGE_SIZE: break
        return out

    # endpoints
    def me(self): return self.get("/api/v1/self")

    def orgs(self):
        """Organizations the token can see, from /api/v1/self privileges. -> [(org_id, name)]"""
        d = self.me() or {}
        out, seen = [], set()
        for p in (d.get("privileges") or []) if isinstance(d, dict) else []:
            if not isinstance(p, dict): continue
            oid = _clean(p.get("org_id"), 64)
            if oid and ORG_RE.match(oid) and oid not in seen:
                seen.add(oid); out.append((oid, _clean(p.get("org_name") or p.get("name"), 80)))
        return out

    def sites(self, org): return self.get_all(f"/api/v1/orgs/{org}/sites")
    def inventory(self, org): return self.get_all(f"/api/v1/orgs/{org}/inventory")
    def stats(self, org): return self.get_all(f"/api/v1/orgs/{org}/stats/devices", {"type": "all"})

    def org_cert(self, org):
        try: return self.get(f"/api/v1/orgs/{org}/cert")
        except MistError as e:
            if e.status in (0, 401, 429): raise
            return {}

    def ssl_proxy_cert(self, org):
        try: return self.get(f"/api/v1/orgs/{org}/ssl_proxy_cert")
        except MistError as e:
            if e.status in (0, 401, 429): raise
            return {}

    def setting(self, org):
        try: return self.get(f"/api/v1/orgs/{org}/setting")
        except MistError as e:
            if e.status in (0, 401, 429): raise
            return {}


# ---------------------------------------------------------------- parsers (pure)
TYPES = {"ap": "Access Point", "switch": "Switch", "gateway": "Gateway"}


def _mac(v):
    s = re.sub(r"[^0-9a-f]", "", str(v or "").lower())
    return ":".join(s[i:i + 2] for i in range(0, 12, 2)) if len(s) == 12 else _clean(v, 20)


def site_names(sites):
    return {_clean(s.get("id"), 64): _clean(s.get("name"), 80) for s in sites or () if isinstance(s, dict) and s.get("id")}


def _norm(v): return re.sub(r"[^0-9a-z]", "", str(v or "").lower())


def _id_mac(v):
    """Mist device ids look like 00000000-0000-0000-1000-<mac>; -> the MAC part (normalized) or ''."""
    s = _norm(v)
    return s[-12:] if len(s) == 32 and s.startswith("00000000000000001000") else ""


def mist_assets(inventory, sites=(), stats=()):
    """Inventory + sites + device stats -> normalized device dicts (pure; no network, no DB)."""
    names = site_names(sites)
    st = {}
    for s in stats or ():
        if not isinstance(s, dict): continue
        for k in (_norm(s.get("mac")), _id_mac(s.get("id")), ("sn:" + _norm(s.get("serial"))) if s.get("serial") else ""):
            if k: st.setdefault(k, s)
    out, seen = [], set()
    for d in inventory or ():
        if not isinstance(d, dict): continue
        mac = re.sub(r"[^0-9a-f]", "", str(d.get("mac") or "").lower())
        rid = _clean(d.get("id"), 80) or mac or _clean(d.get("serial"), 60)
        if not rid or rid in seen: continue
        seen.add(rid)
        s = st.get(mac) or st.get(_id_mac(d.get("id"))) or (st.get("sn:" + _norm(d.get("serial"))) if d.get("serial") else None) or {}
        typ = str(d.get("type") or s.get("type") or "ap").lower()
        status_txt = str(s.get("status") or "").lower()
        if status_txt in ("connected", "up"): status = "up"
        elif status_txt in ("disconnected", "down", "offline"): status = "down"
        elif d.get("connected") is True: status = "up"
        elif d.get("connected") is False: status = "down"
        else: status = "unknown"
        sid = _clean(d.get("site_id") or s.get("site_id"), 64)
        name = _clean(d.get("name") or s.get("name") or d.get("hostname") or s.get("hostname"), 80) or (mac or rid)
        facts = {"mist_device_id": rid, "mist_type": typ, "mac": _mac(mac), "site_id": sid, "sku": _clean(d.get("sku"), 40),
                 "mist_status": _clean(status_txt, 30), "hw_rev": _clean(d.get("hw_rev") or s.get("hw_rev"), 20),
                 "uptime_seconds": _clean(s.get("uptime"), 20) if s.get("uptime") is not None else "",
                 "hostname": _clean(d.get("hostname") or s.get("hostname"), 80)}
        if d.get("adopted") is not None: facts["adopted"] = str(bool(d.get("adopted"))).lower()
        if s.get("cert_expiry"):
            try: facts["device_cert_expiry"] = dt.datetime.fromtimestamp(float(s["cert_expiry"]), dt.timezone.utc).strftime("%Y-%m-%d")
            except (ValueError, OverflowError, OSError, TypeError): pass
        out.append({"remote_id": rid, "name": name, "type": TYPES.get(typ, "Network Device"), "vendor": "Juniper",
                    "model": _clean(d.get("model") or s.get("model"), 60), "os_version": _clean(s.get("version"), 80),
                    "serial": _clean(d.get("serial") or s.get("serial"), 60), "ip": _clean(s.get("ip"), 45),
                    "site": names.get(sid, ""), "status": status, "facts": facts})
    return out


PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def parse_pem(pem):
    """PEM text -> list of public metadata dicts (cn, issuer, serial, not_before, not_after, fingerprint). Private keys are ignored."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    out = []
    for block in PEM_RE.findall(str(pem or "")):
        try: c = x509.load_pem_x509_certificate(block.encode())
        except Exception: continue
        def nm(n):
            v = n.get_attributes_for_oid(NameOID.COMMON_NAME)
            return _clean(v[0].value, 120) if v else _clean(n.rfc4514_string(), 160)
        try: nb, na = c.not_valid_before_utc, c.not_valid_after_utc
        except AttributeError: nb, na = c.not_valid_before, c.not_valid_after
        fmt = lambda t: t.astimezone(dt.timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S") if t.tzinfo else t.strftime("%Y-%m-%d %H:%M:%S")
        out.append({"cn": nm(c.subject), "issuer": nm(c.issuer), "serial": format(c.serial_number, "x"), "not_before": fmt(nb),
                    "not_after": fmt(na), "fingerprint": hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest(),
                    "is_ca": _is_ca(c)})
    return out


def _is_ca(c):
    from cryptography import x509
    try: return bool(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except Exception: return False


def certificates(org_cert=None, ssl_proxy=None, setting=None):
    """Mist certificate responses -> normalized rows [{key, label, role, ...}]. Pure."""
    rows = []
    oc = org_cert if isinstance(org_cert, dict) else {}
    for i, p in enumerate(parse_pem(oc.get("cert"))):
        rows.append({**p, "key": f"org-ca-{i}" if i else "org-ca", "label": "Mist organization CA", "role": "CA"})
    for i, p in enumerate(parse_pem(oc.get("pending_cert"))):
        rows.append({**p, "key": f"org-ca-pending-{i}" if i else "org-ca-pending", "label": "Mist organization CA (pending renewal)", "role": "CA"})
    sp = ssl_proxy if isinstance(ssl_proxy, dict) else {}
    for i, p in enumerate(parse_pem(sp.get("cert"))):
        rows.append({**p, "key": f"ssl-proxy-{i}" if i else "ssl-proxy", "label": "Mist SSL proxy certificate", "role": "leaf"})
    st = setting if isinstance(setting, dict) else {}
    pems = []
    for x in st.get("cacerts_configs") or []:
        if isinstance(x, dict) and x.get("cert"): pems.append(x["cert"])
    if not pems: pems = [x for x in (st.get("cacerts") or []) if isinstance(x, str)]
    n = 0
    for pem in pems:
        for p in parse_pem(pem):
            rows.append({**p, "key": f"radsec-ca-{p['fingerprint'][:16]}", "label": "Mist RADSec CA", "role": "CA"}); n += 1
    uniq, keys = [], set()
    for r in rows:
        if r["key"] in keys: continue
        keys.add(r["key"]); uniq.append(r)
    return uniq


# ---------------------------------------------------------------- asset upsert
def upsert_asset(c, d):
    from . import cmdbsync as cs
    oid = c.get("org_id")
    row = _one("SELECT asset_id FROM mist_devices WHERE conn_id=? AND remote_id=?", (c["id"], d["remote_id"]))
    a = _one("SELECT * FROM assets WHERE id=?", (row["asset_id"],)) if row and row.get("asset_id") else None
    if a and a.get("org_id") != oid: a = None                      # never reuse another customer's asset
    if not a and d.get("serial"):
        a = _one("SELECT * FROM assets WHERE serial=? AND org_id IS ? AND COALESCE(serial,'')!='' ORDER BY id LIMIT 1", (d["serial"], oid))
    fields = ("model", "os_version", "serial", "ip")
    if not a:
        aid, _ = _x("INSERT INTO assets(name,type,vendor,model,serial,ip,site,os_version,status,org_id,tags,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (d["name"], d["type"], d["vendor"], d["model"] or None, d["serial"] or None, d["ip"] or None, d.get("site") or None,
                     d["os_version"] or None, d["status"], oid, TAG, now() if d["status"] == "up" else None))
        for f in fields:
            if d.get(f): cs.record_auto(aid, f, d[f][:80], SOURCE)
        created = True
    else:
        aid, created = a["id"], False
        for f in fields:
            if d.get(f): cs.set_field(aid, f, d[f][:80], SOURCE)
        if not (a.get("vendor") or "").strip(): _x("UPDATE assets SET vendor=? WHERE id=?", (d["vendor"], aid))
        if not (a.get("site") or "").strip() and d.get("site"): _x("UPDATE assets SET site=? WHERE id=?", (d["site"], aid))
        tags = [t for t in (a.get("tags") or "").split(",") if t.strip()]
        if TAG not in tags: _x("UPDATE assets SET tags=? WHERE id=?", (",".join(tags + [TAG]), aid))
        _x("UPDATE assets SET status=?, last_seen=CASE WHEN ?='up' THEN ? ELSE last_seen END WHERE id=?", (d["status"], d["status"], now(), aid))
    for k, v in (d.get("facts") or {}).items():
        if v not in (None, ""): cs.set_fact(aid, SOURCE, k, _clean(v, 200))
    cs.set_fact(aid, SOURCE, "name", d["name"])
    _x("INSERT INTO mist_devices(conn_id,remote_id,asset_id,serial,name,present,updated) VALUES(?,?,?,?,?,1,?) ON CONFLICT(conn_id,remote_id) DO UPDATE SET "
       "asset_id=excluded.asset_id, serial=excluded.serial, name=excluded.name, present=1, updated=excluded.updated",
       (c["id"], d["remote_id"], aid, d.get("serial") or None, d["name"], now()))
    return aid, created


def mark_missing(c, seen):
    if seen: _x("UPDATE mist_devices SET present=0 WHERE conn_id=? AND remote_id NOT IN (SELECT value FROM json_each(?))", (c["id"], json.dumps(list(seen))))
    else: _x("UPDATE mist_devices SET present=0 WHERE conn_id=?", (c["id"],))


def store_certs(c, rows):
    """Upsert Mist certificates into certs (source 'mist'), owned by the connection's customer, then re-tier them so alerts fire."""
    from . import certmon
    oid = c.get("org_id"); scope = scope_key(oid); keep = []; n = 0
    for r in rows:
        key = f"mist|{scope}|{r['key']}"
        keep.append(key)
        name = f"{r['label']} {r['cn']}".strip()
        old = _one("SELECT id, not_after FROM certs WHERE mon_key=?", (key,))
        vals = (name, f"CN={r['cn']}", f"CN={r['issuer']}", r["not_before"], r["not_after"], r["serial"], r["fingerprint"], oid, now(), now(),
                "CA" if r["role"] == "CA" else None)
        if old:
            _x("UPDATE certs SET name=?, subject=?, issuer=?, not_before=?, not_after=?, serial=?, fingerprint=?, org_id=?, last_seen=?, last_scan=?, "
               "cert_role=?, status='OK', cert_use='management' WHERE id=?", vals + (old["id"],))
            cid = old["id"]
        else:
            cid, _ = _x("INSERT INTO certs(name,subject,issuer,not_before,not_after,serial,fingerprint,org_id,last_seen,last_scan,cert_role,status,cert_use,"
                        "source,asset_id,target,mon_key) VALUES(?,?,?,?,?,?,?,?,?,?,?, 'OK','management','mist',NULL,?,?)", vals + (r["key"], key))
        n += 1
        try: certmon.evaluate(_one("SELECT * FROM certs WHERE id=?", (cid,)))
        except Exception: pass
    for row in _q("SELECT * FROM certs WHERE source='mist' AND mon_key LIKE ?", (f"mist|{scope}|%",)):
        if row["mon_key"] in keep: continue
        if row.get("mon_alert_id"): _x("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (now(), row["mon_alert_id"]))
        _x("DELETE FROM certs WHERE id=?", (row["id"],))
    return n


# ---------------------------------------------------------------- connection / sync
def client_for(c, transport=None):
    return MistClient(c.get("base_url") or REGIONS["global01"][1], secrets_of(c).get("token", ""), verify=bool(c.get("verify_tls", 1)), transport=transport)


def pick_org(c, cl):
    """Configured Mist org id, else the single org the token can see. -> (org id, discovered orgs)"""
    want = (c.get("mist_org_id") or "").strip()
    orgs = cl.orgs()
    if want: return want, orgs
    if len(orgs) == 1: return orgs[0][0], orgs
    if not orgs: raise MistError(0, "The API token can see no Mist organization; enter the Mist organization ID")
    raise MistError(0, f"The API token can see {len(orgs)} Mist organizations; enter the Mist organization ID to use")


def test_connection(c, transport=None):
    try:
        with client_for(c, transport) as cl:
            org, orgs = pick_org(c, cl)
            n = len(cl.inventory(org))
            msg = f"token OK; organization {org}; {n} inventory device(s) visible"
            if not c.get("mist_org_id") and orgs: msg += " (organization found from the token)"
        return True, msg
    except (MistError, ValueError) as e:
        return False, getattr(e, "message", str(e))
    except Exception as e:
        return False, f"connection failed ({type(e).__name__})"


def _opt(fn, *a):
    try: return fn(*a)
    except MistError as e:
        if e.status in (0, 401, 429): raise
        return [] if fn.__name__ in ("sites", "stats") else {}   # 403 / 404: this token or org has no such data


def sync(c, transport=None, who="system"):
    """Read Mist and upsert assets and certificates. -> (ok, message, counts)"""
    counts = {"seen": 0, "created": 0, "updated": 0, "certs": 0}
    try:
        with client_for(c, transport) as cl:
            org, _ = pick_org(c, cl)
            inv = cl.inventory(org)
            sites, stats = _opt(cl.sites, org), _opt(cl.stats, org)
            certs = certificates(_opt(cl.org_cert, org), _opt(cl.ssl_proxy_cert, org), _opt(cl.setting, org))
    except Exception as e:
        msg = e.message if isinstance(e, MistError) else str(e) if isinstance(e, ValueError) else f"sync failed ({type(e).__name__})"
        _x("UPDATE mist_connections SET last_sync_ts=?, last_sync_msg=? WHERE id=?", (now(), ("failed: " + msg)[:400], c["id"]))
        return False, msg, counts
    devs = mist_assets(inv, sites, stats)
    for d in devs:
        _, created = upsert_asset(c, d)
        counts["seen"] += 1; counts["created" if created else "updated"] += 1
    mark_missing(c, [d["remote_id"] for d in devs])
    counts["certs"] = store_certs(c, certs)
    by = {}
    for d in devs: by[d["type"]] = by.get(d["type"], 0) + 1
    extra = {"mist_org_id": org, "sites": len(sites or []), "inventory": len(inv or []), "stats": len(stats or []), "by_type": by}
    msg = f"{counts['seen']} device(s): {counts['created']} new, {counts['updated']} updated; {counts['certs']} certificate(s)"
    _x("UPDATE mist_connections SET last_sync_ts=?, last_sync_msg=?, summary=? WHERE id=?", (now(), msg, json.dumps({**counts, **extra}), c["id"]))
    if not c.get("mist_org_id"): _x("UPDATE mist_connections SET mist_org_id=? WHERE id=? AND COALESCE(mist_org_id,'')=''", (org, c["id"]))
    return True, msg, counts


# ---------------------------------------------------------------- settings UI (card on the existing Device sources page)
def panel(org):
    try: oid = None if int(org or 0) == 0 else int(org)
    except (TypeError, ValueError): return None
    c = get_conn(oid)
    v = {kk: vv for kk, vv in (c or {}).items() if kk != "secret_enc"}
    v["has_token"] = bool(secrets_of(c).get("token")) if c else False
    devs = _q("SELECT d.name, d.serial, d.present, d.asset_id, a.type FROM mist_devices d LEFT JOIN assets a ON a.id=d.asset_id WHERE d.conn_id=? ORDER BY d.name", (c["id"],)) if c else []
    certs = _q("SELECT name, not_after FROM certs WHERE source='mist' AND mon_key LIKE ? ORDER BY not_after", (f"mist|{scope_key(oid)}|%",))
    return {"c": v if c else None, "devices": devs, "certs": certs, "regions": [(k, v_[0], v_[1]) for k, v_ in REGIONS.items()]}


def _back(org, msg): return cd._back(org, msg)


def _authorize(u, org):
    try: return cd._authorize(u, org)
    except HTTPException as e:
        if e.status_code == 403: raise HTTPException(403, "Juniper Mist settings are for that customer's tenant admin or a global admin")
        raise


def _save_token(c, token):
    from .. import cloud
    s = secrets_of(c)
    if token: s["token"] = token
    s.pop("password", None)
    return cloud.enc(s) if s else None


@router.post("/integrations/mist/save")
def mist_save(u=Depends(user), org_id: str = Form("0"), enabled: str = Form(""), region: str = Form("global01"), custom_url: str = Form(""),
              mist_org_id: str = Form(""), api_token: str = Form(""), verify_tls: str = Form("")):
    oid = _authorize(u, org_id)
    region = (region or "global01").strip().lower()
    try:
        base = resolve_base(region, custom_url); morg = check_org_id(mist_org_id)
    except ValueError as e: return _back(org_id, "Not saved: " + str(e))
    c = get_conn(oid)
    sec = _save_token(c, api_token.strip())
    if enabled and not sec: return _back(org_id, "Not saved: an API token is required to turn the connection on")
    vals = (1 if enabled else 0, region, base, morg or None, sec, 1 if verify_tls else 0, now(), u["username"])
    if c: _x("UPDATE mist_connections SET enabled=?, region=?, base_url=?, mist_org_id=?, secret_enc=?, verify_tls=?, updated=?, updated_by=? WHERE id=?", vals + (c["id"],))
    else: _x("INSERT INTO mist_connections(enabled,region,base_url,mist_org_id,secret_enc,verify_tls,updated,updated_by,scope_key,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)", vals + (scope_key(oid), oid))
    audit(u, f"mist: settings saved for {scope_key(oid)} (on={1 if enabled else 0}, region={region}, verify_tls={1 if verify_tls else 0}{', API token changed' if api_token.strip() else ''})")
    return _back(org_id, f"{LABEL} settings saved")


def _conn_or_back(u, org_id):
    oid = _authorize(u, org_id); return oid, get_conn(oid)


@router.post("/integrations/mist/test")
def mist_test(u=Depends(user), org_id: str = Form("0")):
    oid, c = _conn_or_back(u, org_id)
    if not c or not c.get("base_url"): return _back(org_id, "Save the connection first")
    ok, m = test_connection(c)
    _x("UPDATE mist_connections SET last_test_ts=?, last_test_ok=?, last_test_msg=? WHERE id=?", (now(), 1 if ok else 0, m[:300], c["id"]))
    audit(u, f"mist: test connection for {scope_key(oid)} {'ok' if ok else 'failed'}")
    return _back(org_id, ("Test connection OK: " if ok else "Test connection FAILED: ") + m)


@router.post("/integrations/mist/sync")
def mist_sync(u=Depends(user), org_id: str = Form("0")):
    oid, c = _conn_or_back(u, org_id)
    if not c or not c.get("enabled"): return _back(org_id, "Turn the connection on first")
    if not _RUN.acquire(timeout=60): return _back(org_id, "A sync is already running; try again in a minute")
    try: ok, m, _ = sync(c, who=u["username"])
    finally: _RUN.release()
    audit(u, f"mist: sync for {scope_key(oid)} {'ok' if ok else 'failed'}")
    return _back(org_id, ("Sync done: " if ok else "Sync failed: ") + m)


@router.post("/integrations/mist/delete")
def mist_delete(u=Depends(user), org_id: str = Form("0")):
    oid, c = _conn_or_back(u, org_id)
    if not c: return _back(org_id, "Nothing to remove")
    _x("UPDATE mist_connections SET enabled=0, secret_enc=NULL, updated=?, updated_by=? WHERE id=?", (now(), u["username"], c["id"]))
    audit(u, f"mist: disconnected {scope_key(oid)} (API token erased; synced assets and certificates kept)")
    return _back(org_id, f"{LABEL} disconnected: the connection is off and the saved API token was erased (synced assets and certificates are kept)")


# ── Pillar 132: Juniper Mist Cloud Wireless & Campus Sync Hygiene ─────────────

def audit_juniper_mist_sync_hygiene(*, top_n: int = 25) -> dict:
    """Audit mist_connections and mist_devices for disabled TLS verification, failed connectivity tests, and unlinked present devices."""
    from datetime import datetime, timezone
    from ..db import q as _q
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        conns = [dict(r) for r in _q("SELECT id, scope_key, region, base_url, verify_tls, last_test_ok, last_sync_ts FROM mist_connections WHERE enabled=1 LIMIT 100")]
    except Exception:
        conns = []
    try:
        unlinked = [dict(r) for r in _q("SELECT conn_id, remote_id, name, serial FROM mist_devices WHERE present=1 AND asset_id IS NULL LIMIT 500")]
    except Exception:
        unlinked = []
    no_tls = [c for c in conns if int(c.get("verify_tls") or 0) == 0]
    failed_test = [c for c in conns if c.get("last_test_ok") is not None and int(c.get("last_test_ok") or 0) == 0]
    findings = []
    for c in no_tls[:top_n]:
        findings.append({
            "severity": "high",
            "category": "mist_tls_verify_disabled",
            "conn_id": c.get("id"),
            "detail": f"Juniper Mist connection #{c.get('id')} ({c.get('region')}) has TLS verification disabled.",
        })
    for c in failed_test[:top_n]:
        findings.append({
            "severity": "high",
            "category": "mist_test_failed",
            "conn_id": c.get("id"),
            "detail": f"Juniper Mist connection #{c.get('id')} failed its last connectivity test.",
        })
    if unlinked:
        findings.append({
            "severity": "low",
            "category": "mist_unlinked_devices",
            "detail": f"{len(unlinked)} present Juniper Mist device(s) are not linked to an MMIT asset_id.",
        })
    score = 100
    score -= min(40, len(no_tls) * 20)
    score -= min(40, len(failed_test) * 20)
    score -= min(15, 15 if unlinked else 0)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.juniper_mist_sync_hygiene.v1",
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


@router.get("/api/v1/compliance/juniper-mist-sync-hygiene-audit")
def api_juniper_mist_sync_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_juniper_mist_sync_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Juniper Mist Cloud Wireless & Campus Sync Hygiene ({data['grade']} / {data['score']})",
            f"- Enabled: {sm['enabled_connections']} | TLS Unverified: {sm['tls_verify_disabled']} | Failed Tests: {sm['failed_test_connections']} | Unlinked Devices: {sm['unlinked_devices']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
