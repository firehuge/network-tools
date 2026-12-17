"""Cisco SD-WAN (vManage) read-only client and parsers. Connection storage, asset upsert and settings UI live in cisco_dnac.

Login: POST /j_security_check (form j_username / j_password) sets the JSESSIONID cookie; GET /dataservice/client/token returns the
XSRF token sent as X-XSRF-TOKEN. A failed login answers 200 with the login page, so the body is checked. Everything after login is GET."""
import datetime as dt, re
from ..db import now
from .cisco_dnac import _Base, CiscoError, _clean


class VManageClient(_Base):
    label = "SD-WAN vManage"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw); self.xsrf = None

    def login(self):
        r = self._send("POST", "/j_security_check", data={"j_username": self._user, "j_password": self._pw},
                       headers={"Content-Type": "application/x-www-form-urlencoded"})
        body = r.text or ""
        if r.status_code in (401, 403) or "<html" in body.lower() or "j_security_check" in body or not self._c.cookies.get("JSESSIONID"):
            raise CiscoError(401, "SD-WAN vManage refused the login: check the user name and password")
        t = self._send("GET", "/dataservice/client/token")
        tok = (t.text or "").strip()
        self.xsrf = tok if t.status_code == 200 and tok and "<" not in tok and len(tok) < 512 else None
        self.logged_in = True

    def _get(self, path, params=None):
        h = {"X-XSRF-TOKEN": self.xsrf} if self.xsrf else {}
        r = self._send("GET", path, params=params, headers=h)
        if r.status_code == 200 and "<html" in (r.text or "")[:200].lower():
            raise CiscoError(401, f"SD-WAN vManage {path} returned the login page (session expired or not allowed)")
        return self._json(r, path)

    def _data(self, path):
        d = self.get(path)
        v = d.get("data") if isinstance(d, dict) else d
        return v if isinstance(v, list) else []

    def devices(self): return self._data("/dataservice/device")
    def controllers(self): return self._data("/dataservice/system/device/controllers")
    def vedges(self): return self._data("/dataservice/system/device/vedges")

    def template_counts(self):
        out = {}
        for k, p in (("device_templates", "/dataservice/template/device"), ("feature_templates", "/dataservice/template/feature")):
            try: out[k] = len(self._data(p))
            except CiscoError: out[k] = None
        return out

    def cert_controllers(self):
        try: return self._data("/dataservice/certificate/data/controller/list")
        except CiscoError as e:
            if e.status in (0, 401, 403): raise
            return []

    def cert_vedges(self): return self._data("/dataservice/certificate/data/vedge/list")

    def cert_summary(self):
        try:
            d = self.get("/dataservice/certificate/stats/summary")
            return d.get("data", d) if isinstance(d, dict) else d
        except CiscoError: return None


ROLE_TYPES = {"vmanage": "Controller", "vsmart": "Controller", "vbond": "Controller", "vedge": "Router"}


def _role(d):
    t = str(d.get("device-type") or d.get("personality") or d.get("deviceType") or "").lower()
    if t in ROLE_TYPES: return t
    if t.startswith("vedge") or "cedge" in t: return "vedge"
    return t or "vedge"


def _status(d):
    r = str(d.get("reachability") or "").lower()
    if r == "reachable": return "up"
    if r == "unreachable": return "down"
    s = str(d.get("status") or "").lower()
    return "up" if s in ("normal", "up") else "down" if s in ("down",) else "unknown"


def sdwan_assets(devices, controllers=(), vedges=()):
    """vManage device lists -> normalized device dicts (pure)."""
    extra = {}
    for x in list(controllers or ()) + list(vedges or ()):
        for k in (x.get("uuid"), x.get("chasisNumber"), x.get("serialNumber")):
            if k: extra[str(k)] = x
    out, seen = [], set()
    for d in devices or ():
        uuid = _clean(d.get("uuid") or d.get("chasisNumber"), 80)
        if not uuid or uuid in seen: continue
        seen.add(uuid)
        x = extra.get(uuid) or extra.get(str(d.get("board-serial") or "")) or {}
        role = _role(d)
        serial = _clean(d.get("board-serial") or x.get("serialNumber") or d.get("serialNumber"), 60)
        model = _clean(d.get("device-model") or x.get("deviceModel"), 60)
        out.append({"remote_id": uuid, "uuid": uuid, "system_ip": _clean(d.get("system-ip") or d.get("deviceId"), 45),
                    "name": _clean(d.get("host-name") or x.get("hostName"), 80) or uuid, "type": ROLE_TYPES.get(role, "Router"),
                    "vendor": "Cisco", "model": model, "os_version": _clean(d.get("version") or x.get("version"), 80), "serial": serial,
                    "ip": _clean(d.get("system-ip") or d.get("local-system-ip"), 45), "site": _clean(d.get("site-name"), 80) or (_clean(d.get("site-id"), 40) and f"site {d.get('site-id')}"),
                    "status": _status(d),
                    "facts": {"sdwan_uuid": uuid, "personality": role, "system_ip": _clean(d.get("system-ip"), 45),
                              "reachability": _clean(d.get("reachability"), 40), "cert_state": _clean(d.get("vedgeCertificateState") or x.get("vedgeCertificateState") or d.get("state"), 40),
                              "template": _clean(d.get("template") or x.get("templateName"), 80), "uptime": _clean(d.get("uptime-date") and "" or d.get("uptime"), 60)}})
    return out


def sdwan_collect(cl):
    devs = cl.devices()
    def opt(fn):
        try: return fn()
        except CiscoError: return []
    ctl, ve = opt(cl.controllers), opt(cl.vedges)
    tc = cl.template_counts()
    return sdwan_assets(devs, ctl, ve), {"devices": len(devs), "controllers": len(ctl), "vedges": len(ve), **tc}


EXP_KEYS = ("expirationDateLong", "expirationDate", "certExpiryDate", "certificateExpirationDate", "notAfter", "expiryDate")


def parse_expiry(v):
    """vManage expiry -> 'YYYY-MM-DD HH:MM:SS' UTC, or None. Accepts epoch ms / s, ISO, and 'Mon DD HH:MM:SS YYYY GMT'."""
    if v in (None, "", 0, "0"): return None
    if isinstance(v, (int, float)) or re.fullmatch(r"\d{10,14}", str(v).strip()):
        n = float(v)
        if n > 1e11: n /= 1000.0
        try: return dt.datetime.fromtimestamp(n, dt.timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")
        except (OverflowError, OSError, ValueError): return None
    s = str(v).strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y"):
        try: return dt.datetime.strptime(s.replace("Z", "") if fmt.startswith("%Y-%m-%dT") else s, fmt).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError: continue
    try: return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(dt.timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError: return None


def certificates(cl):
    """Certificate rows from vManage (controllers + WAN edges), normalized."""
    rows = []
    for src, lst in (("controller", cl.cert_controllers()), ("vedge", cl.cert_vedges())):
        for r in lst or ():
            uuid = _clean(r.get("uuid") or r.get("chasisNumber"), 80)
            exp = None
            for k in EXP_KEYS:
                exp = parse_expiry(r.get(k))
                if exp: break
            if not uuid: continue
            rows.append({"uuid": uuid, "system_ip": _clean(r.get("deviceIP") or r.get("system-ip"), 45),
                         "serial": _clean(r.get("serialNumber") or r.get("board-serial"), 60),
                         "name": _clean(r.get("host-name") or r.get("hostname"), 80) or uuid, "role": _clean(r.get("deviceType") or src, 30),
                         "state": _clean(r.get("vedgeCertificateState") or r.get("state"), 40), "expires": exp,
                         "installed_serial": _clean(r.get("certInstallSerial") or r.get("serialNumber") if src == "controller" else r.get("serialNumber"), 60)})
    return rows


def store_certs(c, rows, ids):
    """Upsert SD-WAN certificates into certs (source 'sdwan'), owned by the connection's customer, then re-tier them so alerts fire."""
    from . import cisco_dnac as cd, certmon
    oid = c.get("org_id"); n = 0; keep = []
    for r in rows:
        if not r.get("expires"): continue
        aid = ids.get(r["uuid"]) or ids.get(r.get("system_ip") or "?") or None
        if aid is None:
            m = cd._one("SELECT d.asset_id FROM cisco_devices d JOIN assets a ON a.id=d.asset_id WHERE d.conn_id=? AND d.remote_id=? AND a.org_id IS ?", (c["id"], r["uuid"], oid))
            aid = (m or {}).get("asset_id")
        if aid is None: continue
        a = cd._one("SELECT org_id, name FROM assets WHERE id=?", (aid,))
        if not a or a.get("org_id") != oid: continue          # tenant guard
        key = f"{aid}|sdwan|device-certificate"
        keep.append(key)
        name = f"SD-WAN certificate {r['name']}"
        old = cd._one("SELECT id, not_after FROM certs WHERE mon_key=?", (key,))
        vals = (name, f"CN={r['name']}", r["expires"], r.get("installed_serial") or None, r["state"] or None, oid, now())
        if old:
            cd._x("UPDATE certs SET name=?, subject=?, not_after=?, serial=?, binding=?, org_id=?, last_seen=?, last_scan=?, status='OK', cert_use='management' WHERE id=?",
                  vals + (now(), old["id"]))
            cid = old["id"]
            if (old.get("not_after") or "") != r["expires"]: cd._x("UPDATE certs SET mon_tier=mon_tier WHERE id=?", (cid,))
        else:
            cid, _ = cd._x("INSERT INTO certs(name,subject,not_after,serial,binding,org_id,last_seen,last_scan,status,cert_use,source,asset_id,target,mon_key) "
                           "VALUES(?,?,?,?,?,?,?,?, 'OK','management','sdwan',?, 'device-certificate', ?)", vals + (now(), aid, key))
        n += 1
        row = cd._one("SELECT * FROM certs WHERE id=?", (cid,))
        try: certmon.evaluate(row)
        except Exception: pass
    # certificates no longer reported by this connection: resolve their alert and drop the row
    for row in cd._q("SELECT c.* FROM certs c JOIN cisco_devices d ON d.asset_id=c.asset_id WHERE d.conn_id=? AND c.source='sdwan'", (c["id"],)):
        if row["mon_key"] in keep: continue
        if row.get("mon_alert_id"): cd._x("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (now(), row["mon_alert_id"]))
        cd._x("DELETE FROM certs WHERE id=?", (row["id"],))
    return n
