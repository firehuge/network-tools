"""On-demand, read-only firewall config retrieval for the rule analyzer (PAN-OS, FortiGate).

Design (see docs/FWRULES_RETRIEVE.md):
- Reuses the Config-backup target (cfg_targets) and its saved credential (vault credential or device credential); no new
  credential store, no host typed by the user. The connection host must be the CMDB asset's own IP (anti-SSRF).
- Only allow-listed read-only operations (READ_OPS). No commit/set/execute, no scheduling — explicit button only.
- Payload is validated (HTML / JSON error / PAN error XML / empty / truncated / no policy section are refused; missing
  objects or unresolved references mark the result PARTIAL). Valid configs go through fwrules.run(), the same path as upload.
- A failure never replaces the previous successful analysis; every attempt is recorded in fw_retrievals with timestamp,
  device, source, status and error. Stored artifact is redacted (secrets removed, rule semantics kept).
- Tenancy: fw_retrievals is scoped through asset_id (SCOPE_HOOK). Retrieve requires write on the asset's org; the vault
  credential must belong to the same org as the asset. Readonly can view status/analysis, never retrieve or read raw config.
"""
import re, json, hashlib, threading, logging, ipaddress, xml.etree.ElementTree as ET, httpx
from ..safe_xml import safe_fromstring
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, PlainTextResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from . import netcfg, fwrules

log = logging.getLogger("mmit.fwretrieve")
SCHEMA = """CREATE TABLE IF NOT EXISTS fw_retrievals(id INTEGER PRIMARY KEY, asset_id INTEGER, ts TEXT, finished TEXT, who TEXT, vendor TEXT, method TEXT,
  status TEXT DEFAULT 'Queued', error TEXT, fmt TEXT, device_info TEXT, stats TEXT, sha TEXT, size INTEGER, body TEXT, analysis_id INTEGER, attempts TEXT);"""
def migrate():
    from ..db import conn
    with conn() as c:
        if 'attempts' not in [r[1] for r in c.execute('PRAGMA table_info(fw_retrievals)')]: c.execute('ALTER TABLE fw_retrievals ADD COLUMN attempts TEXT')
router = APIRouter()
SUPPORTED = {"paloalto": ("api", "ssh"), "fortinet": ("api", "ssh"), "cisco": ("ssh",), "f5": ("api", "ssh"), "ftd": ("api",), "vyos": ("ssh",), "mikrotik": ("ssh",), "pfsense": ("ssh",)}
VIA_BACKUP_FETCH = ("cisco", "f5", "ftd", "vyos", "mikrotik", "pfsense")   # same read-only fetch as Config backup (netcfg.fetch): show run / tmsh list / FDM export
TIMEOUT = 60
# The complete set of device operations this feature may perform. All are read-only "show"/GET calls.
READ_OPS = {
    ("paloalto", "api", "config"): {"type": "op", "cmd": "<show><config><running></running></config></show>"},
    ("paloalto", "api", "info"): {"type": "op", "cmd": "<show><system><info></info></system></show>"},
    ("paloalto", "api", "panorama_status"): {"type": "op", "cmd": "<show><panorama-status></panorama-status></show>"},
    ("paloalto", "api", "effective"): {"type": "op", "cmd": "<show><config><effective-running></effective-running></config></show>"},
    ("fortinet", "api", "config"): "/api/v2/monitor/system/config/backup?scope=global",
    ("fortinet", "api", "info"): "/api/v2/monitor/system/status",
    ("paloalto", "ssh", "config"): "set cli pager off\nset cli config-output-format set\nshow config running\n",   # set cli pager off / output format (session-only) + show config running
    ("fortinet", "ssh", "config"): "show full-configuration\n",   # show full-configuration
}
_transport = None  # tests inject an httpx.MockTransport here; production uses the real network


def _forti_api_denied(status, body):
    """Read-only diagnosis of FortiGate REST 401/403 — guidance only; never changes device settings or credentials.
    Common causes: API user access profile lacks permission, trusted hosts exclude MMIT's source IP, token revoked/wrong."""
    raw = (body or "")[:800]
    low = raw.lower()
    hints = []
    # FortiOS JSON error bodies often include http_status / error code / path
    try:
        import json as _json
        j = _json.loads(raw) if raw.lstrip().startswith("{") else {}
    except Exception:
        j = {}
    code = j.get("error") or j.get("http_status") or status
    msg = str(j.get("message") or j.get("error") or "")[:160]
    if status == 401 or "unauthor" in low or "invalid" in low and "key" in low:
        hints.append("API token rejected (401) — confirm the token is still valid and belongs to an API admin user (System → Administrators → API User)")
    if status == 403 or code in (-37, 403, "403"):
        hints.append("HTTP 403 / insufficient permission — on the FortiGate, open the API user's access profile and grant at least read for System (config backup) and any VDOMs you need; do not change this from MMIT")
        hints.append("Also check Trusted Hosts on that API user: the MMIT server's source IP must be listed (System → Administrators → API User → Trusted Hosts)")
    if "trusted" in low or "trusthost" in low:
        hints.append("Response mentions trusted hosts — add the MMIT egress IP to the API user's Trusted Hosts, then retry (MMIT will not alter firewall settings)")
    if not hints:
        hints.append(f"denied by FortiGate (HTTP {status}) — likely API user profile, trusted hosts, or token scope; diagnose on the firewall, MMIT does not change credentials or device config")
    detail = f"denied by device (HTTP {status}" + (f", FortiOS error {code}" if code not in (None, status) else "") + ")"
    if msg: detail += f": {msg}"
    return detail + " — " + "; ".join(hints)

def _client(verify):
    return httpx.Client(verify=verify, timeout=TIMEOUT, follow_redirects=False, **({"transport": _transport} if _transport else {}))

# ---------- redaction (persist/display) ----------
_RX = [
    (re.compile(r"(?im)^(\s*set\s+(?:\S+\s+)*?(?:password|passwd|psksecret|secret|private-key|key|auth-pwd|passphrase|sso-password|ppk-secret|token|community)\s+)(?:ENC\s+)?(\"[^\"]*\"|\S+)"), r"\1**REDACTED**"),
    (re.compile(r"(?is)(<(phash|password|secret|key|pre-shared-key|private-key|passphrase|community|auth-password|priv-password|api-key|ssh-key)\b[^>]*>)(.*?)(</\2>)"), r"\1**REDACTED**\4"),
    (re.compile(r"(?is)(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END [A-Z ]*PRIVATE KEY-----)"), r"\1 **REDACTED** \2"),
    (re.compile(r"(?im)^(\s*set\s+(?:\S+\s+)*?(?:phash|password|pre-shared-key|secret|key|community)\s+)(\"[^\"]*\"|\S+)"), r"\1**REDACTED**"),
]
def redact(text):
    for rx, rep in _RX: text = rx.sub(rep, text)
    return text

# ---------- validation ----------
def validate(vendor, text):
    """-> (fmt, cleaned_text, stats, partial_reasons). Raises ValueError with a precise reason when unusable."""
    t = (text or "").strip()
    if len(t) < 40: raise ValueError("empty or truncated response from device")
    low = t[:400].lower()
    if low.startswith("<!doctype html") or low.startswith("<html") or "<body" in low: raise ValueError("device returned an HTML page (login/portal/error), not a configuration")
    if t[0] in "{[":
        try: j = json.loads(t)
        except ValueError: raise ValueError("device returned malformed JSON, not a configuration")
        msg = (j.get("error") or j.get("message") or j.get("status") or j.get("http_status")) if isinstance(j, dict) else None
        raise ValueError(f"device returned a JSON API response instead of a configuration ({str(msg)[:120] or 'no config'})")
    if vendor == "paloalto":
        if t.startswith("<"):
            try: root = safe_fromstring(t[t.find("<"):])
            except ET.ParseError as e: raise ValueError(f"PAN-OS XML is malformed or truncated ({e})")
            if root.tag == "response" and root.get("status") != "success":
                m = " ".join(x.strip() for x in root.itertext() if x.strip())[:160]
                raise ValueError(f"PAN-OS API refused the request ({m or 'status=' + str(root.get('status'))})")
            cfg = root.find(".//config") if root.tag != "config" else root
            if cfg is None: raise ValueError("PAN-OS response has no <config> element")
            fmt, body = "pan-xml", ET.tostring(cfg, encoding="unicode"); custom_regions = _pan_custom_regions(cfg)
            nat = sum(len(r.findall("entry")) for nb in cfg.iter("nat") for r in nb.findall("rules"))
        else:
            if "rulebase security rules" not in t and not re.search(r"^set (devices|shared|address|rulebase)", t, re.M):
                raise ValueError("PAN-OS CLI output contains no configuration (permission denied or wrong command?)")
            custom_regions = set(re.findall(r"^set (?:shared |vsys \S+ )?region (\"[^\"]+\"|\S+) ", t, re.M)); fmt, body = "pan-set", t; nat = len({m for m in re.findall(r"rulebase nat rules (\"[^\"]+\"|\S+) ", t)})
    elif vendor == "fortinet":
        if not re.search(r"^\s*config firewall policy\s*$", t, re.M):
            if re.search(r"^\s*config system global", t, re.M): raise ValueError("FortiGate config has no 'config firewall policy' section (partial backup / insufficient scope)")
            raise ValueError("FortiGate output contains no configuration (permission denied or wrong command?)")
        fmt, body = "fortigate", t
        nat = len(re.findall(r"^\s*set nat enable", t, re.M)) + len(re.findall(r"^\s*config firewall (?:vip|ippool|central-snat-map)\s*$", t, re.M))
    elif vendor == "cisco":
        if not re.search(r"(?m)^(hostname |interface )", t): raise ValueError("Cisco output contains no running configuration (permission denied or wrong command?)")
        fmt, body = "ios", t; nat = len(re.findall(r"(?m)^ip nat (inside|outside) source", t))
    elif vendor == "f5":
        if not re.search(r"(?m)^(ltm |sys |security firewall )", t): raise ValueError("F5 output contains no tmsh configuration (permission denied or wrong command?)")
        fmt, body = "f5", t; nat = len(re.findall(r"(?m)^ltm (snat|nat|snatpool) ", t))
    elif vendor == "ftd":
        if "# MMIT_FTD_FDM" not in t: raise ValueError("FTD response is not the MMIT FDM export")
        fmt, body = "ftd", t; nat = len(set(re.findall(r"(?m)^((?:objectnat|manualnat)\[\d+\]\.rule\[\d+\])\.", t)))
    elif vendor == "vyos":
        if "set system host-name" not in t and "set interfaces " not in t: raise ValueError("VyOS output contains no configuration commands (permission denied or wrong command?)")
        fmt, body = "vyos", t; nat = len(set(re.findall(r"(?m)^set nat (?:source|destination) rule (\d+) ", t)))
    elif vendor == "mikrotik":
        if "/ip address" not in t and "/interface " not in t: raise ValueError("RouterOS output contains no /export configuration (permission denied or wrong command?)")
        fmt, body = "routeros", t; nat = len(re.findall(r"(?m)^/ip firewall nat add ", t))
    elif vendor == "pfsense":
        if "</pfsense>" not in t: raise ValueError("pfSense config.xml is missing or truncated (no </pfsense>)")
        nb = re.search(r"<nat>(.*?)</nat>", t, re.S); fmt, body = "pfsense", t; nat = len(re.findall(r"<rule>", nb.group(1))) if nb else 0
    else: raise ValueError(f"vendor {vendor} not supported for analyzer retrieval")
    rules, addrs, groups, svcs = fwrules.PARSERS[fmt](body)
    if not rules: raise ValueError("configuration parsed but contains no security policy rules — refusing an empty analysis")
    known = set(addrs) | set(groups) | {fwrules.ANY, "all", "any"}
    regions = set()
    if vendor == "paloalto":
        known |= custom_regions
        regions = {v for r in rules for k in ("src", "dst") for v in r[k] if v not in known and v in PAN_REGIONS}
    unresolved = sorted({v for r in rules for k in ("src", "dst") for v in r[k] if v not in known and v not in regions and not _is_literal(v)})
    # Annotate FortiGate VIP / SSL-VPN / built-in resolutions for operators (not counted as unresolved).
    fgt_vip = sorted(n for n, vals in addrs.items() if vals and str(vals[0]).startswith("vip:")) if vendor == "fortinet" else []
    fgt_ssl = sorted(n for n in addrs if n in getattr(fwrules, "FGT_SSLVPN_ADDRS", ())) if vendor == "fortinet" else []
    partial = []
    if not addrs and not groups and any(v != fwrules.ANY and not _is_literal(v) for r in rules for k in ("src", "dst") for v in r[k]): partial.append("no address objects in payload")
    if unresolved:
        tip = ""
        if vendor == "fortinet":
            tip = " — remaining names are not address/VIP/IP-pool/SSL-VPN/built-in objects in this payload (check VDOM scope or object section omitted from backup)"
        partial.append(f"{len(unresolved)} unresolved address references (e.g. {', '.join(unresolved[:3])}){tip}")
    stats = {"rules": len(rules), "addresses": len(addrs), "groups": len(groups), "services": len(svcs), "nat": nat,
             "unresolved": len(unresolved), "unresolved_names": unresolved[:20], "predefined_regions": sorted(regions),
             "fortigate_vips": fgt_vip[:30], "fortigate_sslvpn_addrs": fgt_ssl}
    return fmt, body, stats, partial

# PAN-OS predefined regions usable directly in rule source/destination: ISO 3166-1 alpha-2 country codes plus PAN's extra
# region codes (KB "Firewall Region Code Legend": A1 anonymous proxy, A2 satellite, AP, EU, AN, CE, DN, LN). Only for PAN-OS,
# only exact codes; a custom object/region of the same name is already resolved via the config's own objects.
PAN_REGIONS = frozenset("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split()) | {"A1", "A2", "AP", "EU", "AN", "CE", "DN", "LN"}

def _pan_custom_regions(cfg):
    return {e.get("name") for reg in cfg.iter("region") for e in reg.findall("entry") if e.get("name")}

def _is_literal(v):
    try: ipaddress.ip_network(v.split("-")[0], strict=False); return True
    except ValueError: return v.lower() in ("all", "any") or v.startswith("$")


def _forti_version(body, extra=""):
    """Best-effort FortiOS version/model from config header, status JSON, or CLI status text.
    SSH full-configuration sometimes omits #config-version= (blank before); fall back to status API / buildno / Version: line."""
    blob = (body or "") + "\n" + (extra or "")
    m = re.search(r"#config-version=([^:\s]+)", blob)
    if m: return m.group(1)
    # REST /api/v2/monitor/system/status JSON
    for src in (extra or "", body or ""):
        t = (src or "").strip()
        if not t.startswith("{"): continue
        try:
            j = json.loads(t)
        except ValueError:
            continue
        # FortiOS wraps results under "results"
        r = j.get("results") if isinstance(j, dict) else None
        if isinstance(r, dict): j = {**j, **r}
        ver = j.get("version") or j.get("fortigate_version") or ""
        ver = str(ver).strip()
        serial = str(j.get("serial") or "").strip()
        host = str(j.get("hostname") or "").strip()
        model = str(j.get("model") or j.get("model_name") or "").strip()
        if ver:
            # normalize "v7.2.5" → keep; prepend model if present
            label = " ".join(p for p in (model, ver if ver.lower().startswith("v") or ver[0].isdigit() else ver) if p)
            if serial: label = (label + f" ({serial})").strip()
            elif host and host not in label: label = (label + f" [{host}]").strip()
            return label or ver
    # CLI `get system status` / banner lines sometimes appear in SSH transcripts
    m = re.search(r"(?im)^Version:\s*(\S.+)$", blob)
    if m: return re.sub(r"\s+", " ", m.group(1)).strip()[:120]
    m = re.search(r"(?im)^Forti(?:Gate|OS)[- ]([^\n,]*(?:v\d[\w.-]*))", blob)
    if m: return m.group(0).strip()[:120]
    # buildno alone is weak but better than blank
    b = re.search(r"#buildno=(\d+)", blob)
    h = re.search(r'(?im)^\s*set hostname\s+"?([^"\n]+)"?', body or "")
    if b or h:
        parts = []
        if h: parts.append(h.group(1).strip())
        if b: parts.append(f"build{b.group(1)}")
        return " ".join(parts)
    return ""

def device_info(vendor, fmt, body, extra=""):
    if vendor == "fortinet":
        return _forti_version(body, extra)
    if vendor == "ftd":
        m = re.search(r"(?m)^# version (.+?) model (.+)$", body or ""); return f"{m.group(1)} {m.group(2)}" if m else "FTD"
    if vendor == "cisco":
        m = re.search(r"(?m)^version (\S+)", body or ""); h = re.search(r"(?m)^hostname (\S+)", body or "")
        return " ".join(p for p in ("IOS " + m.group(1) if m else "", h.group(1) if h else "") if p)
    if vendor == "f5":
        h = re.search(r"(?m)^\s+hostname (\S+)", body or ""); return "BIG-IP" + (f" {h.group(1)}" if h else "")
    if vendor == "vyos":
        h = re.search(r"(?m)^set system host-name '?([^'\s]+)", body or ""); return "VyOS" + (f" {h.group(1)}" if h else "")
    if vendor == "mikrotik":
        v = re.search(r"by RouterOS (\S+)", body or ""); h = re.search(r"(?m)^/system identity set name=(\S+)", body or "")
        return " ".join(p for p in ("RouterOS " + v.group(1) if v else "RouterOS", h.group(1) if h else "") if p)
    if vendor == "pfsense":
        h = re.search(r"<hostname>([^<]+)</hostname>", body or ""); return "pfSense" + (f" {h.group(1)}" if h else "")
    x = extra or ""
    if re.search(r'<response[^>]*status="error"', x): return "system info unavailable (API refused 'show system info')"
    ver = re.search(r"<sw-version>([^<]+)</sw-version>", x); model = re.search(r"<model>([^<]+)</model>", x)   # tag order varies (11.x: model before sw-version)
    return " ".join(p for p in ("PAN-OS " + ver.group(1) if ver else "", model.group(1) if model else "") if p)

# ---------- transport: saved-connection candidates + per-method fallback ----------
# A device may have several saved, independently authorized read-only connections: the Config-backup target (cfg_targets,
# vault or device credential) and its Monitoring device credentials (device_creds: at most one per method). Retrieval tries
# them in order — configured backup connection first, then API, then SSH — ONE attempt each (no retry loops, no lockout risk).
# Only credentials explicitly saved on THIS device are used; never another device's/tenant's/method's credential, never a
# guessed port or host. Every candidate is re-authorized right before it is used (background job included).
OUTCOMES = ("success", "partial", "invalid", "denied", "unreachable", "timeout", "not_configured", "unauthorized", "unsupported", "skipped")
BUDGET = 420  # seconds for the whole job across all candidates (each transport has its own bounded timeout)
_forti = None  # tests inject function(host, port, user, pw, cmd, accept_banner)->text (FortiGate interactive session)
_ssh = None   # tests inject function(host, port, user, pw, cmds)->text; production uses scanner._ssh_shell

class Attempt(Exception):
    def __init__(self, outcome, msg): super().__init__(msg); self.outcome = outcome

def candidates(a):
    """Ordered saved connections for asset a (dicts). Pure lookup; authorization is check()."""
    out, seen = [], set()
    t = q("SELECT * FROM cfg_targets WHERE asset_id=?", (a["id"],), one=True)
    if t:
        dc = None if t["cred_id"] else q("SELECT id FROM device_creds WHERE asset_id=? AND method=? AND enabled=1", (a["id"], t["method"]), one=True)
        out.append({"key": "backup", "source": "Config-backup connection", "vendor": t["vendor"], "method": t["method"], "host": t["host"], "port": t["port"],
                    "verify_tls": t["verify_tls"] or 0, "cred_id": t["cred_id"], "dc_id": dc and dc["id"], "enabled": 1, "accept_banner": t["accept_banner"] if "accept_banner" in t.keys() else 0})  # backup schedule on/off does not disable on-demand use of its saved connection
        if not t["cred_id"] and dc: seen.add(dc["id"])
    for dc in q("SELECT id, vendor, method, host, port, verify_tls, enabled FROM device_creds WHERE asset_id=? AND method IN ('api','ssh') ORDER BY method='api' DESC, id", (a["id"],)):
        if dc["id"] in seen: continue
        v = (dc["vendor"] or "").lower(); v = "paloalto" if "palo" in v else "fortinet" if "forti" in v else v if v in netcfg.VENDORS else (t["vendor"] if t else netcfg.guess_vendor(a))
        out.append({"key": f"dc{dc['id']}", "source": f"device credential ({dc['method'].upper()})", "vendor": v, "method": dc["method"], "host": dc["host"],
                    "port": dc["port"], "verify_tls": dc["verify_tls"] or 0, "cred_id": None, "dc_id": dc["id"], "enabled": dc["enabled"]})
    return out

def check(a, c):
    """-> (outcome or None, reason). None = authorized to try."""
    if c["vendor"] not in SUPPORTED: return "unsupported", f"vendor {netcfg.VENDORS.get(c['vendor'], c['vendor'])} not supported (Palo Alto, FortiGate, Cisco IOS/IOS-XE, F5, FTD)"
    if c["method"] not in SUPPORTED[c["vendor"]]: return "unsupported", f"method {c['method']} cannot retrieve"
    return authorize(a, c)

def authorize(a, c):
    """Is this saved connection allowed to be used on this asset (CMDB host match, same organization, enabled)? -> (outcome or None, reason).
    Vendor/method support is check()'s job; read-only features that are not rule retrieval (topology, IPsec status) call this directly."""
    from . import tenancy as ten
    ip = (a["ip"] or "").strip()
    if not ip: return "unauthorized", "device has no management IP in the CMDB"
    if (c["host"] or "").strip() and c["host"].strip() != ip: return "unauthorized", "connection host differs from the device's CMDB IP (refused)"
    if c["cred_id"]:
        v = ten.q_raw("SELECT org_id FROM vault_creds WHERE id=?", (c["cred_id"],))
        if not v or v[0]["org_id"] != a["org_id"]: return "unauthorized", "saved credential belongs to another organization (refused)"
    elif c["dc_id"]:
        d = ten.q_raw("SELECT asset_id, method, enabled FROM device_creds WHERE id=?", (c["dc_id"],))
        if not d or d[0]["asset_id"] != a["id"] or d[0]["method"] != c["method"] or not d[0]["enabled"]: return "unauthorized", "device credential is not this device's saved credential for this method"
    else: return "not_configured", "no credential saved on this connection"
    if not c.get("enabled"): return "not_configured", "device credential disabled"
    return None, ""

def target(a):
    """First authorized candidate (picker summary / backwards compatibility) else first candidate else None."""
    cs = candidates(a)
    return next((c for c in cs if check(a, c)[0] is None), cs[0] if cs else None)

def _missing(a):
    cs = candidates(a); v = next((c["vendor"] for c in cs if c["vendor"] in SUPPORTED), None)
    return [m for m in SUPPORTED[v] if m not in {c["method"] for c in cs}] if v else []

def availability(a):
    """Per-method configuration/authorization view for the UI (no reachability claims; that is only known after an attempt)."""
    return [dict(source=c["source"], method=c["method"], vendor=c["vendor"], state=(check(a, c)[0] or "ready"), why=check(a, c)[1]) for c in candidates(a)] + \
           [dict(source=f"{m.upper()} (none saved)", method=m, vendor=None, state="not_configured", why=f"no {m.upper()} credential saved for this device") for m in _missing(a)]

def _authorize(u, aid, only=None):
    """Visible device + write on its org + at least one authorized saved connection. -> (asset, first authorized candidate)."""
    from . import tenancy as ten
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)  # SCOPE_HOOK
    if not a: raise HTTPException(404, "Device not found")
    if not u.get("is_platform_admin"): ten.owned_write(u, a["org_id"])
    cs = [c for c in candidates(a) if not only or c["method"] == only]
    if not cs and only: raise HTTPException(400, f"No saved {only.upper()} connection for this device — choose Auto or another method, or save an {only.upper()} credential for it")
    if not cs: raise HTTPException(400, "No saved read-only connection for this device — add an API or SSH device credential (Monitoring) or a Config-backup connection")
    ok = [c for c in cs if check(a, c)[0] is None]
    if not ok:
        rs = [check(a, c) for c in cs]
        code = 403 if all(o == "unauthorized" and "organization" in w for o, w in rs) else 400
        raise HTTPException(code, "No usable saved connection: " + "; ".join(f"{c['source']}: {check(a, c)[1]}" for c in cs))
    return a, ok[0]

def _cred(c):
    """Credential material for exactly this candidate (never a fallback to another credential)."""
    from .. import scanner
    if c["cred_id"]:
        v = scanner.cred_get(int(c["cred_id"]))
        return v and {"username": v.get("username"), "password": v.get("secret"), "api_key": v.get("secret"), "port": v.get("port")}
    d = q("SELECT creds_enc FROM device_creds WHERE id=?", (c["dc_id"],), one=True)
    if not d: return None
    x = scanner._dec(d["creds_enc"]) or {}; x.setdefault("api_key", x.get("key") or x.get("token")); return x

def _fixture(a, c):
    import os
    fx = os.environ.get("ITOPS_FWR_FIXTURE_DIR")  # test hook: {dir}/{asset}.{method}.cfg or {asset}.cfg — never contacts a device
    if not fx: return None
    for p in (os.path.join(fx, f"{a['id']}.{c['method']}.cfg"), os.path.join(fx, f"{a['id']}.cfg")):
        if os.path.exists(p):
            body = open(p).read()
            if body.startswith("#OUTCOME "): o, _, m = body[9:].strip().partition(" "); raise Attempt(o, m or o)
            if body.startswith("#RAISE "): raise Attempt("unreachable", body[7:].strip())
            return body, ""
    return None

def fetch(a, c):
    """Perform only READ_OPS for one candidate. -> (text, info). Raises Attempt(outcome, msg)."""
    fx = _fixture(a, c)
    if fx: return fx
    v, m, host = c["vendor"], c["method"], a["ip"].strip()
    cr = _cred(c)
    basic = m == "api" and v in netcfg.API_BASIC
    if not cr or not (cr.get("api_key") if m == "api" and not basic else (cr.get("username") and cr.get("password"))): raise Attempt("not_configured", "no credential material on this saved connection")
    port = c.get("port")
    if v in VIA_BACKUP_FETCH:
        t = {"vendor": v, "method": m, "host": host, "port": port, "verify_tls": c.get("verify_tls") or 0, "cred_id": c.get("cred_id"), "asset_id": a["id"]}
        try: return netcfg.fetch(t, a), ""
        except Attempt: raise
        except httpx.TimeoutException: raise Attempt("timeout", f"timed out after {TIMEOUT}s")
        except httpx.HTTPStatusError as e: raise Attempt("denied" if e.response.status_code in (401, 403) else "invalid", f"device HTTP {e.response.status_code}")
        except httpx.HTTPError as e: raise Attempt("unreachable", f"{type(e).__name__}")
        except Exception as e:
            if "refused" in str(e) or type(e).__name__ == "AuthenticationException": raise Attempt("denied", redact(str(e))[:160])
            raise Attempt("unreachable", f"{type(e).__name__}: {redact(str(e))[:120]}")
    try:
        if m == "api":
            base = f"https://{host}:{port or 443}"
            with _client(bool(c.get("verify_tls"))) as cl:
                if v == "paloalto":
                    hdr = {"X-PAN-KEY": cr.get("api_key") or ""}
                    info = ""
                    try: info = cl.get(f"{base}/api/", params=READ_OPS[(v, m, "info")], headers=hdr).text
                    except httpx.HTTPError: pass
                    ps = ""
                    try: ps = cl.get(f"{base}/api/", params=READ_OPS[(v, m, "panorama_status")], headers=hdr).text
                    except httpx.HTTPError: pass
                    from . import panos
                    managed = panos.mode_from(info, ps) == "managed"   # Panorama-pushed rules live only in effective-running
                    r = cl.get(f"{base}/api/", params=READ_OPS[(v, m, "effective" if managed else "config")], headers=hdr)
                    if managed and (r.status_code >= 400 or 'status="error"' in r.text[:300]):
                        r = cl.get(f"{base}/api/", params=READ_OPS[(v, m, "config")], headers=hdr)
                    if r.status_code in (401, 403): raise Attempt("denied", f"denied by device (HTTP {r.status_code})")
                    r.raise_for_status()
                    if 'status="error"' in r.text[:300] and re.search(r"(?i)invalid credential|unauthori[sz]ed|permission|not allowed", r.text[:600]):
                        raise Attempt("denied", "PAN-OS API refused the request (permission)")
                    return r.text, info
                hdr = {"Authorization": f"Bearer {cr.get('api_key')}"}
                r = cl.get(base + READ_OPS[(v, m, "config")], headers=hdr)
                if r.status_code in (401, 403):
                    raise Attempt("denied", _forti_api_denied(r.status_code, r.text))
                r.raise_for_status(); info = ""
                try: info = cl.get(base + READ_OPS[(v, m, "info")], headers=hdr).text
                except httpx.HTTPError: pass
                return r.text, info
        from .. import scanner
        if _ssh: return _ssh(host, port or cr.get("port") or 22, cr.get("username"), cr.get("password"), READ_OPS[(v, "ssh", "config")], **({"done": r"(?m)^end\s*$"} if v == "cisco" else {})), ""
        if v == "fortinet":
            from . import fwssh
            fn = _forti or fwssh.open_and_run
            try: return fn(host, port or cr.get("port") or 22, cr.get("username"), cr.get("password"), READ_OPS[(v, "ssh", "config")], bool(c.get("accept_banner"))), ""
            except fwssh.SessionError as e: raise Attempt(e.outcome, str(e))
        return scanner._ssh_shell(host, port or cr.get("port") or 22, cr.get("username"), cr.get("password"), READ_OPS[(v, "ssh", "config")]), ""
    except Attempt: raise
    except httpx.TimeoutException: raise Attempt("timeout", f"timed out after {TIMEOUT}s")
    except httpx.HTTPStatusError as e: raise Attempt("invalid", f"device HTTP {e.response.status_code}")
    except httpx.HTTPError as e: raise Attempt("unreachable", f"{type(e).__name__}")
    except Exception as e:
        n = type(e).__name__
        if n == "AuthenticationException" or "Authentication failed" in str(e): raise Attempt("denied", "SSH authentication refused by device")
        if n in ("timeout", "TimeoutError", "socket.timeout") or "timed out" in str(e).lower(): raise Attempt("timeout", "SSH timed out")
        raise Attempt("unreachable", f"{n}: {redact(str(e))[:120]}")

def ssh_complete(vendor, text):
    """SSH output must be the whole config: no pager prompt, no CLI error, and FortiGate output must close its last block."""
    if re.search(r"--\s*more\s*--", text, re.I): raise Attempt("invalid", "SSH output was paged (--More--) — incomplete; set the admin's console output to standard or use the API")
    if re.search(r"(?im)^\s*(unknown command|invalid (input|command)|command fail|permission denied|% ?invalid)", text): raise Attempt("denied", "device CLI refused the read-only show command")
    if vendor == "fortinet":
        lines = [l.strip() for l in text.splitlines() if l.strip() and not re.match(r"^\S+\s*(\(\S+\))?\s*[#$]\s*$", l.strip())]
        if lines and lines[-1] != "end": raise Attempt("invalid", "SSH output ended mid-configuration (truncated)")

def _attempt(a, c, org0):
    """One candidate: re-authorize, fetch, validate. -> dict(outcome, ...)."""
    a2 = q("SELECT * FROM assets WHERE id=?", (a["id"],), one=True)
    if not a2 or a2["org_id"] != org0: raise Attempt("unauthorized", "device ownership changed since the request (aborted)")
    o, why = check(a2, c)
    if o: raise Attempt(o, why)
    text, info = fetch(a2, c)
    if c["method"] == "ssh": ssh_complete(c["vendor"], text); text = netcfg.normalize(text)
    try: fmt, body, stats, partial = validate(c["vendor"], text)
    except ValueError as e:
        msg = str(e); raise Attempt("denied" if re.search(r"(?i)permission|refused the request|denied", msg) else "invalid", msg)
    return dict(fmt=fmt, body=body, stats=stats, partial=partial, info=info)

def _job(rid, aid, who, only=None):
    import time
    attempts, best, used = [], None, None
    try:
        a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True); org0 = a["org_id"]; t0 = time.time()
        ex("UPDATE fw_retrievals SET status='Running' WHERE id=?", (rid,))
        for c in [c for c in candidates(a) if not only or c["method"] == only]:
            rec = {"source": c["source"], "method": c["method"], "ts": now()}
            if best and not best["partial"]: rec.update(outcome="skipped", detail="not needed (earlier method succeeded)"); attempts.append(rec); continue
            if time.time() - t0 > BUDGET: rec.update(outcome="skipped", detail="job time budget exhausted"); attempts.append(rec); continue
            try:
                r = _attempt(a, c, org0)
                rec.update(outcome="partial" if r["partial"] else "success", detail="; ".join(r["partial"]) or f"{r['stats']['rules']} rules")
                if not best or (best["partial"] and not r["partial"]): best, used = r, c
            except Attempt as e: rec.update(outcome=e.outcome, detail=redact(str(e))[:200])
            except Exception as e: rec.update(outcome="unreachable", detail=f"{type(e).__name__}")
            attempts.append(rec)
        for m in [m for m in _missing(a) if not only or m == only]: attempts.append({"source": f"{m.upper()} (none saved)", "method": m, "ts": now(), "outcome": "not_configured", "detail": f"no {m.upper()} credential saved for this device — not tried (credentials are never guessed)"})
        ex("UPDATE fw_retrievals SET attempts=? WHERE id=?", (json.dumps(attempts), rid))
        if not best:
            summ = "; ".join(f"{x['source']}: {x['outcome']} — {x['detail']}" for x in attempts) or "no saved connection"
            raise ValueError(f"all saved connections failed ({summ})")
        safe = redact(best["body"]); v = used["vendor"]
        fid = fwrules.run(aid, safe, best["fmt"], f"retrieved {v}/{used['method']} via {used['source']} {now()}" + (" [PARTIAL]" if best["partial"] else ""), who)
        ex("UPDATE fw_retrievals SET status=?, finished=?, error=?, fmt=?, device_info=?, stats=?, sha=?, size=?, body=?, analysis_id=?, method=?, vendor=? WHERE id=?",
           ("Partial" if best["partial"] else "Success", now(), "; ".join(best["partial"]) or None, best["fmt"], device_info(v, best["fmt"], best["body"], best["info"]),
            json.dumps(best["stats"]), hashlib.sha256(safe.encode()).hexdigest(), len(safe), safe, fid, used["method"], v, rid))
    except Exception as e:
        msg = str(e) if isinstance(e, ValueError) else f"{type(e).__name__}: {str(e)[:160]}"
        ex("UPDATE fw_retrievals SET status='Failed', finished=?, error=?, attempts=? WHERE id=?", (now(), redact(msg)[:600], json.dumps(attempts), rid))

def start_retrieval(u, aid, only=None):
    """only=None (Auto: every eligible saved method in order) or 'api'/'ssh' (user's explicit choice limits attempts)."""
    if only not in (None, "api", "ssh"): raise HTTPException(400, "Method must be Auto, API or SSH")
    a, t = _authorize(u, aid, only)
    if q("SELECT id FROM fw_retrievals WHERE asset_id=? AND status IN ('Queued','Running') AND ts>=datetime('now','localtime','-10 minutes')", (aid,), one=True):
        raise HTTPException(409, "A retrieval for this device is already running")
    rid = ex("INSERT INTO fw_retrievals(asset_id,ts,who,vendor,method,status) VALUES(?,?,?,?,?,'Queued')", (aid, now(), u["username"], t["vendor"], t["method"]))
    threading.Thread(target=_job, args=(rid, aid, u["username"], only), daemon=True, name=f"fwr-{rid}").start()
    return rid

# ---------- routes ----------
def _same_origin(request):
    o = request.headers.get("origin") or request.headers.get("referer") or ""
    if o and not re.match(rf"^https?://{re.escape(request.headers.get('host', ''))}(/|$)", o): raise HTTPException(403, "Cross-origin request refused")

@router.post("/fwrules/retrieve")
def retrieve(request: Request, u=Depends(user), asset_id: str = Form(""), method: str = Form("auto")):
    require(u, *fwrules.ROLES); _same_origin(request)
    if not asset_id.isdigit(): raise HTTPException(400, "Pick a firewall")
    rid = start_retrieval(u, int(asset_id), None if method in ("", "auto") else method); audit(u, f"firewall config retrieval #{rid} requested for asset #{asset_id} (read-only)")
    return go(f"/fwrules/retrievals/{rid}", "Retrieval started (read-only). This page refreshes until it finishes.")

@router.get("/fwrules/retrievals/{rid}", response_class=HTMLResponse)
def retrieval_view(request: Request, rid: int, u=Depends(user)):
    r = q("SELECT r.id, r.asset_id, r.ts, r.finished, r.who, r.vendor, r.method, r.status, r.error, r.fmt, r.device_info, r.stats, r.size, r.analysis_id, r.attempts, a.name, a.ip "
          "FROM fw_retrievals r JOIN assets a ON a.id=r.asset_id WHERE r.id=?", (rid,), one=True)
    if not r: raise HTTPException(404)
    r["stats"] = json.loads(r["stats"] or "{}"); r["attempts"] = json.loads(r.get("attempts") or "[]"); prev = q("SELECT id, ts, source FROM fw_analyses WHERE asset_id=? ORDER BY id DESC LIMIT 1", (r["asset_id"],), one=True)
    return render(request, "fwrules_retrieval.html", u, r=r, prev=prev, can_raw=_can_raw(u, r["asset_id"]))

def _can_raw(u, aid):
    from . import tenancy as ten
    if u.get("is_platform_admin"): return True
    a = q("SELECT org_id FROM assets WHERE id=?", (aid,), one=True)
    return bool(a) and ten.can_write_tenant(u, a["org_id"]) and any(g in (u.get("group_list") or []) for g in ("Network", "ISSO"))

@router.get("/fwrules/retrievals/{rid}/config", response_class=PlainTextResponse)
def retrieval_raw(rid: int, u=Depends(user)):
    require(u, *fwrules.ROLES)
    r = q("SELECT asset_id, body FROM fw_retrievals WHERE id=?", (rid,), one=True)
    if not r or not r["body"]: raise HTTPException(404)
    if not _can_raw(u, r["asset_id"]): raise HTTPException(403, "Readonly members cannot view retrieved configurations")
    return PlainTextResponse(r["body"])  # redacted at retrieval time

@router.get("/api/fwrules/retrievals/{rid}")
def retrieval_api(rid: int, u=Depends(user)):
    r = q("SELECT id, asset_id, ts, finished, vendor, method, status, error, fmt, device_info, stats, analysis_id, attempts FROM fw_retrievals WHERE id=?", (rid,), one=True)
    if not r: raise HTTPException(404)
    r["stats"] = json.loads(r["stats"] or "{}"); r["attempts"] = json.loads(r["attempts"] or "[]"); return r


# ── Pillar 134: Firewall Configuration Retrieval & Backup Freshness ───────────

def audit_fw_retrieval_freshness(*, top_n: int = 25) -> dict:
    """Audit fw_retrievals for failed config retrievals and completed retrievals missing SHA integrity hash."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT id, asset_id, vendor, method, status, error, sha, size FROM fw_retrievals ORDER BY id DESC LIMIT 500")]
    except Exception:
        rows = []
    failed = [r for r in rows if (r.get("status") or "").lower() in ("failed", "error", "timeout")]
    no_sha = [r for r in rows if (r.get("status") or "").lower() in ("ok", "done", "completed", "success") and not (r.get("sha") or "").strip()]
    findings = []
    for r in failed[:top_n]:
        findings.append({
            "severity": "high",
            "category": "fw_retrieval_failed",
            "retrieval_id": r.get("id"),
            "detail": f"Firewall retrieval #{r.get('id')} ({r.get('vendor')} / asset #{r.get('asset_id')}) failed: {r.get('error')}.",
        })
    for r in no_sha[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "fw_retrieval_missing_sha",
            "retrieval_id": r.get("id"),
            "detail": f"Completed firewall retrieval #{r.get('id')} (asset #{r.get('asset_id')}) has no SHA integrity hash.",
        })
    score = 100
    score -= min(55, len(failed) * 15)
    score -= min(35, len(no_sha) * 15)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.fw_retrieval_freshness.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_retrievals": len(rows),
            "failed_retrievals": len(failed),
            "missing_sha_retrievals": len(no_sha),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/fw-retrieval-freshness-audit")
def api_fw_retrieval_freshness_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_fw_retrieval_freshness(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Firewall Configuration Retrieval & Backup Freshness ({data['grade']} / {data['score']})",
            f"- Retrievals: {sm['total_retrievals']} | Failed: {sm['failed_retrievals']} | Missing SHA: {sm['missing_sha_retrievals']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
