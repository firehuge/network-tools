"""DCIM add-ons: device-type library (manufacturer / model -> U size, depth, typical watts, ports, kind; ~40 common federal-DC models seeded,
CSV import, used to pre-fill rack placement) and multi-protocol PDU / Rack Power & Thermal polling:
  - SNMPv3 (APC rPDU2, Raritan PX2/PX3, Server Technology Sentry4, Eaton ePDU, Vertiv/Geist, custom OID x multiplier)
  - DMTF Redfish REST API (RackPDUs /redfish/v1/PowerEquipment/RackPDUs + BMC Chassis /Power & /Thermal: Dell iDRAC, HPE iLO,
    Lenovo XClarity, Supermicro, Cisco UCS, APC, Raritan PX3/PX4, Eaton ePDU G3/G4, Vertiv/Geist)
  - SSH CLI (APC, Raritan, Eaton, ServerTech, Vertiv/Geist) with pinned host-key fingerprint
Polled watts update the PDU's measured load (rack power %), are kept as history, and raise alerts at 90% / 100% of the circuit's
derated capacity and >40 C / >45 C thermal thresholds."""
import os, io, re, csv, json, asyncio, datetime as dt
from urllib.parse import urlparse
import httpx
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go, setting
from .. import alerts, cloud
from .. import security as sec

ROLES = ("Network", "Server", "ISSO", "Help Desk")
EDIT = ("Network", "Server", "ISSO")   # same as dcim


def circuit_w(c):
    from .dcim import circuit_w as f
    return f(c)


router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS dcim_models(id INTEGER PRIMARY KEY, manufacturer TEXT, model TEXT, kind TEXT DEFAULT 'device', u_size INTEGER DEFAULT 1, depth TEXT DEFAULT 'full',
  power_w REAL DEFAULT 0, ports INTEGER DEFAULT 0, weight_kg REAL, notes TEXT, UNIQUE(manufacturer, model));
CREATE TABLE IF NOT EXISTS dcim_pdu_poll(pdu_id INTEGER PRIMARY KEY, ip TEXT, vendor TEXT, community TEXT, oid TEXT, mult REAL DEFAULT 1, enabled INTEGER DEFAULT 1,
  last_poll TEXT, last_w REAL, error TEXT, alert_level INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS dcim_pdu_readings(pdu_id INTEGER, ts TEXT, w REAL);
CREATE INDEX IF NOT EXISTS dcim_pdu_r_i ON dcim_pdu_readings(pdu_id, ts);
"""

# vendor -> (OID subtree summed, multiplier to watts, description)
VENDORS = {
    "apc": ("1.3.6.1.4.1.318.1.1.26.6.3.1.7", 10.0, "APC / Schneider rPDU2 (SNMPv3 / Redfish / SSH)"),
    "raritan": ("1.3.6.1.4.1.13742.6.5.2.3.1.4.1.1.5", 1.0, "Raritan PX2/PX3/PX4 (SNMPv3 / Redfish / SSH)"),
    "servertech": ("1.3.6.1.4.1.1718.4.1.3.3.1.3", 1.0, "Server Technology Sentry4 (SNMPv3 / Redfish / SSH)"),
    "eaton": ("1.3.6.1.4.1.534.6.6.7.3.5.1.4", 1.0, "Eaton ePDU G3/G4 (SNMPv3 / Redfish / SSH)"),
    "geist": ("1.3.6.1.4.1.21239.5.2.3.3.1.12", 1.0, "Vertiv / Geist rPDU (SNMPv3 / Redfish / SSH)"),
    "dell_idrac": ("", 1.0, "Dell PowerEdge iDRAC (DMTF Redfish API)"),
    "hpe_ilo": ("", 1.0, "HPE ProLiant iLO (DMTF Redfish API)"),
    "lenovo_xcc": ("", 1.0, "Lenovo XClarity Controller (DMTF Redfish API)"),
    "supermicro": ("", 1.0, "Supermicro BMC (DMTF Redfish API)"),
    "redfish": ("", 1.0, "Generic DMTF Redfish BMC / RackPDU"),
    "custom": ("", 1.0, "Custom OID subtree x multiplier"),
}
PROTOCOLS = {
    "snmpv3": "SNMPv3 (authPriv)",
    "redfish": "Redfish REST API (HTTPS/HTTP)",
    "ssh": "SSH CLI (PDU read-only)",
}
SSH_COMMANDS = {
    "apc": "phReading all",
    "raritan": "show pdu",
    "eaton": "show power",
    "servertech": "status",
    "geist": "show power",
}

SEED = [  # manufacturer, model, kind, U, depth, typical W, ports
    ("Dell", "PowerEdge R650", "device", 1, "full", 450, 4), ("Dell", "PowerEdge R750", "device", 2, "full", 600, 4), ("Dell", "PowerEdge R760", "device", 2, "full", 650, 4),
    ("Dell", "PowerEdge R660", "device", 1, "full", 500, 4), ("Dell", "PowerEdge R7525", "device", 2, "full", 700, 4), ("Dell", "PowerStore 1200T", "device", 2, "full", 900, 8),
    ("HPE", "ProLiant DL360 Gen10", "device", 1, "full", 400, 4), ("HPE", "ProLiant DL380 Gen10", "device", 2, "full", 550, 4), ("HPE", "ProLiant DL360 Gen11", "device", 1, "full", 450, 4),
    ("HPE", "ProLiant DL380 Gen11", "device", 2, "full", 600, 4), ("HPE", "Nimble HF40", "device", 4, "full", 1100, 8),
    ("Cisco", "Catalyst 9300-48P", "device", 1, "full", 350, 52), ("Cisco", "Catalyst 9300-48U", "device", 1, "full", 450, 52), ("Cisco", "Catalyst 9200-48P", "device", 1, "full", 250, 52),
    ("Cisco", "Catalyst 9500-48Y4C", "device", 1, "full", 400, 52), ("Cisco", "Nexus 93180YC-FX", "device", 1, "full", 425, 54), ("Cisco", "Nexus 9336C-FX2", "device", 1, "full", 500, 36),
    ("Cisco", "ISR 4451", "device", 2, "full", 250, 4), ("Cisco", "ASR 1001-X", "device", 1, "full", 250, 8), ("Cisco", "UCS C220 M6", "device", 1, "full", 450, 4),
    ("Cisco", "UCS C240 M6", "device", 2, "full", 600, 4), ("Cisco", "Firepower 2130", "device", 1, "full", 250, 12),
    ("Palo Alto Networks", "PA-3220", "device", 1, "full", 200, 20), ("Palo Alto Networks", "PA-3410", "device", 1, "full", 250, 20), ("Palo Alto Networks", "PA-5220", "device", 3, "full", 500, 20),
    ("Palo Alto Networks", "PA-5410", "device", 2, "full", 450, 20), ("Palo Alto Networks", "PA-1410", "device", 1, "half", 120, 12), ("Palo Alto Networks", "M-600 (Panorama)", "device", 2, "full", 600, 4),
    ("Fortinet", "FortiGate 100F", "device", 1, "half", 110, 22), ("Fortinet", "FortiGate 400F", "device", 1, "full", 230, 26), ("Fortinet", "FortiGate 1800F", "device", 2, "full", 500, 40),
    ("Juniper", "EX4300-48P", "device", 1, "full", 300, 52), ("Juniper", "SRX1500", "device", 1, "full", 200, 16), ("Aruba", "CX 6300M 48G", "device", 1, "full", 300, 52),
    ("NetApp", "AFF A250", "device", 2, "full", 800, 8), ("Pure Storage", "FlashArray//X20", "device", 3, "full", 1000, 8),
    ("APC", "Smart-UPS SRT 3000 RM", "device", 2, "full", 0, 0), ("APC", "AP8941 (rack PDU)", "shelf", 0, "full", 0, 0),
    ("Raritan", "PX3-5190R (rack PDU)", "shelf", 0, "full", 0, 0), ("Eaton", "ePDU G3 Managed", "shelf", 0, "full", 0, 0),
    ("Vertiv", "Geist rPDU Switched", "shelf", 0, "full", 0, 0),
    ("Generic", "1U patch panel 24-port", "patch", 1, "half", 0, 24), ("Generic", "2U patch panel 48-port", "patch", 2, "half", 0, 48), ("Generic", "1U blank", "blank", 1, "half", 0, 0),
    ("Generic", "2U shelf", "shelf", 2, "full", 0, 0), ("Generic", "1U KVM console", "device", 1, "full", 40, 8),
]


def migrate():
    if not q("SELECT 1 FROM dcim_models LIMIT 1"):
        for r in SEED:
            ex("INSERT OR IGNORE INTO dcim_models(manufacturer,model,kind,u_size,depth,power_w,ports) VALUES(?,?,?,?,?,?,?)", r)
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(dcim_pdu_poll)")}
        additions = [
            ("protocol", "TEXT DEFAULT 'snmpv3'"),
            ("api_url", "TEXT"),
            ("api_user", "TEXT"),
            ("api_pass_enc", "TEXT"),
            ("tls_verify", "INTEGER DEFAULT 1"),
            ("host_fp", "TEXT"),
            ("last_temp_c", "REAL"),
            ("last_health", "TEXT"),
            ("last_meta_json", "TEXT"),
            ("thermal_alert_level", "INTEGER DEFAULT 0"),
        ]
        for col, ddl in additions:
            if col not in cols:
                c.execute(f"ALTER TABLE dcim_pdu_poll ADD COLUMN {col} {ddl}")


def models():
    return [dict(r) for r in q("SELECT * FROM dcim_models ORDER BY manufacturer, model")]


# ---------- Validation & Redaction ----------
_BLOCKED_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.goog", "169.254.170.2"}


def _check_api_url(u: str) -> str:
    u = (u or "").strip().rstrip("/")
    if not u:
        raise ValueError("Redfish API base URL is required (e.g. https://192.0.2.10)")
    if len(u) > 512 or any(ch in u for ch in " \t\r\n\x00"):
        raise ValueError("Redfish API URL contains invalid characters")
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Redfish API URL must start with https:// or http://")
    if p.hostname.lower() in _BLOCKED_HOSTS:
        raise ValueError("Endpoint host is not allowed")
    if p.username or p.password:
        raise ValueError("Do not embed credentials in the URL; use the username/password fields")
    return u


def _check_fp(fp: str) -> str:
    fp = (fp or "").strip()
    if not fp:
        return ""
    if re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}=?", fp):
        return fp.rstrip("=")
    raise ValueError("SSH host fingerprint must be SHA256:<base64>")


def _redact(msg: str, secret: str = "") -> str:
    s = str(msg or "")
    if secret and len(secret) >= 3:
        s = s.replace(secret, "***")
    s = re.sub(r"(?i)(authorization|password|passwd|token|secret)\s*[=:]\s*\S+", r"\1=***", s)
    return s[:300]


# ---------- Redfish REST API polling (DMTF RackPDUs + BMC Chassis Power & Thermal) ----------
def _redfish_get(cli: httpx.Client, base: str, path: str) -> dict:
    if not path:
        return {}
    url = path if path.startswith(("http://", "https://")) else f"{base}{path if path.startswith('/') else '/' + path}"
    # Prevent cross-origin redirect or SSRF via malicious @odata.id
    p_base, p_url = urlparse(base), urlparse(url)
    if (p_url.scheme, p_url.hostname, p_url.port) != (p_base.scheme, p_base.hostname, p_base.port):
        raise ValueError("Redfish link points to a different origin")
    r = cli.get(url)
    if r.status_code != 200:
        raise RuntimeError(f"Redfish GET {p_url.path} returned HTTP {r.status_code}")
    return r.json() if r.content else {}


def _extract_redfish_telemetry(cli: httpx.Client, base: str) -> tuple[float, dict]:
    """Read watts, thermal (max/inlet C), fan RPMs, health, and identity from a DMTF Redfish service."""
    root = _redfish_get(cli, base, "/redfish/v1/")
    meta = {
        "protocol": "redfish",
        "redfish_version": root.get("RedfishVersion") or "",
        "name": root.get("Name") or "",
        "sources": [],
        "temps_c": [],
        "fans_rpm": [],
        "health": "OK",
    }
    health_rank = {"OK": 0, "Warning": 1, "Critical": 2}

    def _merge_health(h):
        if h in health_rank and health_rank[h] > health_rank.get(meta["health"], 0):
            meta["health"] = h

    watts = 0.0
    found_watts = False

    # 1. DMTF Redfish PowerEquipment / RackPDUs (APC, Raritan PX3/PX4, Eaton ePDU G3/G4, Vertiv/Geist)
    pe_ref = (root.get("PowerEquipment") or {}).get("@odata.id")
    if pe_ref:
        try:
            pe = _redfish_get(cli, base, pe_ref)
            rpdu_ref = (pe.get("RackPDUs") or {}).get("@odata.id")
            if rpdu_ref:
                rpdus = _redfish_get(cli, base, rpdu_ref)
                for m in (rpdus.get("Members") or [])[:8]:
                    pdu = _redfish_get(cli, base, m.get("@odata.id"))
                    if pdu.get("Manufacturer") and not meta.get("manufacturer"):
                        meta["manufacturer"] = pdu.get("Manufacturer")
                        meta["model"] = pdu.get("Model") or ""
                        meta["serial"] = pdu.get("SerialNumber") or ""
                        meta["firmware"] = pdu.get("FirmwareVersion") or ""
                    _merge_health((pdu.get("Status") or {}).get("Health"))
                    mains_ref = (pdu.get("Mains") or {}).get("@odata.id")
                    if mains_ref:
                        mains = _redfish_get(cli, base, mains_ref)
                        for mm in (mains.get("Members") or [])[:8]:
                            mobj = _redfish_get(cli, base, mm.get("@odata.id"))
                            pw = (mobj.get("PowerWatts") or {}).get("Reading")
                            if pw is None:
                                pw = mobj.get("ActivePowerWatts")
                            if isinstance(pw, (int, float)):
                                watts += float(pw)
                                found_watts = True
                                meta["sources"].append(mobj.get("Name") or mm.get("@odata.id"))
                    # RackPDU optional Sensors (temperature / humidity)
                    sens_ref = (pdu.get("Sensors") or {}).get("@odata.id")
                    if sens_ref:
                        sens = _redfish_get(cli, base, sens_ref)
                        for sm in (sens.get("Members") or [])[:16]:
                            sobj = _redfish_get(cli, base, sm.get("@odata.id"))
                            if sobj.get("ReadingType") == "Temperature" and isinstance(sobj.get("Reading"), (int, float)):
                                meta["temps_c"].append({"name": sobj.get("Name") or "Sensor", "c": round(float(sobj["Reading"]), 1)})
                                _merge_health((sobj.get("Status") or {}).get("Health"))
        except Exception:
            pass

    # 2. DMTF Redfish Chassis Power & Thermal (Dell iDRAC, HPE iLO, Lenovo XCC, Supermicro, Cisco UCS, DMTF mockup)
    ch_ref = (root.get("Chassis") or {}).get("@odata.id")
    if ch_ref:
        chassis_col = _redfish_get(cli, base, ch_ref)
        for m in (chassis_col.get("Members") or [])[:6]:
            ch = _redfish_get(cli, base, m.get("@odata.id"))
            if ch.get("Manufacturer") and not meta.get("manufacturer"):
                meta["manufacturer"] = ch.get("Manufacturer")
                meta["model"] = ch.get("Model") or ""
                meta["serial"] = ch.get("SerialNumber") or ""
            _merge_health((ch.get("Status") or {}).get("Health"))
            pw_ref = (ch.get("Power") or {}).get("@odata.id")
            if pw_ref and not found_watts:
                try:
                    pw = _redfish_get(cli, base, pw_ref)
                    pc_watts = 0.0
                    for pc in pw.get("PowerControl") or []:
                        val = pc.get("PowerConsumedWatts")
                        if isinstance(val, (int, float)):
                            pc_watts += float(val)
                            found_watts = True
                            meta["sources"].append(pc.get("Name") or "PowerControl")
                            if pc.get("PowerCapacityWatts"):
                                meta["capacity_w"] = float(pc["PowerCapacityWatts"])
                    if not found_watts:
                        for psu in pw.get("PowerSupplies") or []:
                            val = psu.get("LastPowerOutputWatts") or psu.get("PowerOutputWatts")
                            if isinstance(val, (int, float)):
                                pc_watts += float(val)
                                found_watts = True
                                meta["sources"].append(psu.get("Name") or "PSU")
                            _merge_health((psu.get("Status") or {}).get("Health"))
                    watts += pc_watts
                except Exception:
                    pass
            th_ref = (ch.get("Thermal") or {}).get("@odata.id")
            if th_ref:
                try:
                    th = _redfish_get(cli, base, th_ref)
                    for t in (th.get("Temperatures") or [])[:24]:
                        val = t.get("ReadingCelsius")
                        if isinstance(val, (int, float)):
                            meta["temps_c"].append({"name": t.get("Name") or "Temp", "c": round(float(val), 1)})
                        _merge_health((t.get("Status") or {}).get("Health"))
                    for fn in (th.get("Fans") or [])[:24]:
                        val = fn.get("Reading")
                        if isinstance(val, (int, float)):
                            meta["fans_rpm"].append({"name": fn.get("Name") or "Fan", "rpm": int(val)})
                        _merge_health((fn.get("Status") or {}).get("Health"))
                except Exception:
                    pass

    if not found_watts:
        raise ValueError("Redfish service returned no PowerConsumedWatts / RackPDU Mains readings")
    if meta["temps_c"]:
        meta["max_temp_c"] = max(x["c"] for x in meta["temps_c"])
    return round(watts, 1), meta


def poll_redfish(p: dict) -> tuple[float, dict]:
    base = _check_api_url(p.get("api_url") or p.get("ip") or "")
    pw = cloud.dec(p["api_pass_enc"]) if p.get("api_pass_enc") else ""
    auth = (p["api_user"], pw) if (p.get("api_user") and pw) else None
    verify = bool(p.get("tls_verify", 1))
    with httpx.Client(auth=auth, verify=verify, timeout=15.0, follow_redirects=False, headers={"Accept": "application/json"}) as cli:
        return _extract_redfish_telemetry(cli, base)


# ---------- SSH CLI PDU polling (APC / Raritan / Eaton / ServerTech / Vertiv) ----------
def parse_pdu_ssh_output(vendor: str, text: str) -> tuple[float, dict]:
    """Parse active power (W or kW) and optional temperature (C) from common Rack PDU CLI output."""
    s = text or ""
    watts = None
    # Match explicit kW first (e.g., "Active Power: 2.35 kW", "Phase 1: 1.20 kW")
    kw_matches = re.findall(r"(?i)(?:active\s+power|total\s+power|power|load)[^0-9\n]{0,20}(\d+(?:\.\d+)?)\s*kW\b", s)
    if kw_matches:
        watts = sum(float(x) * 1000.0 for x in kw_matches)
    else:
        w_matches = re.findall(r"(?i)(?:active\s+power|total\s+power|real\s+power|power|load)[^0-9\n]{0,20}(\d+(?:\.\d+)?)\s*W\b", s)
        if w_matches:
            watts = sum(float(x) for x in w_matches)
    if watts is None:
        raise ValueError(f"Could not parse power reading (W/kW) from {vendor} SSH output")
    meta = {"protocol": "ssh", "vendor": vendor, "health": "OK"}
    tm = re.search(r"(?i)(?:temp(?:erature)?|inlet)[^0-9\n]{0,20}(\d+(?:\.\d+)?)\s*(?:°?\s*C\b)", s)
    if tm:
        meta["max_temp_c"] = round(float(tm.group(1)), 1)
    return round(watts, 1), meta


def poll_ssh_pdu(p: dict) -> tuple[float, dict]:
    import base64, hashlib, paramiko
    host, _, port_s = (p.get("ip") or "").strip().partition(":")
    if not host or host.lower() in _BLOCKED_HOSTS:
        raise ValueError("Valid PDU host/IP is required for SSH polling")
    port = int(port_s or 22)
    user_s = (p.get("api_user") or "").strip()
    pw = cloud.dec(p["api_pass_enc"]) if p.get("api_pass_enc") else ""
    if not user_s or not pw:
        raise ValueError("SSH username and password are required for PDU SSH polling")
    expected_fp = _check_fp(p.get("host_fp") or "")
    cmd = SSH_COMMANDS.get(p.get("vendor") or "apc", "show power")
    cli = paramiko.SSHClient()

    class _PinPolicy(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            if expected_fp and fp != expected_fp:
                raise paramiko.SSHException(f"SSH host key mismatch: expected {expected_fp}, got {fp}")
            if not expected_fp:
                raise paramiko.SSHException(f"SSH host fingerprint not pinned (server presented {fp})")

    cli.set_missing_host_key_policy(_PinPolicy())
    try:
        cli.connect(host, port=port, username=user_s, password=pw, timeout=15, banner_timeout=15, auth_timeout=15, allow_agent=False, look_for_keys=False)
        from ..ssh_exec import exec_validated_ssh
        _, stdout, stderr = exec_validated_ssh(cli, cmd, timeout=15)
        out = (stdout.read(65536) + b"\n" + stderr.read(8192)).decode("utf-8", "replace")
        return parse_pdu_ssh_output(p.get("vendor") or "apc", out)
    finally:
        cli.close()


# ---------- SNMPv3 + Unified PDU polling ----------
async def _sum_walk(ip, cfg, oid, port):
    from .topo import _walk
    vals = await _walk(ip, cfg, oid, port)
    return sum(float(int(v)) for v in vals.values() if str(v).lstrip("-").isdigit() or hasattr(v, "__int__")), len(vals)


def _cfg(p):
    """SNMPv3 only. Fixture polls may still run without creds; live walks require v3."""
    from .. import snmpv3
    blob = (p or {}).get("snmp_v3") if isinstance(p, dict) else None
    if blob:
        return snmpv3.normalize(snmpv3.decrypt(blob), allow_authnopriv_unacked=True)
    raise RuntimeError("SNMPv3 is required for PDU polling; v2c communities are not used")


def poll(p):
    proto = (p.get("protocol") or "snmpv3").strip().lower()
    secret_for_redact = ""
    try:
        if p.get("api_pass_enc"):
            try:
                secret_for_redact = cloud.dec(p["api_pass_enc"])
            except Exception:
                secret_for_redact = ""
        meta = {}
        if proto == "redfish":
            w, meta = poll_redfish(p)
        elif proto == "ssh":
            w, meta = poll_ssh_pdu(p)
        else:
            oid, mult = (p["oid"], p["mult"] or 1.0) if p["vendor"] == "custom" else VENDORS.get(p["vendor"], VENDORS["apc"])[:2]
            fx = os.environ.get("ITOPS_PDU_FIXTURE_DIR")
            if fx and os.path.exists(os.path.join(fx, f"{p['ip']}.json")):
                d = json.load(open(os.path.join(fx, f"{p['ip']}.json")))
                vals = [float(v) for k, v in d.items() if k == oid or k.startswith(oid + ".")]
                if not vals:
                    raise ValueError(f"no values under {oid}")
                raw = sum(vals)
            else:
                host, _, port = (p["ip"] or "").partition(":")
                raw, n = asyncio.run(_sum_walk(host, _cfg(p), oid, int(port or 161)))
                if not n:
                    raise ValueError(f"no values under {oid} (wrong vendor/OID?)")
            w = round(raw * mult, 1)
            meta = {"protocol": "snmpv3", "vendor": p.get("vendor") or "apc", "health": "OK"}

        temp_c = meta.get("max_temp_c")
        health = meta.get("health") or "OK"
        ex(
            "UPDATE dcim_pdu_poll SET last_poll=?, last_w=?, last_temp_c=?, last_health=?, last_meta_json=?, error=NULL WHERE pdu_id=?",
            (now(), w, temp_c, health, json.dumps(meta)[:4000], p["pdu_id"]),
        )
        ex("UPDATE dcim_pdus SET measured_w=? WHERE id=?", (w, p["pdu_id"]))
        ex("INSERT INTO dcim_pdu_readings VALUES(?,?,?)", (p["pdu_id"], now(), w))
        _check(p["pdu_id"], w, temp_c)
        return w, None
    except Exception as e:
        err = _redact(f"{type(e).__name__}: {e}", secret_for_redact)
        ex("UPDATE dcim_pdu_poll SET last_poll=?, error=? WHERE pdu_id=?", (now(), err, p["pdu_id"]))
        return None, err


def _check(pid, w, temp_c=None):
    p = q(
        "SELECT d.*, c.volts, c.amps, c.phase, k.name rack, l.alert_level, COALESCE(l.thermal_alert_level,0) thermal_alert_level "
        "FROM dcim_pdus d LEFT JOIN dcim_circuits c ON c.id=d.circuit_id LEFT JOIN dcim_racks k ON k.id=d.rack_id "
        "LEFT JOIN dcim_pdu_poll l ON l.pdu_id=d.id WHERE d.id=?",
        (pid,),
        one=True,
    )
    if not p:
        return
    cap = circuit_w(p) if p["volts"] else 0
    if cap:
        lvl = 2 if w > cap else 1 if w > 0.9 * cap else 0
        if lvl > (p["alert_level"] or 0):
            alerts.fire(
                "DCIM power",
                "Critical" if lvl == 2 else "High",
                f"PDU {p['name']} (rack {p['rack']}) at {w:.0f} W = {100 * w / cap:.0f}% of its {cap:.0f} W derated circuit capacity",
            )
        ex("UPDATE dcim_pdu_poll SET alert_level=? WHERE pdu_id=?", (lvl, pid))
    if isinstance(temp_c, (int, float)):
        tlvl = 2 if temp_c >= 45.0 else 1 if temp_c >= 40.0 else 0
        if tlvl > (p["thermal_alert_level"] or 0):
            alerts.fire(
                "DCIM thermal",
                "Critical" if tlvl == 2 else "High",
                f"Rack {p['rack']} / {p['name']} temperature at {temp_c:.1f} C (threshold {'45 C' if tlvl == 2 else '40 C'})",
            )
        ex("UPDATE dcim_pdu_poll SET thermal_alert_level=? WHERE pdu_id=?", (tlvl, pid))


def tick():
    iv = int(setting("pdu_poll_minutes", "5") or 5)
    cut = (dt.datetime.now() - dt.timedelta(minutes=iv)).replace(microsecond=0).isoformat(sep=" ")
    for p in q("SELECT * FROM dcim_pdu_poll WHERE enabled=1 AND (COALESCE(ip,'')<>'' OR COALESCE(api_url,'')<>'') AND (last_poll IS NULL OR last_poll < ?)", (cut,)):
        proto = (p.get("protocol") or "snmpv3").lower()
        if proto == "snmpv3" and not p.get("snmp_v3") and not os.environ.get("ITOPS_PDU_FIXTURE_DIR"):
            continue
        poll(p)
    keep = (dt.datetime.now() - dt.timedelta(days=int(setting("pdu_history_days", "90") or 90))).replace(microsecond=0).isoformat(sep=" ")
    ex("DELETE FROM dcim_pdu_readings WHERE ts < ?", (keep,))


@router.get("/dcim/library", response_class=HTMLResponse)
def lib_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    return render(request, "dcim_library.html", u, models=models(), msg=msg, can_edit=u["is_admin"] or bool(set(EDIT) & set(u["group_list"])))


@router.post("/dcim/library")
def lib_add(
    u=Depends(user),
    manufacturer: str = Form(...),
    model: str = Form(...),
    kind: str = Form("device"),
    u_size: int = Form(1),
    depth: str = Form("full"),
    power_w: float = Form(0),
    ports: int = Form(0),
    weight_kg: str = Form(""),
):
    require(u, *EDIT)
    if kind not in ("device", "patch", "blank", "shelf") or depth not in ("full", "half") or not 0 <= u_size <= 60:
        return go("/dcim/library", "Bad kind / depth / U size")
    ex(
        "INSERT INTO dcim_models(manufacturer,model,kind,u_size,depth,power_w,ports,weight_kg) VALUES(?,?,?,?,?,?,?,?) "
        "ON CONFLICT(manufacturer,model) DO UPDATE SET kind=excluded.kind, u_size=excluded.u_size, depth=excluded.depth, power_w=excluded.power_w, ports=excluded.ports, weight_kg=excluded.weight_kg",
        (manufacturer.strip(), model.strip(), kind, u_size, depth, power_w, ports, float(weight_kg) if weight_kg.strip() else None),
    )
    audit(u, f"DCIM library: {manufacturer} {model}")
    return go("/dcim/library", "Saved")


@router.post("/dcim/library/import")
async def lib_import(u=Depends(user), file: UploadFile = File(...)):
    require(u, *EDIT)
    rd = csv.DictReader(io.StringIO((await sec.read_upload_limited(file, allow_ext={".csv", ".txt"})).decode("utf-8-sig", "replace")))
    n = bad = 0
    for r in rd:
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items()}
        try:
            us = int(r.get("u_size") or r.get("u") or 1)
            kind = r.get("kind") or "device"
            depth = r.get("depth") or "full"
            assert r.get("manufacturer") and r.get("model") and kind in ("device", "patch", "blank", "shelf") and depth in ("full", "half")
            ex(
                "INSERT INTO dcim_models(manufacturer,model,kind,u_size,depth,power_w,ports) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(manufacturer,model) DO UPDATE SET kind=excluded.kind, u_size=excluded.u_size, depth=excluded.depth, power_w=excluded.power_w, ports=excluded.ports",
                (r["manufacturer"], r["model"], kind, us, depth, float(r.get("power_w") or r.get("watts") or 0), int(r.get("ports") or 0)),
            )
            n += 1
        except Exception:
            bad += 1
    audit(u, f"DCIM library: imported {n}")
    return go("/dcim/library", f"Imported {n} models" + (f", skipped {bad} bad rows" if bad else ""))


@router.post("/dcim/library/{mid}/delete")
def lib_del(mid: int, u=Depends(user)):
    require(u, *EDIT)
    ex("DELETE FROM dcim_models WHERE id=?", (mid,))
    return go("/dcim/library", "Deleted")


@router.get("/api/dcim/models")
def api_models(u=Depends(user)):
    require(u, *ROLES)
    return JSONResponse(models())


@router.get("/api/dcim/pdus/telemetry")
def api_pdu_telemetry(u=Depends(user)):
    require(u, *ROLES)
    rows = q(
        """SELECT d.id, d.name, d.feed, d.measured_w, k.name rack, c.volts, c.amps, c.phase,
                  COALESCE(l.protocol,'snmpv3') protocol, l.vendor, l.ip, l.api_url,
                  l.last_poll, l.last_w, l.last_temp_c, l.last_health, l.error
           FROM dcim_pdus d LEFT JOIN dcim_racks k ON k.id=d.rack_id
           LEFT JOIN dcim_circuits c ON c.id=d.circuit_id LEFT JOIN dcim_pdu_poll l ON l.pdu_id=d.id
           ORDER BY k.name, d.name"""
    )
    out = []
    for r in rows:
        cap = circuit_w(r) if r["volts"] else 0
        out.append({
            "pdu_id": r["id"],
            "name": r["name"],
            "rack": r["rack"],
            "feed": r["feed"],
            "protocol": r["protocol"],
            "vendor": r["vendor"],
            "measured_w": r["measured_w"],
            "capacity_w": round(cap, 1) if cap else None,
            "utilization_pct": round(100.0 * r["measured_w"] / cap, 1) if (cap and r["measured_w"] is not None) else None,
            "temp_c": r["last_temp_c"],
            "health": r["last_health"],
            "last_poll": r["last_poll"],
            "error": r["error"],
        })
    return JSONResponse({"pdus": out})


@router.get("/dcim/pdus", response_class=HTMLResponse)
def pdus_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    ps = q(
        """SELECT d.*, k.name rack, c.name circuit, c.panel, c.volts, c.amps, c.phase,
                  l.ip, l.vendor, l.oid, l.mult, l.enabled, l.last_poll, l.last_w, l.error,
                  l.snmp_v3 IS NOT NULL AND l.snmp_v3<>'' has_v3, COALESCE(l.snmp_needs_v3,0) snmp_needs_v3,
                  COALESCE(l.protocol,'snmpv3') protocol, l.api_url, l.api_user,
                  l.api_pass_enc IS NOT NULL AND l.api_pass_enc<>'' has_api_pass,
                  COALESCE(l.tls_verify,1) tls_verify, l.host_fp, l.last_temp_c, l.last_health
           FROM dcim_pdus d LEFT JOIN dcim_racks k ON k.id=d.rack_id LEFT JOIN dcim_circuits c ON c.id=d.circuit_id
           LEFT JOIN dcim_pdu_poll l ON l.pdu_id=d.id ORDER BY k.name, d.name"""
    )
    for p in ps:
        p["cap_w"] = circuit_w(p) if p["volts"] else 0
        p["hist"] = [r["w"] for r in q("SELECT w FROM dcim_pdu_readings WHERE pdu_id=? ORDER BY ts DESC LIMIT 48", (p["id"],))][::-1]
    return render(
        request,
        "dcim_pdus.html",
        u,
        pdus=ps,
        vendors=VENDORS,
        protocols=PROTOCOLS,
        msg=msg,
        interval=setting("pdu_poll_minutes", "5"),
        can_edit=u["is_admin"] or bool(set(EDIT) & set(u["group_list"])),
    )


@router.post("/dcim/pdus/{pid}/poll")
def pdu_poll_cfg(
    pid: int,
    u=Depends(user),
    ip: str = Form(""),
    vendor: str = Form("apc"),
    protocol: str = Form("snmpv3"),
    api_url: str = Form(""),
    api_user: str = Form(""),
    api_pass: str = Form(""),
    tls_verify: str = Form(""),
    host_fp: str = Form(""),
    community: str = Form(""),
    oid: str = Form(""),
    mult: float = Form(1.0),
    enabled: str = Form(""),
    snmp_user: str = Form(""),
    snmp_sec_level: str = Form("authPriv"),
    snmp_auth_proto: str = Form("SHA256"),
    snmp_priv_proto: str = Form("AES"),
    snmp_auth_pass: str = Form(""),
    snmp_priv_pass: str = Form(""),
    snmp_authnopriv_ack: str = Form(""),
):
    require(u, *EDIT)
    from .. import snmpv3

    protocol = (protocol or "snmpv3").strip().lower()
    if protocol not in PROTOCOLS:
        return go("/dcim/pdus", "Unknown polling protocol")
    if vendor not in VENDORS:
        return go("/dcim/pdus", "Unknown vendor")
    if protocol == "snmpv3" and vendor == "custom" and not oid.strip().replace(".", "").isdigit():
        return go("/dcim/pdus", "Custom vendor needs a numeric OID")
    if community:
        return go("/dcim/pdus", "SNMPv2c is not supported. Enter SNMPv3 username and passphrases.")

    old = q("SELECT * FROM dcim_pdu_poll WHERE pdu_id=?", (pid,), one=True) or {}
    clean_url = ""
    if protocol == "redfish":
        try:
            clean_url = _check_api_url(api_url or ip)
        except ValueError as e:
            return go("/dcim/pdus", str(e))
    clean_fp = ""
    if host_fp.strip():
        try:
            clean_fp = _check_fp(host_fp)
        except ValueError as e:
            return go("/dcim/pdus", str(e))

    api_pass_enc = cloud.enc(api_pass) if api_pass else old.get("api_pass_enc")
    blob = old.get("snmp_v3")
    if snmp_user or snmp_auth_pass or snmp_priv_pass:
        try:
            cfg = snmpv3.from_form(
                {
                    "snmp_user": snmp_user,
                    "snmp_sec_level": snmp_sec_level,
                    "snmp_auth_proto": snmp_auth_proto,
                    "snmp_priv_proto": snmp_priv_proto,
                    "snmp_auth_pass": snmp_auth_pass,
                    "snmp_priv_pass": snmp_priv_pass,
                    "snmp_authnopriv_ack": snmp_authnopriv_ack,
                },
                snmpv3.decrypt(blob) if blob else {},
            )
            blob = snmpv3.encrypt(cfg) if cfg else blob
        except ValueError as e:
            return go("/dcim/pdus", str(e))

    needs = 0 if (protocol != "snmpv3" or blob) else 1
    tls_v = 1 if (tls_verify or protocol == "snmpv3") else 0
    ex(
        """INSERT OR REPLACE INTO dcim_pdu_poll
           (pdu_id,ip,vendor,community,oid,mult,enabled,snmp_v3,snmp_needs_v3,protocol,api_url,api_user,api_pass_enc,tls_verify,host_fp,last_poll,last_w,last_temp_c,last_health,last_meta_json,alert_level,thermal_alert_level)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            pid,
            ip.strip(),
            vendor,
            None,
            oid.strip().lstrip("."),
            mult,
            1 if enabled else 0,
            blob,
            needs,
            protocol,
            clean_url,
            api_user.strip(),
            api_pass_enc,
            tls_v,
            clean_fp,
            old.get("last_poll"),
            old.get("last_w"),
            old.get("last_temp_c"),
            old.get("last_health"),
            old.get("last_meta_json"),
            old.get("alert_level") or 0,
            old.get("thermal_alert_level") or 0,
        ),
    )
    audit(u, f"DCIM: PDU #{pid} polling {vendor} ({protocol}) {clean_url or ip.strip()}")
    if protocol == "snmpv3" and not blob:
        return go("/dcim/pdus", "Saved — SNMP needs v3 setup before live polling")
    return go("/dcim/pdus", "Saved")


@router.post("/dcim/pdus/{pid}/poll-now")
def pdu_poll_now(pid: int, u=Depends(user)):
    require(u, *EDIT)
    p = q("SELECT * FROM dcim_pdu_poll WHERE pdu_id=?", (pid,), one=True)
    if not p or (not p.get("ip") and not p.get("api_url")):
        return go("/dcim/pdus", "Set an IP or Redfish URL first")
    w, err = poll(p)
    return go("/dcim/pdus", f"Polled: {w} W" if err is None else f"Poll failed: {err}")


@router.post("/dcim/pdus/settings")
def pdu_settings(u=Depends(user), minutes: int = Form(5)):
    require(u, *EDIT)
    from ..main_p2 import setset
    setset("pdu_poll_minutes", str(max(1, minutes)))
    return go("/dcim/pdus", "Saved")


JINJA = {"dcim_models": models}


# ── Pillar 94: Data Center PDU Telemetry & Power Capacity Hygiene Auditor ─────

def audit_dcim_pdu_telemetry(*, top_n: int = 25) -> dict:
    """Audit dcim_pdu_poll for poll errors, high/critical power/thermal alert levels, stale >24h polls, and disabled PDUs."""
    from datetime import datetime, timezone, timedelta
    now_dt = datetime.now(timezone.utc)
    stale_cut = (now_dt - timedelta(hours=24)).isoformat()
    try:
        pdus = [dict(r) for r in q("SELECT pdu_id, ip, vendor, enabled, last_poll, last_w, error, alert_level FROM dcim_pdu_poll ORDER BY pdu_id LIMIT 500")]
    except Exception:
        pdus = []
    enabled_pdus = [x for x in pdus if int(x.get("enabled") or 0) == 1]
    disabled_pdus = [x for x in pdus if int(x.get("enabled") or 0) == 0]
    err_pdus = [x for x in enabled_pdus if (x.get("error") or "").strip()]
    alert_pdus = [x for x in enabled_pdus if int(x.get("alert_level") or 0) >= 1]
    stale_pdus = [x for x in enabled_pdus if not (x.get("last_poll") or "").strip() or (x.get("last_poll") or "") < stale_cut]
    findings = []
    for x in alert_pdus[:top_n]:
        sev = "critical" if int(x.get("alert_level") or 0) >= 2 else "high"
        findings.append({
            "severity": sev,
            "category": "pdu_power_or_thermal_alert",
            "pdu_id": x.get("pdu_id"),
            "detail": f"PDU #{x.get('pdu_id')} ({x.get('vendor') or 'pdu'} {x.get('ip') or ''}) is in alert_level={x.get('alert_level')} ({x.get('last_w')}W).",
        })
    for x in err_pdus[:top_n]:
        findings.append({
            "severity": "high",
            "category": "pdu_poll_error",
            "pdu_id": x.get("pdu_id"),
            "detail": f"PDU #{x.get('pdu_id')} ({x.get('ip') or 'pdu'}) poll error: {x.get('error')}.",
        })
    for x in stale_pdus[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "stale_pdu_telemetry",
            "pdu_id": x.get("pdu_id"),
            "detail": f"Enabled PDU #{x.get('pdu_id')} has stale or missing telemetry (last_poll={x.get('last_poll') or 'never'}).",
        })
    score = 100
    score -= min(40, len(alert_pdus) * 20)
    score -= min(30, len(err_pdus) * 15)
    score -= min(20, len(stale_pdus) * 10)
    score -= min(10, len(disabled_pdus) * 5)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.dcim_pdu_telemetry.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "total_pdus": len(pdus),
            "enabled_pdus": len(enabled_pdus),
            "disabled_pdus": len(disabled_pdus),
            "alerting_pdus": len(alert_pdus),
            "error_pdus": len(err_pdus),
            "stale_pdus": len(stale_pdus),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/dcim-pdu-telemetry-audit")
def api_dcim_pdu_telemetry_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_dcim_pdu_telemetry(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Data Center PDU Telemetry & Power Capacity Hygiene ({data['grade']} / {data['score']})",
            f"- PDUs: {sm['total_pdus']} (enabled {sm['enabled_pdus']}) | Alerting: {sm['alerting_pdus']} | Errors: {sm['error_pdus']} | Stale (>24h): {sm['stale_pdus']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
