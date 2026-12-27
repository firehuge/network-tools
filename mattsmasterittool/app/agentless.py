from .safe_xml import safe_fromstring as _safe_xml_fromstring
"""Agentless monitoring for firewalls / hardened appliances. RULE: these devices never get an agent.
Methods: vendor API (key/token), read-only service account (SSH/NETCONF), SNMP. Credentials stored Fernet-encrypted."""
import json, re, socket, datetime as dt, xml.etree.ElementTree as ET
import httpx
from .db import q, ex, now, conn
from .cloud import enc, dec

SCHEMA7 = """CREATE TABLE IF NOT EXISTS device_creds(id INTEGER PRIMARY KEY, asset_id INTEGER, method TEXT, vendor TEXT, host TEXT, port INTEGER, creds_enc TEXT, verify_tls INTEGER DEFAULT 0,
  enabled INTEGER DEFAULT 1, last_test TEXT, last_result TEXT, last_ok INTEGER, UNIQUE(asset_id, method));"""
def init7():
    with conn() as c:
        c.executescript(SCHEMA7)
        if "legacy_sha1_kex" not in [r[1] for r in c.execute("PRAGMA table_info(device_creds)")]:
            c.execute("ALTER TABLE device_creds ADD COLUMN legacy_sha1_kex INTEGER DEFAULT 0")   # opt-in, off by default

APPLIANCE_WORDS = ("palo alto", "fortinet", "fortigate", "f5", "big-ip", "gigamon", "extrahop", "cisco asa", "firepower", "checkpoint", "check point", "juniper", "infoblox", "pfsense", "netgate", "vyos", "mikrotik", "routeros", "bluecoat", "netscout")
def is_appliance(a):
    s = " ".join(str(a.get(k) or "") for k in ("vendor", "model", "type")).lower()
    return any(w in s for w in APPLIANCE_WORDS) or (a.get("type") or "") in ("Firewall", "Load Balancer", "Packet Broker", "Switch", "Router", "Network", "NDR Sensor")

# vendor -> how to set up least-privilege read-only access, and which methods we support
VENDORS = {
 "paloalto": {"label": "Palo Alto Networks (PAN-OS / Panorama)", "type": "Firewall", "methods": ["api", "ssh", "snmp"], "port": 443,
   "api": """1. Device > Admin Roles > Add 'mmit-readonly':
     - Web UI: all Disable · XML API: enable ONLY 'Operational Requests' (and 'Configuration' = Disable, 'Commit' = Disable) · CLI: None
2. Device > Administrators > Add 'svc-mmit', Role-based, profile 'mmit-readonly', strong password. Commit.
3. Generate an API key bound to that user (run from any admin box):
     curl -k -X POST 'https://<fw>/api/?type=keygen' --data-urlencode 'user=svc-mmit' --data-urlencode 'password=<pw>'
   Paste ONLY the <key> value below (never the password). Rotate it when the password rotates.
4. Device > Setup > Interfaces > Management: Permitted IP = this MMIT server; HTTPS enabled.""",
   "ssh": """Admin role 'mmit-readonly' with CLI = 'devicereader' (read-only). Service account 'svc-mmit'. Permit SSH from this server only.""",
   "fields": [("api_key", "API key (from keygen)", "password")]},
 "fortinet": {"label": "Fortinet FortiGate (FortiOS)", "type": "Firewall", "methods": ["api", "ssh", "snmp"], "port": 443,
   "api": """1. System > Admin Profiles > Create 'mmit-readonly': every permission = Read (no Read/Write).
2. System > Administrators > Create New > REST API Admin: username 'svc-mmit', profile 'mmit-readonly',
   PKI group off, Trusted Hosts = <this server IP>/32 (required), VDOM = root (or all you monitor).
3. Copy the API key shown ONCE and paste below. FortiOS 7.x: key goes in 'Authorization: Bearer <key>'.
CLI equivalent:
   config system accprofile / edit mmit-readonly / set secfabgrp read / set ftviewgrp read / set authgrp read / set sysgrp read / set netgrp read / set loggrp read / set fwgrp read / set vpngrp read / set utmgrp read / set wifi read / end
   config system api-user / edit svc-mmit / set accprofile mmit-readonly / config trusthost / edit 1 / set ipv4-trusthost <server>/32 / end / end
   execute api-user generate-key svc-mmit""",
   "ssh": "Admin 'svc-mmit' with profile 'mmit-readonly' (all Read), trusted host = this server.",
   "fields": [("api_key", "REST API key", "password"), ("vdom", "VDOM (optional)", "text")]},
 "f5": {"label": "F5 BIG-IP (iControl REST)", "type": "Load Balancer", "methods": ["api", "ssh", "snmp"], "port": 443,
   "api": """1. System > Users > Create 'svc-mmit', Partition Access: All, Role: Guest (read-only)  [or Auditor].
   Terminal Access: Disabled.
2. iControl REST works with Basic auth for Guest/Auditor. Allow this server in System > Platform > Management ACL / httpd allow list:
   tmsh modify sys httpd allow add { <server-ip> }""",
   "ssh": "Same 'svc-mmit' user with Terminal Access 'tmsh' and role Auditor (read-only).",
   "fields": [("username", "Username", "text"), ("password", "Password", "password")]},
 "ftd": {"label": "Cisco Firepower FTD (FDM local manager, REST)", "type": "Firewall", "methods": ["api", "snmp"], "port": 443,
   "api": """FDM (locally managed FTD 6.5+). Device > System Settings > ... Users: use a local user with the read-only role
(FDM 'Read-Only User'). MMIT signs in with POST /api/fdm/latest/fdm/token, issues only GETs, and revokes the token after each poll/backup.
FTD managed by FMC or CDO: FDM REST is disabled — add the FMC instead (not yet supported).""",
   "fields": [("username", "Username", "text"), ("password", "Password", "password")]},
 "gigamon": {"label": "Gigamon (GigaVUE-FM / GigaVUE-OS)", "type": "Packet Broker", "methods": ["api", "ssh", "snmp"], "port": 443,
   "api": """GigaVUE-FM: Settings > Authentication > Users > Add 'svc-mmit' with role 'Read Only' (fm_user/readonly) on the needed tags.
REST base: https://<fm>/api/v1.3/ ... (Basic auth). Check your FM version's REST guide; MMIT reads /api/v1.3/nodes.
GigaVUE-OS (H-series CLI): 'username svc-mmit role add monitor' (read-only), SSH from this server only.""",
   "ssh": "GigaVUE-OS: 'username svc-mmit role add monitor'.",
   "fields": [("username", "Username", "text"), ("password", "Password", "password")]},
 "extrahop": {"label": "ExtraHop (Reveal(x) / RevealX 360 on-prem)", "type": "NDR Sensor", "methods": ["api", "snmp"], "port": 443,
   "api": """1. Administration > Access Settings > Users: create local user 'svc-mmit' with 'Limited' privileges (read-only system access), no packets.
2. Log in as svc-mmit > profile menu > API Access > Generate key. Paste below.
Header used: Authorization: ExtraHop apikey=<key>.""",
   "fields": [("api_key", "API key", "password")]},
 "cisco": {"label": "Cisco IOS / IOS XE (incl. Catalyst 8000v) / NX-OS / ASA (read-only SSH)", "type": "Switch", "methods": ["ssh", "snmp"], "port": 22,
   "ssh": """IOS/IOS-XE:  username svc-mmit privilege 1 secret <pw>   (privilege 1 = show only)
             line vty 0 15 / access-class MMIT-MGMT in    (permit this server)
NX-OS:       username svc-mmit password <pw> role network-operator
ASA:         username svc-mmit password <pw> privilege 1   (+ 'ssh <server-ip> 255.255.255.255 mgmt')""",
   "fields": [("username", "Username", "text"), ("password", "Password", "password")]},
 "juniper": {"label": "Juniper Junos (SSH / NETCONF read-only)", "type": "Router", "methods": ["ssh", "snmp"], "port": 22,
   "ssh": """set system login user svc-mmit class read-only authentication plain-text-password
set system services netconf ssh      (NETCONF on 830, optional)
Restrict with a lo0 filter permitting SSH/NETCONF only from this server.""",
   "fields": [("username", "Username", "text"), ("password", "Password", "password")]},
 "vyos": {"label": "VyOS (read-only SSH)", "type": "Router", "methods": ["ssh", "snmp"], "port": 22,
   "ssh": """set system login user svc-mmit authentication plain-text-password '<pw>'   (VyOS has no read-only CLI level;
MMIT only runs 'show version' and 'show configuration commands' over SSH exec, never configure/commit)
set service ssh listen-address <mgmt-ip>   and allow this server in the input firewall filter.""",
   "fields": [("username", "Username", "text"), ("password", "Password", "password")]},
 "mikrotik": {"label": "MikroTik RouterOS (read-only SSH)", "type": "Router", "methods": ["ssh", "snmp"], "port": 22,
   "ssh": """/user add name=svc-mmit group=read password=<pw> address=<server-ip>/32
(group 'read' cannot change configuration; MMIT runs /system resource|identity print and /export, which hides secrets).
Restrict: /ip service set ssh address=<mgmt-subnet>""",
   "fields": [("username", "Username", "text"), ("password", "Password", "password")]},
 "pfsense": {"label": "pfSense CE / Plus (read-only SSH)", "type": "Firewall", "methods": ["ssh", "snmp"], "port": 22,
   "ssh": """System > User Manager > Add 'svc-mmit', privilege 'User - System: Shell account access' only (no WebCfg pages).
System > Advanced > Admin Access: Enable Secure Shell. MMIT reads /conf/config.xml and /etc/version (no writes).
Note: config.xml includes IPsec pre-shared keys and password hashes; MMIT stores it like any other config backup.""",
   "fields": [("username", "Username", "text"), ("password", "Password", "password")]},
}

def pan_keygen(host, user, password, transport=None, verify=False):
    """PAN-OS keygen (form POST, TLS verify defaults off for self-signed lab firewalls; pass verify=True or CA path to enforce).
    Returns key or raises ValueError with a user-safe message. The password is used only for this request: never stored or logged."""
    host = (host or "").strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    if not host or not user or not password: raise ValueError("Enter the firewall host, username and password.")
    try:
        with httpx.Client(verify=verify, timeout=15, transport=transport) as c:
            r = c.post(f"https://{host}/api/", params={"type": "keygen"}, data={"user": user, "password": password})
    except httpx.ConnectError as e:
        if "SSL" in str(e) or "certificate" in str(e).lower(): raise ValueError(f"TLS/certificate error talking to {host}.") from None
        raise ValueError(f"Can't reach {host} on HTTPS 443. Check the IP, management profile (HTTPS) and permitted IPs.") from None
    except httpx.TimeoutException: raise ValueError(f"Timed out reaching {host} (15s).") from None
    except httpx.HTTPError as e: raise ValueError(f"Connection to {host} failed: {type(e).__name__}") from None
    try: x = _safe_xml_fromstring(r.text)
    except ET.ParseError: raise ValueError(f"{host} did not return a PAN-OS XML response (HTTP {r.status_code}).") from None
    key = x.findtext("result/key")
    if x.get("status") == "success" and key: return key
    msg = " ".join(t.strip() for t in x.itertext() if t.strip()) or f"HTTP {r.status_code}"
    raise ValueError(f"Firewall rejected the login: {msg}")

def _client(dc): return httpx.Client(verify=bool(dc.get("verify_tls")), timeout=8)

def poll_api(vendor, host, port, cr, verify=False):
    """Returns dict(hostname, model, serial, version, cpu, mem, uptime). Raises on failure."""
    base = f"https://{host}:{port or 443}"
    with httpx.Client(verify=verify, timeout=8) as c:
        if vendor == "paloalto":
            r = c.get(f"{base}/api/", params={"type": "op", "cmd": "<show><system><info></info></system></show>"}, headers={"X-PAN-KEY": cr["api_key"]})
            x = _safe_xml_fromstring(r.text)
            if x.get("status") != "success": raise RuntimeError("PAN-OS API: " + (x.findtext(".//msg") or x.findtext(".//line") or r.text[:120]))
            s = x.find(".//system"); g = lambda k: s.findtext(k)
            out = dict(hostname=g("hostname"), model=g("model"), serial=g("serial"), version="PAN-OS " + (g("sw-version") or ""), uptime=g("uptime"))
            try:
                rr = _safe_xml_fromstring(c.get(f"{base}/api/", params={"type": "op", "cmd": "<show><running><resource-monitor><minute><last>1</last></minute></resource-monitor></running></show>"}, headers={"X-PAN-KEY": cr["api_key"]}).text)
                v = [int(e.text) for e in rr.iter("value") if e.text and e.text.strip().isdigit()]
                if v: out["cpu"] = round(sum(v) / len(v), 1)  # dataplane avg
            except Exception: pass
            return out
        if vendor == "fortinet":
            h = {"Authorization": f"Bearer {cr['api_key']}"}; pv = {"vdom": cr["vdom"]} if cr.get("vdom") else {}
            r = c.get(f"{base}/api/v2/monitor/system/status", headers=h, params=pv)
            if r.status_code in (401, 403): raise RuntimeError(f"FortiOS API {r.status_code}: check key and Trusted Hosts")
            j = r.json(); res = j.get("results", {})
            out = dict(hostname=res.get("hostname"), model=res.get("model_name") or res.get("model"), serial=j.get("serial"), version=f"FortiOS {j.get('version', '')} build{j.get('build', '')}")
            try:
                u = c.get(f"{base}/api/v2/monitor/system/resource/usage", headers=h, params=dict(pv, resource="cpu,mem", interval="1-min")).json()["results"]
                out["cpu"] = u["cpu"][0]["current"]; out["mem"] = u["mem"][0]["current"]
            except Exception: pass
            return out
        if vendor == "f5":
            au = (cr["username"], cr["password"]); r = c.get(f"{base}/mgmt/tm/sys/version", auth=au)
            if r.status_code != 200: raise RuntimeError(f"iControl REST {r.status_code}")
            e = list(r.json()["entries"].values())[0]["nestedStats"]["entries"]
            out = dict(version=f"{e['Product']['description']} {e['Version']['description']}")
            try:
                hw = c.get(f"{base}/mgmt/tm/sys/hardware", auth=au).json(); txt = json.dumps(hw)
                import re
                m = re.search(r'"bigipChassisSerialNum".*?"description": "([^"]+)"', txt); out["serial"] = m.group(1) if m else None
                m = re.search(r'"marketingName".*?"description": "([^"]+)"', txt); out["model"] = m.group(1) if m else None
            except Exception: pass
            try: out["hostname"] = c.get(f"{base}/mgmt/tm/sys/global-settings", auth=au, params={"$select": "hostname"}).json().get("hostname")
            except Exception: pass
            return out
        if vendor == "ftd":
            from .p4 import ftd
            with ftd.session(host, port, cr.get("username"), cr.get("password"), verify) as get: return ftd.identity(get)
        if vendor == "gigamon":
            r = c.get(f"{base}/api/v1.3/nodes", auth=(cr["username"], cr["password"]))
            if r.status_code != 200: raise RuntimeError(f"GigaVUE-FM REST {r.status_code} (path may differ by FM version)")
            return dict(version="GigaVUE-FM", nodes=len(r.json().get("nodes", r.json() if isinstance(r.json(), list) else [])))
        if vendor == "extrahop":
            r = c.get(f"{base}/api/v1/extrahop", headers={"Authorization": f"ExtraHop apikey={cr['api_key']}"})
            if r.status_code != 200: raise RuntimeError(f"ExtraHop API {r.status_code}")
            j = r.json(); return dict(hostname=j.get("display_host"), version=f"ExtraHop {j.get('version', '')}", model=j.get("platform"), serial=j.get("mgmt_ipaddr"))
    raise RuntimeError(f"No API connector for {vendor}")

SSH_CMDS = {"vyos": "/opt/vyatta/bin/vyatta-op-cmd-wrapper show version; echo HOSTNAME=`hostname`",
            "mikrotik": "/system resource print; /system identity print; /system routerboard print",
            "pfsense": "echo VERSION=`cat /etc/version`; echo HOSTNAME=`hostname`; echo PLATFORM=`cat /etc/platform`; echo ARCH=`uname -m`",
            "paloalto": "show system info", "fortinet": "get system status", "f5": "tmsh show sys version", "gigamon": "show version", "cisco": "show version", "juniper": "show version"}
def poll_ssh(vendor, host, port, cr):
    try: import paramiko
    except ImportError:
        s = socket.create_connection((host, port or 22), timeout=6); banner = s.recv(200).decode(errors="ignore").strip(); s.close()
        return dict(note=f"SSH port open ({banner[:60]}); install paramiko on the server for read-only command polling")
    cl = paramiko.SSHClient(); from . import sshpin; sshpin.apply(cl, host, port or 22)
    cl.connect(host, port=port or 22, username=cr["username"], password=cr.get("password"), timeout=8, look_for_keys=False, allow_agent=False)
    from .ssh_exec import exec_validated_ssh
    try:
        _, o, _ = exec_validated_ssh(cl, SSH_CMDS.get(vendor, "show version"), timeout=10); txt = o.read().decode(errors="ignore")
        if vendor == "f5" and not re.search(r"(?m)^\s*Version\s+\S", txt):
            # account whose login shell is tmsh (not bash): the `tmsh` prefix is a syntax error there
            _, o, _ = exec_validated_ssh(cl, "show sys version", timeout=10); txt = o.read().decode(errors="ignore")
            try:
                _, o2, _ = exec_validated_ssh(cl, "list sys global-settings hostname", timeout=10); txt += "\n" + o2.read().decode(errors="ignore")
            except Exception: pass
    finally: cl.close()
    return parse_ssh_identity(vendor, txt)

def parse_ssh_identity(vendor, txt):
    """Identity fields from a read-only version command's text (PAN-OS system info, FortiOS status, tmsh, IOS/IOS-XE/ASA)."""
    g = lambda pat: (re.search(pat, txt or "", re.I | re.M) or [None, None])[1]
    if vendor == "f5":
        ver = g(r"^\s*Version\s+(\S+)"); prod = g(r"^\s*Product\s+(\S+)")
        return dict(version=f"{prod or 'BIG-IP'} {ver}" if ver else None, serial=None, model=None, hostname=g(r"hostname\s+(\S+)"))
    if vendor == "vyos":
        ver = g(r"^Version:\s*VyOS (\S+)")
        return dict(version=f"VyOS {ver}" if ver else None, serial=g(r"^Hardware S/N:\s*(.+?)\s*$"), model=g(r"^System type:\s*(.+?)\s*$") or "VyOS",
                    hostname=g(r"^HOSTNAME=(\S+)"))
    if vendor == "mikrotik":
        ver = g(r"^\s*version:\s*(\S+)")
        return dict(version=f"RouterOS {ver}" if ver else None, serial=g(r"^\s*serial-number:\s*(\S+)"),
                    model=g(r"^\s*(?:model|board-name):\s*(.+?)\s*$"), hostname=g(r"^\s*name:\s*(\S+)"),
                    uptime=g(r"^\s*uptime:\s*(\S+)"))
    if vendor == "pfsense":
        ver, plat, arch = g(r"^VERSION=(\S+)"), g(r"^PLATFORM=(\S+)"), g(r"^ARCH=(\S+)")
        return dict(version=f"pfSense {ver}" if ver else None, serial=None, model=" ".join(x for x in (plat or "pfSense", arch) if x),
                    hostname=g(r"^HOSTNAME=(\S+)"))
    if vendor == "cisco":
        return dict(version=g(r"Version (\d[\w.()]*)"), serial=g(r"Processor board ID (\S+)") or g(r"Serial Number:?\s*(\S+)"),
                    model=g(r"^cisco (\S+)(?: \([^)]*\))? processor") or g(r"^Hardware:\s*(\S+?),?\s") or g(r"Model [Nn]umber\s*:\s*(\S+)"),
                    hostname=g(r"^(\S+) uptime is "))
    return dict(version=((g(r"sw-version:\s*(\S+)") or g(r"Version:\s*(.+)") or g(r"Junos:\s*(\S+)") or g(r"Version (\S+),?")) or "")[:60] or None if txt else None,
                serial=g(r"serial(?:-number| number)?\s*[:=]?\s*(\S+)"), model=g(r"model:\s*(\S+)") or g(r"Model:\s*(\S+)"), hostname=g(r"hostname:\s*(\S+)") or g(r"Hostname:\s*(\S+)"))

def test(vendor, method, host, port, cr, verify=False):
    if method in ("api", "api_write"): return poll_api(vendor, host, port, cr, verify)   # api_write: read-only identity call proves the write key authenticates
    if method == "ssh": return poll_ssh(vendor, host, port, cr)
    if method == "snmp":
        import asyncio
        from .agents import snmp_identify
        return asyncio.run(snmp_identify(host, cr))
    raise RuntimeError("method")

def save(asset_id, vendor, method, host, port, cr, verify):
    ex("""INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,verify_tls) VALUES(?,?,?,?,?,?,?)
          ON CONFLICT(asset_id,method) DO UPDATE SET vendor=excluded.vendor, host=excluded.host, port=excluded.port, creds_enc=excluded.creds_enc, verify_tls=excluded.verify_tls, enabled=1""",
       (asset_id, method, vendor, host, port, enc(cr), 1 if verify else 0))

def poll_all():
    from . import monitor
    for d in q("SELECT d.*, a.demo FROM device_creds d JOIN assets a ON a.id=d.asset_id WHERE d.enabled=1 AND d.method IN ('api','ssh') AND a.demo=0"):
        try:
            r = test(d["vendor"], d["method"], d["host"], d["port"], dec(d["creds_enc"]), bool(d["verify_tls"]))
            ex("UPDATE device_creds SET last_test=?, last_result=?, last_ok=1 WHERE id=?", (now(), json.dumps(r)[:500], d["id"]))
            if r.get("version"):
                ex("UPDATE assets SET os_version=? WHERE id=?", (r["version"][:80], d["asset_id"]))
                try:
                    from .p4 import cmdbsync; cmdbsync.record_auto(d["asset_id"], "os_version", r["version"][:80], d["method"])
                except Exception: pass
            monitor.record(d["asset_id"], "api" if d["method"] == "api" else "ssh", {k: r.get(k) for k in ("cpu", "mem", "uptime")})
        except Exception as e:
            ex("UPDATE device_creds SET last_test=?, last_result=?, last_ok=0 WHERE id=?", (now(), f"{type(e).__name__}: {str(e)[:200]}", d["id"]))
            monitor.record(d["asset_id"], d["method"], {"down": True, "error": str(e)[:200]})
