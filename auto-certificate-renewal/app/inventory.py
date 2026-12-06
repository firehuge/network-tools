"""Organized inventory for the GUI: Customer > Device type > Manufacturer > Device, plain-language status, filters, reports.

Nothing here is site-specific. Device type and manufacturer come from the adapter kind (CATALOG below); a device can
override its type, and every device and certificate carries a free-text customer (default "Default").
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from urllib.parse import urlencode

from .fips_guidance import MODES, crypto_mode, is_fips_mode
from .util import now, parse_iso

DEFAULT_CUSTOMER = "Default"
SOON_DAYS = 30
DEVICE_TYPES = ["Firewall", "Load balancer", "Router", "Switch", "Web server", "Linux server", "Server management",
                "Virtualization", "Storage", "Network controller", "Management platform", "Cloud security",
                "Container platform", "Test device", "Other"]


@dataclass(frozen=True)
class Vendor:
    manufacturer: str
    device_type: str
    mono: str          # two-letter tile shown on the "pick a manufacturer" cards (no vendor logos are bundled)
    color: str
    help: str          # anchor in docs/VENDOR-API-SETUP.md ("" = docs/ADAPTERS.md section for the kind)
    blurb: str         # one plain sentence for the wizard


CATALOG: dict[str, Vendor] = {
    "panos": Vendor("Palo Alto Networks", "Firewall", "PA", "#fa582d", "palo-alto-networks-pan-os-firewall-direct",
                    "Palo Alto firewalls and Panorama."),
    "fortigate": Vendor("Fortinet", "Firewall", "FG", "#da291c", "fortinet-fortigate-fortios-rest-api", "FortiGate firewalls."),
    "fortimanager": Vendor("Fortinet", "Management platform", "FM", "#da291c", "", "FortiManager pushing to FortiGates."),
    "f5": Vendor("F5", "Load balancer", "F5", "#e4002b", "f5-big-ip-icontrol-rest", "BIG-IP load balancers."),
    "cisco-iosxe": Vendor("Cisco", "Router", "CI", "#049fd9", "", "Cisco routers and switches running IOS XE."),
    "ftd": Vendor("Cisco", "Firewall", "CI", "#049fd9", "", "Cisco Secure Firewall (FTD) managed by FDM."),
    "cisco-asa": Vendor("Cisco", "Firewall", "CI", "#049fd9", "", "Cisco ASA firewalls."),
    "cisco-aci": Vendor("Cisco", "Network controller", "CI", "#049fd9", "cisco-aci-apic", "Cisco ACI fabric (APIC)."),
    "pfsense": Vendor("Netgate", "Firewall", "NG", "#212529", "", "pfSense firewalls."),
    "vyos": Vendor("VyOS", "Router", "VY", "#2f6fb0", "", "VyOS routers."),
    "mikrotik": Vendor("MikroTik", "Router", "MT", "#293239", "", "MikroTik RouterOS devices."),
    "junos-srx": Vendor("Juniper", "Firewall", "JN", "#84b135", "", "Juniper SRX firewalls."),
    "checkpoint": Vendor("Check Point", "Firewall", "CP", "#e5007d", "", "Check Point gateways via the management API."),
    "strata-cloud-manager": Vendor("Palo Alto Networks", "Cloud security", "PA", "#fa582d", "", "Prisma Access / Strata Cloud Manager."),
    "aruba-cx": Vendor("HPE Aruba", "Switch", "AR", "#ff8300", "", "Aruba AOS-CX switches."),
    "netscaler": Vendor("NetScaler", "Load balancer", "NS", "#3a3a8c", "", "NetScaler (Citrix) ADC."),
    "haproxy": Vendor("HAProxy", "Load balancer", "HA", "#106da9", "", "HAProxy on Linux (SSH)."),
    "nginx": Vendor("nginx", "Web server", "NX", "#009639", "", "nginx on Linux (SSH)."),
    "apache": Vendor("Apache", "Web server", "AP", "#c92037", "", "Apache httpd on Linux (SSH)."),
    "tomcat": Vendor("Apache", "Web server", "AP", "#c92037", "", "Tomcat / Java keystores (SSH)."),
    "iis": Vendor("Microsoft", "Web server", "MS", "#0078d4", "", "Windows IIS web servers (WinRM)."),
    "ssh-files": Vendor("Linux", "Linux server", "LX", "#4b5563", "", "Any Linux server that reads PEM files."),
    "acr-self": Vendor("ACR", "Server", "AC", "#0f766e", "", "ACR's own web UI certificate (built in, set up under Settings > Web certificate)."),
    "unifi": Vendor("Ubiquiti", "Router", "UB", "#006fff", "", "UniFi OS consoles (simulated only)."),
    "vcenter": Vendor("VMware", "Virtualization", "VM", "#607078", "", "vCenter Server."),
    "esxi": Vendor("VMware", "Virtualization", "VM", "#607078", "", "ESXi hosts."),
    "netapp-ontap": Vendor("NetApp", "Storage", "NA", "#0067c5", "", "NetApp ONTAP storage."),
    "idrac": Vendor("Dell", "Server management", "DL", "#007db8", "", "Dell iDRAC server management."),
    "ilo": Vendor("HPE", "Server management", "HP", "#01a982", "", "HPE iLO server management."),
    "kubernetes": Vendor("Kubernetes", "Container platform", "K8", "#326ce5", "", "Kubernetes TLS secrets."),
    "simulated": Vendor("Simulated", "Test device", "SM", "#6b7280", "", "A pretend device for practice and demos."),
}

# Plain-language "what this means" text for the jargon the GUI shows.
GLOSSARY = {
    "certificate": "A small digital ID card a device shows to prove it is really who it says it is. Browsers check it before they trust the site.",
    "issuer": "The organization (or server) that signs certificates, like a passport office. Also called a CA (certificate authority).",
    "adcs": "Active Directory Certificate Services: your company's own Windows certificate server. Trusted inside your network only.",
    "acme": "Let's Encrypt (ACME): a free public certificate service trusted by every browser. Certificates last a short time, so automation renews them.",
    "cn": "The main web address (name) people type to reach the device, for example fw01.example.com.",
    "san": "Extra names the same certificate should also work for.",
    "level": "How strong the certificate's math is. Stronger is safer but some older devices cannot use the strongest options.",
    "safe_mode": "Safe mode (dry run) means ACR only shows what it would do. Nothing on the device changes until you turn on automatic install.",
    "dry_run": "A practice run: ACR checks everything and writes down the steps, but does not change the device.",
    "binding": "Where on the device the certificate is used, for example the login page or the VPN portal.",
    "api_key": "A long password-like code the device gives you so programs can log in without a person. Treat it like a password.",
    "renew": "Getting a fresh certificate before the old one runs out, then installing it.",
    "fips": "A U.S. government security mode. Devices in this mode accept fewer kinds of certificates and need a few extra steps.",
    "ari": "Some issuers tell ACR the best time to renew. ACR follows that advice automatically.",
    "window": "A time slot when changes are allowed (for example Sunday 1-3 AM). ACR waits for it before installing.",
    "customer": "Who the device belongs to: a customer, a business unit, or a site. Use it to keep large lists organized.",
    "device_type": "What kind of box it is: firewall, load balancer, router, web server and so on.",
    "test_connection": "ACR logs in with the details you gave and reads the device's name and version. It does not change anything.",
}

STATUS = {
    "healthy": ("Healthy", "ok", "Nothing to do."),
    "expiring": ("Expiring soon", "warn", "Renews soon. ACR handles it if automatic install is on."),
    "expired": ("Expired", "bad", "Users may see security warnings. Renew it now."),
    "attention": ("Needs attention", "info", "Something stopped ACR from finishing. Open it to see what to fix."),
}
STATUS_ORDER = ["expired", "attention", "expiring", "healthy"]


def vendor(kind: str, label: str = "") -> Vendor:
    if kind in CATALOG:
        return CATALOG[kind]
    first = (label or kind).split(" (")[0]
    return Vendor(first or kind, "Other", (kind[:2] or "??").upper(), "#6b7280", "", label or kind)


def device_type(kind: str, override: str | None = None) -> str:
    return (override or "").strip() or vendor(kind).device_type


def customer_of(v) -> str:
    return (v or "").strip() or DEFAULT_CUSTOMER


def days_left(iso):
    d = parse_iso(iso) if iso else None
    return None if not d else (d - now()).total_seconds() / 86400


def classify(days, problem: str | None = None, soon_days: int = SOON_DAYS) -> str:
    if days is not None and days < 0:
        return "expired"
    if problem:
        return "attention"
    if days is not None and days <= soon_days:
        return "expiring"
    return "healthy"


# --------------------------------------------------------------------------------------------- items
def collect(db, latest_version, issuer_label, soon_days: int = SOON_DAYS) -> tuple[list[dict], list[dict]]:
    """(devices, items). An item is one certificate in one place: an ACR-managed certificate on a device (or not yet
    placed), a certificate found on a device by inventory, or a device that could not be read."""
    devices = {}
    idents = {r["device_id"]: json.loads(r["identity"] or "{}") for r in db.q("SELECT device_id, identity FROM device_inventory")}
    for d in db.q("SELECT * FROM devices ORDER BY name"):
        mode, msrc = crypto_mode(idents.get(d["id"]), json.loads(d["settings"] or "{}"))
        from .adapters import REGISTRY
        label = REGISTRY[d["kind"]].cap.label if d["kind"] in REGISTRY else d["kind"]
        v = vendor(d["kind"], label)
        devices[d["id"]] = {"id": d["id"], "name": d["name"], "kind": d["kind"], "host": d["host"], "port": d["port"],
                            "customer": customer_of(d.get("customer")), "device_type": device_type(d["kind"], d.get("device_type")),
                            "type_override": d.get("device_type") or "", "manufacturer": v.manufacturer, "mono": v.mono,
                            "color": v.color, "label": label, "items": [], "mode": mode, "mode_label": MODES[mode], "mode_source": msrc,
                            "version": (idents.get(d["id"]) or {}).get("version", "")}
    items, managed_fps = [], set()
    for c in db.q("SELECT c.*, i.name issuer_name, i.kind issuer_kind, i.settings issuer_settings FROM certificates c JOIN issuers i ON i.id=c.issuer_id ORDER BY c.name"):
        v = latest_version(c["id"])
        for fp in db.q("SELECT sha256 FROM cert_versions WHERE cert_id=?", (c["id"],)):
            managed_fps.add(fp["sha256"])
        na = v["not_after"] if v else None
        dl = days_left(na)
        base = {"source": "managed", "cert_id": c["id"], "name": c["name"], "cn": c["common_name"], "issuer": issuer_label(c),
                "not_after": na, "days": dl, "renew_at": v and v.get("renew_at"), "link": f"/certs/{c['id']}"}
        tg = db.q("SELECT * FROM targets WHERE cert_id=?", (c["id"],))
        for t in tg or [None]:
            d = devices.get(t["device_id"]) if t else None
            problem = None if v else "Not issued yet"
            if t and t["last_status"] and t["last_status"] not in ("ok", "dry-run", "rolled-back") and not problem:
                problem = f"Last install: {t['last_status']}"
            st = classify(dl, problem, soon_days)
            it = {**base, "device_id": d and d["id"], "device": d and d["name"],
                  "customer": d["customer"] if d else customer_of(c.get("customer")),
                  "device_type": d["device_type"] if d else "", "manufacturer": d["manufacturer"] if d else "",
                  "kind": d["kind"] if d else "", "target_id": t and t["id"], "auto_install": bool(t) and not t["dry_run"],
                  "last_status": t and t["last_status"], "status": st, "reason": problem or STATUS[st][2]}
            items.append(it)
            if d:
                d["items"].append(it)
    for inv in db.q("SELECT * FROM device_inventory"):
        d = devices.get(inv["device_id"])
        if not d:
            continue
        if inv["error"]:
            it = {"source": "device-error", "name": "Device could not be read", "cn": "", "issuer": "", "not_after": None,
                  "days": None, "device_id": d["id"], "device": d["name"], "customer": d["customer"], "device_type": d["device_type"],
                  "manufacturer": d["manufacturer"], "kind": d["kind"], "status": "attention",
                  "reason": "Last read failed: " + (inv["error"] or "")[:160], "link": f"/devices/{d['id']}", "cert_id": None}
            items.append(it)
            d["items"].append(it)
        for r in json.loads(inv["rows"] or "[]"):
            if r.get("ca") or r.get("sha256") in managed_fps or r.get("managed_by_acr"):
                continue
            na = r.get("not_after") if r.get("not_after") and "T" in str(r.get("not_after")) else None
            dl = days_left(na)
            weak = next((f for f in r.get("findings") or [] if "weak" in f or "disallowed" in f), None)
            st = classify(dl, f"Policy: {weak}" if weak else None, soon_days)
            it = {"source": "found", "cert_id": None, "name": r.get("name") or "", "cn": r.get("subject") or "", "issuer": r.get("issuer") or "",
                  "not_after": na, "days": dl, "device_id": d["id"], "device": d["name"], "customer": d["customer"],
                  "device_type": d["device_type"], "manufacturer": d["manufacturer"], "kind": d["kind"], "status": st,
                  "reason": (f"Policy: {weak}" if weak else ("Found on the device; not managed by ACR yet" if st == "healthy" else STATUS[st][2])),
                  "link": f"/devices/{d['id']}"}
            items.append(it)
            d["items"].append(it)
    sans_of = {c["id"]: json.loads(c["sans"] or "[]") for c in db.q("SELECT id, sans FROM certificates")}
    for it in items:
        d = devices.get(it.get("device_id"))
        it["mode"] = d["mode"] if d else ""
        names = [it.get("cn")] + sans_of.get(it.get("cert_id"), []) if it["source"] == "managed" else [_cn_of(it.get("cn") or "")]
        it["scope"], it["scope_why"] = names_scope(names)
    for d in devices.values():
        sts = [i["status"] for i in d["items"]]
        d["status"] = next((s for s in STATUS_ORDER if s in sts), "healthy")
        ds = [i["days"] for i in d["items"] if i["days"] is not None]
        d["next_days"] = min(ds) if ds else None
        d["managed"] = sum(1 for i in d["items"] if i["source"] == "managed")
        d["found"] = sum(1 for i in d["items"] if i["source"] == "found")
    return list(devices.values()), items


# --------------------------------------------------------------------------------------------- name scope
# Public CAs (Let's Encrypt, DigiCert, ...) only issue for names on the public internet. Internal names (single-label,
# reserved / private TLDs, private or local IP addresses) need the company CA. CA/B Forum BR 4.2.2, RFC 6761 / 6762 / 8375.
INTERNAL_TLDS = {"local", "lan", "corp", "internal", "intranet", "private", "home", "localdomain", "localhost", "test", "example",
                 "invalid", "arpa", "domain", "ad", "priv"}


def name_scope(name: str) -> tuple[str, str]:
    """('external', '') or ('internal', plain-language reason)."""
    import ipaddress
    n = (name or "").strip().lower().rstrip(".").removeprefix("*.")
    if not n:
        return "external", ""
    try:
        ip = ipaddress.ip_address(n.strip("[]"))
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return "internal", f"{n} is a private IP address"
        return "external", ""
    except ValueError:
        pass
    if "." not in n:
        return "internal", f"{n} is a single-label name (no domain)"
    tld = n.rsplit(".", 1)[1]
    if tld in INTERNAL_TLDS or n.endswith(".home.arpa"):
        return "internal", f"{n} ends in .{tld}, which is not a public domain"
    return "external", ""


def names_scope(names) -> tuple[str, str]:
    for n in names or []:
        sc, why = name_scope(n)
        if sc == "internal":
            return sc, why
    return "external", ""


def _cn_of(subject: str) -> str:
    m = re.search(r"CN\s*=\s*([^,/]+)", subject or "")
    return m.group(1).strip() if m else (subject or "")


SCOPES = {"external": "Public name", "internal": "Internal name"}


# --------------------------------------------------------------------------------------------- filters
FILTER_KEYS = ("customer", "type", "vendor", "status", "within", "q", "source", "mode", "scope")
MODE_FILTERS = {"fips": "FIPS devices only (FIPS or FIPS-CC)", "fips-cc": "FIPS-CC only", "normal": "Normal only"}


def mode_ok(mode: str, want: str) -> bool:
    if not want:
        return True
    return is_fips_mode(mode) if want == "fips" else mode == want


def parse_filters(params) -> dict:
    f = {k: (params.get(k) or "").strip() for k in FILTER_KEYS}
    if (params.get("days_custom") or "").strip():
        f["within"] = params.get("days_custom").strip()
    try:
        f["within"] = str(max(0, min(3650, int(f["within"])))) if f["within"] else ""
    except ValueError:
        f["within"] = ""
    if f["status"] not in STATUS:
        f["status"] = ""
    if f["source"] not in ("", "managed", "found"):
        f["source"] = ""
    if f["mode"] not in MODE_FILTERS:
        f["mode"] = ""
    if f["scope"] not in SCOPES:
        f["scope"] = ""
    return f


def _qmatch(q, *fields):
    q = q.lower()
    return any(q in (x or "").lower() for x in fields)


def item_matches(it: dict, f: dict) -> bool:
    if f.get("customer") and it.get("customer") != f["customer"]:
        return False
    if f.get("type") and it.get("device_type") != f["type"]:
        return False
    if f.get("vendor") and it.get("manufacturer") != f["vendor"]:
        return False
    if f.get("status") and it.get("status") != f["status"]:
        return False
    if f.get("source") and it.get("source") != f["source"]:
        return False
    if f.get("mode") and not mode_ok(it.get("mode") or "", f["mode"]):
        return False
    if f.get("scope") and it.get("scope") != f["scope"]:
        return False
    if f.get("within"):
        if it.get("days") is None or it["days"] > int(f["within"]):
            return False
    if f.get("q") and not _qmatch(f["q"], it.get("name"), it.get("cn"), it.get("device"), it.get("issuer"), it.get("customer"),
                                  it.get("manufacturer"), it.get("device_type")):
        return False
    return True


def device_matches(d: dict, f: dict) -> bool:
    if f.get("customer") and d["customer"] != f["customer"]:
        return False
    if f.get("type") and d["device_type"] != f["type"]:
        return False
    if f.get("vendor") and d["manufacturer"] != f["vendor"]:
        return False
    if f.get("mode") and not mode_ok(d["mode"], f["mode"]):
        return False
    sub = {k: f.get(k) for k in ("status", "within", "source")}
    if any(sub.values()):
        empty_ok = bool(f.get("status")) and not f.get("within") and not f.get("source") and not d["items"] and d["status"] == f["status"]
        if not empty_ok and not any(item_matches(i, sub) for i in d["items"]):
            return False
    if f.get("q") and not (_qmatch(f["q"], d["name"], d["host"], d["customer"], d["manufacturer"], d["device_type"], d["label"])
                           or any(_qmatch(f["q"], i.get("name"), i.get("cn")) for i in d["items"])):
        return False
    return True


def qs(f: dict, **change) -> str:
    """Query string for the current filters with some keys changed (None/'' removes the key)."""
    m = {k: v for k, v in {**f, **change}.items() if v not in (None, "") and k in FILTER_KEYS}
    return ("?" + urlencode(m)) if m else ""


def tree(devices: list[dict]) -> list[dict]:
    """[{name, count, status, types: [{name, count, status, vendors: [{name, count, status, devices: [...]}]}]}]"""
    def worst(ds):
        sts = {d["status"] for d in ds}
        return next((s for s in STATUS_ORDER if s in sts), "healthy")
    out = []
    for cust in sorted({d["customer"] for d in devices}, key=lambda s: (s != DEFAULT_CUSTOMER, s.lower())):
        cd = [d for d in devices if d["customer"] == cust]
        types = []
        for t in sorted({d["device_type"] for d in cd}):
            td = [d for d in cd if d["device_type"] == t]
            vendors = [{"name": v, "count": len(vd), "status": worst(vd), "devices": vd}
                       for v in sorted({d["manufacturer"] for d in td}) for vd in [[d for d in td if d["manufacturer"] == v]]]
            types.append({"name": t, "count": len(td), "status": worst(td), "vendors": vendors})
        out.append({"name": cust, "count": len(cd), "status": worst(cd), "types": types})
    return out


def facets(devices: list[dict]) -> dict:
    def count(key):
        out = {}
        for d in devices:
            out[d[key]] = out.get(d[key], 0) + 1
        return dict(sorted(out.items(), key=lambda kv: kv[0].lower()))
    fips = sum(1 for d in devices if is_fips_mode(d["mode"]))
    return {"customer": count("customer"), "type": count("device_type"), "vendor": count("manufacturer"), "fips": fips}


def summary(items: list[dict]) -> dict:
    out = {k: 0 for k in STATUS}
    for i in items:
        out[i["status"]] += 1
    return out


CSV_COLUMNS = ["status", "days_left", "expires_utc", "certificate", "names", "device", "customer", "device_type", "manufacturer",
               "crypto_mode", "issuer", "managed_by_acr", "what_to_do"]


def to_csv(items: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for i in items:
        cells = [STATUS[i["status"]][0], "" if i["days"] is None else int(i["days"] // 1), (i["not_after"] or "")[:19],
                 i["name"], i["cn"], i["device"] or "", i["customer"], i["device_type"], i["manufacturer"], MODES.get(i.get("mode") or "", ""), i["issuer"],
                 "yes" if i["source"] == "managed" else "no", i["reason"]]
        # CSV injection guard: spreadsheet apps treat leading = + - @ as a formula
        w.writerow([("'" + str(c)) if str(c)[:1] in ("=", "+", "-", "@") and not isinstance(c, int) else c for c in cells])
    return buf.getvalue()


def sort_items(items):
    return sorted(items, key=lambda i: (STATUS_ORDER.index(i["status"]), i["days"] if i["days"] is not None else 1e9, i["name"]))


# Public ACME CAs (Let's Encrypt) only sign these key types; levels outside it are greyed out in the certificate wizard.
ACME_LEVELS = {"rsa2048", "rsa3072", "rsa3072-sha384", "rsa4096", "rsa4096-sha512", "ec256", "ec384"}
ACME_REASON = "Let's Encrypt only issues RSA 2048-4096 and ECDSA P-256 / P-384 certificates."
LEVEL_PRESETS = [("ec256", "Recommended", "Fast, modern and works almost everywhere."),
                 ("ec384", "Stronger", "Extra strength for government or high-security sites (CNSA 1.0)."),
                 ("rsa3072", "Most compatible", "Pick this if an older device refuses the others."),
                 ("rsa4096", "Strongest classic", "Very strong RSA. Slightly slower; good for long-lived internal certs.")]
ISSUER_HELP = {
    "acme": ("Let's Encrypt (public, free)", "Trusted by every browser and phone. Best for anything people reach from the internet. Renews about every 2 months (or faster)."),
    "adcs": ("Your company CA (AD CS)", "Your own Windows certificate server. Trusted by company computers only. Best for internal devices."),
    "localca": ("Lab test CA", "A built-in practice CA for labs and demos. Browsers will not trust it."),
    "opensslca": ("OpenSSL CA", "A private CA run with OpenSSL. Trusted only where its root is installed."),
}
BINDING_HELP = {
    "management": "The admin login page of the device", "admin-gui": "The admin login page of the device", "httpd": "The admin login page of the device",
    "webgui": "The admin login page of the device", "mgmt-web": "The admin login page of the device", "https-server": "The device's built-in web page",
    "https": "The device's built-in web page", "www-ssl": "The device's built-in web page", "web-server": "The server-management web page",
    "web-management": "The admin login page of the device", "ssl-tls-profile": "A named TLS profile (used by the admin page, portals, etc.)",
    "gp-portal": "The GlobalProtect VPN portal users connect to", "gp-gateway": "The GlobalProtect VPN gateway",
    "sslvpn": "The SSL VPN portal users connect to", "client-ssl": "A website the load balancer serves to users",
    "server-ssl": "The connection from the load balancer to the servers behind it", "files": "Certificate files on the server (PEM)",
    "iis-site": "A website in IIS", "service": "The practice device's pretend service", "secret": "A Kubernetes TLS secret",
    "certificate-profile": "A certificate profile that trusts a CA", "cert-references": "Every place that uses the old certificate (swap them all)",
    "ssl-ssh-profile": "A deep-inspection profile", "user-peer": "A user/peer certificate check", "api-ssl": "The device's API connection",
    "machine-ssl": "The vCenter main certificate", "cluster": "The storage cluster web page", "svm": "A storage virtual machine",
    "folder": "A Strata Cloud Manager folder", "server-certificate": "A gateway server certificate", "sslvserver": "A virtual server on the ADC",
    "certkey-update": "Update an existing certificate-key pair", "ssl-trustpoint": "A trustpoint used by the device",
    "https-keyring": "The fabric's HTTPS key ring", "ca-trust": "A trusted CA", "pki-tp": "A PKI trustpoint", "cert-auth-ca": "A login CA",
    "user-cert": "A user's login certificate", "aaa-user-cert": "A user's login certificate",
}


def friendly_error(msg: str) -> str:
    m = (msg or "").lower()
    if any(w in m for w in ("timed out", "timeout")):
        return "We could not reach the device in time. Check the address and port, and that a firewall allows ACR to connect."
    if any(w in m for w in ("refused", "no route", "unreachable", "name or service not known", "getaddrinfo", "nodename")):
        return "The device did not answer at that address. Check the address (IP or name) and port."
    if any(w in m for w in ("401", "403", "auth", "denied", "invalid credential", "login", "password", "unauthorized", "forbidden")):
        return "The device answered but refused the login. Check the username, password or API key, and the account's permissions."
    if any(w in m for w in ("ssl", "certificate verify", "handshake", "tls")):
        return "The device answered but the secure connection failed. Check the port is the HTTPS/API port."
    return "The test did not pass. The technical detail below may help your network team."

CRED_LABELS = {"username": ("Username", "The account ACR uses. Give ACR its own account with only the rights it needs.", "text"),
               "password": ("Password", "Stored encrypted. Never shown again.", "password"),
               "api_key": ("API key", "A long code from the device's admin page. Stored encrypted. Never shown again.", "password"),
               "enable_password": ("Enable password", "Only if the device asks for one to enter config mode.", "password"),
               "private_key": ("SSH private key (PEM)", "Paste the key instead of a password, if you use key login.", "textarea"),
               "token": ("Access token", "A service-account token. Stored encrypted.", "password"),
               "ca_pem": ("CA certificate (PEM)", "The cluster's CA, so ACR can trust the API.", "textarea"),
               "client_id": ("Client ID", "From the service account you created for ACR.", "text"),
               "client_secret": ("Client secret", "Stored encrypted. Never shown again.", "password"),
               "tsg_id": ("Tenant (TSG) ID", "Your tenant service group number.", "text"),
               "keystore_password": ("Keystore password", "The password for the Java keystore file.", "password"),
               "ssh_username": ("SSH username", "An admin that may log in over SSH. Only used for the step this method lists.", "text"),
               "ssh_password": ("SSH password", "Stored encrypted. Never shown again.", "password"),
               "ssh_private_key": ("SSH private key (PEM)", "Paste the key instead of a password, if you use key login.", "textarea")}
SETTINGS_HINTS = {"panos": '{"mode": "panorama", "template": "TPL-EXAMPLE", "devices": ["<serial>"]}  (leave {} for a single firewall)',
                  "fortigate": '{"vdom": "root"}'}
