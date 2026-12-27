"""Service Store form builder: typed fields, data sources (CMDB, IPAM, users, applications), conditional + repeatable rows,
server-side validation, default forms. Field dict: name, label, type, required, options | source, help, placeholder,
show_if {field, in:[..]}, multiple, fields (sub-fields for type 'rows'), min_rows, max_rows, asset_types."""
import json, re, ipaddress, datetime as dt
from .db import q, ex, now
TYPES = {"text": "Text", "textarea": "Long text", "number": "Number", "dropdown": "Dropdown", "multiselect": "Multi-select", "ip": "IP address(es)", "cidr": "CIDR subnet",
         "ipcidr": "IP or CIDR list", "port": "Port(s) / protocol", "date": "Date", "user": "User picker", "group": "Group picker", "asset": "CMDB asset picker", "rows": "Repeatable row group", "checkbox": "Checkbox"}
OS_LIST = ["RHEL 9", "RHEL 8", "Rocky Linux 9", "Rocky Linux 8", "AlmaLinux 9", "AlmaLinux 8", "Ubuntu 24.04 LTS", "Ubuntu 22.04 LTS",
           "Windows Server 2025 Datacenter", "Windows Server 2025 Standard", "Windows Server 2022 Datacenter", "Windows Server 2022 Standard", "Windows Server 2019 Datacenter", "Windows Server 2019 Standard"]
SIZES = ["Small — 2 vCPU / 4 GB RAM / 60 GB disk", "Medium — 4 vCPU / 8 GB / 100 GB", "Large — 8 vCPU / 16 GB / 200 GB", "X-Large — 16 vCPU / 32 GB / 500 GB", "Custom"]
STATIC = {"os": OS_LIST, "sizes": SIZES, "environments": ["Production", "Pre-Production / Staging", "Test", "Development", "Disaster Recovery"],
          "fw_actions": ["Allow", "Deny"], "protocols_lb": ["HTTPS (SSL offload)", "HTTPS passthrough", "HTTP", "TCP", "UDP"], "health": ["HTTPS GET", "HTTP GET", "TCP connect", "ICMP"],
          "durations": ["Permanent (annual review)", "30 days", "90 days", "1 year", "Until date…"], "exposure": ["Private (internal only)", "Public (Internet-facing)"]}

def source_options(src, asset_types=None):
    """-> list of (value, label[, group])"""
    if src in STATIC: return [(v, v) for v in STATIC[src]]
    if src == "sites": return [(r["s"], r["s"]) for r in q("SELECT DISTINCT site s FROM assets WHERE site IS NOT NULL AND site!='' UNION SELECT DISTINCT site FROM subnets WHERE site IS NOT NULL ORDER BY 1")]
    if src == "vlans": return [(f"VLAN {r['vlan_id']} {r['cidr']}", f"VLAN {r['vlan_id']} {r['vlan_name'] or ''} — {r['cidr']} ({r['site'] or ''})") for r in q("SELECT * FROM subnets ORDER BY site, vlan_id")]
    if src == "ipam_free": return free_ips()
    if src == "users": return [(r["username"], f"{r['name'] or r['username']} ({r['username']})") for r in q("SELECT username, name FROM users ORDER BY name")]
    if src == "groups":
        from .db import GROUPS; return [(g, g) for g in GROUPS]
    if src == "apps":
        out = [(f"app:{r['name']}", r["name"], "Applications") for r in q("SELECT name FROM applications ORDER BY name")]
        return out + [(f"asset:{r['name']}", f"{r['name']} ({r['type']} {r['ip'] or ''})", "CMDB systems") for r in q("SELECT name, type, ip FROM assets ORDER BY type, name")]
    if src == "assets":
        sql, args = "SELECT id, name, type, ip, site FROM assets", []
        if asset_types: sql += " WHERE " + " OR ".join(["type LIKE ?"] * len(asset_types)); args = [f"%{t}%" for t in asset_types]
        rows = q(sql + " ORDER BY name", args)
        hosts = reported_hostnames([r["id"] for r in rows])
        return [(str(r["id"]), asset_label(r, hosts.get(r["id"]))) for r in rows]
    if src == "dns_zones": return dns_zone_options()
    return []

def reported_hostnames(asset_ids):
    """asset id -> hostname the device's agent last reported (newest non-revoked agent). Read-only."""
    ids = [int(i) for i in asset_ids if str(i).isdigit()]
    if not ids: return {}
    out = {}
    try:
        rows = q("SELECT asset_id, hostname FROM agents WHERE asset_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))"
                 " AND COALESCE(revoked,0)=0 AND COALESCE(hostname,'')<>'' ORDER BY last_seen ASC, id ASC", (json.dumps([int(x) for x in ids]),))
    except Exception:
        return {}
    for r in rows:   # ascending order: the newest report wins
        out[r["asset_id"]] = (r["hostname"] or "").strip()
    return out

def asset_label(r, reported=None):
    """'hostname (IP) — type · site'. The reported hostname wins over the CMDB name; the CMDB name is kept in front
    only when it differs from both the hostname and the IP. Missing hostname or IP degrades gracefully."""
    name = (r.get("name") or "").strip()
    ip = (r.get("ip") or "").strip()
    host = (reported or "").strip() or name or ip
    head = f"{host} ({ip})" if ip and host and host != ip else (host or ip)
    if name and name.lower() != host.lower() and name != ip:
        head = f"{name} — {head}" if head else name
    tail = " · ".join(x for x in ((r.get("type") or "").strip(), (r.get("site") or "").strip()) if x)
    return f"{head} — {tail}" if head and tail else (head or tail or str(r.get("id")))

DNS_OTHER = "__other__"
DNS_OTHER_LABEL = "Other (enter domain manually)"
DNS_PRIVATE_GROUP = "Private / AD Domains"
DNS_PUBLIC_GROUP = "Public Domains (Cloudflare / Route 53)"
DNS_MANUAL_GROUP = "Manual"
_DOMAIN_RX = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?$")

def _domain_from_dn(dn):
    parts = []
    for piece in (dn or "").split(","):
        k, _, v = piece.strip().partition("=")
        if k.strip().lower() == "dc" and v.strip(): parts.append(v.strip())
    return ".".join(parts).lower()

def _scope_allowed():
    try:
        from .p4 import tenancy as ten
        sc = ten.current()
    except Exception:
        return None
    if not sc or sc.get("platform"): return None
    return set(sc.get("allowed") or ())

def dns_zone_options():
    """Grouped, read-only DNS zone choices for the DNS Change Request form. Database only: never contacts a DNS provider.
    Private / AD domains: verified internal zones, the IPAM DNS domain and domains from AD / LDAP settings.
    Public domains: verified Cloudflare and Route 53 zones. Always ends with the manual 'Other' choice."""
    allowed = _scope_allowed()
    def visible(org):
        return allowed is None or org is None or int(org) in allowed
    private, public = [], []
    def add(lst, z, label):
        z = (z or "").strip().strip(".").lower()
        if z and z not in [x[0] for x in lst]: lst.append((z, label))
    try:
        for r in q("SELECT zone, provider, org_id FROM catfulfill_dns_zones WHERE verified=1 AND reverse=0 ORDER BY zone"):
            if not visible(r.get("org_id")): continue
            prov = (r.get("provider") or "").lower()
            if prov == "internal": add(private, r["zone"], f"{r['zone']} (Internal DNS)")
            elif prov in ("cloudflare", "route53"): add(public, r["zone"], f"{r['zone']} ({'Cloudflare' if prov == 'cloudflare' else 'AWS Route 53'})")
    except Exception:
        pass
    # Directory / IPAM domains are global settings: shown to platform staff only, never to a scoped tenant user.
    if allowed is None:
        try:
            d = q("SELECT v FROM settings WHERE k='ipam_dns_domain'", one=True)
            if d and d["v"]: add(private, d["v"], f"{d['v'].strip().strip('.').lower()} (IPAM DNS)")
        except Exception:
            pass
        try:
            d = q("SELECT v FROM settings WHERE k='ldap_base_dn'", one=True)
            dom = _domain_from_dn(d["v"]) if d else ""
            if dom: add(private, dom, f"{dom} (LDAP / AD)")
        except Exception:
            pass
        try:
            for r in q("SELECT upn_suffix, bind_dn, org_id FROM ad_dirs"):
                if not visible(r.get("org_id")): continue
                dom = (r.get("upn_suffix") or "").strip().lstrip("@").lower() or _domain_from_dn(r.get("bind_dn"))
                if dom: add(private, dom, f"{dom} (Active Directory)")
        except Exception:
            pass
    private.sort(key=lambda x: x[0]); public.sort(key=lambda x: x[0])
    out = [(z, l, DNS_PRIVATE_GROUP) for z, l in private] + [(z, l, DNS_PUBLIC_GROUP) for z, l in public]
    out.append((DNS_OTHER, DNS_OTHER_LABEL, DNS_MANUAL_GROUP))
    return out

def free_ips(limit_per=4):
    used = {r["ip"] for r in q("SELECT ip FROM ip_addrs WHERE ip IS NOT NULL")} | {r["ip"] for r in q("SELECT ip FROM assets WHERE ip IS NOT NULL")}
    out = []
    for s in q("SELECT * FROM subnets ORDER BY site, vlan_id"):
        try: net = ipaddress.ip_network(s["cidr"], strict=False)
        except ValueError: continue
        n = 0
        for h in net.hosts():
            ip = str(h)
            if ip in used or ip == s["gateway"]: continue
            out.append((ip, f"{ip} — VLAN {s['vlan_id']} {s['vlan_name'] or ''} {s['cidr']}", f"{s['site'] or ''} VLAN {s['vlan_id']}")); n += 1
            if n >= limit_per: break
    return out

def app_roles(): return {f"app:{r['name']}": [x.strip() for x in (r["roles"] or "").split(",") if x.strip()] for r in q("SELECT name, roles FROM applications")}

# ---------- default forms ----------
F = lambda name, label, type="text", **k: dict(name=name, label=label, type=type, **k)
DEFAULTS = {
 "Firewall Rule Request": [
   F("firewall", "Firewall(s)", "asset", required=True, multiple=True, asset_types=["Firewall"], help="Pick from the CMDB"),
   F("environment", "Environment", "dropdown", source="environments", required=True),
   F("rules", "Rules", "rows", required=True, min_rows=1, max_rows=50, fields=[
      F("src", "Source IPs / subnets", "ipcidr", required=True, placeholder="10.30.0.0/24, 10.30.1.5"),
      F("dst", "Destination IPs / subnets", "ipcidr", required=True, placeholder="10.10.2.21"),
      F("ports", "Ports / protocols", "port", required=True, placeholder="tcp/443, tcp/8443-8445, udp/53"),
      F("action", "Action", "dropdown", source="fw_actions", required=True),
      F("justification", "Business justification", "text", required=True)]),
   F("expires", "Rule expiration (optional)", "date"),
   F("ticket_ref", "Related ticket / ATO reference", "text")],
 "New Server (VM)": [
   F("hostname", "Requested hostname", "text", required=True, pattern=r"^[A-Za-z][A-Za-z0-9-]{1,14}$", help="NetBIOS-safe: letters, digits, hyphen; max 15"),
   F("os", "Operating system", "dropdown", source="os", required=True),
   F("size", "Size", "dropdown", source="sizes", required=True),
   F("vcpu", "vCPU", "number", min=1, max=128, show_if={"field": "size", "in": ["Custom"]}, required=True),
   F("ram", "RAM (GB)", "number", min=1, max=1024, show_if={"field": "size", "in": ["Custom"]}, required=True),
   F("disk", "Disk (GB)", "number", min=20, max=16384, show_if={"field": "size", "in": ["Custom"]}, required=True),
   F("environment", "Environment", "dropdown", source="environments", required=True),
   F("site", "Site", "dropdown", source="sites", required=True),
   F("cluster", "Cluster / host", "asset", asset_types=["Hypervisor", "Cluster"], help="Where it should run"),
   F("vlan", "VLAN (from IPAM)", "dropdown", source="vlans", required=True),
   F("owner", "System owner", "user", required=True),
   F("purpose", "Purpose", "textarea", required=True)],
 "Load Balancer VIP": [
   F("app", "Application name", "text", required=True),
   F("exposure", "Public or private", "dropdown", source="exposure", required=True),
   F("lb", "Load balancer", "asset", asset_types=["Load Balancer", "F5"], required=True),
   F("protocol", "Protocol", "dropdown", source="protocols_lb", required=True),
   F("vip", "VIP (free IPs from IPAM)", "dropdown", source="ipam_free", required=True),
   F("port", "VIP port", "port", required=True, placeholder="443"),
   F("cert", "Certificate CN / SANs", "text", show_if={"field": "protocol", "in": ["HTTPS (SSL offload)"]}, required=True),
   F("dmz_ack", "Internet exposure reviewed by ISSO", "checkbox", show_if={"field": "exposure", "in": ["Public (Internet-facing)"]}, required=True),
   F("members", "Pool members", "rows", required=True, min_rows=1, max_rows=64, fields=[F("ip", "Member IP", "ip", required=True), F("port", "Port", "port", required=True, placeholder="8443"), F("note", "Host / note", "text")]),
   F("health", "Health check", "dropdown", source="health", required=True),
   F("health_path", "Health check path", "text", placeholder="/healthz", show_if={"field": "health", "in": ["HTTPS GET", "HTTP GET"]}, required=True)],
 "Account / Access": [
   F("users", "User(s)", "user", multiple=True, required=True),
   F("system", "System / application", "dropdown", source="apps", required=True),
   F("role", "Role / access level", "dropdown", source="app_roles", required=True, help="Roles come from the selected application"),
   F("duration", "Duration", "dropdown", source="durations", required=True),
   F("until", "Access end date", "date", show_if={"field": "duration", "in": ["Until date…"]}, required=True),
   F("justification", "Justification / need-to-know", "textarea", required=True),
   F("training", "Cyber awareness training current", "checkbox", required=True)],
 "New Certificate Request": [
   F("common_name", "Common Name (CN)", "text", required=True, placeholder="app.example.org"),
   F("sans", "Subject Alternative Names (SANs, comma-separated)", "text", placeholder="www.example.org, api.example.org"),
   F("scope", "Certificate scope", "dropdown", options=["Internal CA", "Public ACME"], required=True),
   F("key_algorithm", "Key algorithm", "dropdown", options=["ECDSA P-256", "ECDSA P-384", "RSA 2048", "RSA 4096"], required=True),
   F("validity_days", "Validity (days)", "number", min=1, max=825, required=True, placeholder="90"),
   F("asset", "Target device / server (optional)", "asset", required=False),
   F("justification", "Business justification", "textarea", required=True)],
 "DNS Change Request": [
   F("scope", "DNS scope", "dropdown", options=["Internal DNS", "Public DNS (AWS Route 53)", "Public DNS (Cloudflare)"], required=True),
   F("zone", "Zone / Domain", "dropdown", source="dns_zones", required=True, help="Private / AD domains and public Cloudflare / Route 53 domains known to MMIT, or Other to type a domain"),
   F("custom_zone", "Domain (manual)", "text", required=True, placeholder="example.org", show_if={"field": "zone", "in": ["__other__"]}),
   F("record_type", "Record type", "dropdown", options=["A", "AAAA", "CNAME", "MX", "PTR", "SRV", "TXT"], required=True),
   F("record_name", "Record name", "text", required=True, placeholder="app"),
   F("record_value", "Value / IP address", "text", required=True, placeholder="192.0.2.10"),
   F("ttl", "TTL (seconds)", "number", min=60, max=86400, required=True, placeholder="300"),
   F("forward_and_reverse", "Also create/update Reverse (PTR) record for A/AAAA", "checkbox", required=False),
   F("justification", "Business justification", "textarea", required=True)],
}

def normalize(fields):
    out = []
    for f in fields or []:
        if isinstance(f, str): out.append(F(re.sub(r"\W+", "_", f.lower()).strip("_")[:40] or "field", f, "textarea" if len(f) > 30 else "text"))
        else: out.append(f)
    return out
def load(item): return normalize(json.loads(item["fields"] or "[]"))

def init11():
    """Upgrade legacy catalog items (list of strings) to the typed default forms once; keep custom edits."""
    for it in q("SELECT * FROM catalog"):
        try: cur = json.loads(it["fields"] or "[]")
        except ValueError: cur = []
        if cur and all(isinstance(x, str) for x in cur):
            new = DEFAULTS.get(it["name"]) or normalize(cur)
            ex("UPDATE catalog SET fields=? WHERE id=?", (json.dumps(new), it["id"]))
            ex("INSERT INTO form_versions(catalog_id,fields,who,ts) VALUES(?,?,?,?)", (it["id"], json.dumps(new), "system (default form)", now()))
    upgrade_dns_form()

LEGACY_DNS_ZONE_TEXT = {"name": "zone", "label": "Zone / Domain", "type": "text", "required": True, "placeholder": "example.org"}

def upgrade_dns_form():
    """Move an untouched DNS Change Request form to the dynamic zone picker. Idempotent. A form an admin edited is left alone."""
    want = DEFAULTS["DNS Change Request"]
    for it in q("SELECT id, fields FROM catalog WHERE name='DNS Change Request'"):
        try: cur = json.loads(it["fields"] or "[]")
        except ValueError: continue
        if not isinstance(cur, list) or cur == want: continue
        legacy_text = [dict(f) if isinstance(f, dict) else f for f in cur]
        legacy_want = []
        for f in want:
            if f.get("name") == "custom_zone": continue
            g = dict(f)
            if g.get("name") == "zone":
                g["type"] = "text"; g["placeholder"] = "example.org"; g.pop("source", None); g.pop("help", None)
            legacy_want.append(g)
        is_legacy = legacy_text == legacy_want
        # the earlier verified-zone dropdown (zone turned into a dns_zones dropdown, no manual fallback)
        zd = [f for f in cur if isinstance(f, dict) and f.get("name") == "zone"]
        prev_dropdown = False
        if zd and zd[0].get("type") == "dropdown" and zd[0].get("source") == "dns_zones" and not any(isinstance(f, dict) and f.get("name") == "custom_zone" for f in cur):
            rebuilt = []
            for f in cur:
                if f is zd[0]:
                    rebuilt.append({"name": "zone", "label": "Zone / Domain", "type": "text", "required": True, "placeholder": "example.org"})
                else: rebuilt.append(f)
            prev_dropdown = rebuilt == [f for f in want if f.get("name") != "custom_zone"]
        if is_legacy or prev_dropdown:
            ex("UPDATE catalog SET fields=? WHERE id=?", (json.dumps(want), it["id"]))
            ex("INSERT INTO form_versions(catalog_id,fields,who,ts) VALUES(?,?,?,?)", (it["id"], json.dumps(want), "system (DNS zone picker)", now()))

# ---------- validation ----------
PORT_RX = re.compile(r"^(?:(tcp|udp|sctp|icmp|any)/)?(\d{1,5})(?:-(\d{1,5}))?$", re.I)
def _split(v): return [x.strip() for x in re.split(r"[,\s;]+", v or "") if x.strip()]
def check_value(f, v):
    t = f["type"]; vals = v if isinstance(v, list) else [v]
    if t == "number":
        try: n = float(v)
        except (TypeError, ValueError): return "must be a number"
        if "min" in f and n < f["min"] or "max" in f and n > f["max"]: return f"must be {f.get('min','')}–{f.get('max','')}"
    elif t in ("ip", "ipcidr", "cidr"):
        items = _split(v)
        if not items: return "required"
        for x in items:
            try:
                if t == "ip": ipaddress.ip_address(x)
                elif t == "cidr": ipaddress.ip_network(x, strict=True)
                else: ipaddress.ip_network(x, strict=False) if "/" in x else ipaddress.ip_address(x)
            except ValueError: return f"'{x}' is not a valid {'IP' if t == 'ip' else 'CIDR (host bits must be zero)' if t == 'cidr' else 'IP or CIDR'}"
    elif t == "port":
        for x in _split(v):
            m = PORT_RX.match(x)
            if x.lower() in ("any", "icmp"): continue
            if not m or not (1 <= int(m.group(2)) <= 65535) or (m.group(3) and not (int(m.group(2)) <= int(m.group(3)) <= 65535)): return f"'{x}' — use 443, tcp/443, udp/53 or tcp/8000-8010"
    elif t == "date":
        try: dt.date.fromisoformat(v)
        except (TypeError, ValueError): return "must be a date"
    elif t in ("dropdown", "multiselect", "asset", "user", "group") and f.get("source") != "app_roles":
        opts = {o[0] for o in (f.get("options") and [(o, o) for o in f["options"]] or source_options(f.get("source") or {"asset": "assets", "user": "users", "group": "groups"}.get(t, ""), f.get("asset_types")))}
        bad = [x for x in vals if x not in opts]
        if bad: return f"'{bad[0]}' is not one of the allowed choices"
    if f.get("pattern") and isinstance(v, str) and not re.match(f["pattern"], v): return "invalid format" + (f" ({f['help']})" if f.get("help") else "")
    return None

def _visible(f, data):
    s = f.get("show_if")
    if not s: return True
    cur = data.get(s["field"]); cur = cur if isinstance(cur, list) else [cur]
    return any(c in s.get("in", []) for c in cur)

def parse(fields, form):
    """form: starlette FormData. Returns (data, errors). Rows come as rows__<name>__<i>__<sub>."""
    data, errors = {}, {}
    for f in fields:
        n, t = f["name"], f["type"]
        if t == "rows":
            idx = sorted({int(k.split("__")[2]) for k in form.keys() if k.startswith(f"rows__{n}__")})
            rows = []
            for i in idx:
                r = {s["name"]: (form.get(f"rows__{n}__{i}__{s['name']}") or "").strip() for s in f.get("fields", [])}
                if any(r.values()): rows.append(r)
            data[n] = rows
        elif f.get("multiple") or t == "multiselect": data[n] = [x for x in form.getlist(n) if x]
        elif t == "checkbox": data[n] = "yes" if form.get(n) else ""
        else: data[n] = (form.get(n) or "").strip()
    for f in fields:
        n, t, v = f["name"], f["type"], data.get(f["name"])
        if not _visible(f, data): data.pop(n, None); continue
        if t == "rows":
            if f.get("required") and len(v) < f.get("min_rows", 1): errors[n] = f"add at least {f.get('min_rows', 1)} row"; continue
            if len(v) > f.get("max_rows", 100): errors[n] = f"max {f.get('max_rows')} rows"; continue
            for i, r in enumerate(v):
                for s in f.get("fields", []):
                    if not r.get(s["name"]):
                        if s.get("required"): errors[f"{n}.{i}.{s['name']}"] = f"row {i + 1}: {s['label']} is required"
                        continue
                    e = check_value(s, r[s["name"]])
                    if e: errors[f"{n}.{i}.{s['name']}"] = f"row {i + 1}: {s['label']} {e}"
            continue
        if not v:
            if f.get("required"): errors[n] = f"{f['label']} is required"
            continue
        if f.get("source") == "app_roles":
            sysv = data.get("system", ""); roles = app_roles().get(sysv)
            if roles and v not in roles: errors[n] = f"'{v}' is not a role of {sysv[4:]}"
            continue
        e = check_value(f, v)
        if e: errors[n] = f"{f['label']}: {e}"
    return data, errors

def label_of(f, v):
    if f["type"] == "asset" or f.get("source") == "assets":
        ids = [x for x in (v if isinstance(v, list) else [v]) if str(x).isdigit()]
        names = {str(r["id"]): r["name"] for r in q("SELECT id, name FROM assets WHERE id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps([int(x) for x in ids]),))} if ids else {}
        return ", ".join(names.get(str(x), str(x)) for x in (v if isinstance(v, list) else [v]))
    if f.get("source") == "dns_zones" and v == DNS_OTHER: return DNS_OTHER_LABEL
    if isinstance(v, list): return ", ".join(str(x).replace("app:", "").replace("asset:", "") for x in v)
    return str(v).replace("app:", "").replace("asset:", "")

def to_text(fields, data):
    lines = []
    for f in fields:
        if f["name"] not in data: continue
        v = data[f["name"]]
        if f["type"] == "rows":
            lines.append(f"{f['label']}:")
            for i, r in enumerate(v, 1): lines.append(f"  {i}. " + " | ".join(f"{s['label']}: {r.get(s['name'], '')}" for s in f.get("fields", [])))
        elif v not in ("", [], None): lines.append(f"{f['label']}: {label_of(f, v)}")
    return "\n".join(lines)

def asset_ids(fields, data):
    out = set()
    for f in fields:
        if f["type"] == "asset" and f["name"] in data:
            v = data[f["name"]]; out |= {int(x) for x in (v if isinstance(v, list) else [v]) if str(x).isdigit()}
    sysv = data.get("system", "")
    if isinstance(sysv, str) and sysv.startswith("asset:"):
        r = q("SELECT id FROM assets WHERE name=?", (sysv[6:],), one=True)
        if r: out.add(r["id"])
    return out

def validate_definition(fields):
    """Admin-side check of a form definition."""
    errs, names = [], set()
    for f in fields:
        if not isinstance(f, dict) or not f.get("name") or not f.get("label"): errs.append(f"every field needs name + label: {f}"); continue
        if not re.match(r"^[a-z][a-z0-9_]{0,39}$", f["name"]): errs.append(f"field name '{f['name']}' must be lowercase letters/digits/_")
        if f["name"] in names: errs.append(f"duplicate field name '{f['name']}'")
        names.add(f["name"])
        if f.get("type") not in TYPES: errs.append(f"{f['name']}: unknown type {f.get('type')}")
        if f.get("type") in ("dropdown", "multiselect") and not (f.get("options") or f.get("source")): errs.append(f"{f['name']}: dropdown needs options or a source")
        if f.get("type") == "rows":
            if not f.get("fields"): errs.append(f"{f['name']}: row group needs sub-fields")
            else: errs += [f"{f['name']}." + e for e in validate_definition(f["fields"])]
        if f.get("show_if") and f["show_if"].get("field") not in names: errs.append(f"{f['name']}: show_if refers to '{f['show_if'].get('field')}' which must be an earlier field")
    return errs
SOURCES = ["", "os", "sizes", "environments", "sites", "vlans", "ipam_free", "users", "groups", "apps", "app_roles", "assets", "fw_actions", "protocols_lb", "health", "durations", "exposure", "dns_zones"]
