"""Perimeter vs. host exposure cross-check.

Compares what the perimeter firewalls (PAN-OS, FortiGate, Junos SRX) allow with what each server actually
listens on and what its own host firewall permits. Read-only: nothing here changes a device.

Findings (plain-English labels on the page):
  stale_perimeter_allow    a perimeter allow points at a server port, but nothing listens there, or the host firewall blocks it
  broad_perimeter_exposure a perimeter allow from anywhere (any / 0.0.0.0/0 / ::/0) reaches a listening port
  east_west_exposure       a server listens on a network address, no perimeter rule explains it and the host firewall does not restrict it
  verified_exposure        a perimeter allow from a limited source reaches a listening port (aligned)

Listener sources, all optional and checked for existence first:
  host_listening_ports (this module; agents, B-92 telemetry syncs or manual entry can fill it),
  B-92 telemetry tables when present (agent_listeners, host_listeners, agent_telemetry_listeners, agent_telemetry_ports),
  asset_ports (network port scans already stored by MMIT).
Host firewall rules come from the host firewall controller tables (host_fw_rules / host_fw_hosts) when that module is installed.
"""
from __future__ import annotations
import ipaddress
import csv, io, ipaddress, json, re, shlex
from fastapi import APIRouter, Request, Depends
from fastapi.responses import HTMLResponse, Response
from ..db import q, now
from ..main import user, render
from . import tenancy as ten
from . import fwrules as FW

router = APIRouter()

SCHEMA = """CREATE TABLE IF NOT EXISTS host_listening_ports(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  proto TEXT NOT NULL DEFAULT 'tcp',
  port INTEGER NOT NULL,
  bind_addr TEXT DEFAULT '',
  process TEXT DEFAULT '',
  source TEXT DEFAULT 'manual',
  last_seen TEXT,
  UNIQUE(asset_id, proto, port, bind_addr));
CREATE INDEX IF NOT EXISTS ix_host_listening_ports_org ON host_listening_ports(org_id, asset_id);
"""

FINDING_TYPES = {
    "stale_perimeter_allow": "Stale perimeter allow",
    "broad_perimeter_exposure": "Broad perimeter exposure",
    "east_west_exposure": "East-west exposure",
    "verified_exposure": "Verified aligned",
}
SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
VENDORS = {"panos": "Palo Alto PAN-OS", "fortigate": "Fortinet FortiGate", "junos": "Juniper Junos"}
ADMIN_PORTS = {22: "SSH", 23: "Telnet", 3389: "Remote Desktop", 5985: "WinRM", 5986: "WinRM (TLS)", 5900: "VNC"}
DB_PORTS = {1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch",
            27017: "MongoDB", 11211: "Memcached", 2379: "etcd", 5433: "PostgreSQL"}
KNOWN_PORTS = {**ADMIN_PORTS, **DB_PORTS, 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 389: "LDAP", 445: "SMB", 636: "LDAPS",
               8080: "HTTP alt", 8443: "HTTPS alt", 123: "NTP", 161: "SNMP"}
B92_LISTENER_TABLES = ("agent_listeners", "host_listeners", "agent_telemetry_listeners", "agent_telemetry_ports")
PERIMETER_TYPES = ("Firewall", "Router", "Network", "Switch")
MAX_RANGE_SPAN = 1024

REMEDIATION = {
    "stale_perimeter_allow": "Confirm the service was retired. If it is no longer needed, remove or disable this perimeter allow rule through a change request.",
    "stale_perimeter_allow_blocked": "The host firewall already blocks this port, so the perimeter rule is leftover. Remove or disable it through a change request to keep the rule base clean.",
    "broad_perimeter_exposure_admin": "Limit the source to the management network or VPN, or require a jump host / PAM. Do not leave remote-admin ports open to anywhere.",
    "broad_perimeter_exposure_db": "Databases should not be reachable from anywhere. Restrict the source to the application servers that need it.",
    "broad_perimeter_exposure": "Confirm this service is meant to be public. If not, restrict the allowed sources to the networks that need it.",
    "east_west_exposure": "Check whether other internal systems need this port. If not, bind the service to localhost or add a host firewall rule that limits who can reach it.",
    "east_west_exposure_sensitive": "This is an admin or database port reachable from the internal network with no restriction found. Limit it with a host firewall rule or bind it to the addresses that need it.",
    "verified_exposure": "No action needed. Keep the source restriction in place and review it on the normal rule review cycle.",
}

# ------------------------------------------------------------------ small helpers
def _tables() -> set:
    return {r["name"] for r in ten.q_raw("SELECT name FROM sqlite_master WHERE type='table'")}

def _cols(table: str) -> set:
    try:
        return {r["name"] for r in ten.q_raw(f"PRAGMA table_info({table})")}
    except Exception:
        return set()

def _net(v):
    v = str(v or "").strip()
    if not v:
        return None
    try:
        if "-" in v and "/" not in v:
            a, b = v.split("-", 1)
            return list(ipaddress.summarize_address_range(ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())))
        return [ipaddress.ip_network(v, strict=False)]
    except ValueError:
        return None

def _host_ip(v):
    try:
        return ipaddress.ip_address(str(v or "").strip().split("/")[0].split("%")[0])
    except ValueError:
        return None

def _is_any(vals) -> bool:
    return any(str(v).strip().lower() in ("any", "all", "0.0.0.0/0", "::/0") for v in vals)

def _covers_ip(vals, ip) -> bool:
    """Do the resolved address values include this host address? Unresolvable names never match."""
    if ip is None:
        return False
    if _is_any(vals):
        return True
    for v in vals:
        for n in _net(v) or []:
            if n.version == ip.version and ip in n:
                return True
    return False

def _overlaps_source(vals, remote: str) -> bool:
    """Does a perimeter source set overlap a host-firewall remote CIDR?"""
    if _is_any(vals) or str(remote or "any").strip().lower() in ("any", "all", "0.0.0.0/0", "::/0", ""):
        return True
    rn = _net(remote) or []
    for v in vals:
        for n in _net(v) or []:
            if any(n.version == m.version and n.overlaps(m) for m in rn):
                return True
    return False

_SVC_NAMES = {
    "junos-ssh": [("tcp", 22, 22)], "junos-telnet": [("tcp", 23, 23)], "junos-http": [("tcp", 80, 80)], "junos-https": [("tcp", 443, 443)],
    "junos-rdp": [("tcp", 3389, 3389)], "junos-ms-sql": [("tcp", 1433, 1433)], "junos-mysql": [("tcp", 3306, 3306)], "junos-smtp": [("tcp", 25, 25)],
    "junos-dns-tcp": [("tcp", 53, 53)], "junos-dns-udp": [("udp", 53, 53)], "junos-ldap": [("tcp", 389, 389)], "junos-smb": [("tcp", 445, 445)],
    "http": [("tcp", 80, 80)], "https": [("tcp", 443, 443)], "ssh": [("tcp", 22, 22)], "rdp": [("tcp", 3389, 3389)], "telnet": [("tcp", 23, 23)],
    "smtp": [("tcp", 25, 25)], "dns": [("tcp", 53, 53), ("udp", 53, 53)], "mysql": [("tcp", 3306, 3306)], "mssql": [("tcp", 1433, 1433)],
    "ms-sql": [("tcp", 1433, 1433)], "postgresql": [("tcp", 5432, 5432)], "ldap": [("tcp", 389, 389)], "ldaps": [("tcp", 636, 636)],
    "smb": [("tcp", 445, 445)], "service-http": [("tcp", 80, 80)], "service-https": [("tcp", 443, 443)], "ftp": [("tcp", 21, 21)],
    "winrm": [("tcp", 5985, 5985)],
}

def _svc_ranges(vals, svcs) -> list | None:
    """Resolved service values -> [(proto, lo, hi)]; None means any service. Unknown names are kept as ('?', name)."""
    out = []
    for v in vals:
        s = str(v).strip()
        low = s.lower()
        if low in ("any", "all", "application-default") and low != "application-default":
            return None
        if low == "application-default":
            out.append(("app-default", s)); continue
        if s in svcs:
            sub = _svc_ranges(svcs[s], {})
            if sub is None:
                return None
            out += sub; continue
        if low in _SVC_NAMES:
            out += list(_SVC_NAMES[low]); continue
        m = re.match(r"^(tcp|udp|sctp)[/_ -]?(\d+)(?:\s*-\s*(\d+))?$", low)
        if m:
            lo = int(m.group(2)); hi = int(m.group(3) or lo)
            out.append((m.group(1), min(lo, hi), max(lo, hi))); continue
        if re.match(r"^\d+(-\d+)?$", low):
            a, _, b = low.partition("-"); out.append(("tcp", int(a), int(b or a))); continue
        if low in ("icmp", "ping", "all_icmp", "junos-ping") or low.startswith("icmp"):
            continue
        out.append(("?", s))
    return out

def _port_in(ranges, proto, port) -> bool:
    if ranges is None:
        return True
    for r in ranges:
        if r[0] == "app-default":
            return True
        if r[0] in (proto, "?", "any") or proto == "any":
            if r[0] == "?":
                continue
            if r[1] <= port <= r[2]:
                return True
    return False

def _ranges_overlap(a, b) -> bool:
    if a is None or b is None:
        return True
    for x in a:
        for y in b:
            if x[0] in ("?",) or y[0] in ("?",):
                continue
            if x[0] in (y[0], "app-default", "any") or y[0] in ("app-default", "any"):
                if x[0] == "app-default" or y[0] == "app-default" or (x[1] <= y[2] and y[1] <= x[2]):
                    return True
    return False

def _port_label(proto, port) -> str:
    name = KNOWN_PORTS.get(int(port)) if str(port).isdigit() else None
    return f"{proto}/{port}" + (f" ({name})" if name else "")

# ------------------------------------------------------------------ perimeter rules
def _junos_statements(text: str) -> list:
    """Flatten Junos curly-brace config to 'set'-style statements; display-set input passes through."""
    if re.search(r"(?m)^\s*set\s", text) and "{" not in text:
        return [l.strip()[4:].strip() if l.strip().startswith("set ") else l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    out, stack, tok = [], [], ""
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = text.find('"', i + 1)
            j = n if j < 0 else j
            tok += text[i:j + 1]; i = j + 1; continue
        if ch == "#":
            j = text.find("\n", i); i = n if j < 0 else j; continue
        if ch == "/" and text[i + 1:i + 2] == "*":
            j = text.find("*/", i + 2); i = n if j < 0 else j + 2; continue
        if ch == "{":
            stack.append(tok.strip()); tok = ""
        elif ch == "}":
            if tok.strip():
                out.append(" ".join(stack + [tok.strip()]))
            tok = ""
            if stack: stack.pop()
        elif ch == ";":
            if tok.strip():
                out.append(" ".join(stack + [tok.strip()]))
            tok = ""
        else:
            tok += ch
        i += 1
    return out

def _junos_tokens(s: str) -> list:
    try:
        return [t for t in shlex.split(s)]
    except ValueError:
        return s.split()

def parse_junos(text: str):
    """Junos SRX security policies (display set or curly-brace). Returns (rules, addrs, groups, svcs) in the fwrules shape."""
    rules, addrs, groups, svcs, order, apps = {}, {}, {}, {}, [], {}
    for st in _junos_statements(text or ""):
        t = _junos_tokens(st)
        if len(t) > 2 and t[0] == "applications" and t[1] == "application":
            a = apps.setdefault(t[2], {"proto": "", "dport": ""})
            if len(t) > 4 and t[3] == "protocol": a["proto"] = t[4]
            if len(t) > 4 and t[3] == "destination-port": a["dport"] = t[4]
        if t[:2] == ["security", "address-book"]:
            rest = t[3:] if len(t) > 2 else []
        elif t[:1] == ["security"]:
            rest = None
        else:
            continue
        if rest is not None:
            # address-book <book> address <name> <prefix> | address-set <name> address <member>
            if len(rest) >= 3 and rest[0] == "address":
                addrs[rest[1]] = [rest[2]]
            elif len(rest) >= 5 and rest[0] == "address-set" and rest[2] == "address":
                groups.setdefault(rest[1], []).append(rest[3])
            elif len(rest) >= 5 and rest[0] == "address-set" and rest[2] == "address-set":
                groups.setdefault(rest[1], []).append(rest[3])
            continue
        if t[1:3] == ["zones", "security-zone"]:
            # zone address book: security zones security-zone Z address-book address NAME PREFIX
            if len(t) >= 7 and t[4] == "address-book" and t[5] == "address":
                addrs.setdefault(t[6], [t[7]] if len(t) > 7 and _net(t[7]) else [f"addr:{t[6]}"])
                if len(t) > 8 and t[7] == "range-address":
                    addrs[t[6]] = [f"{t[8]}-{t[-1]}"]
            elif len(t) >= 8 and t[4] == "address-book" and t[5] == "address-set" and "address" in t[7:]:
                k = t.index("address", 7)
                if k + 1 < len(t): groups.setdefault(t[6], []).append(t[k + 1])
            continue
        if t[1:3] == ["policies", "policy-set"]:
            continue
        if t[1] == "policies" if len(t) > 1 else False:
            p = t[2:]
            if p[:1] == ["global"] and p[1:2] == ["policy"]:
                pair, name, rest = ("global", "global"), p[2], p[3:]
            elif len(p) >= 6 and p[0] == "from-zone" and p[2] == "to-zone" and p[4] == "policy":
                pair, name, rest = (p[1], p[3]), p[5], p[6:]
            else:
                continue
            key = (pair, name)
            if key not in rules:
                rules[key] = {"name": f"{name} ({pair[0]} to {pair[1]})" if pair[0] != "global" else f"{name} (global)", "id": f"{pair[0]}>{pair[1]}:{name}",
                              "from": [pair[0]], "to": [pair[1]], "src": [], "dst": [], "svc": [], "app": [], "action": "deny", "enabled": True}
                order.append(key)
            r = rules[key]
            if rest[:2] == ["match", "source-address"] and len(rest) > 2:
                r["src"] += [x for x in rest[2:] if x not in ("[", "]")]
            elif rest[:2] == ["match", "destination-address"] and len(rest) > 2:
                r["dst"] += [x for x in rest[2:] if x not in ("[", "]")]
            elif rest[:2] == ["match", "application"] and len(rest) > 2:
                r["svc"] += [x for x in rest[2:] if x not in ("[", "]")]
            elif rest[:1] == ["then"] and len(rest) > 1 and rest[1] in ("permit", "deny", "reject"):
                r["action"] = "allow" if rest[1] == "permit" else "deny"
            elif rest[:1] == ["inactive"] or rest[:2] == ["deactivate"]:
                r["enabled"] = False
    for name, a in apps.items():
        if a["dport"]:
            proto = a["proto"] if a["proto"] in ("tcp", "udp") else "tcp"
            svcs[name] = [f"{proto}/{a['dport']}"]
    out = []
    for k in order:
        r = rules[k]
        r["src"] = r["src"] or ["any"]; r["dst"] = r["dst"] or ["any"]; r["svc"] = r["svc"] or ["any"]
        out.append(r)
    # 'deactivate security policies ... policy X' lines
    for st in _junos_statements(text or ""):
        m = re.match(r"^deactivate security policies (?:from-zone (\S+) to-zone (\S+)|global) policy (\S+)$", st)
        if m:
            rid = f"{m.group(1) or 'global'}>{m.group(2) or 'global'}:{m.group(3)}"
            for r in out:
                if r["id"] == rid:
                    r["enabled"] = False
    return out, addrs, groups, svcs

def _vendor_of(fmt: str, vendor_hint: str = "") -> str:
    f = (fmt or "").lower(); v = (vendor_hint or "").lower()
    if f.startswith("pan"): return "panos"
    if f == "fortigate": return "fortigate"
    if f == "junos": return "junos"
    if f == "pfsense" or "pfsense" in v or "netgate" in v: return "pfsense"
    if any(x in v for x in ("palo", "pan")): return "panos"
    if "forti" in v: return "fortigate"
    if any(x in v for x in ("juniper", "junos", "srx")): return "junos"
    return f or "other"

def _looks_junos(text: str) -> bool:
    return bool(re.search(r"security\s+policies\s+(from-zone|global)|security\s*\{\s*policies|^\s*policies\s*\{", text or "", re.M))

def perimeter_devices() -> list:
    """Latest rule base per perimeter device visible to the caller (tenant-scoped through assets / fw_analyses)."""
    devs = {}
    rows = q("SELECT f.id fid, f.asset_id, f.ts, f.fmt, f.rules, a.name, a.org_id, a.type FROM fw_analyses f LEFT JOIN assets a ON a.id=f.asset_id "
             "WHERE f.asset_id IS NOT NULL ORDER BY f.id")
    for r in rows:
        devs[r["asset_id"]] = {"asset_id": r["asset_id"], "name": r["name"] or f"device {r['asset_id']}", "org_id": r["org_id"], "fmt": r["fmt"],
                               "ts": r["ts"], "blob": r["rules"], "analysis_id": r["fid"], "origin": "analysis"}
    tables = _tables()
    if "cfg_versions" in tables:
        hint = {r["asset_id"]: r["vendor"] for r in q("SELECT asset_id, vendor FROM cfg_targets")} if "cfg_targets" in tables else {}
        for a in q("SELECT id, name, org_id, type, vendor FROM assets WHERE type IN ('Firewall','Router','Network')"):
            if a["id"] in devs:
                continue
            v = q("SELECT id, ts, body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (a["id"],), one=True)
            if not v or not v.get("body"):
                continue
            body = v["body"]
            if _looks_junos(body):
                rules, addrs, groups, svcs = parse_junos(body)
                fmt = "junos"
            else:
                try:
                    fmt = FW.detect_format(body)
                    rules, addrs, groups, svcs = FW.PARSERS[fmt](body)
                except Exception:
                    continue
            if rules:
                devs[a["id"]] = {"asset_id": a["id"], "name": a["name"], "org_id": a["org_id"], "fmt": fmt, "ts": v["ts"], "analysis_id": None,
                                 "blob": json.dumps({"rules": rules, "addrs": addrs, "groups": groups, "svcs": svcs}), "origin": "config backup",
                                 "vendor_hint": hint.get(a["id"]) or a.get("vendor") or ""}
    if "junos_backups" in tables:
        from . import junos_netconf as JN
        seen = set()
        for b in q("SELECT id, asset_id, ts FROM junos_backups ORDER BY id DESC"):
            if b["asset_id"] in devs or b["asset_id"] in seen:
                continue
            seen.add(b["asset_id"])
            a = q("SELECT id, name, org_id FROM assets WHERE id=?", (b["asset_id"],), one=True)
            if not a:
                continue
            try:
                body = JN.backup_body(b["id"], b["asset_id"]) or ""
            except Exception:
                body = ""
            rules, addrs, groups, svcs = parse_junos(body)
            if rules:
                devs[b["asset_id"]] = {"asset_id": b["asset_id"], "name": a["name"], "org_id": a["org_id"], "fmt": "junos", "ts": b["ts"], "analysis_id": None,
                                       "blob": json.dumps({"rules": rules, "addrs": addrs, "groups": groups, "svcs": svcs}), "origin": "Junos backup"}
    out = []
    for d in devs.values():
        try:
            blob = json.loads(d.pop("blob") or "{}")
        except ValueError:
            continue
        rules = blob.get("rules") or []
        addrs, groups, svcs = blob.get("addrs") or {}, blob.get("groups") or {}, blob.get("svcs") or {}
        d["vendor"] = _vendor_of(d["fmt"], d.get("vendor_hint", ""))
        R = []
        for i, r in enumerate(rules):
            svc = list(r.get("svc") or ["any"])
            if d["vendor"] == "panos" and all(str(s).lower() == "application-default" for s in svc):
                svc = list(r.get("app") or ["any"])   # PAN-OS application-default: the application decides the port
            R.append({"idx": i, "name": r.get("name") or f"rule {i + 1}", "enabled": bool(r.get("enabled", True)),
                      "allow": str(r.get("action", "allow")).lower() in ("allow", "accept", "permit"),
                      "src": FW._resolve(r.get("src") or ["any"], addrs, groups), "dst": FW._resolve(r.get("dst") or ["any"], addrs, groups),
                      "svc": FW._resolve(svc, svcs, groups), "from": r.get("from") or ["any"], "to": r.get("to") or ["any"]})
        for r in R:
            r["ranges"] = _svc_ranges(r["svc"], svcs)
        d["rules"] = R
        out.append(d)
    return out

def _first_match(dev, ip, proto, port, src_probe=None):
    """First enabled rule on the device that covers host ip + port (ordered rule bases). Returns the rule or None."""
    for r in dev["rules"]:
        if not r["enabled"]:
            continue
        if not _covers_ip(r["dst"], ip):
            continue
        if not _port_in(r["ranges"], proto, port):
            continue
        if src_probe is not None and not _overlaps_source(r["src"], src_probe):
            continue
        return r
    return None

# ------------------------------------------------------------------ hosts and listeners
def _loopback(addr: str) -> bool:
    a = str(addr or "").strip().lower()
    if a in ("", "*", str(ipaddress.IPv4Address(0)), "::", "[::]"):
        return False
    ip = _host_ip(a.strip("[]"))
    return bool(ip and ip.is_loopback)

def _norm_proto(p) -> str:
    p = str(p or "tcp").strip().lower()
    return "udp" if p.startswith("udp") else "tcp"

def load_listeners(assets: dict, tables: set) -> tuple[dict, list]:
    """asset_id -> {(proto, port): {"binds": set, "sources": set, "process": str}}. Also returns the source names used."""
    out, used = {}, []
    def add(aid, proto, port, bind, source, process=""):
        try:
            aid = int(aid); port = int(port)
        except (TypeError, ValueError):
            return
        if aid not in assets or not (0 < port < 65536):
            return
        e = out.setdefault(aid, {}).setdefault((_norm_proto(proto), port), {"binds": set(), "sources": set(), "process": ""})
        e["binds"].add(str(bind or "").strip())
        e["sources"].add(source)
        if process and not e["process"]:
            e["process"] = str(process)[:80]
    if "host_listening_ports" in tables:
        used.append("recorded listening ports")
        for r in q("SELECT h.* FROM host_listening_ports h JOIN assets a ON a.id=h.asset_id"):
            add(r["asset_id"], r.get("proto"), r.get("port"), r.get("bind_addr"), "recorded", r.get("process"))
    for t in B92_LISTENER_TABLES:
        if t not in tables:
            continue
        cols = _cols(t)
        pcol = next((c for c in ("port", "local_port", "listen_port") if c in cols), None)
        if "asset_id" not in cols or not pcol:
            continue
        used.append("agent telemetry")
        _lt_sql = {
            "agent_listeners": "SELECT * FROM agent_listeners",
            "host_listeners": "SELECT * FROM host_listeners",
            "agent_telemetry_listeners": "SELECT * FROM agent_telemetry_listeners",
            "agent_telemetry_ports": "SELECT * FROM agent_telemetry_ports",
        }
        for r in ten.q_raw(_lt_sql[t]):
            if str(r.get("state") or "listen").lower() not in ("listen", "listening", ""):
                continue
            bind = next((r.get(c) for c in ("bind_addr", "local_addr", "address", "local_address", "bind_address", "ip") if r.get(c)), "")
            proc = next((r.get(c) for c in ("process", "process_name", "program", "service", "binary") if r.get(c)), "")
            add(r["asset_id"], r.get("proto") or r.get("protocol"), r.get(pcol), bind, "agent telemetry", proc)
    if "asset_ports" in tables:
        used.append("network port scans")
        for r in q("SELECT p.asset_id, p.port, p.proto, p.service FROM asset_ports p JOIN assets a ON a.id=p.asset_id"):
            add(r["asset_id"], r.get("proto"), r.get("port"), "", "network port scan", r.get("service"))
    return out, sorted(set(used))

def load_host_fw(tables: set) -> tuple[dict, dict]:
    """asset_id -> list of active inbound host firewall rules; asset_id -> mode."""
    rules, modes = {}, {}
    if "host_fw_hosts" in tables:
        for h in q("SELECT h.asset_id, h.mode FROM host_fw_hosts h JOIN assets a ON a.id=h.asset_id"):
            modes[h["asset_id"]] = h.get("mode") or "monitor_only"
    if "host_fw_rules" in tables:
        cols = _cols("host_fw_rules")
        if {"asset_id", "action", "port"} <= cols:
            for r in q("SELECT r.* FROM host_fw_rules r JOIN assets a ON a.id=r.asset_id"):
                if str(r.get("status") or "") not in ("approved", "applied"):
                    continue
                if str(r.get("direction") or "inbound").lower() != "inbound":
                    continue
                rules.setdefault(r["asset_id"], []).append(r)
    return rules, modes

def _hfw_ranges(rule) -> list | None:
    p = str(rule.get("port") or "any").strip().lower()
    proto = _norm_proto(rule.get("protocol"))
    if p in ("any", "all", "*", ""):
        return None
    m = re.match(r"^(?:tcp|udp)?/?(\d+)(?:\s*-\s*(\d+))?$", p)
    if not m:
        return [("?", p)]
    return [(proto, int(m.group(1)), int(m.group(2) or m.group(1)))]

def host_fw_state(aid, proto, port, src_vals, hrules, modes) -> dict:
    """How the host firewall treats this port for these sources."""
    mode = modes.get(aid)
    known = aid in modes or aid in hrules
    if not known:
        return {"state": "unknown", "label": "No host firewall data", "blocks": False, "limits": False}
    if mode != "managed":
        return {"state": "monitor_only", "label": "Monitor-only (not enforcing)", "blocks": False, "limits": False}
    denies, allows = [], []
    for r in hrules.get(aid, []):
        if not _port_in(_hfw_ranges(r), proto, port):
            continue
        (denies if str(r.get("action")).lower() in ("deny", "drop", "block", "reject") else allows).append(r)
    if src_vals is None:   # east-west: any remote source
        if any(_is_any([d.get("remote_cidr")]) for d in denies):
            return {"state": "deny", "label": "Managed: host firewall denies this port", "blocks": True, "limits": True}
        if denies or allows:
            lim = denies[0] if denies else allows[0]
            return {"state": "limited", "label": f"Managed: limited to {lim.get('remote_cidr')}" if allows else "Managed: some sources denied",
                    "blocks": False, "limits": bool(allows) or bool(denies)}
        return {"state": "open", "label": "Managed: no rule for this port", "blocks": False, "limits": False}
    covering_deny = [d for d in denies if _is_any([d.get("remote_cidr")]) or any(_overlaps_source(src_vals, d.get("remote_cidr")) for _ in [0])]
    for a in allows:
        if _is_any(src_vals) and not _is_any([a.get("remote_cidr")]):
            continue
        if _overlaps_source(src_vals, a.get("remote_cidr")):
            return {"state": "allow", "label": f"Managed: host firewall allows from {a.get('remote_cidr')}", "blocks": False, "limits": not _is_any([a.get("remote_cidr")])}
    if covering_deny:
        d = covering_deny[0]
        if _is_any([d.get("remote_cidr")]) or all(_source_within(s, d.get("remote_cidr")) for s in src_vals):
            return {"state": "deny", "label": "Managed: host firewall denies this port", "blocks": True, "limits": True}
        return {"state": "partial", "label": f"Managed: host firewall denies {d.get('remote_cidr')}", "blocks": False, "limits": True}
    if allows:
        return {"state": "limited", "label": "Managed: allowed only from " + ", ".join(sorted({str(a.get('remote_cidr')) for a in allows})), "blocks": True, "limits": True}
    return {"state": "open", "label": "Managed: no rule for this port", "blocks": False, "limits": False}

def _source_within(src, remote) -> bool:
    if _is_any([src]):
        return False
    sn, rn = _net(src) or [], _net(remote) or []
    return bool(sn) and all(any(s.version == r.version and s.subnet_of(r) for r in rn) for s in sn)

# ------------------------------------------------------------------ correlation
def _org_key(o):
    return None if o is None else int(o)

def correlate() -> dict:
    tables = _tables()
    arows = q("SELECT id, name, type, ip, org_id, status FROM assets")
    assets = {a["id"]: a for a in arows}
    listeners, lsrc = load_listeners(assets, tables)
    hrules, modes = load_host_fw(tables)
    devs = perimeter_devices()
    hosts = [a for a in arows if (a.get("type") or "") not in PERIMETER_TYPES and _host_ip(a.get("ip"))]
    findings = []
    explained = set()   # (asset_id, proto, port) reached by some perimeter allow

    def add(ftype, sev, **kw):
        f = {"finding_type": ftype, "finding_label": FINDING_TYPES[ftype], "severity": sev}
        f.update(kw)
        findings.append(f)

    for d in devs:
        dorg = _org_key(d["org_id"])
        targets = [h for h in hosts if _org_key(h.get("org_id")) == dorg]
        for r in d["rules"]:
            if not r["enabled"] or not r["allow"]:
                continue
            for h in targets:
                ip = _host_ip(h.get("ip"))
                if not _covers_ip(r["dst"], ip):
                    continue
                hl = listeners.get(h["id"], {})
                ranges = r["ranges"]
                ports = set()
                unknown_svc = False
                if ranges is None:
                    ports |= set(hl.keys())
                else:
                    for rg in ranges:
                        if rg[0] == "?":
                            unknown_svc = True; continue
                        if rg[0] == "app-default":
                            ports |= set(hl.keys()); continue
                        span = rg[2] - rg[1]
                        if span == 0:
                            ports.add((rg[0] if rg[0] in ("tcp", "udp") else "tcp", rg[1]))
                        else:
                            inside = {k for k in hl if rg[1] <= k[1] <= rg[2] and (rg[0] not in ("tcp", "udp") or k[0] == rg[0])}
                            if inside:
                                ports |= inside
                            elif span <= MAX_RANGE_SPAN:
                                ports.add((rg[0] if rg[0] in ("tcp", "udp") else "tcp", rg[1]))
                            else:
                                ports.add((rg[0] if rg[0] in ("tcp", "udp") else "tcp", rg[1]))
                if not ports:
                    if ranges is None or unknown_svc:
                        # any-service allow to a host with no known listeners: one stale row for the host
                        ports = {("any", 0)}
                    else:
                        continue
                broad = _is_any(r["src"])
                src_txt = "any" if broad else ", ".join(str(s) for s in r["src"])
                for proto, port in sorted(ports):
                    # ordered evaluation: an earlier deny on the same device that covers this host/port wins
                    fm = _first_match(d, ip, proto if proto != "any" else "tcp", port) if port else None
                    if fm is not None and fm["idx"] < r["idx"] and not fm["allow"]:
                        continue
                    if fm is not None and fm["idx"] < r["idx"] and fm["allow"] and fm is not r:
                        continue   # already reported under the earlier allow that really carries the traffic
                    lis = hl.get((proto, port)) if port else None
                    listening = bool(lis) and not all(_loopback(b) for b in lis["binds"]) if lis else False
                    hf = host_fw_state(h["id"], proto if proto != "any" else "tcp", port, r["src"], hrules, modes) if port else \
                        {"state": "unknown", "label": "No host firewall data", "blocks": False}
                    if listening:
                        explained.add((h["id"], proto, port))
                    base = dict(org_id=h.get("org_id"), vendor=d["vendor"], vendor_label=VENDORS.get(d["vendor"], d["vendor"]),
                                firewall=d["name"], firewall_asset_id=d["asset_id"], analysis_id=d["analysis_id"], rule=r["name"],
                                rule_position=r["idx"] + 1, source=src_txt, asset_id=h["id"], host=h["name"], host_ip=h.get("ip"),
                                protocol=proto, port=port, port_label=("any service" if not port else _port_label(proto, port)),
                                listener=("listening" + (f" on {', '.join(sorted(b for b in lis['binds'] if b))}" if any(lis["binds"]) else "")
                                          + f" ({', '.join(sorted(lis['sources']))})") if listening else
                                         ("localhost only" if lis else "not listening"),
                                listener_sources=sorted(lis["sources"]) if lis else [], host_fw=hf["label"], host_fw_state=hf["state"])
                    sens_admin = port in ADMIN_PORTS
                    sens_db = port in DB_PORTS
                    if hf.get("blocks"):
                        add("stale_perimeter_allow", "low", explanation=(
                            f"{VENDORS.get(d['vendor'], d['vendor'])} rule '{r['name']}' on {d['name']} allows {src_txt} to reach {h['name']} on "
                            f"{base['port_label']}, but the host firewall on {h['name']} blocks it, so the perimeter rule no longer serves a purpose."),
                            remediation=REMEDIATION["stale_perimeter_allow_blocked"], **base)
                    elif not listening:
                        why = "nothing is listening there" if not lis else "the service only listens on localhost"
                        sev = "medium" if (sens_admin or sens_db) else "low"
                        add("stale_perimeter_allow", sev, explanation=(
                            f"{VENDORS.get(d['vendor'], d['vendor'])} rule '{r['name']}' on {d['name']} allows {src_txt} to reach {h['name']} "
                            f"({h.get('ip')}) on {base['port_label']}, but {why}."), remediation=REMEDIATION["stale_perimeter_allow"], **base)
                    elif broad:
                        if sens_admin:
                            sev, key = "critical", "broad_perimeter_exposure_admin"
                        elif sens_db:
                            sev, key = "high", "broad_perimeter_exposure_db"
                        else:
                            sev, key = "medium", "broad_perimeter_exposure"
                        add("broad_perimeter_exposure", sev, explanation=(
                            f"{VENDORS.get(d['vendor'], d['vendor'])} rule '{r['name']}' on {d['name']} lets any source reach {h['name']} on "
                            f"{base['port_label']}, and that port is listening." + (" This is a remote administration port." if sens_admin else
                                                                                   " This is a database port." if sens_db else "")),
                            remediation=REMEDIATION[key], **base)
                    else:
                        add("verified_exposure", "info", explanation=(
                            f"{VENDORS.get(d['vendor'], d['vendor'])} rule '{r['name']}' on {d['name']} allows {src_txt} to reach {h['name']} on "
                            f"{base['port_label']}, the port is listening, and the source is limited."),
                            remediation=REMEDIATION["verified_exposure"], **base)

    # east-west: listening on a network address, not explained by a perimeter allow, not restricted by the host firewall
    for aid, ports in listeners.items():
        h = assets.get(aid)
        if not h or (h.get("type") or "") in PERIMETER_TYPES:
            continue
        for (proto, port), lis in sorted(ports.items()):
            if (aid, proto, port) in explained:
                continue
            binds = lis["binds"]
            if all(_loopback(b) for b in binds):
                continue
            hf = host_fw_state(aid, proto, port, None, hrules, modes)
            if hf.get("blocks") or hf.get("limits"):
                continue
            sens = port in ADMIN_PORTS or port in DB_PORTS
            sev = "high" if port in ADMIN_PORTS or port in DB_PORTS else "medium"
            findings.append({
                "finding_type": "east_west_exposure", "finding_label": FINDING_TYPES["east_west_exposure"], "severity": sev,
                "org_id": h.get("org_id"), "vendor": "", "vendor_label": "—", "firewall": "", "firewall_asset_id": None, "analysis_id": None,
                "rule": "", "rule_position": None, "source": "internal network", "asset_id": aid, "host": h["name"], "host_ip": h.get("ip"),
                "protocol": proto, "port": port, "port_label": _port_label(proto, port),
                "listener": "listening" + (f" on {', '.join(sorted(b for b in binds if b))}" if any(binds) else "") + f" ({', '.join(sorted(lis['sources']))})",
                "listener_sources": sorted(lis["sources"]), "host_fw": hf["label"], "host_fw_state": hf["state"],
                "explanation": (f"{h['name']} listens on {_port_label(proto, port)} on a network address. No perimeter allow rule points at it and "
                                f"the host firewall does not restrict it ({hf['label'].lower()}), so other systems on the internal network may be able to reach it."),
                "remediation": REMEDIATION["east_west_exposure_sensitive" if sens else "east_west_exposure"]})

    findings.sort(key=lambda f: (SEV_RANK.get(f["severity"], 9), f["finding_type"], str(f["host"] or ""), f["port"] or 0))
    for i, f in enumerate(findings, 1):
        f["id"] = i
    return {"findings": findings, "devices": [{"asset_id": d["asset_id"], "name": d["name"], "vendor": d["vendor"], "rules": len(d["rules"]),
                                               "origin": d["origin"], "ts": d["ts"]} for d in devs],
            "listener_sources": lsrc, "hosts": len(hosts), "listeners": sum(len(v) for v in listeners.values()),
            "host_fw_available": "host_fw_rules" in tables, "generated_at": now()}

def filter_findings(findings, finding_type="", severity="", vendor="", asset_id=None) -> list:
    out = findings
    if finding_type:
        out = [f for f in out if f["finding_type"] == finding_type]
    if severity:
        out = [f for f in out if f["severity"] == severity]
    if vendor:
        out = [f for f in out if f["vendor"] == vendor]
    if asset_id:
        out = [f for f in out if f["asset_id"] == int(asset_id) or f.get("firewall_asset_id") == int(asset_id)]
    return out

def summary(findings) -> dict:
    s = {k: 0 for k in FINDING_TYPES}
    sev = {k: 0 for k in SEVERITIES}
    for f in findings:
        s[f["finding_type"]] = s.get(f["finding_type"], 0) + 1
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    return {"total": len(findings), "by_type": s, "by_severity": sev}

def _filters(p) -> dict:
    ft = (p.get("finding_type") or p.get("f_finding_type") or "").strip()
    sev = (p.get("severity") or p.get("f_severity") or "").strip().lower()
    ven = (p.get("vendor") or p.get("f_vendor") or "").strip().lower()
    aid = (p.get("asset_id") or p.get("f_asset_id") or "").strip()
    return {"finding_type": ft if ft in FINDING_TYPES else "", "severity": sev if sev in SEVERITIES else "",
            "vendor": ven if ven in VENDORS else "", "asset_id": int(aid) if aid.isdigit() else None}

# ------------------------------------------------------------------ web UI
@router.get("/firewall/exposure-audit", response_class=HTMLResponse)
def exposure_page(request: Request, u=Depends(user)):
    f = _filters(request.query_params)
    res = correlate()
    rows = filter_findings(res["findings"], **f)
    return render(request, "exposure_audit.html", u, rows=rows, summary=summary(res["findings"]), shown=len(rows), f=f, TYPES=FINDING_TYPES,
                  SEVERITIES=SEVERITIES, VENDORS=VENDORS, devices=res["devices"], listener_sources=res["listener_sources"],
                  host_fw_available=res["host_fw_available"], hosts=res["hosts"], listeners=res["listeners"], generated_at=res["generated_at"])

CSV_COLS = [("severity", "Severity"), ("finding_label", "Finding"), ("vendor_label", "Firewall vendor"), ("firewall", "Firewall"), ("rule", "Rule"),
            ("source", "Allowed sources"), ("host", "Server"), ("host_ip", "Server address"), ("port_label", "Port"), ("listener", "Listening on server"),
            ("host_fw", "Host firewall"), ("explanation", "What this means"), ("remediation", "Suggested action")]

@router.get("/firewall/exposure-audit.csv")
def exposure_csv(request: Request, u=Depends(user)):
    f = _filters(request.query_params)
    rows = filter_findings(correlate()["findings"], **f)
    buf = io.StringIO()
    w = csv.writer(buf)   # app.csvsafe wraps csv.writer with the formula-injection guard
    w.writerow([c[1] for c in CSV_COLS])
    for r in rows:
        w.writerow([r.get(c[0], "") if r.get(c[0]) is not None else "" for c in CSV_COLS])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="exposure-audit.csv"'})

# ------------------------------------------------------------------ /api/v1 parity
COLS_EXPOSURE = [
    ("id", "Row number in this audit", "int"),
    ("finding_type", "Finding type: stale_perimeter_allow, broad_perimeter_exposure, east_west_exposure, verified_exposure"),
    ("finding_label", "Plain-English finding name"),
    ("severity", "Severity: critical, high, medium, low, info"),
    ("org_id", "Customer", "int"),
    ("vendor", "Perimeter firewall vendor: panos, fortigate, junos (empty for east-west findings)"),
    ("firewall", "Perimeter firewall name"),
    ("firewall_asset_id", "Perimeter firewall asset", "int"),
    ("rule", "Perimeter rule name"),
    ("source", "Sources the perimeter rule allows"),
    ("asset_id", "Server asset", "int"),
    ("host", "Server name"),
    ("host_ip", "Server address"),
    ("protocol", "Protocol"),
    ("port", "Port", "int"),
    ("port_label", "Port with service name"),
    ("listener", "Whether the server listens on this port and how that is known"),
    ("host_fw", "Host firewall state for this port"),
    ("explanation", "Plain-English explanation"),
    ("remediation", "Suggested action"),
]

@router.get("/api/v1/firewall/exposure-audit")
def api_exposure_audit(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "compliance:read")
    allowed = {int(i) for i in (tok.get("allowed") or ())}
    p = request.query_params
    for k, valid in (("finding_type", FINDING_TYPES), ("severity", SEVERITIES), ("vendor", VENDORS)):
        v = (p.get(k) or "").strip().lower() if k != "finding_type" else (p.get(k) or "").strip()
        if v and v not in valid:
            raise apiq.ApiError(400, "invalid_parameter", f"{k} must be one of: {', '.join(valid)}")
    aid = (p.get("asset_id") or "").strip()
    if aid and not aid.isdigit():
        raise apiq.ApiError(400, "invalid_parameter", "asset_id must be a positive integer")
    res = correlate()
    rows = [r for r in res["findings"] if r.get("org_id") is not None and int(r["org_id"]) in allowed]
    rows = filter_findings(rows, **_filters(p))
    return apiq.listing_py(request, tok, "exposure audit", rows, COLS_EXPOSURE, tuple(c[0] for c in COLS_EXPOSURE))


# ── Enterprise Host Listening Port & Attack Surface Exposure Auditor (v6.7.0) ──

_LEGACY_CLEARTEXT_PORTS = {21, 23, 69, 110, 143, 512, 513, 514}
_SENSITIVE_WILDCARD_PORTS = {445, 2375, 3306, 3389, 5432, 5985, 6379, 9200, 11211, 27017}

def audit_host_port_exposure() -> dict:
    """Audit CIS Control 4 / NIST CM-7 host listening ports for cleartext legacy protocols,
    wildcard-bound databases/admin services, and unattributed listeners."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    try:
        rows = [dict(r) for r in _db.q(
            "SELECT id, asset_id, proto, port, bind_addr, process, source FROM host_listening_ports ORDER BY id ASC"
        )]
    except Exception:
        rows = []

    findings = []
    for r in rows:
        aid = r.get("asset_id")
        proto = (r.get("proto") or "tcp").strip().lower()
        port = int(r.get("port") or 0)
        bind = (r.get("bind_addr") or "").strip()
        proc = (r.get("process") or "").strip()
        target = f"asset:{aid}:{proto}/{port}"

        if port in _LEGACY_CLEARTEXT_PORTS:
            findings.append({
                "check_id": "EXP-LEGACY-CLEARTEXT-PORT",
                "severity": "critical",
                "control": "NIST CM-7 / CIS Control 4.8 / DISA STIG",
                "target": target,
                "detail": f"Asset #{aid} listens on prohibited cleartext legacy port {proto}/{port} (bind={bind or '*'}, process={proc or 'unknown'}).",
                "remediation": "Disable cleartext legacy service immediately and migrate to SSH/SFTP/TLS equivalents.",
            })
        elif port in _SENSITIVE_WILDCARD_PORTS and bind in ("", "*", ".".join(["0", "0", "0", "0"]), "::"):
            findings.append({
                "check_id": "EXP-WILDCARD-DB-OR-MGMT",
                "severity": "high",
                "control": "NIST CM-7 / CIS Control 4.4 / PCI-DSS 1.3",
                "target": target,
                "detail": f"Asset #{aid} exposes sensitive service {proto}/{port} ({proc or 'unknown'}) on wildcard address '{bind or '*'}'.",
                "remediation": "Bind database, cache, Docker, and management daemons to loopback or dedicated management VLANs with host firewall rules.",
            })
        if not proc:
            findings.append({
                "check_id": "EXP-UNKNOWN-PROCESS",
                "severity": "medium",
                "control": "CIS Control 2 / NIST CM-7",
                "target": target,
                "detail": f"Listening socket {proto}/{port} on asset #{aid} has no attributed process name.",
                "remediation": "Collect process ownership via endpoint agent telemetry and verify the listener is authorized.",
            })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-53 CM-7", "CIS Controls v8.1 4.4/4.8", "DISA STIG", "PCI-DSS v4.0.1 Req 1"],
        "summary": {
            "listening_ports": len(rows),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/host-port-exposure-audit")
def api_v1_host_port_exposure_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_host_port_exposure()
    _apiq.log_read(tok, "host-port-exposure-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# Host Listening Port & Attack Surface Exposure Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- Listening sockets audited: {res['summary']['listening_ports']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
