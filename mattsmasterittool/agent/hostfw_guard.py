"""MMIT host firewall guardrails - shared, pure-Python (stdlib only, Python 3.6+).

Used by BOTH the MMIT server (app/p4/hostfw.py) and the host agent (agent/hostfw_controller.py), so a rule is
validated with exactly the same code on submission, on approval and on the host right before it is applied.

  * Dedicated namespace only: Linux table inet mmit_managed (nftables), Windows Defender Firewall rules in
    -Group "MMIT-Managed", macOS pf anchor mmit_managed. Nothing here flushes or edits other tables, chains,
    groups or the base pf.conf.
  * Hard lockout guard: a deny/block rule that matches loopback, SSH (TCP 22), WinRM (TCP 5985/5986),
    RDP (TCP 3389) or the MMIT check-in port (TCP 443 and the configured server URL port) is refused.
  * Strict validation of CIDR, protocol, port/range, direction and action. Commands are argv lists
    (subprocess with shell=False); rule text is never interpolated into a shell string.
  * Signed desired-state bundles: HMAC-SHA256 keyed with SHA-256(agent key), which the server stores as
    agents.key_hash, so the server never needs the raw agent key.
"""
import datetime
import hashlib
import hmac
import ipaddress
import json
import re

LINUX_TABLE = "mmit_managed"
WINDOWS_GROUP = "MMIT-Managed"
PF_ANCHOR = "mmit_managed"
MODES = ("monitor_only", "managed")
DEFAULT_MODE = "monitor_only"
DIRECTIONS = ("inbound", "outbound")
ACTIONS = ("allow", "deny")
PROTOCOLS = ("tcp", "udp")
PROTECTED_TCP_PORTS = {22: "SSH", 5985: "WinRM", 5986: "WinRM", 3389: "RDP", 443: "MMIT check-in"}
LOOPBACKS = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
_PORT_RX = re.compile(r"^(?:(tcp|udp)/)?(\d{1,5})(?:-(\d{1,5}))?$", re.I)
_DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class GuardError(ValueError):
    """A rule was refused by validation or by the lockout guard."""


def _s(v):
    return "" if v is None else str(v).strip()


def parse_ports(value, protocol=None):
    text = _s(value)
    if not text:
        raise GuardError("port is required")
    out, hint = [], None
    for part in re.split(r"[,\s]+", text):
        if not part:
            continue
        m = _PORT_RX.match(part)
        if not m:
            raise GuardError("port '%s' is not valid: use 443, 8000-8010 or tcp/443" % part[:40])
        if m.group(1):
            p = m.group(1).lower()
            if hint and hint != p:
                raise GuardError("ports mix tcp and udp")
            hint = p
        lo = int(m.group(2))
        hi = int(m.group(3)) if m.group(3) else lo
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
            raise GuardError("port '%s' is outside 1-65535" % part[:40])
        out.append((lo, hi))
    if not out:
        raise GuardError("port is required")
    if protocol and hint and protocol != hint:
        raise GuardError("port protocol %s does not match protocol %s" % (hint, protocol))
    return sorted(set(out)), hint


def fmt_ports(ports):
    return ",".join(str(lo) if lo == hi else "%d-%d" % (lo, hi) for lo, hi in ports)


def parse_cidr(value):
    text = _s(value)
    if not text or text.lower() in ("any", "*"):
        return "any"
    if "," in text or " " in text:
        raise GuardError("enter one IP or CIDR per rule")
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=True)
        else:
            ip = ipaddress.ip_address(text)
            net = ipaddress.ip_network("%s/%d" % (ip, ip.max_prefixlen))
    except ValueError:
        raise GuardError("'%s' is not a valid IP or CIDR (host bits must be zero)" % text[:60])
    if net.prefixlen == 0:
        return "any"
    return str(net)


def parse_expiry(value):
    text = _s(value)
    if not text:
        return None
    if not _DATE_RX.match(text[:10]):
        raise GuardError("expiration must be a date (YYYY-MM-DD)")
    try:
        d = datetime.datetime.strptime(text[:10], "%Y-%m-%d").date()
    except ValueError:
        raise GuardError("expiration must be a valid date (YYYY-MM-DD)")
    return d.isoformat()


def is_expired(expires_at, today=None):
    """A rule with expires_at = D stays active through the end of day D (UTC)."""
    if not expires_at:
        return False
    today = today or datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    return str(expires_at)[:10] < str(today)[:10]


def server_ports(server_url=None, extra=()):
    ports = {443}
    url = _s(server_url)
    if url:
        m = re.match(r"^https?://(\[[^\]]+\]|[^/:]+)(?::(\d{1,5}))?", url, re.I)
        if m:
            if m.group(2):
                ports.add(int(m.group(2)))
            elif url.lower().startswith("http://"):
                ports.add(80)
    for p in extra or ():
        try:
            ports.add(int(p))
        except (TypeError, ValueError):
            pass
    return ports


def _choice(value, allowed, what):
    v = _s(value).lower()
    v = {"accept": "allow", "permit": "allow", "block": "deny", "drop": "deny", "reject": "deny",
         "in": "inbound", "out": "outbound"}.get(v, v)
    if v not in allowed:
        raise GuardError("%s must be one of %s" % (what, "/".join(allowed)))
    return v


def normalize_rule(raw, server_url=None, extra_ports=()):
    if not isinstance(raw, dict):
        raise GuardError("rule must be an object")
    direction = _choice(raw.get("direction"), DIRECTIONS, "direction")
    action = _choice(raw.get("action"), ACTIONS, "action")
    proto_in = _s(raw.get("protocol")).lower()
    protocol = _choice(proto_in, PROTOCOLS, "protocol") if proto_in else None
    ports, hint = parse_ports(raw.get("port", raw.get("ports")), protocol)
    protocol = protocol or hint or "tcp"
    remote = parse_cidr(raw.get("remote_cidr", raw.get("remote", raw.get("cidr", ""))))
    expires = parse_expiry(raw.get("expires_at"))
    rule = {"direction": direction, "action": action, "protocol": protocol, "port": fmt_ports(ports),
            "ports": [list(p) for p in ports], "remote_cidr": remote, "expires_at": expires,
            "description": _s(raw.get("description"))[:200]}
    if raw.get("id") is not None and str(raw.get("id")).isdigit():
        rule["id"] = int(raw["id"])
    check_lockout(rule, server_url, extra_ports)
    return rule


def _covers(ports, p):
    return any(lo <= p <= hi for lo, hi in ports)


def _touches_loopback(remote):
    # "any" does include loopback, but it is not refused here: refusing it would forbid every deny-from-anywhere rule.
    # Loopback (and established sessions) are protected on the host instead by the baseline accept rules that
    # nft_script() puts at the top of the mmit_managed input/output chains.
    if remote == "any":
        return False
    net = ipaddress.ip_network(remote)
    return any(net.version == lb.version and net.overlaps(lb) for lb in LOOPBACKS)


def check_lockout(rule, server_url=None, extra_ports=()):
    if rule["action"] != "deny":
        return
    ports = [tuple(p) for p in rule["ports"]]
    if _touches_loopback(rule["remote_cidr"]):
        raise GuardError("lockout guard: refusing a deny rule that matches loopback (127.0.0.0/8, ::1)")
    if rule["protocol"] == "tcp":
        protected = dict(PROTECTED_TCP_PORTS)
        for p in server_ports(server_url, extra_ports):
            protected.setdefault(p, "MMIT check-in")
        for p in sorted(protected):
            if _covers(ports, p):
                raise GuardError("lockout guard: refusing a deny rule that matches %s (TCP %d)" % (protected[p], p))


def canonical_rule(rule):
    return {k: rule.get(k) for k in ("direction", "action", "protocol", "port", "remote_cidr", "expires_at")}


def ruleset_hash(rules):
    canon = sorted(json.dumps(canonical_rule(r), sort_keys=True, separators=(",", ":")) for r in rules or [])
    return hashlib.sha256("\n".join(canon).encode()).hexdigest()


def nft_rule_args(rule):
    inbound = rule["direction"] == "inbound"
    args = ["add", "rule", "inet", LINUX_TABLE, "input" if inbound else "output"]
    if rule["remote_cidr"] != "any":
        fam = "ip" if ipaddress.ip_network(rule["remote_cidr"]).version == 4 else "ip6"
        args += [fam, "saddr" if inbound else "daddr", rule["remote_cidr"]]
    port = ",".join(str(lo) if lo == hi else "%d-%d" % (lo, hi) for lo, hi in rule["ports"])
    args += [rule["protocol"], "dport", "{ %s }" % port if "," in port else port]
    args += ["accept" if rule["action"] == "allow" else "drop"]
    args += ["comment", "mmit-%s" % rule["id"] if rule.get("id") is not None else "mmit"]
    return args


def nft_commands(rules, table_exists=True):
    """Legacy sequential argv form (kept for callers/tests). The agent applies nft_script() atomically instead."""
    cmds = []
    if table_exists:
        cmds.append(["nft", "delete", "table", "inet", LINUX_TABLE])
    cmds += [["nft", "add", "table", "inet", LINUX_TABLE],
             ["nft", "add", "chain", "inet", LINUX_TABLE, "input", "{ type filter hook input priority -5 ; policy accept ; }"],
             ["nft", "add", "chain", "inet", LINUX_TABLE, "output", "{ type filter hook output priority -5 ; policy accept ; }"]]
    for chain, base in NFT_BASELINE.items():
        for expr in base:
            cmds.append(["nft", "add", "rule", "inet", LINUX_TABLE, chain] + expr.split())
    for r in rules:
        cmds.append(["nft"] + nft_rule_args(r))
    return cmds


# Baseline accepts evaluated before any managed rule: loopback traffic and already established/related sessions are
# never dropped by a managed deny (e.g. remote_cidr "any" on a non-protected port), so local services and active
# SSH/WinRM/RDP/MMIT sessions survive.
NFT_BASELINE = {
    "input": ('iifname "lo" accept', "ct state established,related accept"),
    "output": ('oifname "lo" accept', "ct state established,related accept"),
}


def nft_rule_text(rule):
    """One nft ruleset-syntax rule line (no 'add rule ...' prefix) for nft_script()."""
    args = nft_rule_args(rule)[5:]   # drop: add rule inet <table> <chain>
    out, i = [], 0
    while i < len(args):
        if args[i] == "comment" and i + 1 < len(args):
            out.append('comment "%s"' % args[i + 1].replace('"', ""))
            i += 2
            continue
        out.append(args[i])
        i += 1
    return " ".join(out)


def nft_script(rules):
    """Atomic ruleset for 'nft -f -': declare, delete and recreate table inet mmit_managed in ONE transaction.

    'table inet mmit_managed' creates the table if missing (no-op if present), 'delete table' removes it, and the
    definition recreates it, so this works whether or not the table already exists and never leaves a gap where the
    managed table is missing or half-built. Only table inet mmit_managed is touched.
    """
    lines = ["table inet %s" % LINUX_TABLE, "delete table inet %s" % LINUX_TABLE, "table inet %s {" % LINUX_TABLE]
    for chain in ("input", "output"):
        lines.append("	chain %s {" % chain)
        lines.append("		type filter hook %s priority -5; policy accept;" % chain)
        lines += ["		" + b for b in NFT_BASELINE[chain]]
        lines += ["		" + nft_rule_text(r) for r in rules if (r["direction"] == "inbound") == (chain == "input")]
        lines.append("	}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def windows_commands(rules):
    cmds = [["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue | Remove-NetFirewallRule" % WINDOWS_GROUP]]
    for i, r in enumerate(rules, 1):
        name = "MMIT-%s" % (r.get("id") if r.get("id") is not None else i)
        port = ",".join(str(lo) if lo == hi else "%d-%d" % (lo, hi) for lo, hi in r["ports"])
        remote = "Any" if r["remote_cidr"] == "any" else r["remote_cidr"]
        # Ports are always destination ports: -LocalPort for Inbound, -RemotePort for Outbound (an outbound
        # -LocalPort would match the ephemeral source port instead).
        cmds.append(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                     "New-NetFirewallRule -Group '%s' -DisplayName '%s' -Direction %s -Action %s -Protocol %s "
                     "%s %s -RemoteAddress %s -Profile Any" % (
                         WINDOWS_GROUP, name, "Inbound" if r["direction"] == "inbound" else "Outbound",
                         "Allow" if r["action"] == "allow" else "Block", r["protocol"].upper(),
                         "-LocalPort" if r["direction"] == "inbound" else "-RemotePort", port, remote)])
    return cmds


def pf_rules(rules):
    lines = []
    for r in rules:
        verb = "pass" if r["action"] == "allow" else "block drop"
        remote = "any" if r["remote_cidr"] == "any" else r["remote_cidr"]
        port = ",".join(str(lo) if lo == hi else "%d:%d" % (lo, hi) for lo, hi in r["ports"])
        port_expr = "{ %s }" % port if "," in port else port
        if r["direction"] == "inbound":
            lines.append("%s in quick proto %s from %s to any port %s" % (verb, r["protocol"], remote, port_expr))
        else:
            lines.append("%s out quick proto %s from any to %s port %s" % (verb, r["protocol"], remote, port_expr))
    return lines


def planned_commands(rules, os_family=None):
    fam = (os_family or "").lower()
    out = {}
    if fam in ("", "linux", "unknown"):
        out["linux"] = ["nft -f -   # one atomic transaction:\n" + nft_script(rules).rstrip("\n")]
    if fam in ("", "windows", "unknown"):
        out["windows"] = [c[-1] for c in windows_commands(rules)]
    if fam in ("", "macos", "darwin", "unknown"):
        out["macos"] = ["pfctl -a %s -f -   # anchor rules:\n%s" % (PF_ANCHOR, "\n".join(pf_rules(rules)) or "# (empty anchor)")]
    return out


def signing_key(agent_key):
    return hashlib.sha256(_s(agent_key).encode()).digest()


def canonical_bytes(payload):
    body = {k: v for k, v in payload.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()


def sign(payload, key_material, hashed=False):
    key = bytes.fromhex(key_material) if hashed else signing_key(key_material)
    return hmac.new(key, canonical_bytes(payload), hashlib.sha256).hexdigest()


def verify(payload, signature, key_material, hashed=False):
    if not signature or not isinstance(signature, str):
        return False
    return hmac.compare_digest(sign(payload, key_material, hashed), signature)


GUARDRAIL_METADATA = {
    "linux_namespace": "table inet " + LINUX_TABLE,
    "windows_namespace": 'Windows Defender Firewall group "' + WINDOWS_GROUP + '"',
    "macos_namespace": "pf anchor " + PF_ANCHOR,
    "never_touches": ["other nftables tables/chains", "firewalld/ufw configuration", "other Windows Firewall rules", "base pf.conf"],
    "protected_tcp_ports": sorted(PROTECTED_TCP_PORTS),
    "protected_loopback": ["127.0.0.0/8", "::1"],
    "commit_confirm": "snapshot mmit_managed, apply, HTTPS health check to MMIT, automatic rollback on failure",
    "modes": list(MODES),
    "default_mode": DEFAULT_MODE,
}
