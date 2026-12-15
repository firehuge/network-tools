"""Juniper Junos hardening checks (SRX / vSRX / MX): read-only detection from 'show configuration | display set' plus suggested fix commands.
Pure functions: no database, no network, nothing is ever sent to a device. MMIT never applies these fixes; they are copy-only (review, then use
'commit confirmed 5' and 'commit' yourself). The checks follow public vendor hardening guidance; they are not a licensed benchmark.

assess(set_text) -> [{id, title, status Pass|Fail|Unknown, detail, fix [set/delete commands]}]. Unknown = the text is not set-form Junos configuration.
Secrets (encrypted values, SNMP community strings) are never copied into details or fixes."""
import re

BANNER = "Authorized use only. Activity on this system is monitored and recorded."
WEAK_CIPHERS = ("3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se")
STRONG_CIPHERS = ("aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr")
MAX_IDLE_MINUTES = 10  # DISA STIG (Juniper SRX): idle timeout 10 minutes or less
MAX_LOGIN_TRIES = 3


def active_lines(text):
    """The 'set ...' lines that are in effect: lines under a 'deactivate <path>' line are inactive."""
    lines = [l.strip() for l in (text or "").replace("\r\n", "\n").split("\n")]
    off = [l[len("deactivate "):].strip() for l in lines if l.startswith("deactivate ")]
    out = []
    for l in lines:
        if not l.startswith("set "): continue
        path = l[4:]
        if any(path == d or path.startswith(d + " ") for d in off): continue
        out.append(path)
    return out


def _toks(path): return re.findall(r'"[^"]*"|\S+', path)


def _under(paths, prefix):
    """Token lists of the lines below a prefix such as 'system services ssh'."""
    p = prefix.split(); n = len(p)
    return [t[n:] for t in map(_toks, paths) if t[:n] == p]


def _r(i, title, status, detail, fix=()):
    return {"id": i, "title": title, "status": status, "detail": detail, "fix": list(fix) if status == "Fail" else []}


def assess(text, idle_limit=None, profile=None):
    p = active_lines(text)
    if not p:
        return [_r(f"JUN-{n:02d}", t, "Unknown", "no set-form configuration to read (expected 'show configuration | display set')") for n, t in TITLES]
    res = []
    lim = idle_limit if idle_limit is not None else MAX_IDLE_MINUTES; _why = f" (expected {lim} minutes, profile {profile})" if profile else ""
    ssh = _under(p, "system services ssh")
    # 01 root login
    allow = any(t[:2] == ["root-login", "allow"] for t in ssh)
    res.append(_r("JUN-01", TITLES[0][1], "Fail" if allow else "Pass", "root-login allow is configured over SSH" if allow else "SSH root login is denied (Junos default or explicit deny)",
                  ["set system services ssh root-login deny"]))
    # 02 protocol version
    v1 = any(t[:1] == ["protocol-version"] and "v1" in t for t in ssh)
    res.append(_r("JUN-02", TITLES[1][1], "Fail" if v1 else "Pass", "SSH protocol version 1 is enabled" if v1 else "SSH protocol version 2 only",
                  ["delete system services ssh protocol-version", "set system services ssh protocol-version v2"]))
    # 03 ciphers
    ciph = sorted({c for t in ssh if t[:1] == ["ciphers"] for c in t[1:] if c not in "[]"})
    weak = [c for c in ciph if c in WEAK_CIPHERS]
    fix3 = ["delete system services ssh ciphers", "set system services ssh ciphers [ " + " ".join(STRONG_CIPHERS) + " ]"]
    if not ciph: res.append(_r("JUN-03", TITLES[2][1], "Fail", "no explicit SSH cipher list (the platform default also offers legacy CBC ciphers)", fix3))
    elif weak: res.append(_r("JUN-03", TITLES[2][1], "Fail", "weak SSH cipher(s) allowed: " + ", ".join(weak), fix3))
    else: res.append(_r("JUN-03", TITLES[2][1], "Pass", "only strong SSH ciphers are listed"))
    # 04 login retry-options
    tries = next((int(t[1]) for t in _under(p, "system login retry-options") if len(t) >= 2 and t[0] == "tries-before-disconnect" and t[1].isdigit()), None)
    lock = any(t[:1] == ["lockout-period"] for t in _under(p, "system login retry-options"))
    bad = []
    if tries is None or tries > MAX_LOGIN_TRIES: bad.append("tries-before-disconnect " + ("not set" if tries is None else f"{tries} (over {MAX_LOGIN_TRIES})"))
    if not lock: bad.append("no lockout-period")
    res.append(_r("JUN-04", TITLES[3][1], "Fail" if bad else "Pass", "; ".join(bad) if bad else f"tries-before-disconnect {tries} with a lockout period",
                  [f"set system login retry-options tries-before-disconnect {MAX_LOGIN_TRIES}", "set system login retry-options backoff-threshold 2", "set system login retry-options backoff-factor 5",
                   "set system login retry-options lockout-period 10"]))
    # 05 NTP authentication
    servers = [t for t in _under(p, "system ntp") if t[:1] in (["server"], ["peer"], ["boot-server"])]
    keyed = [t for t in servers if "key" in t]
    trusted = any(t[:1] == ["trusted-key"] for t in _under(p, "system ntp"))
    if not servers: res.append(_r("JUN-05", TITLES[4][1], "Fail", "NTP is not configured", FIX_NTP))
    else:
        why = ([f"{len(servers) - len(keyed)} of {len(servers)} NTP server(s) without an authentication key"] if len(keyed) < len(servers) else []) + ([] if trusted else ["no trusted-key set"])
        res.append(_r("JUN-05", TITLES[4][1], "Fail" if why else "Pass", "; ".join(why) if why else f"{len(servers)} NTP server(s), all with an authentication key and a trusted-key", FIX_NTP))
    # 06 remote syslog
    hosts = sorted({t[1] for t in _under(p, "system syslog") if len(t) >= 2 and t[0] == "host"})
    res.append(_r("JUN-06", TITLES[5][1], "Pass" if hosts else "Fail", f"{len(hosts)} remote syslog host(s)" if hosts else "logs stay on the device only (no remote syslog host)",
                  ["set system syslog host <syslog-server> any notice", "set system syslog host <syslog-server> authorization info", "set system syslog host <syslog-server> interactive-commands info"]))
    # 07 banner
    ban = any(t[:1] in (["message"], ["announcement"]) for t in _under(p, "system login"))
    res.append(_r("JUN-07", TITLES[6][1], "Pass" if ban else "Fail", "login message is set" if ban else "no login message (banner)", [f'set system login message "{BANNER}"']))
    # 08 idle timeout (custom classes only: the built-in classes cannot be changed)
    idle = {}
    for t in _under(p, "system login class"):
        if len(t) >= 3 and t[1] == "idle-timeout" and t[2].isdigit(): idle[t[0]] = int(t[2])
    users = {}
    for t in _under(p, "system login user"):
        if len(t) >= 3 and t[1] == "class": users[t[0]] = t[2]
    bad = sorted({c for c in users.values() if c not in idle or idle[c] > lim})
    if not users: res.append(_r("JUN-08", TITLES[7][1], "Unknown", "no local login users in the configuration (remote authentication only?)"))
    else: res.append(_r("JUN-08", TITLES[7][1], "Fail" if bad else "Pass", ("login class(es) without an idle-timeout of " + str(lim) + " minutes or less" + _why + ": " + ", ".join(bad)) if bad else f"every local user class has an idle-timeout of {lim} minutes or less",
                         ["set system login class MMIT-ADMIN permissions all", f"set system login class MMIT-ADMIN idle-timeout {lim}", "set system login user <user> class MMIT-ADMIN"]))
    # 09 web management http
    http = any(t[:1] == ["http"] for t in _under(p, "system services web-management"))
    res.append(_r("JUN-09", TITLES[8][1], "Fail" if http else "Pass", "web-management over plain HTTP is enabled" if http else "web-management HTTP is off", ["delete system services web-management http"]))
    # 10 SNMPv3 only
    comm = [t for t in _under(p, "snmp") if t[:1] == ["community"]]
    v3 = any(t[:1] == ["v3"] for t in _under(p, "snmp"))
    if comm: res.append(_r("JUN-10", TITLES[9][1], "Fail", f"{len({t[1] for t in comm})} SNMP v1/v2c community string(s) configured", ["delete snmp community <community>",
        "set snmp v3 usm local-engine user <user> authentication-sha256 authentication-password <auth-password>", "set snmp v3 usm local-engine user <user> privacy-aes128 privacy-password <privacy-password>"]))
    else: res.append(_r("JUN-10", TITLES[9][1], "Pass", "SNMPv3 only" if v3 else "SNMP is not configured"))
    return res


FIX_NTP = ["set system ntp authentication-key 1 type sha256 value <ntp-key>", "set system ntp trusted-key 1", "set system ntp server <ntp-server> key 1"]
TITLES = [(1, "SSH root login denied"), (2, "SSH protocol version 2 only"), (3, "SSH strong ciphers only"), (4, "Login retry limits and lockout"), (5, "NTP with authentication"),
          (6, "Remote syslog host"), (7, "Login banner"), (8, "Idle timeout on every login class"), (9, "Web management HTTP off"), (10, "SNMPv3 only")]


def summary(results):
    c = {"Pass": 0, "Fail": 0, "Unknown": 0}
    for r in results: c[r["status"]] += 1
    return c


def fix_script(results):
    """Copy-only review script for the failing checks. Placeholders in <angle brackets> must be replaced; MMIT never applies this."""
    out = ["# MMIT suggested Junos hardening (NOT applied by MMIT). Review each line, replace <placeholders>, then on the device:",
           "#   configure ; <lines below> ; show | compare ; commit check ; commit confirmed 5 ; (verify a new SSH session) ; commit"]
    for r in results:
        if r["status"] == "Fail" and r["fix"]: out += ["", f"# {r['id']} {r['title']}: {r['detail']}"] + r["fix"]
    return "\n".join(out) + "\n"
