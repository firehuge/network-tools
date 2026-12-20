"""Juniper Junos hardening checks (SRX / vSRX / MX): read-only detection from 'show configuration | display set' plus suggested fix commands.
Pure functions: no database, no network, nothing is ever sent to a device. Copy-only review script (or gated NETCONF commit-confirmed apply
via junos_netconf.py; management-interface ACLs are never suggested or applied). The checks follow public DISA Junos SRX hardening guidance;
they are not a licensed benchmark.

assess(set_text) -> [{id, title, status Pass|Fail|Unknown, detail, fix [set/delete commands]}]. Unknown = the text is not set-form Junos configuration.
Secrets (encrypted values, SNMP community strings) are never copied into details or fixes."""
import re

BANNER = "Authorized use only. Activity on this system is monitored and recorded."
WEAK_CIPHERS = ("3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se")
STRONG_CIPHERS = ("aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr")
WEAK_MACS = ("hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com")
STRONG_MACS = ("hmac-sha2-256", "hmac-sha2-512")
WEAK_KEX = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")
STRONG_KEX = ("ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256")
MAX_IDLE_MINUTES = 10  # DISA STIG (Juniper SRX): idle timeout 10 minutes or less
MAX_LOGIN_TRIES = 3
MIN_PASSWORD_LEN = 15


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


def assess(text, idle_limit=None, profile=None, banner_ref=""):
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
    # 07 banner (profile-aware text comparison under STIG/federal profiles; presence-only under baseline)
    from ..compliance import banner_check as _bc
    approved_ban = _bc.approved_banners(profile, banner_ref)
    target_ban = _bc.default_banner_for_profile(profile, banner_ref, BANNER)
    fix_ban = target_ban.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    ban_txt = _bc.extract_junos_banner(p)
    if not ban_txt:
        res.append(_r("JUN-07", TITLES[6][1], "Fail", "no login message (banner)", [f'set system login message "{fix_ban}"']))
    elif approved_ban and not _bc.banner_matches(ban_txt, approved_ban):
        res.append(_r("JUN-07", TITLES[6][1], "Fail", f"login banner text does not match approved wording for profile {profile or banner_ref}", [f'set system login message "{fix_ban}"']))
    else:
        detail7 = f"login message matches approved banner for profile {profile}" if approved_ban else "login message is set"
        res.append(_r("JUN-07", TITLES[6][1], "Pass", detail7, [f'set system login message "{fix_ban}"']))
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
    # 11 Telnet disabled
    svcs = _under(p, "system services")
    telnet = any(t[:1] == ["telnet"] for t in svcs)
    res.append(_r("JUN-11", TITLES[10][1], "Fail" if telnet else "Pass", "Telnet service is enabled" if telnet else "Telnet service is disabled",
                  ["delete system services telnet"]))
    # 12 FTP / TFTP disabled
    ftps = sorted({t[0] for t in svcs if t[:1] in (["ftp"], ["tftp-server"])})
    res.append(_r("JUN-12", TITLES[11][1], "Fail" if ftps else "Pass",
                  ("clear-text file transfer enabled: " + ", ".join(ftps)) if ftps else "FTP and TFTP services are disabled",
                  [f"delete system services {s}" for s in ftps]))
    # 13 Legacy clear-text services (finger, rlogin, rsh, xnm-clear-text)
    legacy = sorted({t[0] for t in svcs if t[:1] in (["finger"], ["rlogin"], ["rsh"], ["xnm-clear-text"])})
    res.append(_r("JUN-13", TITLES[12][1], "Fail" if legacy else "Pass",
                  ("legacy clear-text service(s) enabled: " + ", ".join(legacy)) if legacy else "finger, rlogin, rsh, and xnm-clear-text are disabled",
                  [f"delete system services {s}" for s in legacy]))
    # 14 SSH strong MACs only
    macs = sorted({m for t in ssh if t[:1] == ["macs"] for m in t[1:] if m not in "[]"})
    weak_m = [m for m in macs if m in WEAK_MACS]
    fix14 = ["delete system services ssh macs", "set system services ssh macs [ " + " ".join(STRONG_MACS) + " ]"]
    if not macs: res.append(_r("JUN-14", TITLES[13][1], "Fail", "no explicit SSH MAC list (platform default may allow HMAC-SHA1)", fix14))
    elif weak_m: res.append(_r("JUN-14", TITLES[13][1], "Fail", "weak SSH MAC(s) allowed: " + ", ".join(weak_m), fix14))
    else: res.append(_r("JUN-14", TITLES[13][1], "Pass", "only strong SSH MACs are listed"))
    # 15 SSH strong key-exchange algorithms only
    kexs = sorted({k for t in ssh if t[:1] == ["key-exchange"] for k in t[1:] if k not in "[]"})
    weak_k = [k for k in kexs if k in WEAK_KEX]
    fix15 = ["delete system services ssh key-exchange", "set system services ssh key-exchange [ " + " ".join(STRONG_KEX) + " ]"]
    if not kexs: res.append(_r("JUN-15", TITLES[14][1], "Fail", "no explicit SSH key-exchange list (platform default may allow SHA-1 DH groups)", fix15))
    elif weak_k: res.append(_r("JUN-15", TITLES[14][1], "Fail", "weak SSH key-exchange algorithm(s) allowed: " + ", ".join(weak_k), fix15))
    else: res.append(_r("JUN-15", TITLES[14][1], "Pass", "only strong SSH key-exchange algorithms are listed"))
    # 16 SSH connection-limit and rate-limit
    conn_lim = next((int(t[1]) for t in ssh if len(t) >= 2 and t[0] == "connection-limit" and t[1].isdigit()), None)
    rate_lim = next((int(t[1]) for t in ssh if len(t) >= 2 and t[0] == "rate-limit" and t[1].isdigit()), None)
    bad16, fix16 = [], []
    if conn_lim is None: bad16.append("no SSH connection-limit"); fix16.append("set system services ssh connection-limit 10")
    if rate_lim is None: bad16.append("no SSH rate-limit"); fix16.append("set system services ssh rate-limit 5")
    res.append(_r("JUN-16", TITLES[15][1], "Fail" if bad16 else "Pass", "; ".join(bad16) if bad16 else f"SSH connection-limit {conn_lim} and rate-limit {rate_lim}", fix16))
    # 17 Local password complexity & minimum length
    pw = _under(p, "system login password")
    min_len = next((int(t[1]) for t in pw if len(t) >= 2 and t[0] == "minimum-length" and t[1].isdigit()), None)
    has_csets = any(t[:2] == ["change-type", "character-sets"] for t in pw)
    bad17, fix17 = [], []
    if min_len is None or min_len < MIN_PASSWORD_LEN:
        bad17.append("minimum-length " + ("not set" if min_len is None else f"{min_len} (under {MIN_PASSWORD_LEN})"))
        fix17.append(f"set system login password minimum-length {MIN_PASSWORD_LEN}")
    if not has_csets:
        bad17.append("character-sets complexity not enforced")
        fix17 += ["set system login password change-type character-sets", "set system login password minimum-changes 4"]
    res.append(_r("JUN-17", TITLES[16][1], "Fail" if bad17 else "Pass", "; ".join(bad17) if bad17 else f"password minimum-length {min_len} with character-sets complexity", fix17))
    # 18 Syslog millisecond timestamps and interactive-commands logging
    sysl = _under(p, "system syslog")
    has_ms = any(t[:1] == ["time-format"] and "millisecond" in t for t in sysl)
    has_ic = any("interactive-commands" in t for t in sysl)
    bad18, fix18 = [], []
    if not has_ms: bad18.append("syslog time-format millisecond not set"); fix18.append("set system syslog time-format year millisecond")
    if not has_ic: bad18.append("interactive-commands logging not configured"); fix18.append("set system syslog file interactive-commands interactive-commands any")
    res.append(_r("JUN-18", TITLES[17][1], "Fail" if bad18 else "Pass", "; ".join(bad18) if bad18 else "millisecond syslog timestamps and interactive-commands logging enabled", fix18))
    # 19 Console logout-on-disconnect and auxiliary port disabled
    ports = _under(p, "system ports")
    has_con_lo = any(t[:2] == ["console", "log-out-on-disconnect"] for t in ports)
    has_aux_dis = any(t[:2] == ["auxiliary", "disable"] for t in ports)
    bad19, fix19 = [], []
    if not has_con_lo: bad19.append("console log-out-on-disconnect not set"); fix19.append("set system ports console log-out-on-disconnect")
    if not has_aux_dis: bad19.append("auxiliary port not disabled"); fix19.append("set system ports auxiliary disable")
    res.append(_r("JUN-19", TITLES[18][1], "Fail" if bad19 else "Pass", "; ".join(bad19) if bad19 else "console log-out-on-disconnect set and auxiliary port disabled", fix19))
    # 20 ICMP redirects, source quench, and SYN-FIN packets dropped
    sys_top = _under(p, "system")
    iopt = _under(p, "system internet-options")
    no_redir = any(t[:1] == ["no-redirects"] for t in sys_top)
    no_sq = any(t[:1] == ["no-source-quench"] for t in iopt)
    no_sf = any(t[:1] == ["tcp-drop-synfin-set"] for t in iopt)
    bad20, fix20 = [], []
    if not no_redir: bad20.append("no-redirects not set"); fix20.append("set system no-redirects")
    if not no_sq: bad20.append("no-source-quench not set"); fix20.append("set system internet-options no-source-quench")
    if not no_sf: bad20.append("tcp-drop-synfin-set not set"); fix20.append("set system internet-options tcp-drop-synfin-set")
    res.append(_r("JUN-20", TITLES[19][1], "Fail" if bad20 else "Pass", "; ".join(bad20) if bad20 else "ICMP redirects, source quench, and SYN-FIN packets are dropped", fix20))
    return res


FIX_NTP = ["set system ntp authentication-key 1 type sha256 value <ntp-key>", "set system ntp trusted-key 1", "set system ntp server <ntp-server> key 1"]
TITLES = [(1, "SSH root login denied"), (2, "SSH protocol version 2 only"), (3, "SSH strong ciphers only"), (4, "Login retry limits and lockout"), (5, "NTP with authentication"),
          (6, "Remote syslog host"), (7, "Login banner"), (8, "Idle timeout on every login class"), (9, "Web management HTTP off"), (10, "SNMPv3 only"),
          (11, "Telnet service disabled"), (12, "FTP and TFTP services disabled"), (13, "Legacy clear-text services disabled"), (14, "SSH strong MACs only"),
          (15, "SSH strong key-exchange algorithms only"), (16, "SSH connection and rate limits"), (17, "Password length and complexity"),
          (18, "Syslog millisecond timestamps and command logging"), (19, "Console logout and auxiliary port disabled"), (20, "ICMP redirects, source quench, and SYN-FIN dropped")]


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
