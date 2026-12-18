"""Generate app/compliance/wincfg/catalog.json from the public DISA STIG XCCDF files (Windows 11, Server 2022, Server 2019, Windows 10).

Only rule ids, titles, severities and the machine-readable parameters of each check (registry path/value, audit subcategory, user-right members,
secedit key and threshold) are kept. No CIS content is read or written here (CIS section ids come from scripts/cis_ids_wincfg.json, ids and levels only).

  python scripts/gen_wincfg_catalog.py --src <dir holding the four unpacked STIG zips> [--out app/compliance/wincfg/catalog.json]
The XCCDF locations are the DISA names below; the unpacked folder name does not matter, the first *xccdf.xml under --src that matches is used."""
import argparse, glob, hashlib, json, os, re, sys
import xml.etree.ElementTree as ET

NS = {"x": "http://checklists.nist.gov/xccdf/1.1"}
PLATFORMS = {   # key -> glob fragment, label
    "win11": ("*Windows_11_STIG*xccdf.xml", "Windows 11"),
    "win10": ("*Windows_10_STIG*xccdf.xml", "Windows 10"),
    "win2022": ("*Windows_Server_2022_STIG*xccdf.xml", "Windows Server 2022"),
    "win2019": ("*Windows_Server_2019_STIG*xccdf.xml", "Windows Server 2019"),
    "winfw": ("*Windows_Defender_Firewall_STIG*xccdf.xml", "Windows Defender Firewall"),
    "winav": ("*Defender_Antivirus_STIG*xccdf.xml", "Microsoft Defender Antivirus")}

HIVES = {"HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CURRENT_USER": "HKCU", "HKEY_USERS": "HKU", "HKLM": "HKLM", "HKCU": "HKCU", "HKU": "HKU"}

def find_xccdf(src, pat):
    hits = sorted(glob.glob(os.path.join(src, "**", pat), recursive=True))
    if not hits: raise SystemExit("no XCCDF for " + pat + " under " + src)
    return hits[0]

def load(path):
    # nosemgrep  (reviewed: stdlib expat rejects external entities; build-time catalog input; see docs/security/bandit-suppressions.md)
    t = ET.parse(path).getroot()
    ver = t.find("x:version", NS).text; rel = t.find('x:plain-text[@id="release-info"]', NS)
    rules = []
    for g in t.findall(".//x:Group", NS):
        r = g.find("x:Rule", NS)
        rules.append({"vid": g.get("id"), "sv": r.get("id"), "sev": r.get("severity"), "title": (r.find("x:title", NS).text or "").strip(),
                      "check": r.find("x:check/x:check-content", NS).text or ""})
    return {"version": ver, "release": (rel.text if rel is not None else ""), "title": t.find("x:title", NS).text, "rules": rules}

# ---------------------------------------------------------------- registry
def parse_expr(raw, rtype):
    """Value: line -> {'any': [ints]} | {'min': n} | {'max': n, 'nonzero': bool} | {'str': text} | {'kv': {...}} | {'toks': [...]}, plus absent_ok."""
    s = raw.strip(); o = {}
    if re.search(r"does not exist", s, re.I): o["absent_ok"] = True
    if re.search(r"^(See |Refer )", s) : return None
    nums = [int(m.group(2)) for m in re.finditer(r"(0x[0-9A-Fa-f]+) \((-?\d+)\)", s)] or [int(x) for x in re.findall(r"(?<![\w.])(\d+)(?![\w.])", re.sub(r"\(.*?\)", "", s))]
    if re.search(r"=", s) and re.match(r"^\w+=\w+", s):
        o["kv"] = dict(p.strip().split("=", 1) for p in s.split(",")); return o
    if rtype in ("REG_DWORD", "REG_QWORD") or (nums and not re.search(r"[A-Za-z]{4,}", re.sub(r"\(.*?\)", "", s).replace("or greater", "").replace("or less", "").replace("or more", "").replace("does not exist", "").replace("Value Name", "").replace("excluding", "").replace("but not", ""))):
        if not nums: return None
        if re.search(r"or (greater|more)", s): o["min"] = nums[0]
        elif re.search(r"or less", s):
            o["max"] = nums[0]
            if re.search(r"excluding|but not", s): o["nonzero"] = True
        else: o["any"] = sorted(set(nums))
        return o
    if rtype == "REG_SZ" or rtype is None or True:
        o["str"] = s; return o

def parse_registry(check):
    reqs, hive, paths, cur, inpaths = [], None, [], None, False
    for ln in check.splitlines():
        l = ln.strip()
        m = re.match(r"Registry Hive:\s*(\S+)", l)
        if m: hive = HIVES.get(m.group(1).strip()); continue
        m = re.match(r"Registry Paths?:\s*(.*)$", l)
        if m:
            paths = [m.group(1).strip()] if m.group(1).strip() else []; inpaths = l.startswith("Registry Paths"); continue
        if inpaths and l.startswith("\\"): paths.append(l); continue
        m = re.match(r"Value Name:\s*(.+)$", l)
        if m:
            inpaths = False
            cur = [{"hive": hive, "path": pa, "name": re.sub(r"\s+\(For .*$", "", m.group(1)).strip(), "type": None, "raw": None} for pa in (paths or [None])[:8]]
            reqs.extend(cur); continue
        m = re.match(r"(?:Value )?Type:\s*(\S+)", l)
        if m and cur:
            for c in cur:
                if c["type"] is None: c["type"] = m.group(1)
            continue
        m = re.match(r"Value(?: data)?:\s*(.*)$", l)
        if m and cur:
            for c in cur:
                if c["raw"] is None: c["raw"] = m.group(1).strip()
            continue
        if re.match(r"(Or|OR)$", l): inpaths = False
    return reqs

# ---------------------------------------------------------------- generator part 2: classification
def slug(s, n=60):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:n].strip("-")

OS_PREFIX = re.compile(r"^(the )?(windows server 20(22|19)|windows 1[01]|wn(22|19)|win(10|11))\b[ ,]*", re.I)
def norm_title(t): return OS_PREFIX.sub("", t.strip()).strip()

def role_of(title, check):
    """Which DomainRole values the rule applies to: None = all; 'dc' = domain controllers; 'member' = domain-joined member servers; 'nondc' = not a DC."""
    t = title.lower(); c = check.lower()
    if re.search(r"on domain controllers|domain controller|active directory|directory service|krbtgt|sysvol", t) and "member server" not in t: return "dc"
    if re.search(r"domain-joined member servers|member server", t): return "member"
    if re.search(r"if the system is not a domain controller", c) and "this is not applicable" in c: return "dc"
    return None

def parse_registry_spec(check, title):
    reqs = parse_registry(check)
    out = []
    for q in reqs:
        if q["raw"] is None or not q["hive"] or not q["path"]: return None
        q["path"] = re.sub(r"\s+\(For .*$", "", q["path"]).strip().strip("\\")
        q["path"] = re.sub(r"^\\+", "", q["path"])
        e = parse_expr(q["raw"], q["type"])
        if e is None: return None
        out.append({"hive": q["hive"], "path": q["path"], "name": q["name"], "type": q["type"], **e})
    if not out: return None
    # merge repeated (hive, path, name): alternatives become one allowed set
    merged = {}
    for q in out:
        k = (q["hive"], q["path"].lower(), q["name"].lower())
        if k in merged and "any" in q and "any" in merged[k]: merged[k]["any"] = sorted(set(merged[k]["any"]) | set(q["any"])); merged[k]["merged"] = True
        elif k not in merged: merged[k] = q
    return list(merged.values())

AUDIT_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z /-]+?) >> ([A-Za-z][A-Za-z ()/&-]+?) - (Success and Failure|Success|Failure)\s*$", re.M)

RIGHTS = {
 "access credential manager as a trusted caller": "SeTrustedCredManAccessPrivilege", "access this computer from the network": "SeNetworkLogonRight",
 "act as part of the operating system": "SeTcbPrivilege", "add workstations to domain": "SeMachineAccountPrivilege", "allow log on locally": "SeInteractiveLogonRight",
 "allow log on through remote desktop services": "SeRemoteInteractiveLogonRight", "back up files and directories": "SeBackupPrivilege", "change the system time": "SeSystemtimePrivilege",
 "create a pagefile": "SeCreatePagefilePrivilege", "create a token object": "SeCreateTokenPrivilege", "create global objects": "SeCreateGlobalPrivilege",
 "create permanent shared objects": "SeCreatePermanentPrivilege", "create symbolic links": "SeCreateSymbolicLinkPrivilege", "debug programs": "SeDebugPrivilege",
 "deny access to this computer from the network": "SeDenyNetworkLogonRight", "deny log on as a batch job": "SeDenyBatchLogonRight", "deny log on as a service": "SeDenyServiceLogonRight",
 "deny log on locally": "SeDenyInteractiveLogonRight", "deny log on through remote desktop services": "SeDenyRemoteInteractiveLogonRight",
 "enable computer and user accounts to be trusted for delegation": "SeEnableDelegationPrivilege", "force shutdown from a remote system": "SeRemoteShutdownPrivilege",
 "generate security audits": "SeAuditPrivilege", "impersonate a client after authentication": "SeImpersonatePrivilege", "increase scheduling priority": "SeIncreaseBasePriorityPrivilege",
 "load and unload device drivers": "SeLoadDriverPrivilege", "lock pages in memory": "SeLockMemoryPrivilege", "manage auditing and security log": "SeSecurityPrivilege",
 "modify firmware environment values": "SeSystemEnvironmentPrivilege", "perform volume maintenance tasks": "SeManageVolumePrivilege", "profile single process": "SeProfileSingleProcessPrivilege",
 "restore files and directories": "SeRestorePrivilege", "take ownership of files or other objects": "SeTakeOwnershipPrivilege"}

def parse_userright(check, title):
    tl = title.lower().replace("\u201c", '"').replace("\u201d", '"')
    right = next((v for k, v in sorted(RIGHTS.items(), key=lambda kv: -len(kv[0])) if k in tl), None)
    if not right: return None
    lines = [l.strip() for l in check.splitlines()]
    i = next((n for n, l in enumerate(lines) if "this is a finding" in l.lower() and re.search(r'right', l, re.I) and '"' in l and not l.lower().startswith("if any unresolved")), None)
    if i is None: return None
    head = lines[i].lower()
    if "other than the following" in head: mode = "only"
    elif "not defined" in head: mode = "include"
    elif re.search(r"are (granted|defined)", head): mode = "none"
    else: return None
    princ, dom = [], False
    if mode != "none":
        for l in lines[i + 1:]:
            if not l: 
                if princ: break
                continue
            if re.match(r"(Domain Systems Only|All Systems)\s*:?$", l, re.I): dom = l.lower().startswith("domain"); continue
            if re.match(r"(If |For |Vendor |The requirement|Note|Privileged|The application|Run |Review|Secedit|This |Navigate|S-1-)", l): 
                if princ: break
                continue
            l = re.sub(r"^[-*\u2022]\s*", "", l).strip().strip('"')
            l = re.sub(r"\s*\(see note.*$", "", l, flags=re.I)
            l = re.sub(r'"\s+or\s+"', " | ", l).strip('"')
            l = re.sub(r"\s+(group|Group)$", "", l)
            if len(l) > 70 or l.endswith("."): 
                if princ: break
                continue
            princ.append({"name": l, "domain_only": dom})
        if not princ: return None
    spec = {"right": right, "mode": mode, "principals": princ}
    seg = check.lower()
    if mode == "include" and re.search(r"nondomain-joined systems? , this is a finding|nondomain-joined systems, this is a finding", seg): spec["nondomain"] = "none"
    return spec

# secedit [System Access] / [Event Audit] account-policy checks: (title regex) -> (key, op, value-from-title)
POL = [
  (r"account lockout duration", "LockoutDuration", ">=", 15, {"zero_ok": True}),
  (r"number of allowed bad logon attempts", "LockoutBadCount", "range", (1, 3), {}),
  (r"bad logon counter is reset", "ResetLockoutCount", ">=", 15, {}),
  (r"password history", "PasswordHistorySize", ">=", 24, {}),
  (r"maximum password age", "MaximumPasswordAge", "<=", None, {"nonzero": True}),
  (r"minimum password age", "MinimumPasswordAge", ">=", 1, {}),
  (r"passwords must, at a minimum, be 14|minimum password length", "MinimumPasswordLength", ">=", 14, {}),
  (r"password complexity", "PasswordComplexity", "==", 1, {}),
  (r"reversible password encryption", "ClearTextPassword", "==", 0, {}),
  (r"guest account (must be )?disabled|must have the built-in guest account disabled", "EnableGuestAccount", "==", 0, {}),
  (r"administrator account must be renamed", "NewAdministratorName", "renamed", "Administrator", {}),
  (r"guest account must be renamed", "NewGuestName", "renamed", "Guest", {}),
  (r"anonymous sid/name translation", "LSAAnonymousNameLookup", "==", 0, {}),
  (r"kerberos user logon restrictions", "TicketValidateClient", "==", 1, {"section": "Kerberos Policy"}),
  (r"kerberos service ticket maximum lifetime", "MaxServiceAge", "<=", 600, {"section": "Kerberos Policy"}),
  (r"kerberos user ticket lifetime", "MaxTicketAge", "<=", 10, {"section": "Kerberos Policy"}),
  (r"kerberos policy user ticket renewal", "MaxRenewAge", "<=", 7, {"section": "Kerberos Policy"}),
  (r"computer clock synchronization tolerance", "MaxClockSkew", "<=", 5, {"section": "Kerberos Policy"})]

# deterministic checks that read a collected fact other than the registry / secedit / auditpol
HAND = [
  (r"must not have the telnet client|telnet client must not", "feature_absent", {"features": ["TelnetClient", "Telnet-Client"]}),
  (r"must not have the tftp client|tftp client must not", "feature_absent", {"features": ["TFTP", "TFTP-Client"]}),
  (r"simple tcp/ip services", "feature_absent", {"features": ["SimpleTCP", "Simple-TCPIP"]}),
  (r"snmp\)? must not be installed|simple network management protocol", "feature_absent", {"features": ["SNMP", "SNMP-Service", "SNMP-WMI-Provider"]}),
  (r"powershell 2\.0", "feature_absent", {"features": ["MicrosoftWindowsPowerShellV2", "MicrosoftWindowsPowerShellV2Root", "PowerShell-V2"]}),
  (r"(server message block|smb)\)? v1 protocol", "feature_absent", {"features": ["SMB1Protocol", "SMB1Protocol-Client", "SMB1Protocol-Server", "FS-SMB1"]}),
  (r"fax server role", "feature_absent", {"features": ["Fax", "Fax-Server", "FaxServicesClientPackage"]}),
  (r"ftp service installed", "feature_absent", {"features": ["Web-Ftp-Server", "Web-Ftp-Service", "IIS-FTPServer"]}),
  (r"peer name resolution protocol", "feature_absent", {"features": ["PNRP", "Windows-Identity-Foundation-PNRP"]}),
  (r"internet information system \(iis\) or its subcomponents", "feature_absent", {"features": ["IIS-WebServerRole", "Web-Server"]}),
  (r"secondary logon service", "service_disabled", {"service": "seclogon"}),
  (r"host-based firewall must be installed and enabled|host-based firewall installed and enabled", "firewall_all_on", {}),
  (r"trusted platform module", "tpm_ready", {}),
  (r"unified extensible firmware interface", "uefi", {}),
  (r"secure boot must be enabled|must have secure boot enabled", "secure_boot", {}),
  (r"local volumes must (be formatted using|use a format)", "ntfs_volumes", {}),
  (r"use bitlocker to encrypt all disks", "bitlocker_all", {}),
  (r"enterprise edition 64-bit", "os_edition", {}),
  (r"supported servicing level", "servicing_level", {}),
  (r"(use an? )?anti-?virus program", "antivirus", {}),
  (r"accounts must (be configured to )?require passwords", "accounts_pw_required", {}),
  (r"passwords must be configured to expire|require password expiration", "accounts_pw_expire", {}),
  (r"passwords for (the built-in|enabled local) administrator", "admin_pw_age", {}),
  (r"unused accounts must be disabled|outdated or unused accounts", "accounts_unused", {}),
  (r"portproxy", "portproxy_none", {}),
  (r"standard local user accounts must not exist", "no_local_users_on_domain", {}),
  (r"members of the backup operators group|accounts responsible for the backup operations", "group_roster", {"group": "Backup Operators", "param": "authorized_backup_operators"}),
  (r"administrator rights on the system|rights on the system|administrators responsible for the (domain controller|member server)", "group_roster", {"group": "Administrators", "param": "authorized_administrators"}),
  (r"time service must synchronize", "ntp_source", {}),
  (r"inbound exceptions to the firewall", "firewall_inbound", {}),
  (r"group policy or an approved mobile device management", "gpo_managed", {})]

REVIEW_KINDS = [   # (regex on title or check, topic, reason shown to the reviewer)
  (r"permissions .*(event log|directory|directories|file|registry|share|printer)|default permissions|permissions for|access control permissions|file shares", "acl", "File, registry, share or directory ACLs are not part of this pull; attach icacls / Get-Acl output for the paths in the check."),
  (r"certificate|root ca|cross-certificate|pki", "cert", "Certificate store contents are not part of this pull; compare the store thumbprints with the list in the benchmark."),
  (r"active directory|directory service|krbtgt|sysvol|group policy objects|organizational unit|domain controller", "ad", "Directory (Active Directory) configuration is outside a single-host pull; review on a domain controller."),
  (r"documented|document|process|training|separate accounts|shared user accounts|temporary|emergency|outdated or unused|manually managed|monitored for unauthorized|data.at.rest|protection methods|permit-by-exception|applocker|host-based intrusion|alternate operating systems|camera|bluetooth|virtual machines|software certificate", "org", "Organization-defined or procedural; attach the supporting artifact, no automatic decision."),
]

def parse_defender_style(check):
    """Defender AV STIG wording: 'HKLM\\Path' then 'If the value "Name" is "REG_DWORD = 1", this is not a finding'."""
    m = re.search(r"^\s*(HKLM|HKEY_LOCAL_MACHINE)\\([^\n]+?)\s*$", check, re.M)
    n = re.search(r'the value\s+"([^"]+)"', check, re.I)
    if not m or not n: return None
    path = m.group(2).strip().strip("\\")
    ok_nums = [int(x) for x in re.findall(r'REG_(?:DWORD|SZ)\s*=\s*(\d+)"?\s*,?\s*this is not a finding', check, re.I)]
    ok_nums += [int(x) for x in re.findall(r'is\s+(?:set to\s+)?(\d+),?\s*this is not a finding', check, re.I)]
    if not ok_nums: return None
    q = {"hive": "HKLM", "path": path, "name": n.group(1), "type": None, "any": sorted(set(ok_nums))}
    if re.search(r"does not exist,?\s*this is not a finding", check, re.I): q["absent_ok"] = True
    return [q]

def classify(rule, platform):
    title, check = rule["title"], rule["check"]
    nt = norm_title(title).lower()
    role = role_of(title, check)
    # 1 registry
    if "Registry Hive" in check and re.search(r"Value Name:\s*LegalNotice(Text|Caption)", check):
        text = "LegalNoticeText" in check
        path = re.search(r"Registry Path:\s*(.+)", check).group(1).strip().strip("\\")
        path = re.sub(r"^\\+", "", path)
        if text: return {"kind": "legal_text", "spec": {"hive": "HKLM", "path": path, "name": "LegalNoticeText", "prefix": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only."}, "role": role}
        return {"kind": "legal_caption", "spec": {"hive": "HKLM", "path": path, "name": "LegalNoticeCaption", "options": ["DoD Notice and Consent Banner", "US Department of Defense Warning Statement"]}, "role": role}
    if "Registry Hive" in check or "RegistryPath" in check:
        reg = parse_registry_spec(check, title) if "Registry Hive" in check else None
        if reg is not None:
            if reg[0]["name"].lower() in ("legalnoticetext",): return {"kind": "legal_text", "spec": {"hive": "HKLM", "path": reg[0]["path"], "name": reg[0]["name"], "prefix": "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only."}, "role": role}
            if reg[0]["name"].lower() == "legalnoticecaption":
                opts = re.findall(r'"([^"]{6,80})"', check.split("Value:")[-1])[:3]
                opts = [o for o in opts if re.search(r"Notice|Warning|Banner", o)] or ["DoD Notice and Consent Banner", "US Department of Defense Warning Statement"]
                return {"kind": "legal_caption", "spec": {"hive": "HKLM", "path": reg[0]["path"], "name": reg[0]["name"], "options": opts}, "role": role}
            return {"kind": "reg", "spec": {"reqs": reg}, "role": role}
        if re.search(r"camera", nt): return {"kind": "review", "topic": "org", "reason": REVIEW_KINDS[3][2], "role": role}
    if "Registry Hive" not in check and re.search(r"^\s*(HKLM|HKEY_LOCAL_MACHINE)\\", check, re.M):
        dq = parse_defender_style(check)
        if dq: return {"kind": "reg", "spec": {"reqs": dq}, "role": role}
    # 2 audit policy
    am2 = re.search(r'System Audit Polic(?:y|ies)\s*>>\s*([A-Za-z ]+?)\s*>>\s*Audit ([A-Za-z ()/&-]+?)\.?\s*\n.*?not set to "(Success and Failure|Success|Failure)"', check, re.S)
    if am2 and not AUDIT_LINE.findall(check):
        return {"kind": "audit", "spec": {"category": am2.group(1).strip(), "subcategory": am2.group(2).strip(), "need": ["Success", "Failure"] if am2.group(3) == "Success and Failure" else [am2.group(3)]}, "role": role}
    am = AUDIT_LINE.findall(check)
    if am and "AuditPol" in check:
        cat, sub, how = am[-1]
        return {"kind": "audit", "spec": {"category": cat.strip(), "subcategory": sub.strip(), "need": ["Success", "Failure"] if how == "Success and Failure" else [how]}, "role": role}
    # 3 user rights
    if re.search(r"user right", title, re.I) and not re.search(r"orphaned", title, re.I):
        ur = parse_userright(check, title)
        if ur: return {"kind": "userright", "spec": ur, "role": role}
    if re.search(r"orphaned security identifiers", title, re.I): return {"kind": "orphan_sids", "spec": {}, "role": role}
    # 4 secedit policies
    for pat, key, op, val, extra in POL:
        if re.search(pat, nt):
            if key == "MaximumPasswordAge":
                m = re.search(r"(\d+) days or less", nt); val = int(m.group(1)) if m else None
                if val is None: return {"kind": "review", "topic": "org", "reason": "threshold not stated in the title", "role": role}
            if extra.get("section") == "Kerberos Policy": role = "dc"
            return {"kind": "policy", "spec": {"key": key, "op": op, "value": val, **extra}, "role": role}
    # 5 hand-coded deterministic checks
    for pat, h, spec in HAND:
        if re.search(pat, nt):
            spec = dict(spec)
            if h == "admin_pw_age":
                m = re.search(r"every (\d+) days|at least every (\d+) days", nt); spec["days"] = int(next(x for x in m.groups() if x)) if m else 60
            return {"kind": "hand", "spec": {"check": h, **spec}, "role": role}
    # 6 review with evidence
    for pat, topic, reason in REVIEW_KINDS:
        if re.search(pat, nt) or re.search(pat, check[:300].lower()): return {"kind": "review", "topic": topic, "reason": reason, "role": role}
    return {"kind": "review", "topic": "org", "reason": "No automatic decision exists for this item; attach evidence.", "role": role}

def cid_of(c, rule):
    k, s = c["kind"], c.get("spec")
    if k == "reg":
        r = s["reqs"]; r0 = r[0]; tail = "-".join(r0["path"].split("\\")[-2:])
        return slug(f"reg-{r0['hive']}-{tail}-{r0['name']}" + (f"-and-{len(r)-1}-more" if len(r) > 1 else ""), 90)
    if k in ("legal_text", "legal_caption"): return "reg-hklm-" + slug(s["name"])
    if k == "audit": return slug("audit-" + s["subcategory"] + "-" + "-".join(s["need"]).lower(), 90)
    if k == "userright": return "ur-" + slug(s["right"]) + ("-" + c["role"] if c.get("role") else "") + "-" + s["mode"]
    if k == "policy": return "pol-" + slug(s["key"]) + (("-le" + str(s["value"])) if s["key"] == "MaximumPasswordAge" else "")
    if k == "hand": return "chk-" + slug(s["check"] + "-" + (s.get("service") or s.get("group") or "-".join(s.get("features", [])[:1])) + (("-" + str(s["days"]) + "d") if s.get("days") else ""))
    if k == "orphan_sids": return "ur-orphaned-sids"
    return "rev-" + slug(norm_title(rule["title"]), 70)

def extra_controls():
    """MMIT effective-state checks (no STIG V-ID): Get-NetFirewallProfile, Get-MpPreference / Get-MpComputerStatus and the LAPS policy."""
    out = {}
    for pr in ("Domain", "Private", "Public"):
        for key, op, val, label in (("Enabled", "==", True, "firewall is on"), ("DefaultInboundAction", "==", "Block", "inbound connections are blocked by default"),
                                    ("LogAllowed", "==", True, "allowed connections are logged"), ("LogBlocked", "==", True, "dropped packets are logged"),
                                    ("LogMaxSizeKilobytes", ">=", 16384, "the log holds at least 16 MB")):
            out["mmit-fw-%s-%s" % (pr.lower(), slug(key))] = {"kind": "fact", "extra": True, "title": "%s profile: %s" % (pr, label), "spec": {"role": "firewall", "match": ["name", pr], "key": key, "op": op, "value": val}}
    for role, key, op, val, label in (("defender_status", "RealTimeProtectionEnabled", "==", True, "Defender real-time protection is on"), ("defender_status", "IoavProtectionEnabled", "==", True, "Defender scans downloads and attachments"),
                                      ("defender_status", "BehaviorMonitorEnabled", "==", True, "Defender behavior monitoring is on"), ("defender_status", "AntivirusSignatureAge", "<=", 7, "Defender signatures are at most 7 days old"),
                                      ("defender_status", "IsTamperProtected", "==", True, "Defender tamper protection is on"), ("defender_pref", "DisableRealtimeMonitoring", "==", False, "real-time monitoring is not disabled by policy"),
                                      ("defender_pref", "PUAProtection", "==", 1, "potentially unwanted application protection is enabled"), ("defender_pref", "EnableNetworkProtection", "==", 1, "network protection is enabled"),
                                      ("defender_pref", "MAPSReporting", ">=", 1, "cloud-delivered protection is on")):
        out["mmit-av-" + slug(key)] = {"kind": "fact", "extra": True, "title": label, "spec": {"role": role, "key": key, "op": op, "value": val}}
    for item, label in (("enabled", "LAPS manages the local administrator password"), ("length", "LAPS password length is at least 15"), ("age", "LAPS password age is at most 30 days"), ("complexity", "LAPS requires large, small, digit and special characters")):
        out["mmit-laps-" + item] = {"kind": "hand", "extra": True, "title": label, "spec": {"check": "laps", "item": item}}
    return out

def build(src):
    ctl, maps, sources = {}, {}, {}
    taken = {}
    for p, (pat, label) in PLATFORMS.items():
        d = load(find_xccdf(src, pat))
        sources[p] = {"label": label, "stig": d["title"], "version": "V%sR%s" % (d["version"], re.search(r"Release: (\d+)", d["release"]).group(1) if re.search(r"Release: (\d+)", d["release"]) else "?"), "benchmark_date": (re.search(r"Benchmark Date: ([0-9A-Za-z ]+)", d["release"]) or [None, ""])[1].strip(), "rules": len(d["rules"])}
        lst = []
        for r in d["rules"]:
            c = classify(r, p)
            base = cid_of(c, r)
            sig = json.dumps({"k": c["kind"], "s": c.get("spec"), "t": c.get("topic"), "ro": c.get("role")}, sort_keys=True).lower()
            sig = re.sub(r'"type": "[a-z_]+"', "", sig)
            cid, n = base, 1
            while cid in taken and taken[cid] != sig: n += 1; cid = f"{base}-{n}"
            taken[cid] = sig
            if cid not in ctl:
                ctl[cid] = {"kind": c["kind"], "role": c.get("role"), "title": norm_title(r["title"])[:200]}
                if c.get("spec") is not None: ctl[cid]["spec"] = c["spec"]
                if c["kind"] == "review": ctl[cid]["topic"] = c["topic"]; ctl[cid]["reason"] = c["reason"]
            lst.append({"vid": r["vid"], "sv": r["sv"], "severity": r["sev"], "title": r["title"], "control": cid, "role": c.get("role")})
        maps[p] = lst
    for cid, spec in extra_controls().items(): ctl[cid] = spec
    cis = {}
    cp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cis_ids_wincfg.json")
    if os.path.exists(cp):
        cis = json.load(open(cp, encoding="utf-8"))
        for cid, ids in cis.get("controls", {}).items():
            if cid in ctl: ctl[cid]["cis"] = ids
    return {"schema": 1, "sources": sources, "cis_source": cis.get("source"), "controls": dict(sorted(ctl.items())), "map": maps}

def registry_keys(cat):
    """Every registry key the rule pack reads (the collector exports exactly these)."""
    keys = set()
    for k in cat["controls"].values():
        if k["kind"] == "reg":
            for q in k["spec"]["reqs"]: keys.add(q["hive"] + "\\" + q["path"])
        elif k["kind"] in ("legal_text", "legal_caption"): keys.add("HKLM\\" + k["spec"]["path"])
    keys |= {"HKLM\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\PortProxy",
             "HKLM\\SOFTWARE\\Microsoft\\Policies\\LAPS", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\LAPS\\Config", "HKLM\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd"}
    return keys

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--src", required=True); ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "app", "compliance", "wincfg", "catalog.json"))
    a = ap.parse_args(); cat = build(a.src)
    with open(a.out, "w", encoding="utf-8") as f: json.dump(cat, f, indent=1, sort_keys=True, ensure_ascii=False); f.write("\n")
    import collections
    k = collections.Counter(c["kind"] for c in cat["controls"].values())
    keys = sorted(registry_keys(cat))
    with open(os.path.join(os.path.dirname(a.out), "regkeys.json"), "w", encoding="utf-8") as f: json.dump(keys, f, indent=0); f.write("\n")
    tmpl = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "wincfg_collector.ps1.tmpl"), encoding="utf-8").read()
    ps = tmpl.replace("#REGKEYS-LIST", "\n".join("  '" + x + "'" for x in keys))
    with open(os.path.join(os.path.dirname(a.out), "Collect-MmitWindowsEvidence.ps1"), "w", encoding="utf-8", newline="\n") as f: f.write(ps)
    print(len(keys), "registry keys the collector exports")
    print(len(cat["controls"]), "controls", dict(k))
    for p, l in cat["map"].items(): print(p, cat["sources"][p]["version"], len(l), dict(collections.Counter(cat["controls"][x["control"]]["kind"] for x in l)))

if __name__ == "__main__": main()
