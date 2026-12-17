"""Synthetic Windows hosts for the B-64 Windows tests. No real host, company, user or network: generic names, the documentation domain example.test, RFC 5737 addresses only.

Host(platform, role) holds the state of one machine (registry values, secedit policy, user rights, audit policy, features, services, firewall, BitLocker, Defender, accounts ...).
baseline() sets every control of every profile to a compliant value. render() writes the exports the collector would produce. violate(host, control) makes ONE control non-compliant
by editing the host (the 'failing edit'), so the test reads real text through the real parsers.

  python tests/fixtures/wincfg/wintree.py --write DIR [--platform win2022] [--role 3]      writes a sample bundle directory for the docs / the CLI"""
import copy, json, os, re, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, ROOT)
from app.compliance import wincfg as W
from app.compliance.wincfg import sids

LOCAL = "S-1-5-21-1000000001-1000000002-1000000003"
DOMAIN = "S-1-5-21-2000000001-2000000002-2000000003"
CLIENT_BUILD = {"win11": 22631, "win10": 19045, "win2022": 20348, "win2019": 17763}
PARAMS = {"authorized_administrators": "administrator", "authorized_backup_operators": "backupsvc", "approved_ntp_servers": "time.example.test", "supported_build_min": "17763"}
DEFAULT_ROLE = {"win11": 1, "win10": 1, "win2022": 3, "win2019": 3}

def reg_type(q):
    t = q.get("type") or ""
    if "kv" in q or "str" in q or "prefix" in q: return "multi_sz" if t == "REG_MULTI_SZ" else "sz"
    return "sz" if t == "REG_SZ" else "dword"

def good_value(q):
    if "kv" in q: return ", ".join(f"{a}={b}" for a, b in sorted(q["kv"].items()))
    if "prefix" in q: return q["prefix"] + " Further text."
    if "str" in q: return q["str"].split() if reg_type(q) == "multi_sz" else q["str"]
    v = q["any"][0] if "any" in q else q["min"] if "min" in q else q["max"]
    return str(v) if reg_type(q) == "sz" else v

def bad_value(q):
    if "kv" in q: return "RequireIntegrity=0, RequireMutualAuthentication=0"
    if "prefix" in q: return "unrelated text"
    if "str" in q: return ["wrong"] if reg_type(q) == "multi_sz" else "wrong"
    if "any" in q: v = max(q["any"]) + 17
    elif "min" in q: v = q["min"] - 1 if q["min"] > 0 else None
    else: v = 0 if q.get("nonzero") else q["max"] + 1
    if v is None: return None
    return str(v) if reg_type(q) == "sz" else v

class Host:
    def __init__(self, platform, role=None):
        self.platform = platform; self.role = DEFAULT_ROLE[platform] if role is None else role
        self.domain = self.role in (1, 3, 4, 5)
        self.reg = {}; self.inf = {"System Access": {}, "Kerberos Policy": {}, "Privilege Rights": {}, "Event Audit": {}}
        self.audit = {}; self.features = []; self.services = []; self.fw = {}; self.fwrules = []; self.bde = None; self.defender_status = {}; self.defender_pref = {}
        self.tpm = {}; self.secureboot = "True"; self.volumes = []; self.users = []; self.groups = []; self.gpos = []; self.os = {}; self.collected_at = "2026-12-01T12:00:00"
        self.extra_reg_text = ""; self.extra_files = {}
    def clone(self): return copy.deepcopy(self)
    # registry
    def key(self, hive, path): return self.reg.setdefault((hive, path.lower()), {"hive": hive, "path": path, "values": {}})
    def setv(self, hive, path, name, value, kind): self.key(hive, path)["values"][name] = (kind, value)
    def delv(self, hive, path, name): self.key(hive, path)["values"].pop(name, None)
    def pset(self, section, key, value): self.inf[section][key] = value

def tok(name, domain_joined=True):
    low = name.strip().lower()
    if low in sids.NAME_TO_SID: return "*" + sids.NAME_TO_SID[low]
    if low in sids.DOMAIN_RID: return f"*{DOMAIN}-{sids.DOMAIN_RID[low]}"
    return name

def applies(k, host):
    r = k.get("role")
    return not (r == "dc" and host.role not in (4, 5)) and not (r == "member" and host.role not in (3, 2))

def baseline(platform, role=None):
    h = Host(platform, role); server = platform.startswith("win20")
    h.os = {"ProductName": W.PLATFORM_LABEL[platform], "EditionID": "ServerStandard" if server else "Enterprise", "DisplayVersion": "23H2", "BuildNumber": str(CLIENT_BUILD[platform]), "UBR": "4000",
            "Version": f"10.0.{CLIENT_BUILD[platform]}", "OSArchitecture": "64-bit", "ProductType": "3" if server and h.role in (2, 3) else "2" if server else "1", "DomainRole": str(h.role),
            "PartOfDomain": str(h.domain), "Domain": "example.test" if h.domain else "WORKGROUP", "BiosFirmwareType": "Uefi", "Hostname": "HOST01"}
    if server and h.role in (4, 5): h.os["ProductType"] = "2"
    for key in json.load(open(os.path.join(ROOT, "app/compliance/wincfg/regkeys.json"))):
        hive, _, path = key.partition("\\"); h.key(hive, path)
    seen = set()
    for prof in ("stig", "stig_fw", "stig_av", "cis_l2", "mmit"):
        for cid in W.controls_for(prof, platform):
            if cid in seen: continue
            seen.add(cid); k = W.CONTROLS[cid]
            if applies(k, h): satisfy(h, cid, k)
    # platform facts that the hand checks read
    h.features = [("Printing-PrintToPDFServices-Features", "Enabled"), ("Microsoft-Windows-Subsystem-Linux", "Disabled"), ("TelnetClient", "Disabled"), ("SMB1Protocol", "Disabled"), ("MicrosoftWindowsPowerShellV2", "Disabled"),
                  ("Web-Ftp-Server", "Available"), ("SNMP", "Disabled")]
    need = sorted({W.CONTROLS[c]["spec"]["service"] for c in W.CONTROLS if W.CONTROLS[c]["kind"] == "hand" and W.CONTROLS[c]["spec"]["check"] == "service_disabled"})
    h.services = [(n, "Disabled", "Stopped", "LocalSystem") for n in need] + [ ("wuauserv", "Manual", "Running", "LocalSystem"), ("W32Time", "Manual", "Running", "NT AUTHORITY\\LocalService")]
    h.fw = {p: {"Name": p, "Enabled": "True", "DefaultInboundAction": "Block", "DefaultOutboundAction": "Allow", "AllowInboundRules": "NotConfigured", "LogAllowed": "True", "LogBlocked": "True",
                "LogFileName": "%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log", "LogMaxSizeKilobytes": "16384"} for p in ("Domain", "Private", "Public")}
    h.bde = [{"mount": "C:", "label": "OSDisk", "kind": "OS Volume", "conversion": "Fully Encrypted", "protection": "Protection On", "method": "XTS-AES 256", "protectors": ["TPM", "Numerical Password"]}]
    h.defender_status = {"AMServiceEnabled": "True", "AntivirusEnabled": "True", "AntispywareEnabled": "True", "RealTimeProtectionEnabled": "True", "BehaviorMonitorEnabled": "True", "IoavProtectionEnabled": "True",
                         "NISEnabled": "True", "OnAccessProtectionEnabled": "True", "AntivirusSignatureAge": "1", "AMProductVersion": "4.18.0.0", "AMRunningMode": "Normal", "IsTamperProtected": "True"}
    h.defender_pref = {"DisableRealtimeMonitoring": "False", "DisableIOAVProtection": "False", "DisableBehaviorMonitoring": "False", "DisableScriptScanning": "False", "DisableArchiveScanning": "False", "MAPSReporting": "2",
                       "SubmitSamplesConsent": "1", "PUAProtection": "1", "CloudBlockLevel": "2", "EnableNetworkProtection": "1", "EnableControlledFolderAccess": "0", "SignatureUpdateInterval": "8"}
    h.tpm = {"TpmPresent": "True", "TpmReady": "True", "TpmEnabled": "True", "TpmActivated": "True", "ManufacturerVersion": "7.2.2.1"}
    h.volumes = [("C", "NTFS", "Fixed"), ("D", "ReFS", "Fixed"), ("E", "", "CD-ROM")]
    h.users = [("Administrator", "True", "True", "2026-12-20T00:00:00", "2026-11-20T09:00:00", "2026-11-28T10:00:00", f"{LOCAL}-500"), ("Guest", "False", "False", "", "", "", f"{LOCAL}-501"),
               ("DefaultAccount", "False", "False", "", "", "", f"{LOCAL}-503"), ("WDAGUtilityAccount", "False", "True", "2027-01-01T00:00:00", "2026-10-01T00:00:00", "", f"{LOCAL}-504")]
    h.groups = [("Administrators", "HOST01\\Administrator", "User", "Local", f"{LOCAL}-500"), ("Users", "NT AUTHORITY\\INTERACTIVE", "Group", "Local", "S-1-5-4")]
    h.gpos = ["Example Baseline Policy"]
    h.key("HKLM", "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters")["values"].update({"Type": ("sz", "NTP"), "NtpServer": ("sz", "time.example.test,0x9")})
    h.key("HKLM", "SOFTWARE\\Microsoft\\Policies\\LAPS")["values"].update({"BackupDirectory": ("dword", 2), "PasswordLength": ("dword", 20), "PasswordAgeDays": ("dword", 30), "PasswordComplexity": ("dword", 4)})
    return h

def satisfy(h, cid, k):
    kind, s = k["kind"], k.get("spec") or {}
    if kind == "reg":
        for q in s["reqs"]:
            if q.get("absent_ok") and "any" in q and q["any"] == [0] and False: continue
            h.setv(q["hive"], q["path"], q["name"], good_value(q), reg_type(q))
    elif kind == "legal_text": h.setv("HKLM", s["path"], s["name"], s["prefix"] + " More text follows.", "sz")
    elif kind == "legal_caption": h.setv("HKLM", s["path"], s["name"], s["options"][0], "sz")
    elif kind == "audit": h.audit[re.sub(r"^Audit\s+(?=Audit )", "", s["subcategory"])] = "Success and Failure"
    elif kind == "policy": h.pset(s.get("section", "System Access"), s["key"], good_policy(s))
    elif kind == "userright": h.inf["Privilege Rights"][s["right"]] = good_right(h, s)

def good_policy(s):
    op, v = s["op"], s["value"]
    if s["op"] == "renamed": return '"RenamedAccount"'
    if op == "range": return str(v[0] + 1 if v[1] > v[0] else v[0])
    if op == ">=": return str(v)
    if op == "<=": return str(v)
    return str(v)

def good_right(h, s):
    mode = s["mode"]
    if mode == "none": return []
    if mode == "only": return [tok(p["name"].split("|")[0]) for p in s["principals"]]
    toks = [tok(p["name"].split("|")[0]) for p in s["principals"] if (not p.get("domain_only") or h.domain)]
    if not h.domain and s.get("nondomain") == "none": return []
    return toks

# ---------------------------------------------------------------- the failing edit
def violate(h, cid):
    k = W.CONTROLS[cid]; kind, s = k["kind"], k.get("spec") or {}
    if kind == "reg":
        q = s["reqs"][0]; bv = bad_value(q)
        if bv is None: h.delv(q["hive"], q["path"], q["name"])
        else: h.setv(q["hive"], q["path"], q["name"], bv, reg_type(q))
    elif kind == "legal_text": h.setv("HKLM", s["path"], s["name"], "unrelated text", "sz")
    elif kind == "legal_caption": h.setv("HKLM", s["path"], s["name"], "Welcome", "sz")
    elif kind == "audit": h.audit[re.sub(r"^Audit\s+(?=Audit )", "", s["subcategory"])] = "No Auditing"
    elif kind == "policy":
        sec = s.get("section", "System Access"); op, val = s["op"], s["value"]
        if op == ">=": v = "1" if s.get("zero_ok") else "0"
        elif op == "<=": v = "0" if s.get("nonzero") else str(val + 400)
        elif op == "range": v = "0"
        elif op == "renamed": v = '"' + val + '"'
        else: v = str(1 - val if val in (0, 1) else val + 1)
        h.pset(sec, s["key"], v)
    elif kind == "userright":
        cur = h.inf["Privilege Rights"].get(s["right"], []); mode = s["mode"]
        if mode in ("none", "only"): h.inf["Privilege Rights"][s["right"]] = cur + ["*" + DOMAIN + "-1234"]
        else: h.inf["Privilege Rights"][s["right"]] = []
    elif kind == "orphan_sids": h.inf["Privilege Rights"]["SeBackupPrivilege"] = h.inf["Privilege Rights"].get("SeBackupPrivilege", []) + ["*" + LOCAL + "-1999"]
    elif kind == "hand": violate_hand(h, s)
    elif kind == "fact": violate_fact(h, s)
    else: raise KeyError(cid)

def violate_hand(h, s):
    c = s["check"]
    if c == "feature_absent": h.features.append((s["features"][0], "Enabled"))
    elif c == "service_disabled": h.services = [(n, "Auto" if n == s["service"] else m, st, a) for n, m, st, a in h.services if True]
    elif c == "firewall_all_on": h.fw["Public"]["Enabled"] = "False"
    elif c == "firewall_inbound": h.fwrules = [("Remote Management (example)", "Domain", "Remote Management")]
    elif c == "tpm_ready": h.tpm["TpmReady"] = "False"
    elif c == "uefi": h.os["BiosFirmwareType"] = "Bios"
    elif c == "secure_boot": h.secureboot = "False"
    elif c == "ntfs_volumes": h.volumes.append(("F", "FAT32", "Fixed"))
    elif c == "bitlocker_all": h.bde[0]["protection"] = "Protection Off"
    elif c == "os_edition": h.os["EditionID"] = "Professional"
    elif c == "servicing_level": h.os["BuildNumber"] = "10240"
    elif c == "antivirus": h.defender_status["RealTimeProtectionEnabled"] = "False"
    elif c == "accounts_pw_required": h.users[0] = h.users[0][:2] + ("False",) + h.users[0][3:]
    elif c == "accounts_pw_expire": h.users[0] = h.users[0][:3] + ("",) + h.users[0][4:]
    elif c == "admin_pw_age": h.users[0] = h.users[0][:4] + ("2020-01-01T00:00:00",) + h.users[0][5:]
    elif c == "accounts_unused": h.users.append(("olduser", "True", "True", "2027-01-01T00:00:00", "2025-01-01T00:00:00", "2025-01-02T00:00:00", f"{LOCAL}-1001"))
    elif c == "no_local_users_on_domain": h.users.append(("localuser", "True", "True", "2027-01-01T00:00:00", "2026-11-25T00:00:00", "2026-11-28T00:00:00", f"{LOCAL}-1002"))
    elif c == "group_roster": h.groups.append((s["group"], "HOST01\\intruder", "User", "Local", f"{LOCAL}-1003"))
    elif c == "ntp_source": h.key("HKLM", "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters")["values"].update({"Type": ("sz", "NTP"), "NtpServer": ("sz", "time.bad.test,0x9")})
    elif c == "portproxy_none": h.key("HKLM", "SYSTEM\\CurrentControlSet\\Services\\PortProxy")["values"]["x"] = ("sz", "1"); h.key("HKLM", "SYSTEM\\CurrentControlSet\\Services\\PortProxy\\v4tov4\\tcp")["values"]["0.0.0.0/8080"] = ("sz", "192.0.2.10/80")
    elif c == "gpo_managed": h.gpos = []
    elif c == "laps":
        v = h.key("HKLM", "SOFTWARE\\Microsoft\\Policies\\LAPS")["values"]
        v.update({"enabled": {"BackupDirectory": ("dword", 0)}, "length": {"PasswordLength": ("dword", 8)}, "age": {"PasswordAgeDays": ("dword", 90)}, "complexity": {"PasswordComplexity": ("dword", 1)}}[s["item"]])
    else: raise KeyError(c)

def violate_fact(h, s):
    role, key = s["role"], s["key"]; want = s["value"]
    bad = "False" if want is True else "True" if want is False else "Allow" if isinstance(want, str) else str(0 if s["op"] == ">=" else want + 50)
    if role == "firewall": h.fw[s["match"][1]][key] = bad
    elif role == "defender_status": h.defender_status[key] = bad
    else: h.defender_pref[key] = bad

# ---------------------------------------------------------------- render to files
def hexlines(b, indent="  "):
    items = [f"{x:02x}" for x in b]; out, cur = [], []
    for i in items:
        cur.append(i)
        if len(cur) >= 25: out.append(",".join(cur) + ",\\"); cur = []
    out.append(",".join(cur)); return ("\r\n" + indent).join(out)

def reg_line(name, kind, value):
    n = '@' if name == "" else '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if kind == "dword": return f"{n}=dword:{int(value) & 0xffffffff:08x}"
    if kind == "sz": return f'{n}="' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'
    if kind == "multi_sz": return f"{n}=hex(7):" + hexlines(("\x00".join(value) + "\x00\x00").encode("utf-16-le"))
    raise ValueError(kind)

HIVE_FULL = {"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER"}
def render(h, utf16=True):
    f = {}
    keys = sorted(h.reg.values(), key=lambda e: (e["hive"], e["path"].lower()))
    # one export per root key: a root exports itself and every key below it that the host defines
    roots = [e for e in keys if (e["hive"], e["path"].lower()) in {(x["hive"], x["path"].lower()) for x in keys}]
    n = 0
    top = []
    for e in roots:
        if any(o is not e and o["hive"] == e["hive"] and e["path"].lower().startswith(o["path"].lower() + "\\") for o in roots): continue
        top.append(e)
    for e in top:
        n += 1; lines = ["Windows Registry Editor Version 5.00", ""]
        sub = [o for o in roots if o["hive"] == e["hive"] and (o["path"].lower() == e["path"].lower() or o["path"].lower().startswith(e["path"].lower() + "\\"))]
        for o in sub:
            lines.append(f"[{HIVE_FULL[o['hive']]}\\{o['path']}]")
            lines.extend(reg_line(nm, kd, vl) for nm, (kd, vl) in sorted(o["values"].items(), key=lambda x: x[0].lower())); lines.append("")
        slug = re.sub(r"[^A-Za-z0-9]+", "-", e["hive"] + "-" + e["path"]).strip("-")[:60]
        txt = "\r\n".join(lines) + "\r\n"; f[f"reg/{n:03d}-{slug}.reg"] = txt.encode("utf-16") if utf16 else txt.encode("utf-8")
    f["reg/index.txt"] = b"ABSENT HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\LAPS\\Config\n"
    # secedit.inf
    L = ["[Unicode]", "Unicode=yes", "[System Access]"] + [f"{k} = {v}" for k, v in h.inf["System Access"].items()]
    L += ["[Event Audit]"] + [f"{k} = {v}" for k, v in h.inf["Event Audit"].items()]
    if h.role in (4, 5) or h.inf["Kerberos Policy"]: L += ["[Kerberos Policy]"] + [f"{k} = {v}" for k, v in h.inf["Kerberos Policy"].items()]
    L += ["[Registry Values]", "[Privilege Rights]"] + [f"{k} = {','.join(v)}" for k, v in sorted(h.inf["Privilege Rights"].items()) if v] + ["[Version]", 'signature="$CHICAGO$"', "Revision=1"]
    t = "\r\n".join(L) + "\r\n"; f["secedit.inf"] = t.encode("utf-16") if utf16 else t.encode("utf-8")
    # auditpol
    cats = ["Credential Validation", "User Account Management", "Process Creation", "Logon"]
    names = sorted(set(h.audit) | set(cats))
    f["auditpol.csv"] = ("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n" + "\r\n".join(
        f"HOST01,System,{n},{{0CCE9{i:03d}-69AE-11D9-BED3-505054503030}},{h.audit.get(n, 'No Auditing')}," for i, n in enumerate(names))).encode("utf-8")
    # gpresult
    gp = "".join(f"    <GPO><Name>{g}</Name><IsValid>true</IsValid></GPO>\r\n" for g in h.gpos)
    f["gpresult.xml"] = ('<?xml version="1.0" encoding="utf-8"?>\r\n<Rsop>\r\n  <ComputerResults>\r\n' + gp + '  </ComputerResults>\r\n</Rsop>\r\n').encode("utf-8")
    # lists
    csv = lambda hdr, rows: (",".join(f'"{x}"' for x in hdr) + "\r\n" + "".join(",".join(f'"{x}"' for x in r) + "\r\n" for r in rows)).encode("utf-8")
    f["features.csv"] = csv(("Name", "State"), h.features); f["services.csv"] = csv(("Name", "StartMode", "State", "StartName"), h.services)
    f["volumes.csv"] = csv(("DriveLetter", "FileSystem", "DriveType"), h.volumes)
    f["local-users.csv"] = csv(("Name", "Enabled", "PasswordRequired", "PasswordExpires", "PasswordLastSet", "LastLogon", "SID"), h.users)
    f["local-groups.csv"] = csv(("Group", "Member", "ObjectClass", "PrincipalSource", "SID"), h.groups)
    f["firewall-rules.csv"] = csv(("DisplayName", "Profile", "Group"), h.fwrules)
    kv = lambda d: ("\r\n".join(f"{k:<26}: {v}" for k, v in d.items()) + "\r\n").encode("utf-8")
    f["firewall.txt"] = "\r\n".join("\r\n".join(f"{k:<22}: {v}" for k, v in h.fw[p].items()) + "\r\n" for p in h.fw).encode("utf-8")
    f["defender-status.txt"] = kv(h.defender_status); f["defender-preferences.txt"] = kv(h.defender_pref); f["tpm.txt"] = kv(h.tpm)
    f["secureboot.txt"] = f"SecureBoot : {h.secureboot}\r\n".encode("utf-8"); f["os.txt"] = kv(h.os)
    f["collector.txt"] = f"ToolVersion : b64-windows-1\r\nCollectedAt : {h.collected_at}\r\nMode : read-only\r\n".encode("utf-8")
    bl = ["BitLocker Drive Encryption: Configuration Tool version 10.0.20348", "Copyright (C) 2013 Microsoft Corporation. All rights reserved.", "", "Disk volumes that can be protected with", "BitLocker Drive Encryption:"]
    for v in h.bde or []:
        bl += [f"Volume {v['mount']} [{v['label']}]", f"[{v['kind']}]", "", f"    Size:                 126.00 GB", f"    BitLocker Version:    2.0", f"    Conversion Status:    {v['conversion']}",
               "    Percentage Encrypted: 100.0%", f"    Encryption Method:    {v['method']}", f"    Protection Status:    {v['protection']}", "    Lock Status:          Unlocked", "    Identification Field: None", "    Key Protectors:"]
        bl += [f"        {p}" for p in v["protectors"]] or ["        None Found"]
        bl.append("")
    f["bitlocker-status.txt"] = ("\r\n".join(bl) + "\r\n").encode("utf-8")
    return f

def write_dir(files, root):
    for n, d in files.items():
        p = os.path.join(root, n); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "wb").write(d)

def zip_bytes(files):
    import io, zipfile
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in sorted(files.items()):
            zi = zipfile.ZipInfo(n, (2026, 12, 1, 0, 0, 0)); zi.compress_type = zipfile.ZIP_DEFLATED; z.writestr(zi, d)
    return bio.getvalue()

def write_zip(files, path):
    open(path, "wb").write(zip_bytes(files))

def bundle(host_or_files):
    from app.compliance.wincfg import bundle as BU
    return BU.from_zip(zip_bytes(host_or_files if isinstance(host_or_files, dict) else render(host_or_files)))

def write_tar(files, path):
    import io, tarfile
    with tarfile.open(path, "w:gz") as t:
        for n, d in sorted(files.items()):
            ti = tarfile.TarInfo("host-bundle/" + n); ti.size = len(d); ti.mtime = 0; t.addfile(ti, io.BytesIO(d))

if __name__ == "__main__":
    import argparse; ap = argparse.ArgumentParser(); ap.add_argument("--write", required=True); ap.add_argument("--platform", default="win2022"); ap.add_argument("--role", type=int)
    a = ap.parse_args(); write_dir(render(baseline(a.platform, a.role)), a.write); print("wrote", a.write)
