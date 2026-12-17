"""Well-known Windows SIDs and account names used to compare user-right assignments (names are matched case-insensitively; no lookups, no network)."""
from __future__ import annotations
import re

WELL_KNOWN = {
    "S-1-1-0": "Everyone", "S-1-5-4": "Interactive", "S-1-5-6": "Service", "S-1-5-7": "Anonymous Logon", "S-1-5-9": "Enterprise Domain Controllers", "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE", "S-1-5-32-544": "Administrators", "S-1-5-32-545": "Users", "S-1-5-32-546": "Guests",
    "S-1-5-32-547": "Power Users", "S-1-5-32-551": "Backup Operators", "S-1-5-32-555": "Remote Desktop Users", "S-1-5-32-568": "IIS_IUSRS", "S-1-5-113": "Local account",
    "S-1-5-114": "Local account and member of Administrators group", "S-1-5-90-0": "Window Manager\\Window Manager Group", "S-1-5-83-0": "NT VIRTUAL MACHINE\\Virtual Machines",
    "S-1-5-32-559": "Performance Log Users", "S-1-5-32-558": "Performance Monitor Users",
    "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators", "S-1-5-32-550": "Print Operators", "S-1-5-32-552": "Replicators", "S-1-5-32-554": "Pre-Windows 2000 Compatible Access",
    "S-1-5-32-556": "Network Configuration Operators", "S-1-5-32-557": "Incoming Forest Trust Builders", "S-1-5-32-560": "Windows Authorization Access Group", "S-1-5-32-561": "Terminal Server License Servers",
    "S-1-5-32-562": "Distributed COM Users", "S-1-5-32-569": "Cryptographic Operators", "S-1-5-32-573": "Event Log Readers", "S-1-5-32-574": "Certificate Service DCOM Access",
    "S-1-5-32-575": "RDS Remote Access Servers", "S-1-5-32-576": "RDS Endpoint Servers", "S-1-5-32-577": "RDS Management Servers", "S-1-5-32-578": "Hyper-V Administrators",
    "S-1-5-32-579": "Access Control Assistance Operators", "S-1-5-32-580": "Remote Management Users", "S-1-5-32-583": "Storage Replica Administrators", "S-1-5-80-0": "NT SERVICE\\ALL SERVICES"}
NAME_TO_SID = {v.lower(): k for k, v in WELL_KNOWN.items()}
NAME_TO_SID.update({"service": "S-1-5-6", "local service": "S-1-5-19", "network service": "S-1-5-20", "nt authority\\system": "S-1-5-18", "nt authority\\local service": "S-1-5-19",
                    "nt authority\\network service": "S-1-5-20", "nt authority\\authenticated users": "S-1-5-11", "builtin\\administrators": "S-1-5-32-544", "builtin\\users": "S-1-5-32-545",
                    "builtin\\guests": "S-1-5-32-546", "builtin\\remote desktop users": "S-1-5-32-555", "system": "S-1-5-18", "guests group": "S-1-5-32-546"})
DOMAIN_RID = {"enterprise admins": 519, "domain admins": 512, "domain users": 513, "domain guests": 514, "domain controllers": 516, "schema admins": 518, "enterprise key admins": 527}
LOCAL_RID = {"administrator": 500, "guest": 501, "defaultaccount": 503, "wdagutilityaccount": 504}
SID_RX = re.compile(r"^\*?(S-1-\d+(?:-\d+)+)$")
DOM_RX = re.compile(r"^S-1-5-21-\d+-\d+-\d+-(\d+)$")

def key_of(token, local_prefix=None, names=None):
    """Canonical principal key: a fixed SID string, 'domain:<rid>', 'local:<rid>', 'local-name:<name>' or 'name:<lower>'. names: {lower account name: sid} of the local accounts."""
    t = str(token).strip().strip('"')
    m = SID_RX.match(t)
    if m:
        sid = m.group(1); d = DOM_RX.match(sid)
        if d:
            pref = sid.rsplit("-", 1)[0]
            return ("local:" if local_prefix and pref == local_prefix else "domain:") + d.group(1)
        return sid
    low = t.lower()
    low2 = re.sub(r"^[^\\]+\\", "", low) if "\\" in low and low not in NAME_TO_SID else low
    if low in NAME_TO_SID: return NAME_TO_SID[low]
    if low2 in DOMAIN_RID and low2 not in (names or {}): return "domain:%d" % DOMAIN_RID[low2]
    if names and low2 in names: return key_of(names[low2], local_prefix, None)
    if low2 in LOCAL_RID: return "local:%d" % LOCAL_RID[low2]
    return "name:" + low2

def label_of(key, names_by_sid=None):
    if key in WELL_KNOWN: return WELL_KNOWN[key]
    if key.startswith("domain:"):
        rid = int(key[7:]); return {v: k.title() for k, v in DOMAIN_RID.items()}.get(rid, "domain RID %d" % rid)
    if key.startswith("local:"):
        rid = int(key[6:]); return {v: k.title() for k, v in LOCAL_RID.items()}.get(rid, "local RID %d" % rid)
    return key[5:] if key.startswith("name:") else key
