"""LDAP / Active Directory login (stub-ready). Enable in Settings and `pip install ldap3`.
Settings used: ldap_url (ldaps://dc.example.mil:636), ldap_user_dn_format ({username}@example.mil or CN={username},OU=Users,DC=example,DC=mil),
ldap_base_dn, ldap_group_map JSON e.g. {"CN=NetEng,OU=Groups,DC=example,DC=mil": "Network", "CN=ISSO,...": "ISSO"}."""
import json
from .db import q, ex, hashpw
import secrets

def ldap_login(username, password):
    try:
        from ldap3 import Server, Connection, ALL, SUBTREE
    except ImportError:
        return None
    s = {r["k"]: r["v"] for r in q("SELECT k,v FROM settings")}
    if not s.get("ldap_url") or not password: return None
    conn = Connection(Server(s["ldap_url"], get_info=ALL), user=s.get("ldap_user_dn_format", "{username}").format(username=username), password=password)
    if not conn.bind(): return None
    gmap = json.loads(s.get("ldap_group_map") or "{}"); groups = set()
    conn.search(s.get("ldap_base_dn", ""), f"(sAMAccountName={username})", SUBTREE, attributes=["memberOf", "displayName", "mail"])
    name = mail = ""
    if conn.entries:
        e = conn.entries[0]; name = str(e.displayName); mail = str(e.mail)
        for dn in e.memberOf.values if "memberOf" in e else []:
            if dn in gmap: groups.add(gmap[dn])
    groups = ",".join(sorted(groups)) or "Customer"
    u = q("SELECT * FROM users WHERE username=?", (username,), one=True)
    if u and (u.get("source") or "local") != "ldap":
        return None   # a directory account never takes over a local or SSO account with the same username
    if u: ex("UPDATE users SET groups=?, name=?, email=?, source='ldap' WHERE id=?", (groups, name, mail, u["id"]))
    else: ex("INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES(?,?,?,?,?,'ldap')", (username, hashpw(secrets.token_hex(16)), name, mail, groups))
    return q("SELECT * FROM users WHERE username=?", (username,), one=True)
