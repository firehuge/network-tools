"""LDAP / Active Directory login. Enable in Settings and `pip install ldap3`.
Settings: ldap_url (ldaps://dc.example.com:636), ldap_user_dn_format ({username}@example.com or CN={username},OU=Users,DC=example,DC=com),
ldap_base_dn, ldap_group_map JSON (legacy: {"CN=NetEng,OU=Groups,DC=example,DC=com": "Network"}), ldap_ca_file (PEM to trust for LDAPS),
ldap_nested ("on" default: expand nested groups with the AD in-chain rule 1.2.840.113556.1.4.1941; direct memberOf otherwise).
Group -> role/customer mapping lives on Admin -> Access & roles (see app/p4/rbac.py). Accounts whose groups map to nothing are denied
unless Access & roles allows the least-privilege portal default.
A directory login never takes over a local or SSO account with the same username."""
import json, ssl
from .db import q, ex, hashpw
import secrets

IN_CHAIN = "1.2.840.113556.1.4.1941"

def _esc(v):
    return "".join("\\%02x" % ord(c) if c in "\\*()\x00" else c for c in v)

def _server(s):
    from ldap3 import Server, Tls, ALL
    tls = None
    if s["ldap_url"].lower().startswith("ldaps"):
        ca = s.get("ldap_ca_file") or None
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=ca) if ca else Tls(validate=ssl.CERT_REQUIRED)
    return Server(s["ldap_url"], get_info=ALL, tls=tls, connect_timeout=8)

def ldap_groups(conn, s, entry_dn, member_of):
    """Group DNs for a user: direct memberOf, plus nested groups through the AD in-chain matching rule when ldap_nested is on."""
    from ldap3 import SUBTREE
    dns = list(member_of)
    if (s.get("ldap_nested") or "on") != "off" and entry_dn:
        try:
            if conn.search(s.get("ldap_base_dn", ""), f"(&(objectClass=group)(member:{IN_CHAIN}:={_esc(entry_dn)}))", SUBTREE, attributes=["distinguishedName"]):
                dns = sorted(set(dns) | {str(e.distinguishedName) for e in conn.entries})
        except Exception:
            pass   # not AD / rule unsupported: direct membership only
    return dns

def ldap_login(username, password):
    try:
        from ldap3 import Connection, SUBTREE
    except ImportError:
        return None
    s = {r["k"]: r["v"] for r in q("SELECT k,v FROM settings")}
    if not s.get("ldap_url") or not password or not username or len(username) > 128 or any(ch in username for ch in ',=+<>#;"*()\x00'): return None   # empty password = anonymous bind "success"; the rest would alter the bind DN or filter
    existing = q("SELECT * FROM users WHERE username=?", (username,), one=True)
    if existing and (existing.get("source") or "local") != "ldap":
        return None   # never let a directory account take over a local/SSO account with the same username
    try:
        conn = Connection(_server(s), user=s.get("ldap_user_dn_format", "{username}").format(username=username), password=password, receive_timeout=10)
        if not conn.bind(): return None
    except Exception:
        return None
    gmap = json.loads(s.get("ldap_group_map") or "{}"); legacy = set()
    conn.search(s.get("ldap_base_dn", ""), f"(sAMAccountName={_esc(username)})", SUBTREE, attributes=["memberOf", "displayName", "mail", "distinguishedName"])
    name = mail = ""; dns = []
    if conn.entries:
        e = conn.entries[0]; name = str(e.displayName) if "displayName" in e else ""; mail = str(e.mail) if "mail" in e else ""
        dns = ldap_groups(conn, s, str(e.entry_dn), list(e.memberOf.values) if "memberOf" in e else [])
        for dn in dns:
            if dn in gmap: legacy.add(gmap[dn])
    cns = [d.split(",")[0][3:] for d in dns if d.upper().startswith("CN=")]
    from .p4 import rbac as _rbac
    try:
        plan = _rbac.idp_plan(dns + cns, ",".join(sorted(legacy)))
    except Exception:
        if existing: _rbac.revoke_idp_access(username)
        return None
    groups = ",".join(sorted(plan["groups"]))
    if existing: ex("UPDATE users SET groups=?, name=?, email=?, source='ldap' WHERE id=?", (groups, name, mail, existing["id"]))
    else: ex("INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES(?,?,?,?,?,'ldap')", (username, hashpw(secrets.token_hex(16)), name, mail, groups))
    _rbac.idp_apply(username, plan, "ldap")
    return q("SELECT * FROM users WHERE username=?", (username,), one=True)
