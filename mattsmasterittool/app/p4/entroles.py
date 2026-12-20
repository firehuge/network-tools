"""Enterprise business roles (E-00) referenced defensively by the E-01 / E-06 / E-07 / E-11 modules.

The roles PR adds the groups BD, Proposal, Pricing, Contracts, Executive, FSO and TimeApprover to db.GROUPS. Until a group
exists there, nobody can hold it, so each check falls back to an existing group instead of failing open or locking everyone out:
  * access checks (has_role) fall back to the existing group listed in FALLBACK;
  * signer checks (can_sign) fall back to the ISSO (or a global administrator), never to the requester.
Once the roles PR lands, the real group is used and the fallback switches off by itself (provisioned() turns True)."""
from .. import db

ENTERPRISE = ("BD", "Proposal", "Pricing", "Contracts", "Executive", "FSO", "TimeApprover")
FALLBACK = {"BD": ("Finance", "PM"), "Proposal": ("Finance", "PM"), "Pricing": ("Finance",), "Contracts": ("Finance", "ISSO"),
            "Executive": ("ISSO",), "FSO": ("ISSO",), "TimeApprover": ("PM",), "IT review": ("Network", "Server", "ISSO")}
SIGN_FALLBACK = {"IT review": ("Network", "Server", "ISSO")}   # every other unprovisioned signer role falls back to ISSO
DEFAULT_SIGNER = ("ISSO",)


def provisioned(role):
    return role in (getattr(db, "GROUPS", None) or ())


def groups(u):
    return set((u or {}).get("group_list") or db.canon_groups((u or {}).get("groups") or ""))


def is_admin(u):
    return bool((u or {}).get("is_platform_admin") or (u or {}).get("is_admin"))


def is_customer(u):
    try:
        from .. import nav
        return bool(nav.is_customer_only(u))
    except Exception:
        return True


def staff(u):
    """Provider-side staff (or a global administrator). Customer-side accounts are never staff."""
    if is_admin(u): return True
    if not u or is_customer(u): return False
    if u.get("rbac_side") in ("msp", "customer"): return u["rbac_side"] == "msp"
    try:
        from . import tenancy
        return bool(tenancy._rbac_side(u["username"])[0])
    except Exception:
        return False


def has_role(u, *roles):
    """Access check. True for a global admin, a holder of any role, or (while a role is not provisioned) a holder of its fallback group."""
    if is_admin(u): return True
    if not staff(u): return False
    g = groups(u)
    for r in roles:
        if r in g: return True
        if not provisioned(r) and set(FALLBACK.get(r, ())) & g: return True
    return False


def can_sign(u, role):
    """Signer check for an approval step owned by role. Separation of duties is checked by the caller."""
    if is_admin(u): return True
    if not staff(u): return False
    g = groups(u)
    if role in g: return True
    if provisioned(role): return False
    return bool(set(SIGN_FALLBACK.get(role, DEFAULT_SIGNER)) & g)


def label(role):
    if provisioned(role): return role
    fb = SIGN_FALLBACK.get(role, DEFAULT_SIGNER)
    return f"{role} (signed by {' / '.join(fb)} until the {role} group exists)"


def holders(role):
    """Usernames who can sign for role (real holders, or the fallback group while the role is missing)."""
    want = {role} if provisioned(role) else set(SIGN_FALLBACK.get(role, DEFAULT_SIGNER))
    out = []
    for r in db.q("SELECT username, groups, platform_admin FROM users WHERE COALESCE(active,1)=1"):
        if set(db.canon_groups(r["groups"] or "")) & want: out.append(r["username"])
    return out
