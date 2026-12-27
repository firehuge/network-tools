"""SNMPv3-only credentials, migration, and poll gates.

v2c communities are never used for polling, discovery, topology, or port walks.
Existing plaintext communities are flagged, then nulled. Passphrases are
encrypted at rest with the key ring (cloud.enc -> keyvault) and never rendered back.
"""
from __future__ import annotations
import json

AUTH_CANON = {
    "SHA-256": "SHA256", "SHA256": "SHA256", "SHA2-256": "SHA256",
    "SHA-512": "SHA512", "SHA512": "SHA512", "SHA2-512": "SHA512",
    "SHA-1": "SHA", "SHA1": "SHA", "SHA": "SHA",
}
AUTH_LABEL = {"SHA256": "SHA-256", "SHA512": "SHA-512", "SHA": "SHA-1"}
PRIV_CANON = {
    "AES-128": "AES", "AES128": "AES", "AES": "AES",
    "AES-256": "AES256", "AES256": "AES256",
}
PRIV_LABEL = {"AES": "AES-128", "AES256": "AES-256"}
LEVELS = ("authPriv", "authNoPriv")  # never noAuthNoPriv
PREFERRED_AUTH = ("SHA256", "SHA512")

def migrate():
    """Record a flag for every row that still has a v2c community, then null plaintext.

    Does not delete the row or invent v3 credentials. Returns the number of
    assets whose community was retired this call (0 on later boots).
    """
    from .db import conn, ex, now
    n = 0
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(assets)")}
        if "snmp_needs_v3" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN snmp_needs_v3 INTEGER DEFAULT 0")
        if "snmp_had_v2c" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN snmp_had_v2c INTEGER DEFAULT 0")
        if "snmp_cred_id" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN snmp_cred_id INTEGER")
        if "snmp_v3" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN snmp_v3 TEXT")
        for col in ("snmp_trap_v3",):
            if col not in cols:
                c.execute(f"ALTER TABLE assets ADD COLUMN {col} TEXT")
        if "snmp_trap_cred_id" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN snmp_trap_cred_id INTEGER")
        if "snmp_login_failed" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN snmp_login_failed INTEGER DEFAULT 0")
        rows = c.execute(
            "SELECT id, snmp_v3 FROM assets WHERE snmp_community IS NOT NULL AND TRIM(snmp_community) != ''"
        ).fetchall()
        for aid, v3 in rows:
            has_v3 = 1 if (v3 or "").strip() else 0
            c.execute(
                "UPDATE assets SET snmp_had_v2c=1, snmp_needs_v3=?, snmp_community=NULL WHERE id=?",
                (0 if has_v3 else 1, aid),
            )
            n += 1
        # Vault / settings marker so operators can see the retired count after boot
        if n:
            prev = c.execute("SELECT v FROM settings WHERE k='snmp_v2c_migrated_count'").fetchone()
            total = n + (int(prev[0]) if prev and str(prev[0]).isdigit() else 0)
            c.execute(
                "INSERT INTO settings(k,v) VALUES('snmp_v2c_migrated_count', ?) "
                "ON CONFLICT(k) DO UPDATE SET v=?",
                (str(total), str(total)),
            )
            c.execute(
                "INSERT INTO settings(k,v) VALUES('snmp_v2c_migrated_at', ?) "
                "ON CONFLICT(k) DO UPDATE SET v=?",
                (now(), now()),
            )
        # PDU poll: same policy — flag, then null plaintext community
        pcols = {r[1] for r in c.execute("PRAGMA table_info(dcim_pdu_poll)")}
        if pcols:
            if "snmp_v3" not in pcols:
                c.execute("ALTER TABLE dcim_pdu_poll ADD COLUMN snmp_v3 TEXT")
            if "snmp_needs_v3" not in pcols:
                c.execute("ALTER TABLE dcim_pdu_poll ADD COLUMN snmp_needs_v3 INTEGER DEFAULT 0")
            if "snmp_had_v2c" not in pcols:
                c.execute("ALTER TABLE dcim_pdu_poll ADD COLUMN snmp_had_v2c INTEGER DEFAULT 0")
            pdus = c.execute(
                "SELECT pdu_id, snmp_v3 FROM dcim_pdu_poll WHERE community IS NOT NULL AND TRIM(community) != ''"
            ).fetchall()
            for pid, v3 in pdus:
                has_v3 = 1 if (v3 or "").strip() else 0
                c.execute(
                    "UPDATE dcim_pdu_poll SET snmp_had_v2c=1, snmp_needs_v3=?, community=NULL WHERE pdu_id=?",
                    (0 if has_v3 else 1, pid),
                )
    split_trap_only()
    return n

# ---------- poll login vs trap login ----------
# An asset keeps two SNMPv3 logins: the polling login (assets.snmp_v3 / assets.snmp_cred_id) and, separately, the login its
# traps are authenticated with (assets.snmp_trap_v3 / assets.snmp_trap_cred_id). A trap-only login is never used to poll.
TRAP_ONLY_USERS = {"mmittrap"}   # SNMPv3 users created on devices for sending traps only (lab trap profile "mmittrap")

def _is_trap_only(cfg, profile_name=None):
    names = {str((cfg or {}).get("user") or "").strip().lower(), str(profile_name or "").strip().lower()}
    return bool(names & TRAP_ONLY_USERS)

def poll_answered_recently(c, aid, hours=24) -> bool:
    """True if an SNMP poll of this asset answered within the last <hours> (metrics row with source 'snmp' that is
    neither a miss nor a login/read error). Used so a trap-named login that really works for polling keeps polling."""
    tabs = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "metrics" not in tabs: return False
    mc = {r[1] for r in c.execute("PRAGMA table_info(metrics)")}
    rows = (
        c.execute("SELECT raw FROM metrics WHERE asset_id=? AND source='snmp' AND COALESCE(rollup,0)=0 AND ts >= datetime('now','localtime',?)", (aid, f"-{int(hours)} hours")).fetchall()
        if "rollup" in mc else
        c.execute("SELECT raw FROM metrics WHERE asset_id=? AND source='snmp' AND ts >= datetime('now','localtime',?)", (aid, f"-{int(hours)} hours")).fetchall()
    )
    for (raw_,) in rows:
        try: d = json.loads(raw_ or "{}")
        except ValueError: continue
        if isinstance(d, dict) and not d.get("down") and not d.get("snmp_error"): return True
    return False

def _recent_answer(aid) -> bool:
    from .db import conn
    with conn() as c: return poll_answered_recently(c, aid)

def _poll_login_answers(aid, cfg, row) -> bool:
    """Proven poll login: the asset answered SNMP polls in the last 24 h, and either the saved polling login is this
    same user, or the asset has no polling login now (e.g. it was split off earlier) but this is its trap login."""
    if not _recent_answer(aid): return False
    cur = decrypt(row.get("snmp_v3")) if row.get("snmp_v3") else None
    if cur or row.get("snmp_cred_id"):
        return bool(cur) and (cur.get("user") or "") == (cfg.get("user") or "")
    from .db import q
    t = q("SELECT snmp_trap_v3 FROM assets WHERE id=?", (aid,), one=True) or {}
    tc = decrypt(t.get("snmp_trap_v3")) if t.get("snmp_trap_v3") else None
    return bool(tc) and (tc.get("user") or "") == (cfg.get("user") or "")

def split_trap_only():
    """One-time, idempotent: a stored polling login that is really a trap-only login (user or vault profile named
    mmittrap) moves to the trap-login columns, so the poller stops using it. The trap receiver reads the trap columns.
    Returns the number of assets moved."""
    from .db import conn, now
    moved = 0; kept = 0
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(assets)")}
        if "snmp_trap_v3" not in cols: return 0
        for aid, blob, cred in c.execute("SELECT id, snmp_v3, snmp_cred_id FROM assets WHERE (snmp_v3 IS NOT NULL AND snmp_v3!='') OR snmp_cred_id IS NOT NULL").fetchall():
            if blob:
                if not _is_trap_only(decrypt(blob)): continue
                if poll_answered_recently(c, aid):   # this login works for polling (e.g. vSRX): keep polling, also use for traps
                    c.execute("UPDATE assets SET snmp_trap_v3=COALESCE(snmp_trap_v3, ?) WHERE id=?", (blob, aid)); kept += 1; continue
                c.execute("UPDATE assets SET snmp_trap_v3=?, snmp_v3=NULL WHERE id=?", (blob, aid))
            else:
                row = c.execute("SELECT name, username, kind FROM vault_creds WHERE id=?", (cred,)).fetchone()
                if not row or row[2] != "snmp" or not _is_trap_only({"user": row[1]}, row[0]): continue
                if poll_answered_recently(c, aid):
                    c.execute("UPDATE assets SET snmp_trap_cred_id=COALESCE(snmp_trap_cred_id, ?) WHERE id=?", (cred, aid)); kept += 1; continue
                c.execute("UPDATE assets SET snmp_trap_cred_id=?, snmp_cred_id=NULL WHERE id=?", (cred, aid))
            moved += 1
        _settle_trap_only(c)
        if moved:
            c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"SNMPv3 trap-only login moved out of the polling login on {moved} asset(s); they are no longer polled with it"))
        if kept:
            c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"SNMPv3 trap login kept as the polling login on {kept} asset(s) because it answered SNMP polls in the last 24 h"))
    return moved

def _settle_trap_only(c):
    """Trap-only assets that nothing else monitors: clear a stale 'down' left by polling with the trap login and resolve
    their open DEVICE_DOWN alerts quietly (no DEVICE_RECOVERED alert). Idempotent."""
    from .db import now
    acols = {r[1] for r in c.execute("PRAGMA table_info(alerts)")}
    tabs = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    ac = {r[1] for r in c.execute("PRAGMA table_info(assets)")}
    if not {"snmp_trap_v3", "snmp_trap_cred_id", "snmp_cred_id"} <= ac: return
    agent_ids = {r[0] for r in c.execute("SELECT asset_id FROM agents WHERE revoked=0")} if "agents" in tabs else set()
    dev_ids = {r[0] for r in c.execute("SELECT asset_id FROM device_creds WHERE enabled=1 AND method IN ('api','ssh')")} if "device_creds" in tabs else set()
    cand_rows = (
        c.execute("SELECT id FROM assets WHERE ((snmp_trap_v3 IS NOT NULL AND snmp_trap_v3!='') OR snmp_trap_cred_id IS NOT NULL) AND (snmp_v3 IS NULL OR snmp_v3='') AND snmp_cred_id IS NULL AND COALESCE(demo,0)=0").fetchall()
        if "demo" in ac else
        c.execute("SELECT id FROM assets WHERE ((snmp_trap_v3 IS NOT NULL AND snmp_trap_v3!='') OR snmp_trap_cred_id IS NOT NULL) AND (snmp_v3 IS NULL OR snmp_v3='') AND snmp_cred_id IS NULL").fetchall()
    )
    for (aid,) in cand_rows:
        if aid in agent_ids or aid in dev_ids: continue
        c.execute("UPDATE assets SET status='unknown' WHERE id=? AND status IN ('down','up','warn')", (aid,))
        if {"asset_id", "resolved_ts"} <= acols:
            n = c.execute("UPDATE alerts SET resolved_ts=? WHERE asset_id=? AND kind='DEVICE_DOWN' AND resolved_ts IS NULL", (now(), aid)).rowcount
            if n: c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"asset {aid} is trap-only (Not polled): resolved {n} open DEVICE_DOWN alert(s) raised by polling with its trap login"))

def _norm(cfg):
    try: return normalize(cfg, allow_authnopriv_unacked=True)
    except ValueError: return None

def trap_cfg(a: dict) -> dict | None:
    """SNMPv3 login used to authenticate this asset's traps: its own trap login if saved, else its polling login
    (one login often serves both). Never used for polling."""
    if not a: return None
    blob = a.get("snmp_trap_v3")
    if blob:
        cfg = _norm(decrypt(blob))
        if cfg: return cfg
    cred = a.get("snmp_trap_cred_id")
    if cred:
        cfg = _vault_cfg(cred, a.get("org_id"))
        if cfg:
            cfg = _norm(cfg)
            if cfg: return cfg
    return asset_cfg(a)

def trap_only(a: dict) -> bool:
    """Has a trap login but no polling login."""
    return bool(a) and not can_poll(a) and bool(a.get("snmp_trap_v3") or a.get("snmp_trap_cred_id"))

def save_asset_trap_snmp(aid: int, f):
    """Save (or clear) the trap login only. Never touches the polling login."""
    from .db import q, ex
    row = q("SELECT snmp_trap_v3 FROM assets WHERE id=?", (aid,), one=True) or {}
    existing = decrypt(row.get("snmp_trap_v3")) if row.get("snmp_trap_v3") else {}
    if str(f.get("snmp_trap_clear") or "") in ("1", "on", "true"):
        ex("UPDATE assets SET snmp_trap_v3=NULL, snmp_trap_cred_id=NULL WHERE id=?", (aid,)); return None
    g = {"snmp_user": f.get("snmp_trap_user"), "snmp_sec_level": f.get("snmp_trap_sec_level"), "snmp_auth_proto": f.get("snmp_trap_auth_proto"),
         "snmp_auth_pass": f.get("snmp_trap_auth_pass"), "snmp_priv_proto": f.get("snmp_trap_priv_proto"), "snmp_priv_pass": f.get("snmp_trap_priv_pass"),
         "snmp_authnopriv_ack": f.get("snmp_trap_authnopriv_ack")}
    if not (g["snmp_user"] or "").strip() and not existing: return None
    cfg = from_form(g, existing)
    if cfg:
        ex("UPDATE assets SET snmp_trap_v3=? WHERE id=?", (encrypt(cfg), aid))
    return public_view(cfg) if cfg else None

def migrated_count():
    from .db import q
    row = q("SELECT v FROM settings WHERE k='snmp_v2c_migrated_count'", one=True)
    try:
        return int((row or {}).get("v") or 0)
    except (TypeError, ValueError):
        return 0

def needs_v3_assets():
    from .db import q
    return q(
        "SELECT id, name, ip, type, vendor, model, site, org_id, snmp_had_v2c, snmp_needs_v3 "
        "FROM assets WHERE COALESCE(snmp_needs_v3,0)=1 ORDER BY name"
    ) or []

def _strict_auth(a):
    """FIPS-strict: SHA-1 SNMPv3 authentication is refused (a security use of SHA-1)."""
    if a == "SHA":
        from . import fips
        fips.refuse_if_strict("SNMPv3 SHA-1 authentication (use SHA-256 or SHA-512)")
    return a

def canon_auth(v: str | None) -> str | None:
    if not v:
        return None
    s = str(v).strip().upper().replace("_", "-")
    if s in ("MD5", "HMAC-MD5", "HMACMD5"):
        raise ValueError("MD5 is not allowed. Use SHA-256 or SHA-512 (SHA-1 is legacy and warned).")
    key = s if s in AUTH_CANON else s.replace("HMAC", "")
    if key not in AUTH_CANON:
        # try compact
        key = s.replace("-", "")
        for src, dst in AUTH_CANON.items():
            if src.replace("-", "") == key:
                return _strict_auth(dst)
        raise ValueError(f"Unsupported auth protocol {v!r}. Use SHA-256, SHA-512, or SHA-1 (legacy).")
    return _strict_auth(AUTH_CANON[key])

def canon_priv(v: str | None) -> str | None:
    if not v:
        return None
    s = str(v).strip().upper().replace("_", "-")
    if "DES" in s and "AES" not in s:
        raise ValueError("DES is not allowed. Use AES-128 or AES-256.")
    if s in PRIV_CANON:
        return PRIV_CANON[s]
    key = s.replace("-", "")
    for src, dst in PRIV_CANON.items():
        if src.replace("-", "") == key:
            return dst
    raise ValueError(f"Unsupported privacy protocol {v!r}. Use AES-128 or AES-256.")

def normalize(cfg: dict, *, allow_authnopriv_unacked=False) -> dict:
    """Return a canonical v3 config or raise ValueError. Never accepts v2c / noAuthNoPriv / MD5 / DES."""
    if not cfg:
        raise ValueError("SNMPv3 settings are required")
    ver = str(cfg.get("version") or "3").lower().replace("snmp", "").lstrip("v")
    if ver in ("1", "2", "2c"):
        raise ValueError("SNMPv2c is not supported. Configure SNMPv3.")
    user = (cfg.get("user") or cfg.get("username") or cfg.get("v3_user") or "").strip()
    if not user:
        raise ValueError("SNMPv3 username is required")
    level = (cfg.get("sec_level") or cfg.get("security_level") or "authPriv").strip()
    if level in ("noAuthNoPriv", "noauthnopriv", "noAuth", "noauth"):
        raise ValueError("noAuthNoPriv is not allowed. Use authPriv (default) or authNoPriv with an explicit warning acknowledgement.")
    if level not in LEVELS:
        # tolerate common aliases
        low = level.lower().replace("-", "").replace("_", "")
        if low in ("authpriv", "priv", "authprivacy"):
            level = "authPriv"
        elif low in ("authnopriv", "auth"):
            level = "authNoPriv"
        else:
            raise ValueError("Security level must be authPriv (default) or authNoPriv.")
    if level == "authNoPriv" and not (allow_authnopriv_unacked or cfg.get("authnopriv_ack")):
        raise ValueError("authNoPriv is weaker than authPriv and must be acknowledged (traffic is not encrypted).")
    auth_proto = canon_auth(cfg.get("auth_proto") or cfg.get("auth_protocol") or "SHA256")
    auth_key = cfg.get("auth_key") or cfg.get("auth_pass") or cfg.get("auth_password") or ""
    if not str(auth_key):
        raise ValueError("Auth passphrase is required")
    if len(str(auth_key)) < 8:
        raise ValueError("Auth passphrase must be at least 8 characters")
    priv_proto = None
    priv_key = ""
    if level == "authPriv":
        priv_proto = canon_priv(cfg.get("priv_proto") or cfg.get("priv_protocol") or "AES")
        priv_key = cfg.get("priv_key") or cfg.get("priv_pass") or cfg.get("priv_password") or ""
        if not str(priv_key):
            raise ValueError("Privacy passphrase is required for authPriv")
        if len(str(priv_key)) < 8:
            raise ValueError("Privacy passphrase must be at least 8 characters")
    out = {
        "version": "3",
        "user": user,
        "sec_level": level,
        "auth_proto": auth_proto,
        "auth_key": str(auth_key),
        "authnopriv_ack": bool(level == "authNoPriv"),
    }
    if level == "authPriv":
        out["priv_proto"] = priv_proto
        out["priv_key"] = str(priv_key)
    return out

def public_view(cfg: dict | None) -> dict:
    """Safe fields for templates — never includes passphrases or a community."""
    if not cfg:
        return {}
    try:
        # Don't re-validate ack on display
        c = dict(cfg)
        if c.get("sec_level") == "authNoPriv":
            c["authnopriv_ack"] = True
        n = normalize(c, allow_authnopriv_unacked=True)
    except Exception:
        user = (cfg.get("user") or "").strip()
        return {"configured": False, "user": user, "incomplete": True}
    auth = n["auth_proto"]
    view = {
        "configured": True,
        "user": n["user"],
        "sec_level": n["sec_level"],
        "auth_proto": auth,
        "auth_label": AUTH_LABEL.get(auth, auth),
        "auth_legacy": auth == "SHA",
        "auth_set": True,
        "priv_set": n["sec_level"] == "authPriv",
    }
    if n["sec_level"] == "authPriv":
        pp = n["priv_proto"]
        view["priv_proto"] = pp
        view["priv_label"] = PRIV_LABEL.get(pp, pp)
    return view

def encrypt(cfg: dict) -> str:
    from .cloud import enc
    return enc(normalize(cfg, allow_authnopriv_unacked=True))

def decrypt(blob: str | None) -> dict:
    if not blob:
        return {}
    from .cloud import dec
    try:
        return dec(blob) or {}
    except Exception:
        return {}

def snmp_auth_obj(cfg: dict):
    """pysnmp USM object. Refuses v2c, MD5, DES, and noAuthNoPriv."""
    n = normalize(cfg, allow_authnopriv_unacked=True)
    from pysnmp.hlapi.v3arch.asyncio import UsmUserData
    from pysnmp.hlapi.v3arch import asyncio as h
    ap = {
        "SHA": h.usmHMACSHAAuthProtocol,
        "SHA256": h.usmHMAC192SHA256AuthProtocol,
        "SHA512": h.usmHMAC384SHA512AuthProtocol,
    }
    pp = {
        "AES": h.usmAesCfb128Protocol,
        "AES256": h.usmAesCfb256Protocol,
    }
    if n["sec_level"] == "authPriv":
        return UsmUserData(
            n["user"], n["auth_key"], n["priv_key"],
            authProtocol=ap[n["auth_proto"]],
            privProtocol=pp[n["priv_proto"]],
        )
    return UsmUserData(
        n["user"], n["auth_key"], None,
        authProtocol=ap[n["auth_proto"]],
        privProtocol=h.usmNoPrivProtocol,
    )

def _vault_cfg(cred_id, asset_org=None) -> dict | None:
    """Load a tenant-isolated vault SNMPv3 profile. Never returns a community."""
    if not cred_id:
        return None
    from .db import conn
    with conn() as c:
        row = c.execute(
            "SELECT id, kind, username, secret_enc, org_id FROM vault_creds WHERE id=?",
            (int(cred_id),),
        ).fetchone()
    if not row:
        return None
    # raw conn: still enforce tenant match when the asset has an org
    kind = row[1]
    if kind != "snmp":
        return None
    if asset_org is not None and row[4] is not None and int(row[4]) != int(asset_org):
        return None
    from .scanner import _dec
    try:
        secret = _dec(row[3]) or {}
    except Exception:
        return None
    if isinstance(secret, dict) and (secret.get("auth_key") or secret.get("priv_key") or secret.get("user")):
        cfg = dict(secret)
        cfg.setdefault("user", row[2] or secret.get("user"))
        cfg["version"] = "3"
        return cfg
    return None

def asset_cfg(a: dict) -> dict | None:
    """Usable SNMPv3 config for an asset, or None (do not poll). Never reads snmp_community."""
    if not a:
        return None
    blob = a.get("snmp_v3")
    if blob:
        cfg = decrypt(blob)
        try:
            return normalize(cfg, allow_authnopriv_unacked=True)
        except ValueError:
            return None
    cred = a.get("snmp_cred_id")
    if cred:
        cfg = _vault_cfg(cred, a.get("org_id"))
        if not cfg:
            return None
        try:
            return normalize(cfg, allow_authnopriv_unacked=True)
        except ValueError:
            return None
    return None

def can_poll(a: dict) -> bool:
    return asset_cfg(a) is not None

def from_form(f, existing: dict | None = None) -> dict | None:
    """Build a v3 config from a form mapping. Blank passphrases keep the existing ones.

    Returns None if the user left SNMP unset (no username and no existing cfg).
    Raises ValueError on partial/invalid input. Ignores any posted community.
    """
    user = (f.get("snmp_user") or f.get("v3_user") or f.get("user") or "").strip()
    # selecting a profile only (no inline user) is handled by the caller via snmp_cred_id
    existing = existing or {}
    auth_key = f.get("snmp_auth_pass") or f.get("auth_key") or f.get("auth_pass") or ""
    priv_key = f.get("snmp_priv_pass") or f.get("priv_key") or f.get("priv_pass") or ""
    if isinstance(auth_key, str):
        auth_key = auth_key.strip()
    if isinstance(priv_key, str):
        priv_key = priv_key.strip()
    if not auth_key:
        auth_key = existing.get("auth_key") or ""
    if not priv_key:
        priv_key = existing.get("priv_key") or ""
    if not user and not existing.get("user") and not auth_key and not priv_key:
        # explicit clear?
        if str(f.get("snmp_clear") or "") in ("1", "on", "true"):
            return None
        return None
    level = (f.get("snmp_sec_level") or f.get("sec_level") or existing.get("sec_level") or "authPriv").strip()
    ack = str(f.get("snmp_authnopriv_ack") or f.get("authnopriv_ack") or "") in ("1", "on", "true", "yes")
    cfg = {
        "version": "3",
        "user": user or existing.get("user") or "",
        "sec_level": level,
        "auth_proto": f.get("snmp_auth_proto") or f.get("auth_proto") or existing.get("auth_proto") or "SHA256",
        "auth_key": auth_key,
        "priv_proto": f.get("snmp_priv_proto") or f.get("priv_proto") or existing.get("priv_proto") or "AES",
        "priv_key": priv_key,
        "authnopriv_ack": ack or existing.get("authnopriv_ack"),
    }
    return normalize(cfg)

def save_asset_snmp(aid: int, f, org_id=None):
    """Apply SNMPv3 form fields to an asset. Never writes snmp_community from the form."""
    from .db import q, ex
    row = q("SELECT snmp_v3, snmp_cred_id, org_id FROM assets WHERE id=?", (aid,), one=True) or {}
    existing = decrypt(row.get("snmp_v3")) if row.get("snmp_v3") else {}
    if not existing and not row.get("snmp_cred_id"):   # polling login split off earlier: blank passphrases may keep the trap login's
        tr = q("SELECT snmp_trap_v3 FROM assets WHERE id=?", (aid,), one=True) or {}
        tc = decrypt(tr.get("snmp_trap_v3")) if tr.get("snmp_trap_v3") else {}
        posted = (f.get("snmp_user") or f.get("v3_user") or "").strip()
        if tc and posted and posted == (tc.get("user") or ""): existing = tc
    cred_raw = (f.get("snmp_cred_id") or "").strip()
    if cred_raw in ("", "0"):
        cred_id = None
    else:
        try:
            cred_id = int(cred_raw)
        except ValueError:
            cred_id = row.get("snmp_cred_id")
        else:
            # tenant check
            if not _vault_cfg(cred_id, row.get("org_id") if row.get("org_id") is not None else org_id):
                # allow setting only if it really is an snmp profile in scope
                from .db import q as _q
                vis = _q("SELECT id, kind FROM vault_creds WHERE id=?", (cred_id,), one=True)
                if not vis or vis.get("kind") != "snmp":
                    cred_id = row.get("snmp_cred_id")
    clear = str(f.get("snmp_clear") or "") in ("1", "on", "true")
    cfg = None
    if not clear:
        cfg = from_form(f, existing)
    trap_flag = str(f.get("snmp_trap_only") or "") in ("1", "on", "true")
    if cfg and (trap_flag or _is_trap_only(cfg)):
        blob = encrypt(cfg)
        if _poll_login_answers(aid, cfg, row):
            # proven to answer polls: keep it as the polling login too
            ex("UPDATE assets SET snmp_trap_v3=?, snmp_v3=?, snmp_needs_v3=0, snmp_community=NULL WHERE id=?", (blob, blob, aid))
        else:
            ex("UPDATE assets SET snmp_trap_v3=?, snmp_community=NULL WHERE id=?", (blob, aid))
        return public_view(cfg)
    if cfg:
        ex(
            "UPDATE assets SET snmp_v3=?, snmp_needs_v3=0, snmp_community=NULL, snmp_cred_id=? WHERE id=?",
            (encrypt(cfg), cred_id, aid),
        )
        return public_view(cfg)
    if cred_id and not clear:
        prow = q("SELECT name, username FROM vault_creds WHERE id=?", (cred_id,), one=True) or {}
        if str(f.get("snmp_trap_only") or "") in ("1", "on", "true") or _is_trap_only({"user": prow.get("username")}, prow.get("name")):
            ex("UPDATE assets SET snmp_trap_cred_id=?, snmp_community=NULL WHERE id=?", (cred_id, aid))   # trap login; the polling profile is left as it is
            return public_view(asset_cfg({"snmp_cred_id": cred_id, "org_id": row.get("org_id")}))
    if cred_id:
        # profile only, drop inline blob if they switched to a profile and posted no inline user
        if clear or not (f.get("snmp_user") or f.get("v3_user") or existing):
            ex(
                "UPDATE assets SET snmp_v3=NULL, snmp_needs_v3=0, snmp_community=NULL, snmp_cred_id=? WHERE id=?",
                (cred_id, aid),
            )
        else:
            ex("UPDATE assets SET snmp_cred_id=?, snmp_community=NULL WHERE id=?", (cred_id, aid))
        return public_view(asset_cfg({"snmp_cred_id": cred_id, "org_id": row.get("org_id")}))
    if clear:
        ex(
            "UPDATE assets SET snmp_v3=NULL, snmp_cred_id=NULL, snmp_community=NULL, snmp_needs_v3=COALESCE(snmp_had_v2c,0) WHERE id=?",
            (aid,),
        )
        return None
    # no new settings: still refuse to keep/write a posted community
    ex("UPDATE assets SET snmp_community=NULL WHERE id=? AND COALESCE(snmp_community,'')!=''", (aid,))
    return public_view(existing) if existing else None

def form_cfg_from_wizard(f) -> dict:
    """Discovery / library test: v3 only. Rejects community/version=2c."""
    if str(f.get("version") or "3") in ("1", "2", "2c", "v2c"):
        raise ValueError("SNMPv2c is not supported. Use SNMPv3.")
    if f.get("community"):
        raise ValueError("SNMPv2c community strings are not accepted. Use SNMPv3.")
    return from_form(f) or normalize({
        "version": "3",
        "user": f.get("v3_user") or f.get("snmp_user") or f.get("user"),
        "sec_level": f.get("snmp_sec_level") or f.get("sec_level") or "authPriv",
        "auth_proto": f.get("auth_proto") or f.get("snmp_auth_proto") or "SHA256",
        "auth_key": f.get("auth_key") or f.get("snmp_auth_pass"),
        "priv_proto": f.get("priv_proto") or f.get("snmp_priv_proto") or "AES",
        "priv_key": f.get("priv_key") or f.get("snmp_priv_pass"),
        "authnopriv_ack": f.get("snmp_authnopriv_ack") or f.get("authnopriv_ack"),
    })

def vault_secret_payload(f, existing: dict | None = None) -> dict:
    """Structured SNMPv3 payload for vault_creds.secret_enc (kind=snmp)."""
    return normalize({
        **(existing or {}),
        "user": f.get("username") or f.get("snmp_user") or (existing or {}).get("user"),
        "sec_level": f.get("snmp_sec_level") or f.get("sec_level") or (existing or {}).get("sec_level") or "authPriv",
        "auth_proto": f.get("snmp_auth_proto") or f.get("auth_proto") or (existing or {}).get("auth_proto") or "SHA256",
        "auth_key": (f.get("snmp_auth_pass") or f.get("auth_key") or f.get("secret") or (existing or {}).get("auth_key")),
        "priv_proto": f.get("snmp_priv_proto") or f.get("priv_proto") or (existing or {}).get("priv_proto") or "AES",
        "priv_key": (f.get("snmp_priv_pass") or f.get("priv_key") or (existing or {}).get("priv_key")),
        "authnopriv_ack": f.get("snmp_authnopriv_ack") or (existing or {}).get("authnopriv_ack"),
        "version": "3",
    })

def profiles_for_org(org_id=None):
    """Vault SNMPv3 profiles visible via normal (scoped) queries — no secrets."""
    from .db import q
    rows = q(
        "SELECT id, name, username, org_id, kind FROM vault_creds WHERE kind='snmp' ORDER BY name"
    ) or []
    return [r for r in rows if org_id is None or r.get("org_id") is None or r.get("org_id") == org_id]
