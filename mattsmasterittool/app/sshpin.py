"""SSH host-key pinning (trust on first use) for every outbound device SSH connection (NIST IA-3, SC-8(1), SC-23).

First connection to host:port stores the host key fingerprint (audited). Every later connection must present the same key: a different key
is refused with a clear error, the new key is kept as 'pending' next to the pinned one, and an alert plus an audit record are written. An
administrator reviews both fingerprints on the device's backup page and accepts the new key (audited) or leaves it refused.
A host key already recorded in the legacy data/known_hosts file is honoured: a different key is a mismatch, a matching key is adopted into the table.

Use: sshpin.apply(client, host, port) instead of set_missing_host_key_policy(AutoAddPolicy()). No known_hosts loading is needed."""
import base64, hashlib, os, threading
import paramiko
from .db import conn, DATA_DIR, now

_SCHEMA = """CREATE TABLE IF NOT EXISTS ssh_hostkeys(host TEXT NOT NULL, port INTEGER NOT NULL, key_type TEXT, fp TEXT NOT NULL, key_b64 TEXT, first_seen TEXT, last_seen TEXT,
  pinned_by TEXT, pending_type TEXT, pending_fp TEXT, pending_b64 TEXT, pending_ts TEXT, accepted_by TEXT, accepted_ts TEXT, PRIMARY KEY(host, port))"""
_lock = threading.Lock(); _ready = set()

class HostKeyChanged(getattr(paramiko, "SSHException", Exception)):
    """The device presented a different SSH host key than the one pinned."""

def fingerprint(key): return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")

def _ensure():
    from .db import DB_PATH
    if DB_PATH in _ready: return
    with conn() as c: c.execute(_SCHEMA)
    _ready.add(DB_PATH)

def _audit(who, action):
    with conn() as c: c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who, action))

def _asset_for(host):
    with conn() as c:
        r = c.execute("SELECT id, name, org_id FROM assets WHERE ip=? LIMIT 1", (host,)).fetchone()
    return dict(r) if r else None

def _alert(msg, asset):
    try:
        from . import alerts
        alerts.fire("ssh-hostkey", "High", msg, org_id=(asset or {}).get("org_id"), asset_id=(asset or {}).get("id"))
    except Exception: pass

def _legacy(host, port, key):
    """-> (state, legacy_key): state None = not in the legacy known_hosts file, True = same key, False = different key."""
    kh = os.path.join(DATA_DIR, "known_hosts")
    if not os.path.exists(kh): return None, None
    try: hk = paramiko.HostKeys(kh)
    except Exception: return None, None
    ent = hk.lookup(host if port == 22 else f"[{host}]:{port}")
    if not ent: return None, None
    old = ent.get(key.get_name()) or next(iter(ent.values()), None)
    if old is None: return None, None
    return old.asbytes() == key.asbytes(), old

class PinPolicy(getattr(paramiko, "MissingHostKeyPolicy", object)):
    def __init__(self, host, port=22, who="system"):
        self.host, self.port, self.who = str(host), int(port or 22), who
    def missing_host_key(self, client, hostname, key):
        _ensure(); fp = fingerprint(key); host, port = self.host, self.port
        with _lock, conn() as c:
            row = c.execute("SELECT * FROM ssh_hostkeys WHERE host=? AND port=?", (host, port)).fetchone()
            if row and row["fp"] == fp:
                c.execute("UPDATE ssh_hostkeys SET last_seen=?, pending_fp=NULL, pending_type=NULL, pending_b64=NULL, pending_ts=NULL WHERE host=? AND port=? AND pending_fp IS NOT NULL", (now(), host, port))
                c.execute("UPDATE ssh_hostkeys SET last_seen=? WHERE host=? AND port=?", (now(), host, port)); return
            if not row:
                leg, lkey = _legacy(host, port, key)
                if leg is not False:
                    c.execute("INSERT INTO ssh_hostkeys(host,port,key_type,fp,key_b64,first_seen,last_seen,pinned_by) VALUES(?,?,?,?,?,?,?,?)",
                              (host, port, key.get_name(), fp, key.get_base64(), now(), now(), "legacy known_hosts" if leg else "first use"))
                    c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), self.who, f"SSH host key pinned on {'import' if leg else 'first use'}: {host}:{port} {key.get_name()} {fp}")); return
                # the legacy known_hosts file holds a different key for this host: pin that one and treat the presented key as a change
                c.execute("INSERT INTO ssh_hostkeys(host,port,key_type,fp,key_b64,first_seen,last_seen,pinned_by) VALUES(?,?,?,?,?,?,?,?)",
                          (host, port, lkey.get_name(), fingerprint(lkey), lkey.get_base64(), now(), now(), "legacy known_hosts"))
                row = c.execute("SELECT * FROM ssh_hostkeys WHERE host=? AND port=?", (host, port)).fetchone()
            old = row["fp"]
            c.execute("UPDATE ssh_hostkeys SET pending_type=?, pending_fp=?, pending_b64=?, pending_ts=? WHERE host=? AND port=?", (key.get_name(), fp, key.get_base64(), now(), host, port))
            c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), self.who, f"SSH HOST KEY CHANGED, connection refused: {host}:{port} pinned {old}, presented {fp}"))
        a = _asset_for(host)
        _alert(f"SSH host key changed for {(a or {}).get('name') or host} ({host}:{port}): connection refused. Pinned {old}, presented {fp}. If the device was replaced or re-keyed, an administrator can accept the new key on the device's config backup page; otherwise treat this as a possible man-in-the-middle.", a)
        raise HostKeyChanged(f"SSH host key for {host}:{port} changed (pinned {old}, presented {fp}). Connection refused. An administrator can review and accept the new key on the device's config backup page.")

def apply(client, host, port=22, who="system"):
    """Pin-on-first-use policy for a paramiko SSHClient (replaces AutoAddPolicy and known_hosts loading)."""
    client.set_missing_host_key_policy(PinPolicy(host, port, who)); return client

# ---- admin actions (called by the device page routes)
def get(host, port=22):
    _ensure()
    with conn() as c:
        r = c.execute("SELECT * FROM ssh_hostkeys WHERE host=? AND port=?", (str(host), int(port or 22))).fetchone()
    return dict(r) if r else None

def accept_pending(host, port, who):
    """Replace the pinned key with the pending (refused) one. -> (ok, message)"""
    _ensure()
    with _lock, conn() as c:
        r = c.execute("SELECT * FROM ssh_hostkeys WHERE host=? AND port=?", (str(host), int(port or 22))).fetchone()
        if not r or not r["pending_fp"]: return False, "No new host key is waiting for approval"
        c.execute("UPDATE ssh_hostkeys SET key_type=?, fp=?, key_b64=?, accepted_by=?, accepted_ts=?, pending_type=NULL, pending_fp=NULL, pending_b64=NULL, pending_ts=NULL WHERE host=? AND port=?",
                  (r["pending_type"], r["pending_fp"], r["pending_b64"], who, now(), r["host"], r["port"]))
        c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who, f"SSH host key ACCEPTED: {r['host']}:{r['port']} replaced {r['fp']} with {r['pending_fp']}"))
    return True, f"Accepted new SSH host key {r['pending_fp']}"

def forget(host, port, who):
    """Drop the pin: the next connection pins whatever key the device presents (use only after verifying the device)."""
    _ensure()
    with _lock, conn() as c:
        r = c.execute("DELETE FROM ssh_hostkeys WHERE host=? AND port=?", (str(host), int(port or 22))).rowcount
        if r: c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who, f"SSH host key pin removed: {host}:{port} (next connection pins again)"))
    return bool(r)

# ---- legacy SHA-1 key exchange (per-device opt-in, off by default) ----
# paramiko 5.x dropped diffie-hellman-group14-sha1 entirely. Some FIPS-CC PAN-OS boxes offer only that KEX on management SSH
# (live PA-VM 11.1.6-h7). It can be restored for ONE connection by subclassing paramiko's group14 engine with SHA-1, but only
# when the device opts in and MMIT is not in FIPS-strict mode. The API stays the default path for PAN-OS.
LEGACY_KEX = "diffie-hellman-group14-sha1"
LEGACY_MSG = ("this device offers only the SHA-1 key exchange diffie-hellman-group14-sha1, which MMIT's SSH client does not use. "
              "Use the API connection for this device, or (outside FIPS-strict mode) enable the per-device 'legacy SHA-1 key exchange' option.")
STRICT_MSG = ("FIPS-strict mode never allows the SHA-1 key exchange diffie-hellman-group14-sha1, even with the per-device legacy option. "
              "Use the API connection for this device.")

class LegacyKexRefused(Exception):
    """SSH refused because the only common key exchange would be SHA-1."""

def _strict():
    try:
        from . import fips; return bool(fips.strict_enabled())
    except Exception: return False

def legacy_opt_in(host):
    """Per-device opt-in, looked up by host on device_creds / cfg_targets (column legacy_sha1_kex, default 0)."""
    for pragma_sql, sel_sql in (
        ("PRAGMA table_info(device_creds)", "SELECT 1 FROM device_creds WHERE host=? AND legacy_sha1_kex=1 LIMIT 1"),
        ("PRAGMA table_info(cfg_targets)", "SELECT 1 FROM cfg_targets WHERE host=? AND legacy_sha1_kex=1 LIMIT 1"),
    ):
        try:
            with conn() as c:
                if "legacy_sha1_kex" not in [r[1] for r in c.execute(pragma_sql)]: continue
                if c.execute(sel_sql, (str(host),)).fetchone(): return True
        except Exception: pass
    return False

def _legacy_transport_factory():
    import hashlib, paramiko
    from paramiko.kex_group14 import KexGroup14SHA256
    class _KexGroup14SHA1(KexGroup14SHA256):
        name = LEGACY_KEX
        hash_algo = hashlib.sha1
    base = paramiko.Transport
    class _LegacyTransport(base):
        _kex_info = dict(base._kex_info, **{LEGACY_KEX: _KexGroup14SHA1})
        _preferred_kex = tuple(base._preferred_kex) + (LEGACY_KEX,)   # offered last
        def _parse_kex_init(self, m):
            base._parse_kex_init(self, m)
            self.mmit_kex = getattr(self.kex_engine, "name", "")   # kept after key exchange clears kex_engine
    return _LegacyTransport

def connect(client, host, port=22, **kw):
    """client.connect with the legacy-KEX policy. Default: paramiko defaults (no SHA-1 KEX). Opt-in outside strict: offer
    group14-sha1 last and record a warning finding when it is negotiated. Strict: never; a failed negotiation gets a clear error."""
    opt = legacy_opt_in(host); strict = _strict()
    if opt and not strict:
        client.connect(host, port=port or 22, transport_factory=_legacy_transport_factory(), **kw)
        t = client.get_transport()
        if t is not None and getattr(t, "mmit_kex", "") == LEGACY_KEX:
            _warn(host, port)
        return
    try:
        client.connect(host, port=port or 22, **kw)
    except Exception as e:
        if "no acceptable kex" in str(e).lower() or "key exchange" in str(e).lower():
            raise LegacyKexRefused((STRICT_MSG if strict else LEGACY_MSG) + f" [{type(e).__name__}]") from e
        raise

def _warn(host, port):
    try:
        a = _asset_for(str(host))
        if not a: return
        from . import scanner
        scanner.upsert_finding(a["id"], "compliance", "ssh-kex", "legacy-sha1-kex",
                               "SSH used the legacy SHA-1 key exchange diffie-hellman-group14-sha1 (per-device opt-in). Prefer the API, or offer ecdh-sha2-nistp256/384 or diffie-hellman-group14-sha256 on the device.",
                               "Medium", None, port=int(port or 22))
    except Exception: pass
