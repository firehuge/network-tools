"""Local recovery of an existing administrator's lost password.

    python -m app.admin_recover list
    python -m app.admin_recover reset --username NAME [--generate | --password-stdin] [--clear-mfa] [--enable] [--yes]

Run as the MMIT service account. There is no web route. See docs/ADMIN-RECOVERY.md.
"""
from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import secrets
import shlex
import sqlite3
import stat
import string
import sys
import time
import warnings
from pathlib import Path

OK = 0
FAILED = 1
USAGE = 2
DATABASE = 3
REFUSED = 4
PASSWORD = 5
CANCELLED = 6
AUDIT = 7
INTERRUPTED = 130
BUSY_MS = 30000
WHO = "local-recovery"

EXIT_HELP = """exit codes:
  0    success
  1    unexpected error or database busy; nothing changed
  2    invalid command usage
  3    database missing, not writable, wrong OS user, or not ready
  4    account not found or not recoverable with this command
  5    password mismatch or password policy rejected
  6    confirmation cancelled or not matching
  7    audit entry could not be written; nothing changed
  130  interrupted
"""


class RecoveryError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # Do not echo arguments: someone may have put a password on the command line.
        self.exit(USAGE, f"{self.prog}: error: invalid command-line arguments. See --help. "
                         "Passwords are entered only at the hidden prompt, read with --password-stdin, or created with --generate.\n")


def _parser():
    p = _Parser(prog="python -m app.admin_recover", allow_abbrev=False,
                description="Recover a lost MMIT administrator password on the MMIT server. Run as the MMIT service account.",
                epilog=EXIT_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)
    sub.add_parser("list", allow_abbrev=False, help="List administrator accounts and their sign-in status.")
    r = sub.add_parser("reset", allow_abbrev=False, help="Set a temporary password for an existing local administrator.")
    r.add_argument("--username", required=True, metavar="NAME", help="Existing administrator account.")
    source = r.add_mutually_exclusive_group()
    source.add_argument("--generate", action="store_true", help="Generate a strong temporary password and print it once.")
    source.add_argument("--password-stdin", action="store_true", help="Read one password line from standard input (for scripts; use with --yes).")
    r.add_argument("--clear-mfa", action="store_true", help="Also remove this administrator's MFA factors (kept by default).")
    r.add_argument("--enable", action="store_true", help="Also re-enable this administrator if the account is disabled.")
    r.add_argument("--yes", action="store_true", help="Skip typing the username to confirm (for scripts).")
    return p


_ARGS = []


def _windows_identity(path: str) -> tuple[bool, bool]:
    """Return (is Windows administrator, is owner of the database)."""
    import ctypes
    from ctypes import wintypes

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.IsUserAnAdmin.restype = wintypes.BOOL
    admin = bool(shell.IsUserAnAdmin())

    ptr = ctypes.c_void_p
    adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.POINTER(ptr),
                                          ctypes.POINTER(ptr), ctypes.POINTER(ptr), ctypes.POINTER(ptr), ctypes.POINTER(ptr)]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.OpenProcessToken.restype = wintypes.BOOL
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ptr, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    adv.GetTokenInformation.restype = wintypes.BOOL
    adv.EqualSid.argtypes = [ptr, ptr]
    adv.EqualSid.restype = wintypes.BOOL
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [ptr]
    kernel.LocalFree.restype = ptr

    owner, descriptor = ptr(), ptr()
    rc = adv.GetNamedSecurityInfoW(path, 1, 1, ctypes.byref(owner), None, None, None, ctypes.byref(descriptor))
    if rc:
        if admin:
            return True, False
        raise RecoveryError(DATABASE, "Cannot determine the owner of the MMIT database. Run this command as a Windows administrator. Nothing was changed.")
    token = wintypes.HANDLE()
    try:
        if not adv.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            return admin, False
        size = wintypes.DWORD()
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)):
            return admin, False
        user_sid = ctypes.cast(buf, ctypes.POINTER(ptr))[0]
        is_owner = bool(adv.EqualSid(owner, user_sid))
        if not is_owner:
            # The installed Windows service runs as LocalService. A database created by the
            # administrator who installed MMIT may be owned by Administrators instead.
            adv.ConvertSidToStringSidW.argtypes = [ptr, ctypes.POINTER(wintypes.LPWSTR)]
            adv.ConvertSidToStringSidW.restype = wintypes.BOOL

            def sid_text(sid):
                text = wintypes.LPWSTR()
                if not adv.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                    return ""
                try:
                    return text.value or ""
                finally:
                    kernel.LocalFree(ctypes.cast(text, ptr))

            if sid_text(user_sid) == "S-1-5-19" and sid_text(owner) in ("S-1-5-32-544", "S-1-5-18"):
                is_owner = True
        return admin, is_owner
    finally:
        if token:
            kernel.CloseHandle(token)
        kernel.LocalFree(descriptor)


def _service_command(owner: str) -> str:
    root = str(Path(__file__).resolve().parent.parent)
    env = []
    for key in ("ITOPS_DB", "MMIT_DB_ENGINE", "MMIT_KEY_DIR", "MMIT_AUTH_LOG"):
        value = os.environ.get(key)
        if key == "ITOPS_DB" and value:
            value = os.path.abspath(value)
        elif key in ("MMIT_KEY_DIR", "MMIT_AUTH_LOG") and value:
            value = os.path.abspath(value)
        if value:
            env.append(f"{key}={value}")
    if "ITOPS_DB" not in os.environ:
        env.insert(0, "ITOPS_DB=" + os.path.abspath(os.path.join(root, "data", "itops.db")))
    args = list(_ARGS)
    cmd = ["sudo", "-u", owner, "--", "/usr/bin/env", "-C", root, *env,
           sys.executable, "-m", "app.admin_recover", *args]
    return _safe(" ".join(shlex.quote(x) for x in cmd))


def _check_os_user(real: str, st) -> None:
    if os.name == "posix":
        import pwd
        uid = os.geteuid()
        if uid == st.st_uid:
            return
        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            raise RecoveryError(DATABASE, "Cannot determine the MMIT service account that owns the database. Nothing was changed.") from None
        command = _service_command(owner)
        if uid == 0:
            raise RecoveryError(DATABASE, f"Refusing to run as root because the database belongs to the MMIT service account {_safe(owner)}. "
                                          f"Running as root could leave database files that the service cannot use.\n"
                                          f"Run this instead:\n  {command}\nNothing was changed.")
        raise RecoveryError(DATABASE, f"This command must be run as the MMIT service account ({_safe(owner)}), which owns the database.\n"
                                      f"Run this instead:\n  {command}\nNothing was changed.")
    if os.name == "nt":
        admin, owner = _windows_identity(real)
        if not (admin or owner):
            raise RecoveryError(DATABASE, "This command must be run as a Windows administrator or as the MMIT service account "
                                          "that owns the database. Open PowerShell as administrator and try again. Nothing was changed.")
        return
    raise RecoveryError(DATABASE, "This operating system is not supported for local administrator recovery.")


def _safe(value) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in str(value if value is not None else ""))


def _os_user() -> str:
    if os.name == "posix":
        import pwd
        uid = os.geteuid()
        try:
            name = pwd.getpwuid(uid).pw_name
        except KeyError:
            name = str(uid)
        result = f"{name} (uid {uid})"
        sudo = os.environ.get("SUDO_USER")
        if sudo and sudo != name:
            result += f", started through sudo by {sudo}"
        return _safe(result)[:200]
    try:
        return _safe(getpass.getuser())[:200]
    except Exception:
        return "unknown"


def _check_files() -> tuple[str, str]:
    raw_engine = (os.environ.get("MMIT_DB_ENGINE") or "").strip().lower()
    if raw_engine in ("", "sqlite", "sqlite3"):
        engine = "sqlite"
    elif raw_engine == "sqlcipher":
        engine = "sqlcipher"
    elif raw_engine in ("postgresql", "postgres", "pg"):
        raise RecoveryError(DATABASE, "MMIT does not run its application data on PostgreSQL in this version. Nothing was changed.")
    else:
        raise RecoveryError(DATABASE, "MMIT_DB_ENGINE is not a supported database engine. Nothing was changed.")

    path = os.environ.get("ITOPS_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "itops.db"))
    if not path or path == ":memory:" or path.startswith("file:"):
        raise RecoveryError(DATABASE, "ITOPS_DB must name an existing local MMIT database file. Nothing was changed.")
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        parent = os.path.dirname(path)
        if os.path.isdir(parent) and not os.access(parent, os.X_OK):
            raise RecoveryError(DATABASE, f"Cannot access {_safe(path)}. Run this command as the MMIT service account. Nothing was changed.")
        raise RecoveryError(DATABASE, f"MMIT database not found at {_safe(path)}. Set ITOPS_DB to the database used by the service. No database was created.")

    real = os.path.realpath(path)
    try:
        st = os.stat(real)
    except OSError:
        raise RecoveryError(DATABASE, f"Cannot access {_safe(path)}. Run this command as the MMIT service account.") from None
    if not stat.S_ISREG(st.st_mode):
        raise RecoveryError(DATABASE, f"{_safe(path)} is not a regular database file.")

    _check_os_user(real, st)

    # Use access checks rather than opening and closing the database: on POSIX, closing another
    # descriptor for the same file can release SQLite's locks.
    writable = os.access(real, os.R_OK | os.W_OK) and os.access(os.path.dirname(real), os.W_OK | os.X_OK)
    for suffix in ("-wal", "-shm", "-journal"):
        side = real + suffix
        if os.path.exists(side) and not os.access(side, os.R_OK | os.W_OK):
            writable = False
    if writable and os.name == "nt":
        # Windows access() does not fully reflect ACLs.
        try:
            fd = os.open(real, os.O_RDWR | getattr(os, "O_BINARY", 0))
            os.close(fd)
        except OSError:
            writable = False
    if not writable:
        raise RecoveryError(DATABASE, f"Cannot write to the MMIT database {_safe(path)} or its directory. "
                                      "Run this command as the MMIT service account and check file permissions. Nothing was changed.")
    return path, engine


SCHEMA_CHECKS = {
    "users": "SELECT id, username, pw_hash, email, groups, source, platform_admin, active, sess_epoch, must_change_pw, pw_changed_ts, totp_secret, totp_enabled, totp_recovery, expires_at FROM users WHERE 1=0",
    "settings": "SELECT k, v FROM settings WHERE 1=0",
    "audit": "SELECT id, ts, who, action, prev_hash, hash, event_type, outcome, src_ip, session_hash, target, chain_v FROM audit WHERE 1=0",
    "pw_history": "SELECT id, user_id, pw_hash, ts FROM pw_history WHERE 1=0",
    "pw_reset_tokens": "SELECT user_id, used FROM pw_reset_tokens WHERE 1=0",
    "auth_fail": "SELECT scope, k FROM auth_fail WHERE 1=0",
    "auth_lock": "SELECT scope, k, until FROM auth_lock WHERE 1=0",
    "auth_event": "SELECT ts, kind, ip, username, detail FROM auth_event WHERE 1=0",
    "session_floor": "SELECT uid, not_before FROM session_floor WHERE 1=0",
    "user_sessions": "SELECT sid, uid, state, ended, reason FROM user_sessions WHERE 1=0",
    "webauthn_creds": "SELECT user_id, blocked FROM webauthn_creds WHERE 1=0",
    "webauthn_credentials": "SELECT user_id, revoked_at FROM webauthn_credentials WHERE 1=0",
    "webauthn_challenges": "SELECT user_id FROM webauthn_challenges WHERE 1=0",
    "api_clients": "SELECT id, client_id, created_by, disabled, prev_secret_hash, prev_until FROM api_clients WHERE 1=0",
    "api_tokens": "SELECT token_hash, client_id, created_by, revoked FROM api_tokens WHERE 1=0",
    "mcp_inbound_tokens": "SELECT id, created_by, revoked FROM mcp_inbound_tokens WHERE 1=0",
    "agent_enrollments": "SELECT id, created_by, revoked, uses, max_uses FROM agent_enrollments WHERE 1=0",
    "inbound_webhooks": "SELECT id, created_by, active FROM inbound_webhooks WHERE 1=0",
    "alerts": "SELECT ts, kind, severity, message, delivered, org_id FROM alerts WHERE 1=0",
}


@contextlib.contextmanager
def _database():
    path, engine = _check_files()
    from . import db
    if os.path.abspath(db.DB_PATH) != path:
        raise RecoveryError(DATABASE, "The configured database changed after MMIT was loaded. Nothing was changed.")

    # Check that this is an MMIT database before the normal connection layer opens it
    # read-write and switches it to WAL mode.
    if engine == "sqlite":
        pre = None
        try:
            pre = sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, timeout=BUSY_MS / 1000)
            for table, query in SCHEMA_CHECKS.items():
                try:
                    pre.execute(query)
                except sqlite3.Error as e:
                    if _is_busy(e):
                        raise
                    raise _not_ready(path, table) from None
        except sqlite3.Error as e:
            if _is_busy(e):
                raise
            raise _not_ready(path, "users") from None
        finally:
            if pre is not None:
                pre.close()

    old_anchor, old_main = db._connect_anchor, db._connect_main
    uri = Path(path).as_uri() + "?mode=rw"

    def existing(factory=None):
        # mode=rw opens only an existing file; it never creates a database if the file disappears.
        kw = {"factory": factory} if factory is not None else {}
        return sqlite3.connect(uri, uri=True, check_same_thread=False, timeout=BUSY_MS / 1000, **kw)

    if engine == "sqlite":
        # SQLite accepts only an empty or localhost authority in file URIs. UNC paths keep the normal opener.
        if uri.startswith("file:///"):
            db._connect_anchor = lambda: existing()
            db._connect_main = lambda: existing(db._Conn)
    try:
        if db._backend_engine() != engine:
            raise RecoveryError(DATABASE, "The configured database engine changed. Nothing was changed.")
        with db.conn() as c:
            c.execute(f"PRAGMA busy_timeout={BUSY_MS}")
        for table, query in SCHEMA_CHECKS.items():
            try:
                db.q(query)
            except Exception as e:
                if _is_busy(e):
                    raise
                raise RecoveryError(DATABASE, f"{_safe(path)} is not a ready MMIT database, or it belongs to an older version "
                                              f"(missing or unreadable {table}). Start the current MMIT service once to upgrade it, "
                                              "or check ITOPS_DB. This command does not run migrations. Nothing was changed.") from None
        yield db
    finally:
        anchor = db._anchor.get("c")
        db._anchor["c"] = None
        db._anchor["path"] = None
        if anchor is not None:
            anchor.close()
        db._connect_anchor, db._connect_main = old_anchor, old_main


def _not_ready(path, table):
    return RecoveryError(DATABASE, f"{_safe(path)} is not a ready MMIT database, or it belongs to an older version "
                                   f"(missing or unreadable {table}). Start the current MMIT service once to upgrade it, "
                                   "or check ITOPS_DB. This command does not run migrations. Nothing was changed.")


def _is_busy(e) -> bool:
    s = str(e).lower()
    return "database is locked" in s or "database is busy" in s or "database table is locked" in s


@contextlib.contextmanager
def _transaction(db):
    """One write transaction; existing helpers join it through the connection layer's savepoints."""
    token = db.request_begin()
    try:
        with db.conn() as c:
            c.execute(f"PRAGMA busy_timeout={BUSY_MS}")
            c.execute("BEGIN IMMEDIATE")
            yield c
            if not c.in_transaction:
                raise RecoveryError(FAILED, "The recovery transaction ended unexpectedly.")
    finally:
        db.request_end(token)


def _local(u) -> bool:
    return (u.get("source") or "local") == "local"


def _enabled(u) -> bool:
    return u.get("active") is None or bool(u.get("active"))


def _expired(db, u) -> bool:
    return bool(u.get("expires_at")) and str(u["expires_at"])[:19] < db.now()


def _lock_keys(db, username):
    un = (username or "").strip().lower()[:128]
    keys = [("account", un)]
    seen = set(keys)
    for query in (
        "SELECT DISTINCT scope, k FROM auth_lock WHERE scope IN (?, ?)",
        "SELECT DISTINCT scope, k FROM auth_fail WHERE scope IN (?, ?)",
    ):
        for r in db.q(query, ("account", "pair")):
            scope, k = r["scope"], r["k"] or ""
            if scope == "account":
                match = k == un
            else:
                match = "|" in k and k.split("|", 1)[1] == un
            if match and (scope, k) not in seen:
                seen.add((scope, k))
                keys.append((scope, k))
    return keys


def _is_locked(db, u) -> bool:
    now = time.time()
    for scope, k in _lock_keys(db, u["username"]):
        if db.q("SELECT 1 FROM auth_lock WHERE scope=? AND k=? AND until>?", (scope, k, now), one=True):
            return True
    return False


def _has_mfa(db, u) -> bool:
    if u.get("totp_enabled") and u.get("totp_secret"):
        return True
    if db.q("SELECT 1 FROM webauthn_creds WHERE user_id=? AND COALESCE(blocked,0)=0", (u["id"],)):
        return True
    return bool(db.q("SELECT 1 FROM webauthn_credentials WHERE user_id=? AND revoked_at IS NULL", (u["id"],)))


def _list(db) -> int:
    rows = db.q("SELECT id, username, source, active, platform_admin, expires_at, totp_secret, totp_enabled "
                "FROM users WHERE COALESCE(platform_admin,0)<>0 ORDER BY username")
    print(f"Database: {_safe(os.path.abspath(db.DB_PATH))}")
    if not rows:
        print("No administrator accounts found.")
        return OK
    yn = lambda v: "yes" if v else "no"
    table = [("USERNAME", "ENABLED", "LOCKED", "SSO-ONLY", "MFA")]
    for u in rows:
        table.append((_safe(u["username"]), yn(_enabled(u)), yn(_is_locked(db, u)),
                      "no" if _local(u) else f"yes ({_safe(u['source'])})", yn(_has_mfa(db, u))))
    widths = [max(len(r[i]) for r in table) for i in range(len(table[0]))]
    for r in table:
        print("  ".join(v.ljust(widths[i]) for i, v in enumerate(r)).rstrip())
    return OK


def _find(db, username):
    name = (username or "").strip()
    u = db.q("SELECT * FROM users WHERE username=?", (name,), one=True)
    if not u:
        matches = db.q("SELECT * FROM users WHERE LOWER(username)=?", (name.lower(),))
        if len(matches) == 1:
            u = matches[0]
    if not u:
        raise RecoveryError(REFUSED, f"No account named {_safe(name)} exists. This command does not create users. "
                                     "Run 'python -m app.admin_recover list' to see administrator accounts.")
    return u


def _eligible(u, enable: bool):
    name = _safe(u["username"])
    if not u.get("platform_admin"):
        raise RecoveryError(REFUSED, f"{name} is not an administrator. This command only resets existing administrator accounts "
                                     "and does not promote anyone. Nothing was changed.")
    if not _local(u):
        raise RecoveryError(REFUSED, f"{name} signs in through an external identity provider, directory, or certificate "
                                     f"({_safe(u['source'])}). MMIT does not support adding a local password to this account. "
                                     "Reset the account with that identity provider, or recover a local administrator account. Nothing was changed.")
    if not _enabled(u) and not enable:
        raise RecoveryError(REFUSED, f"{name} is disabled. To reset the password and re-enable the account, run the command again "
                                     "with --enable. Nothing was changed.")


def _policy_error(u, password, clear_mfa):
    from . import security
    from .p4 import pwpolicy
    err = security.validate_new_password(password, u["username"], u)
    if not err and clear_mfa:
        # Without MFA the policy may require a longer password.
        pol = pwpolicy.policy_for(u)
        err = pwpolicy.static_check(password, pol, u["username"], has_mfa=False, email=u.get("email") or "")
    if not err:
        err = pwpolicy.check_history(u["id"], password)
    return err


def _generate(u, clear_mfa) -> str:
    from . import pwhash
    from .p4 import pwpolicy
    pol = pwpolicy.policy_for(u)
    minimum = int(pwpolicy.min_length(pol, False))
    maximum = pwhash.MAX_PW_BYTES if pol.get("nist_63b4", (False, "default"))[0] else pwhash.max_password_bytes()
    length = max(24, minimum)
    if length > maximum > 0 and minimum <= maximum:
        length = maximum
    if length > maximum:
        raise RecoveryError(PASSWORD, f"The password policy requires at least {minimum} characters, but a generated password cannot exceed "
                                      f"{maximum} bytes with the current settings. Nothing was changed.")
    classes = (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#%^*-_=+")
    alphabet = "".join(classes)
    rng = secrets.SystemRandom()
    for _ in range(20):
        chars = [secrets.choice(c) for c in classes]
        chars += [secrets.choice(alphabet) for _ in range(max(0, length - len(chars)))]
        rng.shuffle(chars)
        password = "".join(chars)
        if not _policy_error(u, password, clear_mfa):
            return password
    raise RecoveryError(PASSWORD, "Could not generate a password that meets the current password policy. Nothing was changed.")


def _stdin_password() -> str:
    stream = sys.stdin
    if stream is None:
        raise RecoveryError(PASSWORD, "No password was provided on standard input. Nothing was changed.")
    if stream.isatty():
        raise RecoveryError(PASSWORD, "--password-stdin needs a password piped to standard input. "
                                      "In a terminal, omit --password-stdin to use the hidden prompt. Nothing was changed.")
    from . import pwhash
    binary = getattr(stream, "buffer", None)
    limit = pwhash.MAX_PW_BYTES + 3
    data = binary.read(limit) if binary is not None else stream.read(limit)
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
    except UnicodeDecodeError:
        raise RecoveryError(PASSWORD, "The password on standard input is not valid UTF-8. Nothing was changed.") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not text:
        raise RecoveryError(PASSWORD, "No password was provided on standard input. Nothing was changed.")
    if "\n" in text or "\r" in text or len(text.encode("utf-8")) > pwhash.MAX_PW_BYTES:
        raise RecoveryError(PASSWORD, "Standard input must contain one password, no longer than "
                                      f"{pwhash.MAX_PW_BYTES} bytes. Nothing was changed.")
    return text


def _revoke_credentials(db, name: str) -> dict:
    """Revoke long-lived credentials issued by this administrator, inside the caller's transaction."""
    with db.conn() as c:
        tokens = c.execute(
            "UPDATE api_tokens SET revoked=1 WHERE COALESCE(revoked,0)=0 AND "
            "(created_by=? OR client_id IN (SELECT client_id FROM api_clients WHERE created_by=?))",
            (name, name)).rowcount
        clients = c.execute(
            "UPDATE api_clients SET disabled=1, prev_secret_hash=NULL, prev_until=0 "
            "WHERE created_by=? AND COALESCE(disabled,0)=0", (name,)).rowcount
        # A previously disabled client must not retain an overlapping old secret either.
        c.execute("UPDATE api_clients SET prev_secret_hash=NULL, prev_until=0 "
                  "WHERE created_by=? AND disabled=1 AND (prev_secret_hash IS NOT NULL OR COALESCE(prev_until,0)<>0)", (name,))
        mcp = c.execute(
            "UPDATE mcp_inbound_tokens SET revoked=1 WHERE created_by=? AND COALESCE(revoked,0)=0", (name,)).rowcount
        enroll = c.execute(
            "UPDATE agent_enrollments SET revoked=1 WHERE created_by=? AND COALESCE(revoked,0)=0 "
            "AND COALESCE(uses,0)<COALESCE(max_uses,1)", (name,)).rowcount
        hooks = c.execute(
            "UPDATE inbound_webhooks SET active=0 WHERE created_by=? AND COALESCE(active,1)=1", (name,)).rowcount
    return {"API tokens": tokens, "OAuth API clients": clients, "MCP tokens": mcp,
            "agent enrollment tokens": enroll, "inbound webhooks": hooks}


def _count_credentials(db, name: str) -> dict:
    return {
        "API tokens": db.q("SELECT COUNT(*) AS n FROM api_tokens WHERE COALESCE(revoked,0)=0 AND "
                           "(created_by=? OR client_id IN (SELECT client_id FROM api_clients WHERE created_by=?))",
                           (name, name), one=True)["n"],
        "OAuth API clients": db.q("SELECT COUNT(*) AS n FROM api_clients WHERE created_by=? AND COALESCE(disabled,0)=0",
                                  (name,), one=True)["n"],
        "MCP tokens": db.q("SELECT COUNT(*) AS n FROM mcp_inbound_tokens WHERE created_by=? AND COALESCE(revoked,0)=0",
                           (name,), one=True)["n"],
        "agent enrollment tokens": db.q("SELECT COUNT(*) AS n FROM agent_enrollments WHERE created_by=? AND COALESCE(revoked,0)=0 "
                                        "AND COALESCE(uses,0)<COALESCE(max_uses,1)", (name,), one=True)["n"],
        "inbound webhooks": db.q("SELECT COUNT(*) AS n FROM inbound_webhooks WHERE created_by=? AND COALESCE(active,1)=1",
                                 (name,), one=True)["n"],
    }


def _credential_detail(counts: dict) -> str:
    return ", ".join(f"{label}: {count}" for label, count in counts.items())


def _hidden(prompt: str) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise RecoveryError(PASSWORD, "Cannot read a hidden password because no terminal is available. "
                                          "Use an interactive terminal, --generate or --password-stdin. Nothing was changed.") from None
        except EOFError:
            raise RecoveryError(CANCELLED, "No password was entered. Nothing was changed.") from None


def _audit(db, uid, action):
    from . import auditrec
    ok = auditrec.record(WHO, f"{action}; OS user: {_os_user()}", event_type="security", outcome="success",
                         target=f"user:{uid}", src_ip="local", session_hash="", spool=False)
    if not ok:
        raise RecoveryError(AUDIT, "The audit entry could not be written. All changes were rolled back.")
    row = db.q("SELECT id, hash, action FROM audit WHERE id=(SELECT MAX(id) FROM audit)", one=True)
    if not row or row["action"] != f"{action}; OS user: {_os_user()}":
        raise RecoveryError(AUDIT, "The audit entry could not be verified as written. All changes were rolled back.")


def _reset(db, args) -> int:
    u = _find(db, args.username)
    _eligible(u, args.enable)
    uid, name = u["id"], u["username"]
    shown = _safe(name)

    # Load the existing application helpers before taking the write lock.
    from . import authguard
    from .p4 import auditlog, passkeys, pwpolicy

    with _transaction(db):
        pass  # Confirm the database accepts writes before asking for input.

    pending = _count_credentials(db, name)
    print(f"Will revoke {sum(pending.values())} API credential(s) ({_credential_detail(pending)}). "
          "Integrations that used them will need new credentials.", file=sys.stderr)

    if not args.yes:
        print(f"Reset the password for administrator {shown} in {_safe(os.path.abspath(db.DB_PATH))}.", file=sys.stderr)
        print("This signs the account out everywhere, revokes its API credentials and clears its sign-in lockouts.", file=sys.stderr)
        if args.clear_mfa:
            print("All of this account's MFA factors will also be removed.", file=sys.stderr)
        if not _enabled(u):
            print("This disabled account will be re-enabled.", file=sys.stderr)
        print(f"Type the username ({shown}) to confirm: ", end="", file=sys.stderr, flush=True)
        typed = sys.stdin.readline() if sys.stdin is not None else ""
        if typed.rstrip("\r\n") != name:
            raise RecoveryError(CANCELLED, "Confirmation did not match. Nothing was changed.")

    if args.generate:
        password = _generate(u, args.clear_mfa)
    else:
        if args.password_stdin:
            password = _stdin_password()
        else:
            password = _hidden("New temporary password: ")
            again = _hidden("Repeat new temporary password: ")
            if password != again:
                raise RecoveryError(PASSWORD, "The two passwords do not match. Nothing was changed.")
        err = _policy_error(u, password, args.clear_mfa)
        if err:
            raise RecoveryError(PASSWORD, f"{err}. Nothing was changed." if not err.endswith(".") else f"{err} Nothing was changed.")

    with _transaction(db):
        current = db.q("SELECT * FROM users WHERE id=?", (uid,), one=True)
        if not current or current["username"] != name:
            raise RecoveryError(REFUSED, "The account changed while this command was running. Nothing was changed.")
        _eligible(current, args.enable)
        if current.get("pw_hash") != u.get("pw_hash"):
            raise RecoveryError(REFUSED, "The account's password changed while this command was running. Run the command again. Nothing was changed.")
        err = _policy_error(current, password, args.clear_mfa)
        if err:
            raise RecoveryError(PASSWORD, f"{err.rstrip('.')}. Nothing was changed.")

        pwpolicy.set_password(uid, password, must_change=1, bump_epoch=True)
        db.ex("UPDATE pw_reset_tokens SET used=1 WHERE user_id=? AND used=0", (uid,))

        for scope, key in _lock_keys(db, name):
            if db.q("SELECT 1 FROM auth_lock WHERE scope=? AND k=?", (scope, key), one=True):
                authguard.unlock(scope, key, WHO)
            db.ex("DELETE FROM auth_fail WHERE scope=? AND k=?", (scope, key))

        authguard.revoke_user_sessions(uid)
        db.ex("UPDATE user_sessions SET state='ended', ended=?, reason=? WHERE uid=? AND COALESCE(state,'')<>?",
              (time.time(), "admin", uid, "ended"))
        db.ex("DELETE FROM webauthn_challenges WHERE user_id=?", (uid,))
        revoked = _revoke_credentials(db, name)
        revoked_total = sum(revoked.values())
        revoked_detail = ", ".join(f"{label}: {count}" for label, count in revoked.items())

        if args.clear_mfa:
            db.ex("UPDATE users SET totp_secret=NULL, totp_enabled=0, totp_recovery=NULL WHERE id=?", (uid,))
            passkeys.reset_user(uid)
            db.ex("DELETE FROM webauthn_credentials WHERE user_id=?", (uid,))
            db.ex("DELETE FROM settings WHERE k=?", (f"mfa_last_step:{uid}",))

        enabled_now = not _enabled(current)
        if enabled_now:
            db.ex("UPDATE users SET active=1 WHERE id=?", (uid,))

        mfa_text = "MFA cleared" if args.clear_mfa else "MFA kept"
        _audit(db, uid, f"Local recovery: password reset for {shown} (temporary password, change forced at next sign-in, "
                        f"lockouts cleared, sessions revoked, API credentials revoked: {revoked_total} ({revoked_detail}), {mfa_text})")
        if args.clear_mfa:
            _audit(db, uid, f"Local recovery: MFA cleared for {shown} (authenticator app, recovery codes and security keys)")
        if enabled_now:
            _audit(db, uid, f"Local recovery: disabled administrator {shown} re-enabled")

        others = db.q("SELECT id FROM users WHERE COALESCE(platform_admin,0)<>0 AND COALESCE(active,1)=1 AND id<>?", (uid,))
        if others:
            from . import alerts
            db.ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)",
                  (db.now(), "ADMIN_LOCAL_RECOVERY", "High",
                   f"Administrator {shown}: password reset from the server by OS user {_os_user()} ({mfa_text}). "
                   "If this was not expected, review the audit log.", "logged-only", alerts.single_team_org()))

        try:
            auditlog.seal()
            pending = db.q("SELECT COUNT(*) AS n FROM audit WHERE hash IS NULL", one=True)
            if pending and pending["n"]:
                raise RecoveryError(AUDIT, "The audit entry could not be sealed into the audit chain. All changes were rolled back.")
        except RecoveryError:
            raise
        except Exception:
            raise RecoveryError(AUDIT, "The audit entry could not be sealed into the audit chain. All changes were rolled back.") from None

    print(f"Password reset for {shown}. The account must change its password at the next sign-in.")
    print("Sign-in lockouts for this account were cleared, and all existing sessions were signed out.")
    print(f"Revoked {revoked_total} API credential(s) ({revoked_detail}). Integrations that used them need new credentials.")
    print("MFA was cleared. The account will be asked to enroll again if MFA is required." if args.clear_mfa else "MFA was left unchanged.")
    if enabled_now:
        print("The account was re-enabled.")
    if _expired(db, current):
        print("Warning: this account has expired and still cannot sign in until its expiry is changed.", file=sys.stderr)
    if args.generate:
        print(f"Temporary password (shown only once): {password}")
    return OK


def main(argv=None) -> int:
    global _ARGS
    _ARGS = list(sys.argv[1:] if argv is None else argv)
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code) if isinstance(e.code, int) else USAGE
    try:
        if args.command == "reset" and args.password_stdin and not args.yes:
            raise RecoveryError(USAGE, "--password-stdin reads the password from standard input, so it also requires --yes "
                                       "to confirm the reset. Nothing was changed.")
        with _database() as db:
            if args.command == "list":
                return _list(db)
            return _reset(db, args)
    except RecoveryError as e:
        print(f"Error: {e}", file=sys.stderr)
        return e.code
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return INTERRUPTED
    except Exception as e:
        if _is_busy(e):
            print("Error: the MMIT database is busy. Wait a moment and try again. No recovery was completed.", file=sys.stderr)
        elif "readonly" in str(e).lower() or "read-only" in str(e).lower():
            print("Error: the MMIT database is not writable. Run this command as the MMIT service account. No recovery was completed.",
                  file=sys.stderr)
            return DATABASE
        else:
            print(f"Error: recovery could not complete ({type(e).__name__}). Check the database and the audit log before trying again.",
                  file=sys.stderr)
        return FAILED


def _block_network(event, args):
    if event in ("socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto"):
        raise PermissionError("Network access is disabled during local administrator recovery.")


if __name__ == "__main__":
    sys.addaudithook(_block_network)
    sys.exit(main())
