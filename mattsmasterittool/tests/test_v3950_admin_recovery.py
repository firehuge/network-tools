"""Local administrator password recovery: real CLI against a temporary app and database, synthetic data only."""
import atexit
import hashlib
from pathlib import Path
import contextlib
import io
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = tempfile.mkdtemp(prefix="mmit-admin-recovery-")
atexit.register(shutil.rmtree, D, True)
DB = os.path.join(D, "itops.db")
for k in ("MMIT_E2E", "MMIT_SEED_DEMO", "MMIT_REQUIRE_ISOLATED", "MMIT_DB_ENGINE", "MMIT_KEY_DIR", "MMIT_PASSWORD_HASH"):
    os.environ.pop(k, None)
os.environ.update(ITOPS_DB=DB, DATA_DIR=D, MMIT_AUTH_LOG=os.path.join(D, "auth.log"))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
import pyotp
from app.main import app
from app import admin_recover as ar, auditrec, authguard as ag, db
from app.db import ex, hashpw, q
from app.p4 import auditlog

CHECKS = 0
OUTPUT = []
SECRET_VALUES = []


def ok(message):
    global CHECKS
    CHECKS += 1
    print("PASS", message, flush=True)


def newpw():
    p = "Orchid!R7-" + secrets.token_hex(10)
    SECRET_VALUES.append(p)
    return p


def row(name):
    return q("SELECT * FROM users WHERE username=?", (name,), one=True)


def env_for(path=DB):
    e = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR")}
    e.update(ITOPS_DB=path, PYTHONPATH=ROOT, ITOPS_POLLER="0", ITOPS_SCANNER="0", ITOPS_RUNNER="0", ITOPS_P4="0")
    return e


def command(*args):
    return [sys.executable, "-m", "app.admin_recover", *args]


def cli(*args, path=DB, expect=0, stdin=""):
    r = subprocess.run(command(*args), cwd=ROOT, env=env_for(path), input=stdin, capture_output=True, text=True, timeout=180)
    OUTPUT.append(r.stdout + r.stderr)
    assert r.returncode == expect, (args, r.returncode, r.stdout if "--generate" not in args else "<generated>", r.stderr)
    return r


def interactive(args, steps, expect=0):
    """Drive the real command through a pseudo-terminal on POSIX."""
    if os.name != "posix":
        confirms = [v for p, v in steps if p.startswith("Type the username")]
        passwords = iter(v for p, v in steps if not p.startswith("Type the username"))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("".join(c + "\n" for c in confirms))), \
             mock.patch("getpass.getpass", side_effect=lambda *a, **k: next(passwords)), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ar.main(list(args))
        text = out.getvalue() + err.getvalue()
    else:
        import pty
        import select
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(ROOT)
                os.execve(sys.executable, command(*args), env_for())
            finally:
                os._exit(127)
        data = b""
        pending = list(steps)
        searched = 0
        deadline = time.time() + 180
        try:
            while True:
                assert time.time() < deadline, "interactive command timed out"
                ready, _, _ = select.select([fd], [], [], 1)
                if not ready:
                    continue
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
                if pending:
                    prompt, value = pending[0]
                    idx = data.find(prompt.encode(), searched)
                    if idx >= 0:
                        time.sleep(0.1)
                        os.write(fd, value.encode() + b"\n")
                        searched = idx + len(prompt)
                        pending.pop(0)
            _, status = os.waitpid(pid, 0)
            pid = 0
            code = os.waitstatus_to_exitcode(status)
        finally:
            os.close(fd)
            if pid:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, 9)
                os.waitpid(pid, 0)
        text = data.decode("utf-8", "replace")
    OUTPUT.append(text)
    assert code == expect, (args, code, text)
    return text


def reset_interactive(name, password, *extra, expect=0, confirm=None, again=None):
    steps = [("Type the username", name if confirm is None else confirm)]
    if confirm is None or confirm == name:
        steps += [("New temporary password:", password), ("Repeat new temporary password:", password if again is None else again)]
    return interactive(["reset", "--username", name, *extra], steps, expect)


def client():
    return TestClient(app)


def login(cl, name, password):
    page = cl.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert m, "login form has no CSRF token"
    return cl.post("/login", data={"username": name, "password": password, "csrf_token": m.group(1)}, follow_redirects=False)


def signed_in(cl):
    r = cl.get("/me/password", follow_redirects=False)
    return r.status_code == 200


def location(r):
    return r.headers.get("location", "")


def setset(k, v):
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    ag.flush_cache()


def add_user(name, password_hash, admin=1, source="local", active=1, groups=None):
    return ex("INSERT INTO users(username,pw_hash,name,email,groups,source,platform_admin,active) VALUES(?,?,?,?,?,?,?,?)",
              (name, password_hash, name, f"{name}@example.com", groups if groups is not None else ("Admin" if admin else "Server"), source, admin, active))


SNAPSHOT_QUERIES = {
    "users": "SELECT * FROM users",
    "pw_history": "SELECT * FROM pw_history",
    "pw_reset_tokens": "SELECT * FROM pw_reset_tokens",
    "auth_fail": "SELECT * FROM auth_fail",
    "auth_lock": "SELECT * FROM auth_lock",
    "session_floor": "SELECT * FROM session_floor",
    "user_sessions": "SELECT * FROM user_sessions",
    "webauthn_creds": "SELECT * FROM webauthn_creds",
    "webauthn_credentials": "SELECT * FROM webauthn_credentials",
    "alerts": "SELECT * FROM alerts",
    "api_clients": "SELECT * FROM api_clients",
    "api_tokens": "SELECT * FROM api_tokens",
    "mcp_inbound_tokens": "SELECT * FROM mcp_inbound_tokens",
    "agent_enrollments": "SELECT * FROM agent_enrollments",
    "inbound_webhooks": "SELECT * FROM inbound_webhooks",
}


def snapshot():
    return {t: [tuple(sorted(r.items(), key=lambda x: x[0])) for r in q(sql)] for t, sql in SNAPSHOT_QUERIES.items()}


def schema():
    return q("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")


def recovery_audit():
    return q("SELECT * FROM audit WHERE who=? ORDER BY id", ("local-recovery",))


def mfa_state(uid):
    return (
        q("SELECT totp_secret,totp_enabled,totp_recovery FROM users WHERE id=?", (uid,)),
        q("SELECT * FROM webauthn_creds WHERE user_id=? ORDER BY id", (uid,)),
        q("SELECT * FROM webauthn_credentials WHERE user_id=? ORDER BY id", (uid,)),
    )


def add_mfa(uid, tag):
    secret = pyotp.random_base32()
    SECRET_VALUES.append(secret)
    ex("UPDATE users SET totp_secret=?,totp_enabled=1,totp_recovery=? WHERE id=?", (secret, json.dumps(["synthetic-recovery-digest"]), uid))
    ex("INSERT INTO webauthn_creds(user_id,cred_id,public_key,name) VALUES(?,?,?,?)", (uid, "cred-" + tag, "synthetic-public", "Test key"))
    ex("INSERT INTO webauthn_credentials(user_id,cred_id,pubkey_pem,alg,sign_count,created_at) VALUES(?,?,?,?,?,?)",
       (uid, "webauthn-" + tag, "synthetic-public", -7, 0, db.now()))
    return secret


def generated(r):
    found = re.findall(r"Temporary password \(shown only once\): (\S+)", r.stdout)
    assert len(found) == 1
    assert r.stdout.count(found[0]) == 1 and found[0] not in r.stderr
    SECRET_VALUES.append(found[0])
    return found[0]


_PRIV_CACHE = {}


def privileged_prefix(user=None):
    """Prefix for running the CLI as root or another OS user, or None if unavailable."""
    if os.name != "posix":
        return None
    user = user or "root"
    if os.geteuid() == 0 and user == "root":
        return []
    if user in _PRIV_CACHE:
        return _PRIV_CACHE[user]
    result = None
    sudo = shutil.which("sudo")
    if sudo:
        prefix = [sudo, "-n", "-u", user, "--"]
        try:
            r = subprocess.run(prefix + ["true"], capture_output=True, timeout=10)
            if r.returncode == 0:
                result = prefix
        except (OSError, subprocess.SubprocessError):
            pass
    _PRIV_CACHE[user] = result
    return result


def as_os_user(user, path, *args, expect=0, stdin=""):
    prefix = privileged_prefix(user)
    assert prefix is not None
    e = env_for(path)
    e["PYTHONDONTWRITEBYTECODE"] = "1"
    assignments = [f"{k}={v}" for k, v in e.items() if k not in ("HOME", "PATH")]
    cmd = prefix + ["/usr/bin/env", "-C", ROOT, *assignments, *command(*args)]
    r = subprocess.run(cmd, cwd=ROOT, env=e, input=stdin, capture_output=True, text=True, timeout=180)
    OUTPUT.append(r.stdout + r.stderr)
    assert r.returncode == expect, (user, args, r.returncode, r.stdout if "--generate" not in args else "<generated>", r.stderr)
    return r


def check_mocked_os_users():
    st = SimpleNamespace(st_mode=0o100600, st_uid=4242, st_gid=4242)
    if os.name == "posix":
        owner = SimpleNamespace(pw_name="mmit-test")
        with mock.patch("pwd.getpwuid", return_value=owner), mock.patch("os.geteuid", return_value=4343), \
             mock.patch("os.setuid") as setuid:
            try:
                ar._check_os_user(DB, st)
                raise AssertionError("another OS user was allowed")
            except ar.RecoveryError as e:
                assert e.code == ar.DATABASE and "must be run as the MMIT service account" in str(e)
            assert not setuid.called
        with mock.patch("os.geteuid", return_value=4242):
            ar._check_os_user(DB, st)

    class WindowsOS:
        name = "nt"

        def __getattr__(self, key):
            return getattr(os, key)

    for identity, allowed in (((False, False), False), ((True, False), True), ((False, True), True)):
        with mock.patch.object(ar, "os", WindowsOS()), mock.patch.object(ar, "_windows_identity", return_value=identity):
            try:
                ar._check_os_user(DB, st)
                result = True
            except ar.RecoveryError as e:
                assert e.code == ar.DATABASE and "Windows administrator" in str(e)
                result = False
            assert result == allowed
    ok("Linux requires the database owner; Windows allows administrators and the database owner")


def oauth(cid, secret):
    return client().post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": secret})


def api_status(token):
    return client().get("/api/v1/assets", headers={"Authorization": "Bearer " + token}, follow_redirects=False).status_code


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def create_credentials(owner, oid):
    from app.p4.apiq import PAT_PREFIX
    cid = "mmit_" + secrets.token_hex(8)
    client_secret, previous = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    pat = PAT_PREFIX + secrets.token_urlsafe(24)
    mcp, enroll, hook = (secrets.token_urlsafe(24) for _ in range(3))
    SECRET_VALUES.extend([client_secret, previous, pat, mcp, enroll, hook])
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts,disabled,prev_secret_hash,prev_until) "
       "VALUES(?,?,?,?,?,?,?,0,?,?)",
       (oid, "Test integration", cid, db.hashpw(client_secret), "assets:read", owner, db.now(), db.hashpw(previous), time.time() + 3600))
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
       (digest(pat), cid, oid, "assets:read", time.time() + 3600, "Test token", owner, db.now()))
    ex("INSERT INTO mcp_inbound_tokens(org_id,label,token_hash,created_by,revoked) VALUES(?,?,?,?,0)", (oid, "Test MCP", digest(mcp), owner))
    ex("INSERT INTO agent_enrollments(name,token_hash,created_by,expires,max_uses,uses,revoked) VALUES(?,?,?,?,1,0,0)",
       ("Test enrollment", digest(enroll), owner, "2099-01-01"))
    ex("INSERT INTO inbound_webhooks(org_id,name,secret_enc,active,created_by,ts) VALUES(?,?,?,1,?,?)",
       (oid, "Test webhook", hook, owner, db.now()))
    r = oauth(cid, client_secret)
    assert r.status_code == 200, (r.status_code, r.text[:300])
    token = r.json()["access_token"]
    SECRET_VALUES.append(token)
    hashes = [digest(x) for x in (pat, token, mcp, enroll)]
    SECRET_VALUES.extend(hashes)
    return SimpleNamespace(cid=cid, secret=client_secret, previous=previous, pat=pat, oauth=token, hashes=hashes)


def credentials_of(owner, cid):
    return {
        "client": q("SELECT * FROM api_clients WHERE client_id=?", (cid,), one=True),
        "mcp": q("SELECT revoked FROM mcp_inbound_tokens WHERE created_by=?", (owner,)),
        "enroll": q("SELECT revoked FROM agent_enrollments WHERE created_by=?", (owner,)),
        "hooks": q("SELECT active FROM inbound_webhooks WHERE created_by=?", (owner,)),
    }


def check_actual_os_users():
    if privileged_prefix("root") is None or privileged_prefix("nobody") is None:
        print("SKIP actual root and other-user checks: passwordless sudo is not available", flush=True)
        return
    import pwd
    folder = os.path.join(D, "os-users")
    os.mkdir(folder, 0o700)
    copy = os.path.join(folder, "itops.db")
    dst = sqlite3.connect(copy)
    try:
        with db.conn() as src:
            src.backup(dst)
    finally:
        dst.close()
    for name in ("session_secret", "keyring.json", "secrets.key"):
        source = os.path.join(D, name)
        if os.path.isfile(source):
            shutil.copy2(source, os.path.join(folder, name))
    owner = os.stat(DB).st_uid

    def copy_rows(sql):
        c = sqlite3.connect(Path(copy).as_uri() + "?mode=rw", uri=True)
        try:
            return c.execute(sql).fetchall()
        finally:
            c.close()

    def check_owners():
        bad = {}
        for base, dirs, files in os.walk(folder):
            for name in dirs + files:
                p = os.path.join(base, name)
                if os.lstat(p).st_uid != owner:
                    bad[os.path.relpath(p, folder)] = os.lstat(p).st_uid
        assert not bad, bad

    saved = copy_rows("SELECT pw_hash FROM users WHERE username='second-admin'")
    old_dir_mode = os.stat(D).st_mode & 0o777
    root = privileged_prefix("root")
    import pwd as pwd_module
    nobody = pwd_module.getpwnam("nobody")
    setfacl = shutil.which("setfacl")
    if not setfacl:
        print("SKIP write-access variant: setfacl is not available", flush=True)
        # Without ACLs, the unrelated account is still refused.
        for args in (("list",), ("reset", "--username", "second-admin", "--generate", "--yes")):
            r = as_os_user(nobody.pw_name, copy, *args, expect=ar.DATABASE)
            assert "Error:" in r.stderr, r.stderr
    else:
        # Grant access only to this unrelated user to prove that the refusal is based on identity.
        paths = [folder] + [os.path.join(folder, n) for n in os.listdir(folder)]
        try:
            subprocess.run(root + [setfacl, "-m", f"u:{nobody.pw_name}:--x", D], check=True)
            subprocess.run(root + [setfacl, "-m", f"u:{nobody.pw_name}:rwX", *paths], check=True)
            access = subprocess.run(privileged_prefix("nobody") + ["test", "-w", copy], check=False)
            assert access.returncode == 0
            for args in (("list",), ("reset", "--username", "second-admin", "--generate", "--yes")):
                r = as_os_user("nobody", copy, *args, expect=ar.DATABASE)
                assert "must be run as the MMIT service account" in r.stderr, r.stderr
            assert copy_rows("SELECT pw_hash FROM users WHERE username='second-admin'") == saved
        finally:
            subprocess.run(root + [setfacl, "-b", D], check=True)
            subprocess.run(root + [setfacl, "-R", "-b", folder], check=True)
            os.chmod(D, old_dir_mode)
    ok("another OS user is refused, including when that user can write to the database")

    # Read-only inspection above can leave SQLite sidecar files. Close normal connections to remove them.
    cleanup = sqlite3.connect(copy)
    cleanup.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    cleanup.close()
    assert not os.path.exists(copy + "-wal") and not os.path.exists(copy + "-shm")
    owner_name = pwd.getpwuid(owner).pw_name
    if owner != 0:
        import shlex
        r = as_os_user("root", copy, "list", expect=ar.DATABASE)
        assert "Refusing to run as root" in r.stderr, r.stderr
        r = as_os_user("root", copy, "reset", "--username", "second-admin", "--generate", "--yes", expect=ar.DATABASE)
        assert "Refusing to run as root" in r.stderr
        suggested = next(l.strip() for l in r.stderr.splitlines() if l.strip().startswith("sudo "))
        parts = shlex.split(suggested)
        assert parts[:4] == ["sudo", "-u", owner_name, "--"], suggested
        assert "ITOPS_DB=" + copy in parts and ROOT in parts
        assert parts[-7:] == ["-m", "app.admin_recover", "reset", "--username", "second-admin", "--generate", "--yes"], parts
        assert copy_rows("SELECT pw_hash FROM users WHERE username='second-admin'") == saved
        assert not os.path.exists(copy + "-wal") and not os.path.exists(copy + "-shm")
        check_owners()

        # Execute the printed command, but only list accounts to save time.
        r = as_os_user("root", copy, "list", expect=ar.DATABASE)
        suggested = next(l.strip() for l in r.stderr.splitlines() if l.strip().startswith("sudo "))
        parts = shlex.split(suggested)
        run_as = subprocess.run(["sudo", "-n", *parts[1:]], capture_output=True, text=True, timeout=180,
                                env={**env_for(copy), "PYTHONDONTWRITEBYTECODE": "1"})
        OUTPUT.append(run_as.stdout + run_as.stderr)
        assert run_as.returncode == 0 and "chief" in run_as.stdout, (suggested, run_as.stderr)
        check_owners()
        ok("root is refused, creates no database files and prints a working command for the service account")
    else:
        r = as_os_user("root", copy, "list")
        assert "chief" in r.stdout


def run():
    with TestClient(app) as keeper:
        initial_schema = schema()
        old = newpw()
        base_hash = db.hashpw(old)
        chief = add_user("chief", base_hash)
        second = add_user("second-admin", base_hash)
        add_user("ordinary", base_hash, admin=0)
        add_user("group-only", base_hash, admin=0, groups="Admin")
        for src in ("oidc", "saml", "scim", "cac", "ldap"):
            add_user("external-" + src, base_hash, source=src)
        add_user("disabled-admin", base_hash, active=0)
        mfa_id = add_user("mfa-admin", base_hash)

        # Wrong or unrelated database paths never create a database.
        wrong_dir = os.path.join(D, "missing")
        wrong = os.path.join(wrong_dir, "itops.db")
        cli("list", path=wrong, expect=ar.DATABASE)
        cli("reset", "--username", "chief", "--generate", "--yes", path=os.path.join(D, "wrong.db"), expect=ar.DATABASE)
        assert not os.path.exists(wrong_dir) and not os.path.exists(os.path.join(D, "wrong.db"))
        unrelated = os.path.join(D, "unrelated.db")
        c = sqlite3.connect(unrelated)
        c.execute("CREATE TABLE unrelated(x INTEGER)")
        c.commit()
        c.close()
        with open(unrelated, "rb") as f:
            before_bytes = f.read()
        cli("reset", "--username", "chief", "--generate", "--yes", path=unrelated, expect=ar.DATABASE)
        with open(unrelated, "rb") as f:
            assert f.read() == before_bytes
        ok("wrong database paths create no file and unrelated databases are not changed")

        if os.name == "posix" and os.geteuid() != 0:
            os.chmod(DB, 0o400)
            try:
                r = cli("reset", "--username", "chief", "--generate", "--yes", expect=ar.DATABASE)
                assert "Cannot write" in r.stderr
            finally:
                os.chmod(DB, 0o600)
            ok("read-only database is refused")
        check_mocked_os_users()

        # Existing web session.
        session = client()
        r = login(session, "chief", old)
        assert r.status_code == 303 and signed_in(session), (r.status_code, r.text[:200])
        other_session = client()
        login(other_session, "second-admin", old)
        assert signed_in(other_session)

        request = SimpleNamespace(client=SimpleNamespace(host="192.0.2.10"))
        now = time.time()
        for scope, key in (("account", "chief"), ("pair", "192.0.2.10|chief"), ("pair", "198.51.100.20|chief"),
                           ("account", "second-admin"), ("address", "203.0.113.30")):
            ex("INSERT INTO auth_lock(scope,k,until,strikes,created,reason) VALUES(?,?,?,?,?,?)",
               (scope, key, now + 3600, 2, now, "bad_credentials"))
            ex("INSERT INTO auth_fail(scope,k,ts) VALUES(?,?,?)", (scope, key, now))
        ex("INSERT INTO auth_fail(scope,k,ts) VALUES(?,?,?)", ("pair", "192.0.2.11|chief", now))
        ex("INSERT INTO pw_reset_tokens(token_hash,user_id,exp,used,created_by,ts) VALUES(?,?,?,?,?,?)",
           ("synthetic-reset-token", chief, "2099-01-01 00:00:00", 0, "test", db.now()))
        assert ag.blocked_seconds(request, "chief") > 0

        listing = cli("list").stdout
        assert "USERNAME" in listing and "chief" in listing and "yes (oidc)" in listing
        assert "ordinary" not in listing and "group-only" not in listing
        chief_line = next(l for l in listing.splitlines() if l.startswith("chief "))
        assert chief_line.split() == ["chief", "yes", "yes", "no", "no"], chief_line
        assert base_hash not in listing
        ok("list shows administrator status without hashes")

        before = snapshot()
        for name, extra, text in (
            ("ordinary", [], "not an administrator"),
            ("group-only", [], "not an administrator"),
            ("nobody", [], "No account"),
            ("disabled-admin", [], "--enable"),
            *[("external-" + s, ["--enable", "--clear-mfa"], "external identity provider") for s in ("oidc", "saml", "scim", "cac", "ldap")],
        ):
            r = cli("reset", "--username", name, "--generate", "--yes", *extra, expect=ar.REFUSED)
            assert text in r.stderr, (name, r.stderr)
            assert snapshot() == before
        ok("non-admin, unknown, disabled and external accounts are refused without changes")

        # Passwords supplied on the command line are refused and not echoed.
        r = cli("reset", "--username", "chief", "--password", old, "--yes", expect=ar.USAGE)
        assert old not in r.stdout + r.stderr
        e = env_for()
        e["MMIT_ADMIN_PASSWORD"] = old
        r = subprocess.run(command("reset", "--username", "chief", "--yes"), cwd=ROOT, env=e, input="",
                           capture_output=True, text=True, timeout=180, start_new_session=(os.name == "posix"))
        OUTPUT.append(r.stdout + r.stderr)
        assert r.returncode != 0 and snapshot() == before
        ok("command-line and environment passwords are not accepted")

        first = newpw()
        reset_interactive("chief", first, confirm="someone-else", expect=ar.CANCELLED)
        reset_interactive("chief", first, again=newpw(), expect=ar.PASSWORD)
        assert snapshot() == before
        ok("wrong confirmation and mismatched passwords change nothing")

        before_audit = len(recovery_audit())
        text = reset_interactive("chief", "short1", expect=ar.PASSWORD)
        assert "at least" in text
        setset("pw_min_length", "22")
        setset("pw_composition", "four_classes")
        text = reset_interactive("chief", "Short-Password-1", expect=ar.PASSWORD)
        assert "at least 22" in text
        text = reset_interactive("chief", "alllowercaseletters123456", expect=ar.PASSWORD)
        assert "uppercase" in text
        text = reset_interactive("chief", old, expect=ar.PASSWORD)
        assert "current one" in text or "recently" in text
        assert snapshot() == before and len(recovery_audit()) == before_audit
        ok("password policy and history are enforced")

        oid = ex("INSERT INTO orgs(name,ts) VALUES(?,?)", ("Recovery test customer", db.now()))
        target_creds = create_credentials("chief", oid)
        other_creds = create_credentials("second-admin", oid)
        for token in (target_creds.pat, target_creds.oauth, other_creds.pat, other_creds.oauth):
            status = api_status(token)
            assert status == 200, status
        # A token created by another administrator for this administrator's client must also stop working.
        shared = secrets.token_urlsafe(24)
        SECRET_VALUES.append(shared)
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,created_by,created,revoked) VALUES(?,?,?,?,?,'pat',?,?,0)",
           (digest(shared), target_creds.cid, oid, "assets:read", time.time() + 3600, "second-admin", db.now()))
        assert api_status(shared) == 200
        # A token this administrator created under another administrator's client is revoked too.
        cross = secrets.token_urlsafe(24)
        SECRET_VALUES.append(cross)
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,created_by,created,revoked) VALUES(?,?,?,?,?,'pat',?,?,0)",
           (digest(cross), other_creds.cid, oid, "assets:read", time.time() + 3600, "chief", db.now()))
        assert api_status(cross) == 200

        # Every credential table is required before the command makes any change.
        for table, remove, restore in (
            ("api_clients", "ALTER TABLE api_clients RENAME COLUMN prev_until TO recovery_test_missing",
             "ALTER TABLE api_clients RENAME COLUMN recovery_test_missing TO prev_until"),
            ("api_tokens", "ALTER TABLE api_tokens RENAME COLUMN created_by TO recovery_test_missing",
             "ALTER TABLE api_tokens RENAME COLUMN recovery_test_missing TO created_by"),
            ("mcp_inbound_tokens", "ALTER TABLE mcp_inbound_tokens RENAME COLUMN revoked TO recovery_test_missing",
             "ALTER TABLE mcp_inbound_tokens RENAME COLUMN recovery_test_missing TO revoked"),
        ):
            ex(remove)
            try:
                r = cli("list", expect=ar.DATABASE)
                assert table in r.stderr, (table, r.stderr)
            finally:
                ex(restore)
        ok("schema check requires the API client, API token and MCP token tables")

        # Already revoked credentials are not counted again.
        ex("INSERT INTO mcp_inbound_tokens(org_id,label,token_hash,created_by,revoked) VALUES(?,?,?,?,1)",
           (oid, "Old MCP token", secrets.token_hex(32), "chief"))

        # The real interactive command resets the password.
        reset_text = reset_interactive("chief", first)
        u = row("chief")
        assert db.checkpw(first, u["pw_hash"]) and not db.checkpw(old, u["pw_hash"])
        assert u["must_change_pw"] == 1 and u["pw_changed_ts"]
        assert q("SELECT 1 FROM pw_history WHERE user_id=? AND pw_hash=?", (chief, base_hash))
        assert q("SELECT used FROM pw_reset_tokens WHERE user_id=?", (chief,), one=True)["used"] == 1
        assert not signed_in(session), "old session still works"
        assert signed_in(other_session), "another administrator was signed out"
        assert not q("SELECT 1 FROM user_sessions WHERE uid=? AND state<>'ended'", (chief,))
        assert ag.blocked_seconds(request, "chief") == 0
        assert not q("SELECT 1 FROM auth_fail WHERE k LIKE ?", ("%chief%",))
        assert q("SELECT 1 FROM auth_lock WHERE scope='account' AND k='second-admin'")
        assert q("SELECT 1 FROM auth_lock WHERE scope='address' AND k='203.0.113.30'")
        ok("reset changes the password, clears this account's lockouts and revokes only its sessions")

        for token in (target_creds.pat, target_creds.oauth, shared, cross):
            assert api_status(token) == 401
        for secret_value in (target_creds.secret, target_creds.previous):
            assert oauth(target_creds.cid, secret_value).status_code == 401
        target_state = credentials_of("chief", target_creds.cid)
        assert target_state["client"]["disabled"] == 1 and target_state["client"]["prev_secret_hash"] is None
        assert all(x["revoked"] == 1 for x in target_state["mcp"] + target_state["enroll"])
        assert all(x["active"] == 0 for x in target_state["hooks"])
        for token in (other_creds.pat, other_creds.oauth):
            assert api_status(token) == 200
        assert oauth(other_creds.cid, other_creds.secret).status_code == 200
        other_state = credentials_of("second-admin", other_creds.cid)
        assert other_state["client"]["disabled"] == 0
        assert other_state["mcp"][0]["revoked"] == 0 and other_state["enroll"][0]["revoked"] == 0 and other_state["hooks"][0]["active"] == 1
        detail = "(API tokens: 4, OAuth API clients: 1, MCP tokens: 1, agent enrollment tokens: 1, inbound webhooks: 1)"
        assert "Revoked 8 API credential(s) " + detail in reset_text, reset_text
        preview = reset_text.index("Will revoke 8 API credential(s) " + detail)
        assert preview < reset_text.index("Type the username")
        action = recovery_audit()[-1]["action"]
        assert "API credentials revoked: 8 " + detail in action, action
        ok("reset revokes and counts only this administrator's API tokens, OAuth clients and other long-lived credentials")

        rejected = client()
        login(rejected, "chief", old)
        assert not signed_in(rejected)
        fresh = client()
        r = login(fresh, "chief", first)
        assert r.status_code == 303 and signed_in(fresh)
        forced = fresh.get("/", follow_redirects=False)
        assert "/me/password" in location(forced), (forced.status_code, location(forced))
        ok("old password fails, new password works and requires a change")

        entries = recovery_audit()
        assert len(entries) == 1
        assert "OS user:" in entries[0]["action"] and ar._os_user() in entries[0]["action"]
        assert entries[0]["hash"] and entries[0]["target"] == f"user:{chief}"
        assert q("SELECT 1 FROM alerts WHERE kind='ADMIN_LOCAL_RECOVERY'")
        ok("reset writes a sealed audit entry and an in-app alert for other administrators")

        # MFA remains unless explicitly cleared.
        secret = add_mfa(mfa_id, "target")
        add_mfa(second, "other")
        saved_mfa = mfa_state(mfa_id)
        saved_other = mfa_state(second)
        listing = cli("list").stdout
        assert next(l for l in listing.splitlines() if l.startswith("mfa-admin ")).split()[-1] == "yes"

        pending = client()
        r = login(pending, "mfa-admin", old)
        assert r.status_code == 303 and "/login/mfa" in location(r)

        r = cli("reset", "--username", "mfa-admin", "--generate", "--yes")
        gen1 = generated(r)
        assert db.checkpw(gen1, row("mfa-admin")["pw_hash"])
        assert mfa_state(mfa_id) == saved_mfa
        assert not any("MFA cleared" in a["action"] for a in recovery_audit())

        def finish_mfa(cl):
            page = cl.get("/login/mfa", follow_redirects=False)
            m = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
            if not m:
                return False
            cl.post("/login/mfa", data={"code": pyotp.TOTP(secret).now(), "csrf_token": m.group(1)}, follow_redirects=False)
            return signed_in(cl)

        assert not finish_mfa(pending), "a sign-in started before recovery completed afterwards"

        mfa_client = client()
        r = login(mfa_client, "mfa-admin", gen1)
        assert r.status_code == 303 and "/login/mfa" in location(r)
        assert not signed_in(mfa_client)
        assert finish_mfa(mfa_client), "existing MFA should still complete sign-in"
        ok("MFA is kept by default and still required at sign-in")

        # In-process calls below exercise failures and the remaining options with the same main() entry point.
        def internal(args, expect=0):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = ar.main(args)
            res = SimpleNamespace(stdout=out.getvalue(), stderr=err.getvalue(), returncode=code)
            OUTPUT.append(res.stdout + res.stderr)
            assert code == expect, (args, code, res.stderr)
            return res

        before = snapshot()
        before_audits = q("SELECT COUNT(*) AS n FROM audit", one=True)["n"]
        rollback_creds = create_credentials("mfa-admin", oid)
        before = snapshot()
        triggers = (
            ("test_recovery_audit_fail", "BEFORE INSERT ON audit WHEN NEW.who='local-recovery' BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END;"),
            ("test_recovery_mfa_audit_fail", "BEFORE INSERT ON audit WHEN NEW.who='local-recovery' AND NEW.action LIKE '%: MFA cleared%' BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END;"),
            ("test_recovery_audit_ignore", "BEFORE INSERT ON audit WHEN NEW.who='local-recovery' BEGIN SELECT RAISE(IGNORE); END;"),
            ("test_recovery_seal_fail", "BEFORE UPDATE OF hash ON audit WHEN NEW.who='local-recovery' BEGIN SELECT RAISE(ABORT, 'synthetic seal failure'); END;"),
        )
        for name, body in triggers:
            ex(f"CREATE TRIGGER {name} {body}")
            try:
                r = internal(["reset", "--username", "mfa-admin", "--generate", "--clear-mfa", "--yes"], expect=ar.AUDIT)
                assert "Temporary password" not in r.stdout
                assert snapshot() == before, name
                assert q("SELECT COUNT(*) AS n FROM audit", one=True)["n"] == before_audits
                assert not os.path.exists(os.path.join(D, auditrec.SPOOL_NAME))
            finally:
                ex(f"DROP TRIGGER {name}")
        assert signed_in(mfa_client)
        assert api_status(rollback_creds.pat) == 200
        ok("audit and audit-chain failures roll back every change")

        r = internal(["reset", "--username", "mfa-admin", "--generate", "--clear-mfa", "--yes"])
        gen2 = generated(r)
        assert gen2 != gen1
        users, creds1, creds2 = mfa_state(mfa_id)
        assert users == [{"totp_secret": None, "totp_enabled": 0, "totp_recovery": None}]
        assert not creds1 and not creds2
        assert mfa_state(second) == saved_other
        assert not signed_in(mfa_client)
        cleared = [a for a in recovery_audit() if "MFA cleared for mfa-admin" in a["action"]]
        assert len(cleared) == 1 and "OS user:" in cleared[0]["action"]
        after = client()
        login(after, "mfa-admin", gen2)
        assert signed_in(after)
        ok("--clear-mfa removes and audits only that administrator's MFA factors")

        r = internal(["reset", "--username", "disabled-admin", "--generate", "--enable", "--yes"])
        gen3 = generated(r)
        assert row("disabled-admin")["active"] == 1 and row("disabled-admin")["platform_admin"] == 1
        assert any("disabled administrator disabled-admin re-enabled" in a["action"] for a in recovery_audit())
        enabled_client = client()
        login(enabled_client, "disabled-admin", gen3)
        assert signed_in(enabled_client)
        assert row("ordinary")["pw_hash"] == base_hash and row("ordinary")["platform_admin"] == 0
        ok("--enable re-enables a disabled administrator without changing roles")

        # A writer in the running service holds the lock briefly; recovery waits for it.
        holder = sqlite3.connect(DB, timeout=10, check_same_thread=False)
        holder.execute("BEGIN IMMEDIATE")
        released = []

        def release():
            time.sleep(1.5)
            released.append(True)
            holder.commit()

        t = threading.Thread(target=release)
        t.start()
        try:
            r = internal(["reset", "--username", "disabled-admin", "--generate", "--yes"])
            generated(r)
            assert released
        finally:
            t.join()
            holder.close()
        ok("recovery waits for a concurrent writer while the app is running")

        add_user("stdin-admin", base_hash)
        stdin_creds = create_credentials("stdin-admin", oid)
        before = snapshot()

        def stdin_internal(data, extra=(), expect=ar.PASSWORD, yes=True):
            args = ["reset", "--username", "stdin-admin", "--password-stdin", *extra] + (["--yes"] if yes else [])
            with mock.patch("sys.stdin", io.StringIO(data)):
                return internal(args, expect=expect)

        value = newpw()
        cli("reset", "--username", "stdin-admin", "--password-stdin", expect=ar.USAGE, stdin=value + "\n")
        stdin_internal(value + "\n", extra=["--generate"], expect=ar.USAGE)
        for index, data in enumerate(("", "\n", "short1\n", value + "\n" + value + "\n", "A" * 1026, old + "\n")):
            if index == 2:
                cli("reset", "--username", "stdin-admin", "--password-stdin", "--yes", expect=ar.PASSWORD, stdin=data)
            else:
                stdin_internal(data)
        assert snapshot() == before
        with mock.patch("sys.stdin", io.StringIO(" " + value + " \r\n")):
            assert ar._stdin_password() == " " + value + " "
        terminal = io.StringIO(value + "\n")
        terminal.isatty = lambda: True
        with mock.patch("sys.stdin", terminal):
            try:
                ar._stdin_password()
                raise AssertionError("visible terminal input was accepted")
            except ar.RecoveryError as e:
                assert e.code == ar.PASSWORD
        binary = io.TextIOWrapper(io.BytesIO(b"\xff\xfe\n"), encoding="utf-8")
        with mock.patch("sys.stdin", binary):
            try:
                ar._stdin_password()
                raise AssertionError("invalid UTF-8 was accepted")
            except ar.RecoveryError as e:
                assert e.code == ar.PASSWORD
        ok("--password-stdin rejects missing confirmation, conflicting options and invalid passwords")

        r = cli("reset", "--username", "stdin-admin", "--password-stdin", "--yes", stdin=value + "\r\n")
        assert value not in r.stdout + r.stderr
        assert db.checkpw(value, row("stdin-admin")["pw_hash"]) and row("stdin-admin")["must_change_pw"] == 1
        assert api_status(stdin_creds.pat) in (401, 403)
        stdin_client = client()
        login(stdin_client, "stdin-admin", value)
        assert signed_in(stdin_client)
        ok("--password-stdin sets a temporary password without printing it")

        check_actual_os_users()

        assert schema() == initial_schema, "recovery must not run migrations"
        result = auditlog.verify()
        assert result["ok"] and result["pending"] == 0, result
        ok("schema is unchanged and the audit chain verifies")

        combined = "\n".join(OUTPUT)
        audit_text = json.dumps(q("SELECT * FROM audit"), default=str)
        file_text = ""
        for base, _, files in os.walk(D):
            for name in files:
                if name.endswith((".log", ".jsonl")):
                    with open(os.path.join(base, name), encoding="utf-8", errors="replace") as f:
                        file_text += f.read()
        event_text = json.dumps(q("SELECT * FROM auth_event"), default=str) + json.dumps(q("SELECT * FROM alerts"), default=str)
        # Generated values appear only in the single successful command output; remove those lines before checking.
        without_generated = "\n".join(l for l in combined.splitlines() if not l.startswith("Temporary password (shown only once): "))
        for value in SECRET_VALUES:
            assert value not in without_generated
            assert value not in audit_text
            assert value not in file_text
            assert value not in event_text
            assert value not in LOGS.getvalue()
        ok("passwords are absent from output, logs, alerts and audit records")
        assert not any(getattr(r, "path", "").startswith("/admin-recover") for r in app.routes)
        for t in threading.enumerate():
            assert t.name not in ("mmit-p4", "mmit-key-rotation-resume")
    print(f"ALL {CHECKS} CHECKS PASSED")


LOGS = io.StringIO()


if __name__ == "__main__":
    logging.basicConfig(stream=LOGS, level=logging.DEBUG)
    try:
        run()
    finally:
        shutil.rmtree(D, ignore_errors=True)
