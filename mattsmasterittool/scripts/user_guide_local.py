"""Throwaway local MMIT instance for user guide screenshots.

The instance listens only on the loopback interface, uses a temporary database and data
directory, and runs no background jobs. It is stopped and deleted when the context exits.
"""
import contextlib
import hashlib
import os
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode, urlunsplit

ROOT = Path(__file__).resolve().parent.parent
LOOPBACK = ".".join(("127", "0", "0", "1"))

SEED_CODE = r"""
import os, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root))
sys.path.insert(0, str(root / "scripts"))
from app import main  # import the app first to avoid a circular import
from app import seed, seed2
from app.db import ex

seed.run()
seed2.run()
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")

# The full seeder is part of the private build checkout only.
if (root / "scripts" / "seed_full_demo.py").is_file():
    import seed_full_demo
    rc = seed_full_demo.main(["--db", os.environ["ITOPS_DB"]])
    if rc:
        raise SystemExit(rc)
"""


def app_python(explicit=""):
    """Python interpreter that has MMIT's own dependencies."""
    if explicit:
        return explicit
    for key in ("MMIT_GUIDE_APP_PYTHON", "MMIT_PYTHON"):
        if os.environ.get(key):
            return os.environ[key]
    known = Path("/workspace/mmitvenv/bin/python")
    if known.is_file():
        return str(known)
    return sys.executable


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


class LocalInstance:
    def __init__(self, python=""):
        self.python = app_python(python)
        self.proc = None
        self.tmp = None
        self.username = "svc-ops"
        self.password = secrets.token_urlsafe(24) + "a1"

    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mmit-guide-local-", ignore_cleanup_errors=True)
        self.dir = Path(self.tmp.name)
        try:
            port = free_port()
            self.port = port
            self.base = urlunsplit(("http", f"{LOOPBACK}:{port}", "/", "", ""))
            self.db = self.dir / "itops.db"
            home = self.dir / "home"
            home.mkdir()
            # Pass only what Python needs. Do not hand the instance the caller's
            # credentials, database settings or the public demo address.
            keep = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR")
            self.env = {k: os.environ[k] for k in keep if k in os.environ}
            self.env.update({
                "HOME": str(home),
                "TMPDIR": str(self.dir),
                "ITOPS_DB": str(self.db),
                "DATA_DIR": str(self.dir),
                "ITOPS_POLLER": "0",
                "ITOPS_SCANNER": "0",
                "ITOPS_RUNNER": "0",
                "ITOPS_P4": "0",
                "MMIT_REQUIRE_ISOLATED": "1",
                "MMIT_TEST_DIR": str(self.dir),
                "MMIT_UPDATE_DISABLED": "true",
                "PYTHONDONTWRITEBYTECODE": "1",
            })
            self.start()
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc):
        self.close()

    def start(self):
        self.log = open(self.dir / "server.log", "ab")
        self.proc = subprocess.Popen(
            [self.python, "-m", "uvicorn", "app.main:app", "--host", LOOPBACK,
             "--port", str(self.port), "--no-access-log"],
            cwd=str(ROOT), env=self.env, stdout=self.log, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, start_new_session=True,
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self.debug_log()
                raise RuntimeError("the local MMIT instance stopped during startup")
            try:
                with opener.open(self.base + "health", timeout=3):
                    return
            except urllib.error.HTTPError:
                return
            except (urllib.error.URLError, OSError):
                time.sleep(0.5)
        self.debug_log()
        raise RuntimeError("the local MMIT instance did not start in time")

    def debug_log(self):
        # Local server logs are shown only on request; they contain no public address.
        if os.environ.get("MMIT_GUIDE_DEBUG") == "1":
            try:
                self.log.flush()
                data = (self.dir / "server.log").read_text(encoding="utf-8", errors="replace")
                print(data[-4000:], file=sys.stderr)
            except OSError:
                pass

    def stop(self):
        p, self.proc = self.proc, None
        if p is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGTERM)
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            # The group may still contain children after the leader exits.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
            p.wait(timeout=10)
        log = getattr(self, "log", None)
        if log is not None:
            log.close()
            self.log = None

    def close(self):
        try:
            self.stop()
        finally:
            if self.tmp is not None:
                path = self.tmp.name
                self.tmp.cleanup()
                self.tmp = None
                if os.path.exists(path):
                    shutil.rmtree(path, ignore_errors=True)

    def query(self, sql, args=()):
        with contextlib.closing(sqlite3.connect(str(self.db), timeout=30)) as db:
            db.row_factory = sqlite3.Row
            with db:
                cur = db.execute(sql, args)
                return [dict(r) for r in cur.fetchall()]

    def seed(self):
        # Seed while stopped so the web server and the seeder do not lock the database.
        self.stop()
        r = subprocess.run(
            [self.python, "-c", SEED_CODE, str(ROOT)], cwd=str(ROOT), env=self.env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            text=True, timeout=900,
        )
        if r.returncode:
            if os.environ.get("MMIT_GUIDE_DEBUG") == "1":
                print(r.stdout[-4000:], file=sys.stderr)
            raise RuntimeError("seeding the local MMIT instance failed")
        self.fill_patch_output()
        self.start()

    def fill_patch_output(self):
        """Give one seeded demo patch job fictional agent output."""
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        output = chr(10).join([
            "DEMO output: package inventory refreshed",
            "DEMO output: 4 updates installed",
            "DEMO output: 0 updates failed",
            "DEMO output: no reboot required",
        ])
        rows = self.query("SELECT id FROM patch_jobs WHERE output IS NOT NULL AND output <> '' LIMIT 1")
        if rows:
            return
        rows = self.query("SELECT id FROM patch_jobs WHERE status='Done' AND kind='patch_apply' ORDER BY id LIMIT 1")
        if rows:
            self.query("UPDATE patch_jobs SET output=? WHERE id=?", (output, rows[0]["id"]))
            return
        assets = self.query("SELECT id FROM assets WHERE name='DEMO-WEB-01' LIMIT 1")
        if assets:
            self.query(
                "INSERT INTO patch_jobs(asset_id,kind,status,reboot_policy,requested_by,created,sent,finished,"
                "exit_code,summary,output) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (assets[0]["id"], "patch_apply", "Done", "manual", self.username, now, now, now, 0,
                 "DEMO: installed 4 updates", output),
            )

    def ensure_org(self):
        org = self.query("SELECT id FROM orgs ORDER BY id LIMIT 1")
        if not org:
            self.query("INSERT INTO orgs(name,parent_id,ts) VALUES('My Organization',NULL,datetime('now','localtime'))")
            org = self.query("SELECT id FROM orgs ORDER BY id LIMIT 1")
            self.query("INSERT OR REPLACE INTO settings(k,v) VALUES('default_org_id',?)", (str(org[0]["id"]),))
        return org[0]["id"]

    def api_token(self):
        """Create a short-lived read-only token in the temporary database."""
        oid = self.ensure_org()
        token = secrets.token_urlsafe(32)
        self.query(
            "INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp) VALUES(?,?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), "guide-capture", oid,
             "compliance:read", time.time() + 600),
        )
        return token

    def post_form(self, context, page_path, action, fields):
        """Submit a form to this local instance with the browser's CSRF token."""
        page = context.new_page()
        try:
            page.goto(self.url(page_path), wait_until="domcontentloaded")
            meta = page.locator('meta[name="csrf-token"]')
            csrf = meta.get_attribute("content") if meta.count() else ""
            if not csrf:
                csrf = next((c["value"] for c in context.cookies() if c["name"] == "csrf_token"), "")
            resp = context.request.post(
                self.url(action), data=urlencode(fields),
                headers={"Content-Type": "application/x-www-form-urlencoded", "X-CSRF-Token": csrf},
                max_redirects=0, timeout=60000,
            )
            if resp.status >= 400:
                raise RuntimeError(f"local form returned HTTP {resp.status}")
            return resp.headers.get("location", "")
        finally:
            page.close()

    def url(self, path):
        if path.startswith(self.base.rstrip("/")):
            return path
        return self.base + path.lstrip("/")


@contextlib.contextmanager
def termination_cleanup():
    """Turn termination signals into an exception so cleanup code always runs."""
    previous = {}

    def handler(signum, _frame):
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        with contextlib.suppress(ValueError):
            previous[sig] = signal.signal(sig, handler)
    try:
        yield
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)
