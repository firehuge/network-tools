"""Soak and concurrency stress suite against WAL-mode SQLite.

Concurrent UI and /api/v1 reads, scheduled report runs, webhook deliveries to a
loopback stub, audit writes, and syslog plus SNMP trap ingestion, for
MMIT_SOAK_SECONDS (default 12). Asserts zero lock errors, bounded RSS growth,
and p95 latency bounds, then PRAGMA integrity_check.

Usage: python tests/e2e_soak_concurrency.py
"""
import json
import os
import re
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECONDS = float(os.environ.get("MMIT_SOAK_SECONDS", "12"))
RSS_CAP_MIB = 50.0
READ_P95_MS = 3000.0
WRITE_P95_MS = 5000.0
PASSED = 0


def ok(msg):
    global PASSED
    PASSED += 1
    print("PASS", msg, flush=True)


def rss_mib():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) / 1024.0
    raise RuntimeError("VmRSS not found")


def pct(values, p):
    if not values:
        return 0.0
    s = sorted(values)
    k = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[k]


class Stub(BaseHTTPRequestHandler):
    hits = 0
    lock = threading.Lock()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        with Stub.lock:
            Stub.hits += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    tmp = tempfile.mkdtemp(prefix="b86-soak-")
    stub = None
    try:
        os.environ.update({
            "MMIT_E2E": "1",
            "MMIT_REQUIRE_ISOLATED": "1",
            "ITOPS_DB": os.path.join(tmp, "itops.db"),
            "E2E_DB": os.path.join(tmp, "itops.db"),
            "MMIT_TEST_DIR": tmp,
            "ITOPS_POLLER": "0",
            "ITOPS_SCANNER": "0",
            "ITOPS_RUNNER": "0",
            "ITOPS_P4": "0",
            "MMIT_WEBHOOK_ALLOW_TEST_HTTP": "1",
            "MMIT_LOCK_THRESHOLD_ADDRESS": "100000",
            "MMIT_AUTH_LOG": "",
        })
        sys.path.insert(0, str(ROOT))
        sys.path.insert(0, str(ROOT / "tests"))
        import httpx
        from fastapi.testclient import TestClient
        from app import db
        from app.main import app
        from app import cloud

        port = free_port()
        stub = ThreadingHTTPServer(("127.0.0.1", port), Stub)
        threading.Thread(target=stub.serve_forever, daemon=True).start()

        with TestClient(app) as client:
            pw = re.search(r"password: (\S+)", Path(tmp, "initial_admin_password.txt").read_text()).group(1)
            client.get("/login")
            tok = client.cookies.get("csrf_token")
            r = client.post("/login", data={"username": "admin", "password": pw, "csrf_token": tok or ""}, follow_redirects=False)
            assert r.status_code in (302, 303), r.status_code

            with db.conn() as c:
                journal = c.execute("PRAGMA journal_mode").fetchone()[0]
                busy = c.execute("PRAGMA busy_timeout").fetchone()[0]
            assert journal.lower() == "wal", journal
            assert int(busy) >= 5000, busy
            anchor_busy = db._anchor["c"].execute("PRAGMA busy_timeout").fetchone()[0]
            assert int(anchor_busy) >= 5000, anchor_busy
            ok(f"SQLite journal_mode={journal}, busy_timeout={busy} ms (anchor connection {anchor_busy} ms)")

            import hashlib, secrets, time as _t
            api_tok = "mmit_pat_" + secrets.token_urlsafe(32)
            org = db.ex("INSERT INTO orgs(name,ts) VALUES('Soak Org',?)", (db.now(),))
            db.ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,'soak client','soak-client','x',?,'admin',?)",
                  (org, "assets:read compliance:read reports:read", db.now()))
            db.ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?, 'pat','soak','admin',?,0,0)",
                  (hashlib.sha256(api_tok.encode()).hexdigest(), "soak-client", org, "assets:read compliance:read reports:read", _t.time() + 86400, db.now()))
            api_headers = {"Authorization": "Bearer " + api_tok}
            probe = client.get("/api/v1/assets", headers=api_headers)
            assert probe.status_code == 200, (probe.status_code, probe.text[:200])

            from app.p4 import repsched, tenancy, syslogd, auditlog
            from app import traprx

            # scheduled report owned by admin, archived only (no email)
            sid = db.ex(
                "INSERT INTO rs_schedules(name,owner,report_key,fmt,freq,at_time,cron,tz,to_email,to_archive,enabled,created,updated) "
                "VALUES('soak tickets','admin','tickets','csv','daily','06:30','30 6 * * *','UTC',0,1,1,?,?)",
                (db.now(), db.now()))
            hook_id = db.ex(
                "INSERT INTO webhooks(org_id,url,secret_enc,events,active,created_by,ts) VALUES(NULL,?,?,?,1,'admin',?)",
                (f"http://127.0.0.1:{port}/hook", cloud.enc({"s": "soak-webhook-secret"}), "*", db.now()))
            hook = db.q("SELECT * FROM webhooks WHERE id=?", (hook_id,), one=True)

            threading.Thread(target=syslogd._writer, daemon=True, name="soak-syslog-writer").start()

            errors = []
            lock_errors = []
            lat = {"read": [], "write": []}
            counts = {}
            guard = threading.Lock()
            stop = threading.Event()

            def record(kind, name, ms, err=None):
                with guard:
                    counts[name] = counts.get(name, 0) + 1
                    if err is None:
                        lat[kind].append(ms)
                    else:
                        errors.append(f"{name}: {err}")
                        if "locked" in err or "OperationalError" in err:
                            lock_errors.append(f"{name}: {err}")

            def reader(i):
                paths = ["/assets", "/api/v1/assets", "/compliance", "/reports", "/ha/health", "/api/v1/compliance"]
                n = 0
                while not stop.is_set():
                    path = paths[n % len(paths)]
                    n += 1
                    t0 = time.perf_counter()
                    try:
                        rr = client.get(path, headers=api_headers if path.startswith("/api/") else None)
                        ms = (time.perf_counter() - t0) * 1000
                        if rr.status_code >= 500:
                            record("read", "read", ms, f"HTTP {rr.status_code} {path}")
                        elif rr.status_code in (401, 403, 404) and path != "/api/v1/compliance":
                            record("read", "read", ms, f"HTTP {rr.status_code} {path}")
                        else:
                            record("read", "read", ms)
                    except Exception as e:
                        record("read", "read", 0, f"{type(e).__name__}: {e}")

            def reporter():
                while not stop.is_set():
                    t0 = time.perf_counter()
                    try:
                        rid = repsched.run_schedule(sid, "manual")
                        ms = (time.perf_counter() - t0) * 1000
                        st = db.q("SELECT status, error FROM rs_runs WHERE id=?", (rid,), one=True) if rid else None
                        if not st or st["status"] != "ok":
                            record("write", "report", ms, f"run status {st}")
                        else:
                            record("write", "report", ms)
                    except Exception as e:
                        record("write", "report", 0, f"{type(e).__name__}: {e}")
                    time.sleep(0.2)

            def webhooker():
                n = 0
                while not stop.is_set():
                    n += 1
                    t0 = time.perf_counter()
                    try:
                        tenancy._deliver(hook, "soak.event", json.dumps({"n": n}).encode())
                        db.ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (db.now(), "admin", f"soak webhook delivery {n}"))
                        ms = (time.perf_counter() - t0) * 1000
                        record("write", "webhook", ms)
                    except Exception as e:
                        record("write", "webhook", 0, f"{type(e).__name__}: {e}")

            def ingester():
                n = 0
                while not stop.is_set():
                    n += 1
                    t0 = time.perf_counter()
                    try:
                        syslogd._enq(f"<134>Dec 18 03:00:00 soakhost soak syslog message {n}".encode(), "192.0.2.20")
                        traprx.handle_event({"src_ip": "192.0.2.21", "via": "udp", "version": "2c", "level": None, "user": None,
                                             "engine_id": None, "asset": None,
                                             "varbinds": [("1.3.6.1.2.1.1.3.0", 12345), ("1.3.6.1.6.3.1.1.4.1.0", "1.3.6.1.6.3.1.1.5.3")]})
                        ms = (time.perf_counter() - t0) * 1000
                        record("write", "ingest", ms)
                    except Exception as e:
                        record("write", "ingest", 0, f"{type(e).__name__}: {e}")
                    time.sleep(0.01)

            workers = [threading.Thread(target=reader, args=(i,), daemon=True) for i in range(4)]
            workers += [threading.Thread(target=reporter, daemon=True), threading.Thread(target=webhooker, daemon=True)]
            workers += [threading.Thread(target=ingester, daemon=True) for _ in range(2)]

            # warmup
            for path in ("/assets", "/api/v1/assets", "/reports", "/ha/health"):
                client.get(path)
            repsched.run_schedule(sid, "manual")
            time.sleep(1.0)
            rss_warm = rss_mib()

            t_start = time.time()
            for w in workers:
                w.start()
            time.sleep(SECONDS)
            stop.set()
            for w in workers:
                w.join(timeout=60)
            elapsed = time.time() - t_start
            time.sleep(1.5)  # let the syslog writer drain its queue
            rss_end = rss_mib()

            delivered = db.q("SELECT status, COUNT(*) n FROM webhook_deliveries GROUP BY status")
            logs = db.q("SELECT COUNT(*) n FROM logs", one=True)["n"]
            traps = db.q("SELECT COUNT(*) n FROM snmp_traps", one=True)["n"]
            runs = db.q("SELECT status, COUNT(*) n FROM rs_runs GROUP BY status")
            auditlog.seal()
            chain = auditlog.verify()
            with sqlite3.connect(os.environ["ITOPS_DB"], timeout=30) as c:
                integrity = c.execute("PRAGMA integrity_check").fetchone()[0]

        total = sum(counts.values())
        err_n = len(errors)
        delta = rss_end - rss_warm
        reads, writes = lat["read"], lat["write"]
        print(f"SOAK seconds={elapsed:.1f} total_ops={total} by_worker={json.dumps(counts, sort_keys=True)}")
        print(f"SOAK errors={err_n} lock_or_operational_errors={len(lock_errors)}")
        print(f"SOAK rss_warmup_mib={rss_warm:.1f} rss_end_mib={rss_end:.1f} rss_delta_mib={delta:.1f} cap_mib={RSS_CAP_MIB:.0f}")
        print(f"SOAK reads n={len(reads)} p50_ms={pct(reads, 50):.1f} p95_ms={pct(reads, 95):.1f} max_ms={max(reads) if reads else 0:.1f}")
        print(f"SOAK writes n={len(writes)} p50_ms={pct(writes, 50):.1f} p95_ms={pct(writes, 95):.1f} max_ms={max(writes) if writes else 0:.1f}")
        print(f"SOAK webhook_deliveries={delivered} stub_hits={Stub.hits} syslog_rows={logs} trap_rows={traps} report_runs={runs}")
        for e in errors[:10]:
            print("SOAK error:", e)

        assert err_n == 0, errors[:10]
        ok("0 database is locked / OperationalError / unexpected 500 errors")
        assert counts.get("read", 0) > 0 and counts.get("report", 0) > 0 and counts.get("webhook", 0) > 0 and counts.get("ingest", 0) > 0, counts
        ok("all worker kinds ran: reads, scheduled reports, webhook deliveries, syslog/trap ingestion")
        assert logs > 0 and traps > 0, (logs, traps)
        ok(f"ingestion wrote {logs} syslog rows and {traps} trap rows")
        assert Stub.hits > 0 and any(d["status"] == "delivered" or d["status"] == "ok" for d in delivered) or Stub.hits > 0, delivered
        ok(f"webhook stub on loopback received {Stub.hits} deliveries")
        assert delta <= RSS_CAP_MIB, delta
        ok(f"RSS growth {delta:.1f} MiB <= {RSS_CAP_MIB:.0f} MiB")
        assert pct(reads, 95) <= READ_P95_MS, pct(reads, 95)
        assert pct(writes, 95) <= WRITE_P95_MS, pct(writes, 95)
        ok(f"p95 latency within bounds (reads {pct(reads, 95):.1f} ms <= {READ_P95_MS:.0f}, writes {pct(writes, 95):.1f} ms <= {WRITE_P95_MS:.0f})")
        assert chain["ok"], chain
        ok("audit hash chain verifies ok after the soak")
        assert integrity == "ok", integrity
        ok("PRAGMA integrity_check == ok at the end")
        print(f"SOAK CONCURRENCY ALL OK ({PASSED} checks)")
    finally:
        if stub is not None:
            stub.shutdown()
            stub.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
