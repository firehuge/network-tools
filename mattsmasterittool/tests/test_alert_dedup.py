"""Regression (0.37.0): the same alert condition across several scheduler ticks makes ONE alert and ONE email inside the 1-hour
suppression window, on a single-team install where ensure_default_org() moves org-less records into the default org between
ticks (before the fix: a new RENEWAL/EOL alert + email every 30 s). Also: the idempotent cleanup collapses existing duplicate
open alerts into the earliest one, leaves touched alerts alone and writes one audit line."""
import os, sys, tempfile, time, datetime as dt
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-dedup-"), "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)
def ok(m): print("PASS", m)
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, now
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.p4 import tenancy as ten, alertdedup
# 0.39: while a kind is on the milestone schedule its legacy per-tick reminder stays quiet; this test covers the legacy path
ex("UPDATE ms_schedules SET enabled=0 WHERE kind IN ('contract','eol','license')")
from app import alerts, runner

sent = []
class FakeSMTP:
    def __init__(self, *a, **k): pass
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def starttls(self): pass
    def login(self, *a): pass
    def send_message(self, m): sent.append(m["Subject"])
alerts.smtplib.SMTP = FakeSMTP
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('smtp_host','mail.invalid')"); ex("INSERT OR REPLACE INTO settings(k,v) VALUES('alert_emails','noc@example.invalid')")
renew = (dt.date.today() + dt.timedelta(days=20)).isoformat()
ex("INSERT INTO contracts(kind,name,vendor,renewal_date,cost) VALUES(?,?,?,?,?)", ("Support", "Example support", "ExampleCo", renew, 1200))
eol_msg = "edge-fw-01 ExampleCo X100 (S/N TEST0001) EOL 2027-01-01 - replacement cost est $0"

did = ten.ensure_default_org(); assert did, "single-team default org created"
for tick in range(4):            # four scheduler ticks (30 s apart in production)
    runner.finance_alerts(); alerts.fire("EOL", "warning", eol_msg)
    ten.ensure_default_org()     # the p4 tick that adopts org-less rows
for _ in range(50):
    if not q("SELECT 1 FROM alerts WHERE delivered='pending'"): break
    time.sleep(0.1)
rows = q("SELECT kind, org_id FROM alerts ORDER BY id")
assert [r["kind"] for r in rows] == ["RENEWAL", "EOL"], rows
assert all(r["org_id"] == did for r in rows), rows
ok("4 ticks -> one RENEWAL and one EOL alert, owned by the default org at insert")
assert len(sent) == 2 and sorted(s.split("]")[1].split(":")[0].strip() for s in sent) == ["EOL", "RENEWAL"], sent
ok("4 ticks -> exactly one email per alert")

# daily window for non-urgent reminders, hourly for urgent kinds
ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(datetime('now','localtime','-3 hours'),?,?,?,?,?)", ("EOL", "warning", "old eol", "email", did))
ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(datetime('now','localtime','-3 hours'),?,?,?,?,?)", ("P1", "critical", "old p1", "email", did))
alerts.fire("EOL", "warning", "old eol"); alerts.fire("P1", "critical", "old p1")
assert q("SELECT COUNT(*) n FROM alerts WHERE message='old eol'", one=True)["n"] == 1 and q("SELECT COUNT(*) n FROM alerts WHERE message='old p1'", one=True)["n"] == 2
ok("EOL reminder suppressed for a day; urgent P1 re-alerts after an hour")
time.sleep(0.5)

# NULL-owned rows written by an older build still suppress a repeat (NULL-safe dedup)
ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,NULL)", (now(), "LICENSE", "info", "legacy row", "logged-only"))
alerts.fire("LICENSE", "info", "legacy row")
assert q("SELECT COUNT(*) n FROM alerts WHERE message='legacy row'", one=True)["n"] == 1; ok("NULL-owned legacy alert suppresses the repeat")

# Cleanup of duplicates left by the bug
ex("DELETE FROM alerts")
ids = []
for i in range(6):
    ids.append(ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)",
                  (f"2026-12-12 10:00:{i:02d}", "RENEWAL", "warning", "dup renewal", "email", None if i % 2 else did)))
ex("UPDATE alerts SET acked_by='op' WHERE id=?", (ids[3],))
ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)", ("2026-12-12 10:00:00", "DEVICE_DOWN", "critical", "x down", "email", did))
ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)", ("2026-12-12 10:00:01", "DEVICE_DOWN", "critical", "x down", "email", did))
ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id,resolved_ts) VALUES(?,?,?,?,?,?,?)", ("2026-12-12 09:00:00", "EOL", "warning", "closed", "email", did, "2026-12-12 09:30:00"))
ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id,resolved_ts) VALUES(?,?,?,?,?,?,?)", ("2026-12-12 09:01:00", "EOL", "warning", "closed", "email", did, "2026-12-12 09:31:00"))
a0 = q("SELECT COUNT(*) n FROM audit", one=True)["n"]
removed, _g, per = alertdedup.collapse()
left = [r["id"] for r in q("SELECT id FROM alerts WHERE message='dup renewal' ORDER BY id")]
assert removed == 4 and per == {"RENEWAL": 4} and left == [ids[0], ids[3]], (removed, per, left)
assert "Repeated 4 more" in q("SELECT notes FROM alerts WHERE id=?", (ids[0],), one=True)["notes"]
assert q("SELECT COUNT(*) n FROM alerts WHERE kind='DEVICE_DOWN'", one=True)["n"] == 2 and q("SELECT COUNT(*) n FROM alerts WHERE message='closed'", one=True)["n"] == 2
assert q("SELECT COUNT(*) n FROM audit", one=True)["n"] == a0 + 1 and "removed 4 duplicate" in q("SELECT action FROM audit ORDER BY id DESC LIMIT 1", one=True)["action"]
ok("cleanup keeps the earliest + the acknowledged one, skips DEVICE_DOWN and resolved alerts, one audit line")
alertdedup.migrate(); assert alertdedup.collapse()[0] == 0 and q("SELECT COUNT(*) n FROM audit", one=True)["n"] == a0 + 1; ok("cleanup is idempotent")
print("ALL ALERT DEDUP PASS")
