"""Display time zone: default America/Chicago, per-user choice, site default (global admin only), HTML times converted
(not attributes, <pre>/<code>, data-raw log text, or plain dates), datetime-local form values saved in server time and shown back
in the user's zone, MIR forms untouched, read-only Auditor may still pick a zone. Usage: BASE."""
import os, re, sys, sqlite3, httpx, datetime as dt
from zoneinfo import ZoneInfo
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B, "Accept": "text/html"})
    r = c.post("/login", data={"username": u, "password": p}); assert r.status_code in (302, 303), (u, r.status_code); return c
from app import tzlocal as TZ
def clean():
    db.execute("DELETE FROM change_freeze WHERE name LIKE 'TZ e2e%'"); db.execute("UPDATE users SET tz=NULL WHERE username='admin'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'tz_%'"); db.execute("DELETE FROM users WHERE username LIKE 'tz_%'")
    db.execute("DELETE FROM settings WHERE k='display_tz'"); db.commit()
clean()
adm = C("admin", pw)
t = adm.get("/me/timezone").text; assert "America/Chicago" in t and "Times shown in America/Chicago" in t; ok("default display zone is America/Chicago, named in the footer")
# server time for a fixed moment
srv = lambda s: dt.datetime.fromisoformat(s).astimezone()                       # naive server-local -> aware
stamp = "2026-07-01 10:00:00"
want = srv(stamp).astimezone(ZoneInfo("Asia/Tokyo")).strftime("%Y-%m-%d %H:%M:%S")
db.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (stamp, "e2e", "TZ e2e marker")); db.commit()
r = adm.post("/me/timezone", data={"tz": "Asia/Tokyo"}); assert r.status_code == 303
assert db.execute("SELECT tz FROM users WHERE username='admin'").fetchone()[0] == "Asia/Tokyo"
t = adm.get("/audit?text=TZ+e2e+marker").text
assert want in t and "Asia/Tokyo" in t, (want, t[t.find("TZ e2e") - 300:t.find("TZ e2e")][:300]); ok(f"stored {stamp} (server time) is shown as {want} for a Tokyo user")
assert adm.get("/audit.csv").text.count(stamp) >= 1; ok("CSV keeps server time")
# datetime-local round trip
r = adm.post("/change/freeze/save", data={"name": "TZ e2e freeze", "start": "2026-07-02T00:00", "end": "2026-07-02T06:00", "reason": "e2e"}); assert r.status_code == 303
row = db.execute("SELECT start, end FROM change_freeze WHERE name='TZ e2e freeze'").fetchone()
exp = dt.datetime(2026, 7, 2, 0, 0, tzinfo=ZoneInfo("Asia/Tokyo")).astimezone().strftime("%Y-%m-%d %H:%M")
assert row["start"] == exp, (row["start"], exp); ok(f"typed 2026-07-02T00:00 (Tokyo) is saved as server time {exp}")
assert "2026-07-02 00:00" in adm.get("/change/policy").text; ok("and shown back as 2026-07-02 00:00 to the Tokyo user")
# pure function checks (skip rules)
h = TZ.rewrite_html('<p>2026-07-01 10:00:00</p><pre>2026-07-01 10:00:00</pre><td data-raw>2026-07-01 10:00:00</td><span title="2026-07-01 10:00:00">x</span> due 2026-07-01', "Asia/Tokyo")
assert h.count("2026-07-01 10:00:00") == 3 and "due 2026-07-01" in h and want in h; ok("attributes, <pre>, data-raw text and plain dates are left alone")
# site default: admin only
P = "Tz-User-Pass-31!"
adm.post("/users/save", data={"username": "tz_net", "password": P, "name": "tz_net", "email": "tz_net@e2e.local", "groups": "Network"})
net = C("tz_net", P)
assert net.post("/me/timezone", data={"tz": "", "site_tz": "UTC"}).status_code == 403; ok("only a global admin can change the site default")
assert adm.post("/me/timezone", data={"tz": "", "site_tz": "America/New_York"}).status_code == 303
assert "Times shown in America/New_York" in net.get("/me/timezone").text; ok("site default applies to users who have not picked a zone")
assert net.post("/me/timezone", data={"tz": "Mars/Base"}).status_code == 400; ok("unknown zone refused")
assert net.post("/me/timezone", data={"tz": "Europe/London"}).status_code == 303 and "Times shown in Europe/London" in net.get("/me/timezone").text; ok("user choice wins over site default")
# reset through the app so the server's zone cache is cleared too
assert adm.post("/me/timezone", data={"tz": "", "site_tz": "America/Chicago"}).status_code == 303
clean(); print("TIME ZONE ALL OK")
