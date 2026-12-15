"""ServiceNow integration (beta) against the local Table API mock (tests/sn_mock.py): client auth / paging / retry / timeouts /
error codes, secrets never logged or stored in clear, incidents from urgent alerts (one per open condition, work notes on repeat,
resolve on clear, state read-back), change requests with approval read-back, idempotent CMDB push after a dry run, tenant
isolation between connections, idempotent migration. Never touches a real instance or /opt/mmit/data."""
import os, sys, tempfile, time, logging, json
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
D = tempfile.mkdtemp(prefix="mmit-sn-")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db"); os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)
os.environ["MMIT_SN_ALLOW_LOOPBACK"] = "1"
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
from app.p4 import init13; init13(); init13()          # twice: idempotent
from app.p4 import servicenow as sn, snow_client as snc
from app.p4 import MODULES
from app import alerts
from sn_mock import SNMock, match
assert MODULES[-1] == "servicenow"; sn.migrate(); sn.migrate()
assert {"sn_connections", "sn_links", "sn_log"} <= {r["name"] for r in q("SELECT name FROM sqlite_master WHERE type='table'")}
ok("schema + migration idempotent (init13 and migrate twice)")

PW = "Mock-Secret-Pass-9431"
mock = SNMock(users={"mmit": PW, "reader": "Reader-Pass-1"}, readonly_users={"reader"}, oauth_clients={"cid": "Client-Secret-7781"})
BASE = mock.start()
logs = []
class Cap(logging.Handler):
    def emit(self, rec): logs.append(rec.getMessage())
lg = logging.getLogger("mmit.servicenow"); lg.addHandler(Cap()); lg.setLevel(logging.DEBUG)
sleeps = []
def mk(**kw):
    a = dict(username="mmit", password=PW, sleep=sleeps.append, backoff=0.01); a.update(kw); return snc.Client(BASE, **a)

# ---------------- URL policy
for bad, why in (("http://dev1.service-now.com", "https"), ("ftp://x.service-now.com", "https"), ("https://u:p@dev1.service-now.com", "user name")):
    try: snc.normalize_instance(bad); raise AssertionError(bad)
    except ValueError as e: assert why in str(e), (bad, e)
assert snc.normalize_instance("dev1.service-now.com/now/nav/ui") == "https://dev1.service-now.com"
try: snc.normalize_instance("https://intranet.example.com", allow_any_host=False); raise AssertionError("custom host allowed for tenant")
except ValueError: pass
assert snc.normalize_instance("https://itsm.example.com", allow_any_host=True) == "https://itsm.example.com"
os.environ["MMIT_SN_ALLOW_LOOPBACK"] = "0"
try: snc.normalize_instance(BASE); raise AssertionError("loopback http without flag")
except ValueError: pass
os.environ["MMIT_SN_ALLOW_LOOPBACK"] = "1"
ok("URL policy: https only, no credentials in URL, ServiceNow hosts for tenants, loopback mock only with the test flag")

# ---------------- client: auth, errors, paging, retries, timeouts
cl = mk()
assert cl.ping()["ok"]
rec = cl.create("incident", {"short_description": "[MMIT TEST] client", "work_notes": "hello"})
assert len(rec["sys_id"]) == 32 and rec["number"].startswith("INC") and rec["state"] == "1" and rec["work_notes"] == ""
assert cl.get("incident", rec["sys_id"])["short_description"] == "[MMIT TEST] client"
assert cl.update("incident", rec["sys_id"], {"urgency": "1"})["urgency"] == "1"
try: cl.update("incident", rec["sys_id"], {"state": "6"}); raise AssertionError("data policy")
except snc.SNError as e: assert e.status == 403 and "mandatory" in e.detail
try: cl.get("incident", "0" * 32); raise AssertionError("404")
except snc.SNError as e: assert e.status == 404 and "Not found" in e.message
try: cl.list("no_such_table"); raise AssertionError("400")
except snc.SNError as e: assert e.status == 400
try: mk(password="wrong-password-123").ping(); raise AssertionError("401")
except snc.SNError as e: assert e.status == 401 and "Authentication failed" in e.message and "wrong-password-123" not in e.short()
try: mk(username="reader", password="Reader-Pass-1").create("incident", {"short_description": "x"}); raise AssertionError("403")
except snc.SNError as e: assert e.status == 403 and "ACL" in e.detail
cl.delete("incident", rec["sys_id"])
ok("client: CRUD, journal fields write-only, 400 / 401 / 403 / 404 and the incident data policy surface as SNError with safe messages")

for i in range(25): cl.create("change_request", {"short_description": f"[MMIT TEST] page {i}", "correlation_id": f"mmit-test-page-{i}"})
c0 = cl.calls; rows = cl.list("change_request", query="correlation_idSTARTSWITHmmit-test-page-^ORDERBYshort_description", limit=10)
assert len(rows) == 25 and cl.calls - c0 == 3, (len(rows), cl.calls - c0)
assert len(cl.list("change_request", query="correlation_idSTARTSWITHmmit-test-page-", limit=10, max_records=12)) == 12
assert match({"a": "x", "b": ""}, "a=x^bISEMPTY") and not match({"a": "x"}, "a!=x") and match({"a": "1"}, "aIN1,2")
for r in rows: cl.delete("change_request", r["sys_id"])
ok("client: paging with sysparm_limit / sysparm_offset stops on the last page (25 rows in 3 calls) and honours max_records")

sleeps.clear(); mock.fail_next(429, 2, retry_after=0); assert cl.ping()["ok"] and len(sleeps) == 2 and sleeps[0] == 0.0
sleeps.clear(); mock.fail_next(429, 1, retry_after=7); cl.ping(); assert sleeps == [7.0], sleeps
sleeps.clear(); mock.fail_next(503, 3); assert cl.ping()["ok"] and len(sleeps) == 3
sleeps.clear(); mock.fail_next(500, 10)
try: cl.ping(); raise AssertionError("gave up")
except snc.SNError as e: assert e.status == 500 and len(sleeps) == 3
mock.faults.clear()
sleeps.clear(); mock.fail_next(400, 1)
try: cl.ping(); raise AssertionError("400 not retried")
except snc.SNError as e: assert e.status == 400 and not sleeps
fast = mk(timeout=(1.0, 0.4), retries=1); mock.delay_next(1.0); sleeps.clear(); assert fast.ping()["ok"] and len(sleeps) == 1
dead = snc.Client("http://127.0.0.1:9", username="mmit", password=PW, retries=1, sleep=sleeps.append, timeout=(0.5, 0.5))
try: dead.ping(); raise AssertionError("unreachable")
except snc.SNError as e: assert e.status == 0 and "reach" in e.message
time.sleep(1.1)
ok("client: retry with backoff on 429 (Retry-After honoured) and 5xx, gives up after the retry budget, no retry on 4xx, read timeout retried, unreachable host -> status 0")

oc = snc.Client(BASE, auth="oauth", client_id="cid", client_secret="Client-Secret-7781", sleep=sleeps.append)
assert oc.ping()["ok"]; tok1 = oc._token; mock.tokens.clear(); assert oc.ping()["ok"] and oc._token != tok1
try: snc.Client(BASE, auth="oauth", client_id="cid", client_secret="bad-secret-000", sleep=sleeps.append).ping(); raise AssertionError("bad oauth")
except snc.SNError as e: assert e.status == 401 and "bad-secret-000" not in e.short()
assert any(m[3] == "bearer" and m[2] == 200 for m in mock.log)
ok("client: OAuth client credentials token, Bearer calls, token refreshed once after a 401, bad secret refused")

# ---------------- module: tenancy fixtures
ex("INSERT INTO orgs(name, ts) VALUES('SN Org A', ?)", (now(),)); ex("INSERT INTO orgs(name, ts) VALUES('SN Org B', ?)", (now(),))
A = q("SELECT id FROM orgs WHERE name='SN Org A'", one=True)["id"]; B = q("SELECT id FROM orgs WHERE name='SN Org B'", one=True)["id"]
old_alert = alerts.fire("DEVICE_DOWN", "critical", "SNTEST old-before-enable", org_id=A)   # raised before incidents were on: never sent
from app import cloud
mx = q("SELECT MAX(id) m FROM alerts", one=True)["m"] or 0; mxc = q("SELECT MAX(id) m FROM changes", one=True)["m"] or 0
ex("INSERT INTO changes(title,description,change_type,risk,requester,status,org_id) VALUES(?,?,?,?,?,?,?)", ("SNTEST old change", "", "Normal", "Low", "e", "Pending Approval", A))
mxc2 = q("SELECT MAX(id) m FROM changes", one=True)["m"]
def add_conn(org, **kw):
    v = dict(enabled=1, instance_url=BASE, auth_type="basic", username="mmit", secret_enc=cloud.enc({"password": PW}), incidents_on=1, incident_watermark=mx,
             urgent_sevs="critical,high", close_code="Solution provided", changes_on=1, change_watermark=mxc2, cmdb_class="cmdb_ci", poll_minutes=15)
    v.update(kw)
    ex(f"INSERT INTO sn_connections(scope_key, org_id, {','.join(v)}) VALUES(?,?,{','.join('?' * len(v))})", (sn.scope_key(org), org, *v.values()))
    sn._EN_CACHE[0] = 0.0                                # the fire() wrapper re-reads "any connection on?" at most every 30 s
    return sn.get_conn(org)
CA = add_conn(A)
raw = q("SELECT secret_enc FROM sn_connections WHERE id=?", (CA["id"],), one=True)["secret_enc"]
assert PW not in raw and sn.secrets_of(CA)["password"] == PW
ok("connection secret is Fernet-encrypted at rest and decrypts only through the module")

for m in list(mock.db): mock.db[m].clear()
ex("INSERT INTO assets(name,type,vendor,model,serial,ip,org_id) VALUES('sn-fw-01','Firewall','ExampleCo','X100','TEST-SN-001','10.0.0.1',?)", (A,))
asset_a = q("SELECT id FROM assets WHERE name='sn-fw-01'", one=True)["id"]
alerts.fire("DEVICE_DOWN", "critical", "SNTEST sn-fw-01 is down", org_id=A, asset_id=asset_a)
alerts.fire("IPSEC_TUNNEL_DOWN", "high", "SNTEST tunnel B down", org_id=B)         # other customer: never sent to A's instance
alerts.fire("CERT_WEAK", "warning", "SNTEST weak cert", org_id=A)                  # not urgent
ok_, out = sn.run_conn(CA)
assert ok_ and out["incidents"]["opened"] == 1, out
incs = mock.records("incident"); assert len(incs) == 1, incs
i1 = incs[0]
assert i1["short_description"].startswith("[MMIT] DEVICE_DOWN: SNTEST sn-fw-01") and i1["impact"] == "1" and i1["urgency"] == "1" and "sn-fw-01" in i1["description"]
assert i1["correlation_id"] == sn.corr("alert", q("SELECT id FROM alerts WHERE message='SNTEST sn-fw-01 is down'", one=True)["id"])
assert "tunnel B" not in json.dumps(mock.db) and "weak cert" not in json.dumps(mock.db) and "old-before-enable" not in json.dumps(mock.db)
ok("urgent alert -> one ServiceNow incident (impact/urgency from severity, device in the description); other customer, non-urgent and pre-enable alerts not sent")

a1 = q("SELECT id FROM alerts WHERE message='SNTEST sn-fw-01 is down'", one=True)["id"]
ex("UPDATE alerts SET asset_id=NULL WHERE id=?", (a1,))       # DEVICE_DOWN with asset always inserts; use the message de-dup path
alerts.fire("DEVICE_DOWN", "critical", "SNTEST sn-fw-01 is down", org_id=A); alerts.fire("DEVICE_DOWN", "critical", "SNTEST sn-fw-01 is down", org_id=A)
assert q("SELECT repeats FROM sn_links WHERE local_id=?", (a1,), one=True)["repeats"] == 2
ok_, out = sn.run_conn(CA)
assert out["incidents"]["noted"] == 1 and len(mock.records("incident")) == 1
assert any("repeated 2 more time" in t for _, t in mock.journal[i1["sys_id"]]), mock.journal
ok("repeats suppressed by the alert de-dup window -> one summarising work note, still one incident")

ex("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)", (now(), "DEVICE_DOWN", "critical", "SNTEST sn-fw-01 is down", "logged-only", A))
a2 = q("SELECT MAX(id) m FROM alerts", one=True)["m"]
ok_, out = sn.run_conn(CA)
assert out["incidents"]["attached"] == 1 and len(mock.records("incident")) == 1
assert q("SELECT sys_id FROM sn_links WHERE local_id=?", (a2,), one=True)["sys_id"] == i1["sys_id"]
ok("a second open alert for the same condition attaches to the open incident (work note), no duplicate incident")

refs = sn.sn_alert_refs([{"id": a1}, {"id": a2}, {"id": 999999}])
assert refs[a1]["number"] == i1["number"] and refs[a1]["state"] == "New" and i1["sys_id"] in refs[a1]["url"] and 999999 not in refs
ok("alert view helper shows the incident number, state and a link")

ex("UPDATE alerts SET resolved_ts=? WHERE id=?", (now(), a1)); sn.run_conn(CA)
assert mock.db["incident"][i1["sys_id"]]["state"] == "1"
CA = sn.get_conn(A)                                   # fresh row: the state read-back is not due, so the error stays visible
ex("UPDATE alerts SET resolved_ts=? WHERE id=?", (now(), a2)); mock.fail_next(400, 2); ok_, out = sn.run_conn(CA)   # 1st 400: resolution-code lookup (ignored), 2nd: the resolve
assert out["incidents"]["errors"] == 1 and mock.db["incident"][i1["sys_id"]]["state"] == "1"
assert "400" in (q("SELECT last_error FROM sn_links WHERE local_id=?", (a2,), one=True)["last_error"] or "")
ok_, out = sn.run_conn(CA)
inc = mock.db["incident"][i1["sys_id"]]
assert out["incidents"]["resolved"] == 1 and inc["state"] == "6" and inc["close_code"] == "Solution provided" and f"#{a1}" in inc["close_notes"]
ok_, out = sn.run_conn(CA); assert out["incidents"]["resolved"] == 0
ok("incident stays open while any linked alert is open; a refused resolve is recorded and retried; resolved once all alerts clear (never twice)")

mock.set_state("incident", i1["sys_id"], "7"); sn.run_conn(CA, force_poll=True)
assert q("SELECT state FROM sn_links WHERE local_id=?", (a1,), one=True)["state"] == "7"
ok("state read back from ServiceNow (Closed)")

alerts.fire("SCAN", "critical", "SNTEST crash-safe", org_id=A)
a3 = q("SELECT MAX(id) m FROM alerts", one=True)["m"]; sn.run_conn(CA)
ex("DELETE FROM sn_links WHERE local_id=?", (a3,)); sn.run_conn(CA)
assert sum(1 for r in mock.records("incident") if r["correlation_id"] == sn.corr("alert", a3)) == 1
ok("create is idempotent on correlation_id: a lost link (crash / second worker) never makes a duplicate incident")

# ---------------- change requests
ex("INSERT INTO changes(title,description,change_type,risk,requester,status,org_id,start,end,backout) VALUES(?,?,?,?,?,?,?,?,?,?)",
   ("SNTEST draft", "d", "Normal", "Low", "eng", "Draft", A, "", "", ""))
ex("INSERT INTO changes(title,description,change_type,risk,requester,status,org_id,start,end,backout,impl_plan) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
   ("SNTEST upgrade", "PAN-OS upgrade", "Emergency", "High", "eng", "Pending Approval", A, "2026-12-20 01:00:00", "2026-12-20 03:00:00", "roll back", "steps"))
ex("INSERT INTO changes(title,description,change_type,risk,requester,status,org_id) VALUES(?,?,?,?,?,?,?)", ("SNTEST org B change", "", "Normal", "Low", "e", "Pending Approval", B))
chg_id = q("SELECT id FROM changes WHERE title='SNTEST upgrade'", one=True)["id"]
ok_, out = sn.run_conn(CA)
chs = mock.records("change_request")
assert out["changes"]["filed"] == 1 and len(chs) == 1, (out, chs)
cr = chs[0]
assert cr["type"] == "emergency" and cr["risk"] == "2" and cr["backout_plan"] == "roll back" and cr["implementation_plan"] == "steps" and cr["start_date"] and cr["approval"] == "not requested"
assert "SNTEST upgrade" in cr["short_description"] and not any("draft" in r["short_description"] or "org B" in r["short_description"] or "old change" in r["short_description"] for r in chs)
mock.approve(cr["sys_id"]); sn.run_conn(CA, force_poll=True)
assert sn.sn_change_ref({"id": chg_id, "org_id": A})["approval"] == "approved" and sn.sn_change_ref({"id": chg_id, "org_id": A})["state"] == "Scheduled"
assert sn.sn_change_ref({"id": 1, "org_id": B}) is None
ok("change requests: submitted changes filed (type, risk, plans, window), Draft / other customer / pre-enable skipped; approval + state read back")

# ---------------- CMDB
ex("INSERT INTO assets(name,type,vendor,model,serial,ip,org_id) VALUES('sn-sw-01','Switch','ExampleCo','S1','TEST-SN-002','10.0.0.2',?)", (A,))
ex("INSERT INTO assets(name,type,vendor,org_id) VALUES('sn-b-only','Server','ExampleCo',?)", (B,))
cl2 = sn.client_for(CA)
plan = sn.cmdb_plan(CA, cl2); assert sorted(p["action"] for p in plan) == ["create", "create"] and not mock.records("cmdb_ci")
ok("CMDB dry run lists creates and sends nothing")
res = sn.cmdb_push(CA, cl2, "tester"); assert res == {"created": 2, "updated": 0, "unchanged": 0, "errors": 0}, res
cis = mock.records("cmdb_ci"); assert len(cis) == 2 and {c["name"] for c in cis} == {"sn-fw-01", "sn-sw-01"} and all(c["correlation_id"].startswith(f"mmit-{sn.install_key()}-asset-") for c in cis)
assert sn.cmdb_push(CA, cl2, "tester") == {"created": 0, "updated": 0, "unchanged": 2, "errors": 0}
ex("UPDATE assets SET ip='10.0.0.99' WHERE name='sn-sw-01'")
p2 = {p["name"]: p for p in sn.cmdb_plan(CA, cl2)}; assert p2["sn-sw-01"]["action"] == "update" and "10.0.0.99" in p2["sn-sw-01"]["changes"][0]
assert sn.cmdb_push(CA, cl2, "tester")["updated"] == 1 and len(mock.records("cmdb_ci")) == 2 and "sn-b-only" not in json.dumps(mock.db)
ok("CMDB push is idempotent on correlation_id (create 2, then unchanged, then 1 update; never duplicates; other customer's assets excluded)")

# ---------------- failures: pause, no secrets anywhere
mock.fail_next(500, 20)
ok_, out = sn.run_conn(CA, force_poll=True); mock.faults.clear()
assert not ok_ and "500" in out["error"] and sn._FAIL[CA["id"]][1] == 1
bad = add_conn(B, secret_enc=cloud.enc({"password": "Wrong-Pass-5521"}))
ok_, out = sn.run_conn(bad); assert not ok_ and "Authentication failed" in out["error"]
blob = json.dumps(q("SELECT * FROM sn_log")) + json.dumps(q("SELECT * FROM sn_links")) + json.dumps(q("SELECT * FROM audit")) + "\n".join(logs)
for s in (PW, "Wrong-Pass-5521", "Client-Secret-7781", "Reader-Pass-1"): assert s not in blob, s
ok("5xx after retries -> cycle fails and pauses that connection; wrong password -> clear 401 message; no secret in sn_log, links, audit or logs")

# ---------------- resolution code: instance choice list differs between releases (Brazil has no "Solution provided")
BRAZIL = [("Duplicate", "Duplicate"), ("Known error", "Known error"), ("Resolved by caller", "Resolved \u2013 Fixed by Caller"),
          ("Resolved by problem", "Resolved \u2013 Fixed by Problem"), ("Resolved \u2013 Fixed by Vendor", "Resolved \u2013 Fixed by Vendor"),
          ("Resolved \u2013 Fixed Without Action", "Resolved \u2013 Fixed Without Action"), ("Resolved \u2013 Permanent Fix Applied", "Resolved \u2013 Permanent Fix Applied"),
          ("Workaround provided", "Resolved \u2013 Workaround Applied"), ("Resolved - No response from caller", "Resolved \u2013 No response from caller"),
          ("Not Resolved \u2013 Not Reproducible", "Not Resolved \u2013 Not Reproducible"), ("Not Resolved \u2013 Problem Raised", "Not Resolved \u2013 Problem Raised")]
assert sn.pick_close_code("Solution provided", BRAZIL) == "Resolved \u2013 Permanent Fix Applied"
assert sn.pick_close_code("Resolved \u2013 Workaround Applied", BRAZIL) == "Workaround provided"          # label -> stored value
assert sn.pick_close_code("workaround provided", BRAZIL) == "Workaround provided"
assert sn.pick_close_code("Solution provided", [("Solved (Permanently)", "Solved (Permanently)"), ("Resolved by caller", "Resolved by caller")]) == "Solved (Permanently)"
assert sn.pick_close_code("Solution provided", [("Duplicate", "Duplicate"), ("Resolved by caller", "Resolved \u2013 Fixed by Caller")]) == "Resolved by caller"
assert sn.pick_close_code("Solved", [("Solved", "Solved"), ("Solution provided", "Solution provided")]) == "Solved"
mock.set_close_code_choices(BRAZIL)
probe = mk().create("incident", {"short_description": "SNTEST brazil probe"})
try: mk().update("incident", probe["sys_id"], {"state": "6", "close_code": "Solution provided", "close_notes": "x"}); raise AssertionError("mock accepted an invalid code")
except snc.SNError as e: assert e.status == 403 and "Resolution code" in e.short(), e.short()
sn._FAIL.clear(); sn._CC_CACHE.clear()
ex("INSERT INTO orgs(name, ts) VALUES('SN org C', ?)", (now(),)); C3 = q("SELECT MAX(id) m FROM orgs", one=True)["m"]
mx3 = q("SELECT MAX(id) m FROM alerts", one=True)["m"] or 0
CC = add_conn(C3, incident_watermark=mx3, changes_on=0)
alerts.fire("DEVICE_DOWN", "critical", "SNTEST brazil edge down", org_id=C3); b1 = q("SELECT MAX(id) m FROM alerts", one=True)["m"]
good, out = sn.run_conn(CC); assert good and out["incidents"]["opened"] == 1, out
LB = q("SELECT * FROM sn_links WHERE conn_id=? AND local_id=?", (CC["id"], b1), one=True)
ex("UPDATE alerts SET resolved_ts=? WHERE id=?", (now(), b1)); good, out = sn.run_conn(sn.get_conn(C3))
ib = mock.db["incident"][LB["sys_id"]]
assert good and out["incidents"]["resolved"] == 1 and ib["state"] == "6" and ib["close_code"] == "Resolved \u2013 Permanent Fix Applied", (out, ib["close_code"])
w = q("SELECT * FROM sn_log WHERE conn_id=? AND action='incident.close_code'", (CC["id"],))
assert len(w) == 1 and "Solution provided" in w[0]["message"] and "Permanent Fix" in w[0]["message"] and "Workaround provided" in w[0]["message"], w
n_choice = sum(1 for m_, pth, *_ in mock.log if pth.endswith("/sys_choice"))
alerts.fire("DEVICE_DOWN", "high", "SNTEST brazil second", org_id=C3); b2 = q("SELECT MAX(id) m FROM alerts", one=True)["m"]
sn.run_conn(sn.get_conn(C3)); ex("UPDATE alerts SET resolved_ts=? WHERE id=?", (now(), b2)); good, out = sn.run_conn(sn.get_conn(C3))
assert out["incidents"]["resolved"] == 1, out
assert sum(1 for m_, pth, *_ in mock.log if pth.endswith("/sys_choice")) == n_choice          # cached per connection
assert len(q("SELECT * FROM sn_log WHERE conn_id=? AND action='incident.close_code'", (CC["id"],))) == 1
ok("Brazil-style choice list: invalid 'Solution provided' falls back to the permanent-fix code, warning logged once, choices cached")
def _test_conn(org):
    return str(sn.sn_test({"id": 1, "username": "admin", "role": "admin", "is_platform_admin": True}, str(org)).headers.get("location", ""))
loc = _test_conn(C3); msg = q("SELECT last_test_ok, last_test_msg FROM sn_connections WHERE id=?", (CC["id"],), one=True)
assert msg["last_test_ok"] == 1 and "Warning: resolution code 'Solution provided'" in msg["last_test_msg"] and "Known error" in msg["last_test_msg"], (loc, msg)
ex("UPDATE sn_connections SET close_code='Workaround provided' WHERE id=?", (CC["id"],)); _test_conn(C3)
msg = q("SELECT last_test_msg FROM sn_connections WHERE id=?", (CC["id"],), one=True)["last_test_msg"]; assert "Warning" not in msg, msg
mock.set_close_code_choices(None)
ok("Test connection warns when the configured resolution code isn't a choice on the instance and lists the valid codes; no warning for a valid code")

sn._FAIL.clear(); sn.run_cycle()
mock.stop()
print("ALL SERVICENOW PASS")
