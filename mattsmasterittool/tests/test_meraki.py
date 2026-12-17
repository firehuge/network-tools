"""Cisco Meraki integration (beta) against the local Dashboard API mock (tests/meraki_mock.py): read-only client (GET only, base URL
allow-list, Link pagination, 429 Retry-After, 5xx retry, key never in errors), inventory into the asset inventory with the
"meraki" source tag, license / EOX / firmware / wireless (no PSK or RADIUS secret stored), status alerts (urgent DEVICE_DOWN once
per outage, recovery, baseline summary, daily digest for alerting / dormant), webhook receiver (constant-time shared secret, payload
validation over every Cisco documented sample alert, de-dup, rate limit, size limit, org check), tenant isolation, idempotent
migration. Never touches a real Meraki organization or /opt/mmit/data."""
import os, sys, tempfile, json
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
D = tempfile.mkdtemp(prefix="mmit-mk-")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db"); os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)
os.environ["MMIT_MERAKI_ALLOW_LOOPBACK"] = "1"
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
from app.p4 import meraki as mk, meraki_client as mc, MODULES
from app import cloud
from meraki_mock import MerakiMock
assert "meraki" in MODULES; mk.migrate(); mk.migrate()
assert {"mk_connections", "mk_orgs", "mk_networks", "mk_devices", "mk_hooks", "mk_log"} <= {r["name"] for r in q("SELECT name FROM sqlite_master WHERE type='table'")}
ok("schema + migration idempotent (init13 and migrate twice)")

# ---------------- client: base URL policy, pagination, throttling, errors
assert mc.normalize_base("") == mc.DEFAULT_BASE and mc.normalize_base("https://api.meraki.cn/api/v1/") == "https://api.meraki.cn/api/v1"
for bad in ("https://evil.example.com/api/v1", "http://api.meraki.com/api/v1", "https://api.meraki.com.evil.io/api/v1", "http://127.0.0.1:9/api/v1", "file:///etc/passwd"):
    try: mc.normalize_base(bad); raise AssertionError(bad)
    except ValueError: pass
assert mc.normalize_base("http://127.0.0.1:8080/api/v1", allow_loopback=True) == "http://127.0.0.1:8080/api/v1"
assert [l for l, _u in mc.REGIONS] == sorted((l for l, _u in mc.REGIONS), key=str.casefold)
assert mc.next_link('<https://api.meraki.com/api/v1/x?startingAfter=5>; rel=next, <https://api.meraki.com/api/v1/x>; rel=first') == "https://api.meraki.com/api/v1/x?startingAfter=5"
assert mc._same_family("https://api.meraki.com/api/v1", "https://n123.meraki.com/api/v1/x") and not mc._same_family("https://api.meraki.com/api/v1", "https://evil.example.com/x")
ok("base URL allow-list (regions only; loopback only for the test harness), Link parsing, redirect host family check")

mock = MerakiMock(page_size=2); BASE = mock.start(); KEY = mock.key
sleeps = []
cl = mc.Client(BASE, KEY, sleep=sleeps.append, backoff=0.01)
devs = cl.get_all("/organizations/100001/devices")
assert len(devs) == 5 and len([1 for m, p, s in mock.log if p.endswith("/organizations/100001/devices")]) == 3
mock.throttle = 2; assert len(cl.get("/organizations")) == 2 and sleeps[-2:] == [1.0, 1.0] and cl.throttled == 2
mock.fail5xx = 1; assert cl.get("/organizations")
mock.throttle = 10
try: cl.get("/organizations"); raise AssertionError("429 not raised")
except mc.MerakiError as e: assert e.status == 429
mock.throttle = 0
bad = mc.Client(BASE, "WrongKey0000000000000000000000", sleep=sleeps.append)
try: bad.get("/organizations"); raise AssertionError
except mc.MerakiError as e: assert e.status == 401 and "WrongKey" not in str(e) and KEY not in str(e)
assert KEY not in repr(cl) and not hasattr(cl, "post") and not hasattr(cl, "put") and not hasattr(cl, "delete")
ok("client: 3 pages via Link rel=next, 429 waits Retry-After then retries, gives up after the limit, 5xx retried, 401 clear and key-free, GET only")

# ---------------- connection + inventory
def mkconn(org_id, orgs=None, enabled=1, key=KEY, base=BASE, webhook=1, secret="hook-secret-AAAA"):
    sk = mk.scope_key(org_id)
    ex("DELETE FROM mk_connections WHERE scope_key=?", (sk,))
    ex("INSERT INTO mk_connections(scope_key,org_id,enabled,base_url,secret_enc,org_ids,webhook_on,webhook_token) VALUES(?,?,?,?,?,?,?,?)",
       (sk, org_id, enabled, base, cloud.enc({"api_key": key, "webhook_secret": secret}), ",".join(orgs or []), webhook, "tok" + sk.replace(":", "") + "x" * 24))
    return mk.get_conn(org_id)
ex("INSERT INTO orgs(name) VALUES('MK A')"); ex("INSERT INTO orgs(name) VALUES('MK B')")
OA = q("SELECT id FROM orgs WHERE name='MK A'", one=True)["id"]; OB = q("SELECT id FROM orgs WHERE name='MK B'", one=True)["id"]
c = mkconn(OA)
with mk.client_for(c, sleep=sleeps.append) as cl2: orgs = mk.load_orgs(c, cl2)
assert [o["name"] for o in orgs] == ["Example Clinic", "Example Retail"]
ex("UPDATE mk_connections SET org_ids='100001,100002' WHERE id=?", (c["id"],)); c = mk.get_conn(OA)
mock.log.clear()
okk, msg = mk.run_conn(c, full=True, sleep=sleeps.append)
assert okk, msg
assert mock.methods() == {"GET"}, mock.methods()
assets = q("SELECT * FROM assets WHERE tags LIKE '%meraki%' AND org_id=?", (OA,))
assert len(assets) == 6, [a["name"] for a in assets]
ap = next(a for a in assets if a["serial"] == "Q2AA-AAAA-0001")
assert ap["vendor"] == "Cisco Meraki" and ap["type"] == "Access Point" and ap["model"] == "MR46" and ap["os_version"] == "wireless-30-6" and ap["site"] == "Branch Alpha"
mx = next(a for a in assets if a["serial"] == "Q2AA-AAAA-0003"); assert mx["type"] == "Firewall" and mx["status"] == "up"
facts = {(r["k"]): r["v"] for r in q("SELECT k, v FROM cmdb_facts WHERE asset_id=? AND source='meraki'", (ap["id"],))}
assert facts["network"] == "Branch Alpha" and facts["product_type"] == "wireless" and facts["meraki_org"] == "Example Retail"
assert q("SELECT source FROM cmdb_field_src WHERE asset_id=? AND field='serial'", (ap["id"],), one=True)["source"] == "meraki"
assert "6 device(s)" in msg and "3 network(s)" in msg, msg
ok(f"inventory: 2 orgs, 3 networks, 6 devices -> 6 assets (vendor, type, model, firmware, site, tag 'meraki', source facts), GET only ({msg})")

d4 = q("SELECT * FROM mk_devices WHERE serial='Q2AA-AAAA-0004'", one=True); d5 = q("SELECT * FROM mk_devices WHERE serial='Q2AA-AAAA-0005'", one=True)
assert d4["eox_status"] == "Near end of support" and d5["eox_status"] == "End of sale"
sw = q("SELECT upgrade_info FROM mk_devices WHERE serial='Q2AA-AAAA-0002'", one=True)["upgrade_info"]; assert sw.startswith("Scheduled: MS 17.1"), sw
assert q("SELECT upgrade_info FROM mk_devices WHERE serial='Q2AA-AAAA-0001'", one=True)["upgrade_info"] == "Newer stable available: MR 30.7"
assert q("SELECT upgrade_info FROM mk_devices WHERE serial='Q2AA-AAAA-0003'", one=True)["upgrade_info"].startswith("Up to date")
lic = {r["meraki_org_id"]: r for r in q("SELECT * FROM mk_orgs WHERE conn_id=?", (c["id"],))}
assert json.loads(lic["100001"]["license_json"])["status"] == "OK" and "licensing model" in lic["100002"]["license_msg"]
w = json.loads(q("SELECT wireless_json FROM mk_networks WHERE network_id='N_1001'", one=True)["wireless_json"])
assert [s["name"] for s in w["ssids"]] == ["Corp", "Guest", "Unconfigured SSID 3"] and w["success_pct"] == 94.0 and w["stats"]["auth"] == 3
dump = json.dumps([dict(r) for r in q("SELECT * FROM mk_networks")]) + json.dumps([dict(r) for r in q("SELECT * FROM mk_devices")])
assert "MOCK-PSK" not in dump and "MOCK-RADIUS" not in dump and "radiusServers" not in dump
ok("license overview (co-term OK; per-device org explained), EOX flags, firmware upgrade info (scheduled / newer stable / up to date), wireless SSIDs + 24 h stats; PSK / RADIUS secrets never stored")

# ---------------- status alerts
def alerts_of(kind, org=OA): return q("SELECT * FROM alerts WHERE kind=? AND org_id IS ? ORDER BY id", (kind, org))
assert not alerts_of("DEVICE_DOWN")
r = mk.run_digest(mk.get_conn(OA), force=True); assert r == "sent"
dg = alerts_of("MERAKI_DIGEST"); assert len(dg) == 1 and "1 alerting: beta-ap-1" in dg[0]["message"] and "1 dormant: beta-ap-2" in dg[0]["message"] and dg[0]["severity"] == "warning"
assert mk.run_digest(mk.get_conn(OA)) == "waiting" and len(alerts_of("MERAKI_DIGEST")) == 1
mock.status["Q2AA-AAAA-0001"] = "offline"
ex("UPDATE mk_connections SET last_sync_ts=? WHERE id=?", (now(), c["id"]))   # inventory not due: a status poll
okk, msg = mk.run_conn(mk.get_conn(OA), sleep=sleeps.append); assert okk and msg.startswith("Status:"), msg
dd = alerts_of("DEVICE_DOWN"); assert len(dd) == 1 and dd[0]["severity"] == "critical" and dd[0]["asset_id"] == ap["id"] and "alpha-ap-1" in dd[0]["message"]
assert q("SELECT status FROM assets WHERE id=?", (ap["id"],), one=True)["status"] == "down"
mk.run_conn(mk.get_conn(OA), sleep=sleeps.append); mk.run_conn(mk.get_conn(OA), sleep=sleeps.append)
assert len(alerts_of("DEVICE_DOWN")) == 1
mock.status["Q2AA-AAAA-0001"] = "online"; mk.run_conn(mk.get_conn(OA), sleep=sleeps.append)
assert alerts_of("DEVICE_DOWN")[0]["resolved_ts"] and len(alerts_of("DEVICE_RECOVERED")) == 1
assert q("SELECT status FROM assets WHERE id=?", (ap["id"],), one=True)["status"] == "up"
ok("offline -> one urgent DEVICE_DOWN (asset + customer), repeat polls do not re-alert, back online -> DOWN resolved + DEVICE_RECOVERED")
mock.status.update({"Q2AA-AAAA-0004": "online", "Q2AA-AAAA-0005": "online"}); mk.run_conn(mk.get_conn(OA), sleep=sleeps.append)
assert mk.run_digest(mk.get_conn(OA)) in ("", "cleared") and alerts_of("MERAKI_DIGEST")[0]["resolved_ts"]
ok("digest: alerting / dormant listed once a day (non-urgent), second run waits, resolves itself when they recover")

# baseline: a connection whose first read already sees an offline device -> one summary, no storm
mock.status["Q2BB-BBBB-0001"] = "offline"
cb = mkconn(OB, ["100002"]); mk.run_conn(cb, full=True, sleep=sleeps.append)
assert not alerts_of("DEVICE_DOWN", OB) and any("already offline" in a["message"] for a in alerts_of("MERAKI_DIGEST", OB))
mock.status["Q2BB-BBBB-0001"] = "online"; mk.run_conn(mk.get_conn(OB), full=True, sleep=sleeps.append)
mock.status["Q2BB-BBBB-0001"] = "offline"; mk.run_conn(mk.get_conn(OB), full=True, sleep=sleeps.append)
assert len(alerts_of("DEVICE_DOWN", OB)) == 1
ok("baseline: devices already offline at first read get one summary (no alert storm); later outages alert normally")

# tenancy: same Meraki serial in two customers -> separate assets; other customer's connection never touches OA's assets
cba = q("SELECT COUNT(*) n FROM assets WHERE serial='Q2BB-BBBB-0001'", one=True)["n"]; assert cba == 2
assert {a["org_id"] for a in q("SELECT org_id FROM assets WHERE serial='Q2BB-BBBB-0001'")} == {OA, OB}
assert not q("SELECT 1 FROM mk_devices WHERE conn_id=? AND serial LIKE 'Q2AA%'", (cb["id"],))
ok("tenancy: each customer's connection writes only its own assets (same device under two customers stays two records)")

# a hand-edited value is kept
ex("UPDATE assets SET model='Hand typed' WHERE id=?", (mx["id"],)); mk.run_conn(mk.get_conn(OA), full=True, sleep=sleeps.append)
assert q("SELECT model FROM assets WHERE id=?", (mx["id"],), one=True)["model"] == "Hand typed"
ok("re-sync keeps a value a person typed by hand (cmdb_field_src rule)")

# ---------------- webhook receiver
from fastapi import FastAPI
from fastapi.testclient import TestClient
api = FastAPI(); api.include_router(mk.router); tc = TestClient(api)
samples = json.load(open(os.path.join(ROOT, "tests", "fixtures", "meraki", "webhook_samples.json")))["samples"]
assert len(samples) >= 70
for s in samples: mk.validate_payload(dict(s))
ok(f"all {len(samples)} Cisco documented sample alert payloads validate")
for badp in ({"alertType": ""}, {"alertType": "x", "alertLevel": "panic"}, {"alertType": "x", "deviceSerial": "../../etc"}, {"alertType": "x", "alertData": []}, [1, 2]):
    try: mk.validate_payload(badp); raise AssertionError(badp)
    except ValueError: pass
c = mk.get_conn(OA); URL = "/api/meraki/webhook/" + c["webhook_token"]; SEC = "hook-secret-AAAA"
def S(alert_type_id, **kw):
    s = dict(next(x for x in samples if x["alertTypeId"] == alert_type_id)); s.update(kw); s.setdefault("sharedSecret", SEC); s["organizationId"] = kw.get("organizationId", "100001"); return s
assert tc.post(URL, json=S("settings_changed", sharedSecret="wrong")).status_code == 401
p = S("settings_changed"); p.pop("sharedSecret"); assert tc.post(URL, json=p).status_code == 401
assert tc.post("/api/meraki/webhook/" + "n" * 30, json=S("settings_changed")).status_code == 404
assert tc.post(URL, content=b"{not json").status_code == 400
assert tc.post(URL, content=b"x" * (mk.MAX_BODY + 1)).status_code == 413
assert tc.post(URL, json=S("settings_changed", organizationId="999999")).status_code == 403
assert tc.post(URL, json=S("settings_changed", alertLevel="nope")).status_code == 400
assert not q("SELECT 1 FROM mk_hooks")
ok("webhook refuses: wrong / missing shared secret 401, unknown URL 404, bad JSON 400, oversize 413, unlinked org 403, invalid level 400 (nothing stored)")
r = tc.post(URL, json=S("sensor_alert_test")); assert r.status_code == 200 and r.json()["handling"] == "test"
r = tc.post(URL, json=S("settings_changed")); assert r.json()["handling"] == "digest"
assert tc.post(URL, json=S("settings_changed")).json()["handling"] == "duplicate"
before = len(alerts_of("DEVICE_DOWN"))
r = tc.post(URL, json=S("stopped_reporting", deviceSerial="Q2AA-AAAA-0002", deviceName="alpha-sw-1", alertId="w1")); assert r.json()["handling"] == "down", r.json()
assert len(alerts_of("DEVICE_DOWN")) == before + 1
mock.status["Q2AA-AAAA-0002"] = "offline"; mk.run_conn(mk.get_conn(OA), sleep=sleeps.append)
assert len(alerts_of("DEVICE_DOWN")) == before + 1
r = tc.post(URL, json=S("started_reporting", deviceSerial="Q2AA-AAAA-0002", alertId="w2")); assert r.json()["handling"] == "recovered"
mock.status["Q2AA-AAAA-0002"] = "online"
ok("webhook: test notification logged only; non-critical -> digest; Meraki retry de-duplicated; 'went down' -> one DEVICE_DOWN shared with the poller; 'came up' -> recovery")
r = tc.post(URL, json=S("power_supply_down", alertId="w3")); assert r.json()["handling"] == "urgent"
assert len(alerts_of("MERAKI_ALERT")) == 1 and alerts_of("MERAKI_ALERT")[0]["severity"] == "critical"
ex("UPDATE mk_connections SET last_digest_ts=NULL WHERE id=?", (c["id"],)); mk.run_digest(mk.get_conn(OA))
assert "Settings changed x1" in alerts_of("MERAKI_DIGEST")[-1]["message"]
ok("webhook: critical alert -> urgent MERAKI_ALERT; warnings summarised in the next daily digest")
mk.RL_IP = 3; mk._RL.clear()
codes = [tc.post(URL, json=S("settings_changed", alertId=f"rl{i}")).status_code for i in range(5)]
assert codes[:3] == [200, 200, 200] and codes[3:] == [429, 429], codes
mk.RL_IP = 120; mk._RL.clear()
ex("UPDATE mk_connections SET webhook_on=0 WHERE id=?", (c["id"],)); assert tc.post(URL, json=S("settings_changed", alertId="off")).status_code == 404
ok("webhook: per-sender rate limit (429 with Retry-After), receiver off -> 404")
logs = json.dumps([dict(r) for r in q("SELECT * FROM mk_log")]) + json.dumps([dict(r) for r in q("SELECT * FROM audit")])
assert KEY not in logs and SEC not in logs and KEY not in json.dumps([dict(r) for r in q("SELECT * FROM mk_connections")])
ok("API key and webhook secret never in mk_log, audit or mk_connections in clear")

# About > Supported devices lists Meraki, alphabetical
from app import meta
labels = [r["label"] for r in meta.supported_devices()["devices"]]
assert any(l.startswith("Cisco Meraki") for l in labels) and labels == sorted(labels, key=str.lower)
ok("About > Supported devices lists Cisco Meraki (alphabetical)")
mock.stop()
print("ALL MERAKI UNIT PASS")
