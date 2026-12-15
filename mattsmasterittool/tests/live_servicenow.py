"""OPT-IN live test of the ServiceNow integration against a real instance (a free Personal Developer Instance is enough).

Not collected by pytest or run_all.sh. Reads SN_INSTANCE, SN_USER, SN_PASSWORD (optional SN_CMDB_CLASS, default cmdb_ci) from a
lab secrets file OUTSIDE the repo, default ~/mmit-lab-secrets/servicenow-pdi.env (override with SN_ENV_FILE). Without that file
it prints SKIP and exits 0. Uses a throwaway DATA_DIR (never /opt/mmit/data). Every record it makes is tagged "[MMIT TEST]" with a
correlation_id starting "mmit-test-" / "mmit-<run install id>-", and every one is deleted again at the end (also after a failure).

    .venv/bin/python tests/live_servicenow.py

Env file format (one per line, no quotes needed):  SN_INSTANCE=https://<instance>.service-now.com  SN_USER=admin  SN_PASSWORD=..."""
import os, sys, tempfile, time, json
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
ENV = os.path.expanduser(os.environ.get("SN_ENV_FILE", "~/mmit-lab-secrets/servicenow-pdi.env"))


def load_env(path):
    out = {}
    try:
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1); out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        return None
    return out


cfg = load_env(ENV)
if not cfg or not all(cfg.get(k) for k in ("SN_INSTANCE", "SN_USER", "SN_PASSWORD")):
    print(f"SKIP ServiceNow live test: {ENV} is missing or lacks SN_INSTANCE / SN_USER / SN_PASSWORD"); sys.exit(0)

D = tempfile.mkdtemp(prefix="mmit-snlive-")
assert not os.path.realpath(D).startswith("/opt/mmit/data")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db"); os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)
def ok(m): print("PASS", m, flush=True)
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
from app.p4 import servicenow as sn, snow_client as snc
from app import alerts, cloud

RUN = time.strftime("%Y%m%d%H%M%S")
TAG = f"[MMIT TEST] live {RUN}"
CLS = (cfg.get("SN_CMDB_CLASS") or "cmdb_ci").strip()
made = []                                   # (table, sys_id) to delete at the end
cl = snc.Client(cfg["SN_INSTANCE"], username=cfg["SN_USER"], password=cfg["SN_PASSWORD"])
print("instance:", cl.base.split("//")[1].split(".")[0][:3] + "…", "class:", CLS, "run:", RUN)


def cleanup():
    left = []
    for t, sid in reversed(made):
        try: cl.delete(t, sid)
        except snc.SNError as e:
            if e.status != 404: left.append((t, sid, e.short()))
    # belt and braces: anything else this run tagged
    for t, qy in (("incident", f"correlation_idSTARTSWITHmmit-test-{RUN}"), ("incident", f"correlation_idSTARTSWITHmmit-{sn.install_key()}-"),
                  ("change_request", f"correlation_idSTARTSWITHmmit-{sn.install_key()}-"), (CLS, f"correlation_idSTARTSWITHmmit-{sn.install_key()}-")):
        try:
            for r in cl.list(t, query=qy, fields="sys_id", limit=100, max_records=500):
                try: cl.delete(t, r["sys_id"])
                except snc.SNError as e: left.append((t, r["sys_id"], e.short()))
        except snc.SNError as e:
            left.append((t, qy, e.short()))
    return left


rc = 1
try:
    # ---------------- 1. client against the real Table API
    p = cl.ping(); ok(f"Test connection: incident table readable ({'sample ' + p['sample'] if p.get('sample') else 'no incidents yet'})")
    inc = cl.create("incident", {"short_description": f"{TAG} client check", "description": "MMIT live test data; safe to delete.",
                                 "correlation_id": f"mmit-test-{RUN}-client", "correlation_display": "MMIT", "impact": "3", "urgency": "3"})
    made.append(("incident", inc["sys_id"]))
    assert len(inc["sys_id"]) == 32 and inc["number"].startswith("INC") and inc["state"] == "1", inc.get("number")
    cl.update("incident", inc["sys_id"], {"work_notes": f"{TAG}: work note from MMIT"})
    rb = cl.get("incident", inc["sys_id"], fields="number,state,short_description,correlation_id")
    assert rb["short_description"] == f"{TAG} client check" and rb["correlation_id"] == f"mmit-test-{RUN}-client"
    rows = cl.list("incident", query=f"correlation_id=mmit-test-{RUN}-client", fields="sys_id,number")
    assert [r["sys_id"] for r in rows] == [inc["sys_id"]]
    code, warn = sn.resolve_close_code({"id": None, "instance_url": cl.base, "close_code": sn.DEFAULT_CLOSE_CODE}, cl)
    choices = [v for v, _ in sn.close_code_choices({"id": None, "instance_url": cl.base}, cl)]
    assert code in choices, (code, choices)
    res = cl.update("incident", inc["sys_id"], {"state": "6", "close_code": code, "close_notes": f"{TAG}: resolved by the live test"})
    assert res["state"] == "6", res.get("state")
    ok(f"client: create {inc['number']}, work note, read back, query by correlation_id, resolve (state 6, close_code {code!r}"
       + (f"; configured {sn.DEFAULT_CLOSE_CODE!r} is not a choice here, fallback used" if warn else "") + ")")
    try: cl.get("incident", "0" * 32); raise AssertionError("expected 404")
    except snc.SNError as e: assert e.status == 404
    try: snc.Client(cfg["SN_INSTANCE"], username=cfg["SN_USER"], password="definitely-wrong-" + RUN, retries=0).ping(); raise AssertionError("expected 401")
    except snc.SNError as e: assert e.status == 401 and "definitely-wrong" not in e.short()
    ok("client: real 404 and 401 surface as SNError with safe messages")

    # ---------------- 2. full MMIT flow through the module
    ex("INSERT INTO orgs(name, ts) VALUES('Live test org', ?)", (now(),)); A = q("SELECT id FROM orgs", one=True)["id"]
    mx = q("SELECT COALESCE(MAX(id),0) m FROM alerts", one=True)["m"]; mxc = q("SELECT COALESCE(MAX(id),0) m FROM changes", one=True)["m"]
    ex("INSERT INTO sn_connections(scope_key,org_id,enabled,instance_url,auth_type,username,secret_enc,incidents_on,incident_watermark,urgent_sevs,close_code,"
       "changes_on,change_watermark,cmdb_class,poll_minutes) VALUES(?,?,1,?,?,?,?,1,?,?,?,1,?,?,15)",
       (sn.scope_key(A), A, cl.base, "basic", cfg["SN_USER"], cloud.enc({"password": cfg["SN_PASSWORD"]}), mx, "critical,high", "Solution provided", mxc, CLS))
    sn._EN_CACHE[0] = 0.0
    C = sn.get_conn(A)
    ex("INSERT INTO assets(name,type,vendor,model,serial,ip,org_id) VALUES(?,?,?,?,?,?,?)", (f"mmit-test-{RUN}-fw", "Firewall", "ExampleCo", "X100", f"TEST-{RUN}-1", "10.255.0.1", A))
    ex("INSERT INTO assets(name,type,vendor,model,serial,ip,org_id) VALUES(?,?,?,?,?,?,?)", (f"mmit-test-{RUN}-sw", "Switch", "ExampleCo", "S1", f"TEST-{RUN}-2", "10.255.0.2", A))
    msg = f"{TAG} edge firewall is down"
    alerts.fire("DEVICE_DOWN", "critical", msg, org_id=A)
    aid = q("SELECT MAX(id) m FROM alerts", one=True)["m"]
    good, out = sn.run_conn(C, force_poll=True); assert good and out["incidents"]["opened"] == 1, out
    L = q("SELECT * FROM sn_links WHERE kind='incident' AND local_id=?", (aid,), one=True); made.append(("incident", L["sys_id"]))
    r = cl.get("incident", L["sys_id"], fields="number,state,impact,urgency,short_description,correlation_id")
    assert r["number"] == L["number"] and r["impact"] == "1" and r["correlation_id"] == sn.corr("alert", aid) and TAG in r["short_description"]
    ok(f"urgent MMIT alert -> live incident {L['number']} (impact 1, correlation_id set)")
    alerts.fire("DEVICE_DOWN", "critical", msg, org_id=A)                 # suppressed repeat -> work note
    C = sn.get_conn(A); good, out = sn.run_conn(C); assert good and out["incidents"]["noted"] == 1, out
    ok("repeat of the same alert -> work note on the same live incident")
    ex("UPDATE alerts SET resolved_ts=? WHERE id=?", (now(), aid))
    C = sn.get_conn(A); good, out = sn.run_conn(C); assert good and out["incidents"]["resolved"] == 1, out
    assert cl.get("incident", L["sys_id"], fields="state")["state"] == "6"
    ok("alert cleared -> live incident resolved (state 6)")

    ex("INSERT INTO changes(title,description,change_type,risk,requester,status,org_id,start,end,backout,impl_plan,test_plan) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
       (f"{TAG} firmware upgrade", "MMIT live test data; safe to delete.", "Normal", "Low", "mmit-test", "Pending Approval", A,
        "2030-01-05 01:00:00", "2030-01-05 02:00:00", "roll back", "upgrade steps", "verify"))
    cid = q("SELECT MAX(id) m FROM changes", one=True)["m"]
    C = sn.get_conn(A); good, out = sn.run_conn(C, force_poll=True); assert good and out["changes"]["filed"] == 1, out
    LC = q("SELECT * FROM sn_links WHERE kind='change' AND local_id=?", (cid,), one=True); made.append(("change_request", LC["sys_id"]))
    rc_ = cl.get("change_request", LC["sys_id"], fields="number,state,approval,type,backout_plan,correlation_id")
    assert rc_["correlation_id"] == sn.corr("change", cid) and rc_["backout_plan"] == "roll back" and rc_["type"] == "normal"
    ok(f"MMIT change -> live change request {LC['number']} (state {rc_['state']}, approval '{rc_['approval']}' read back)")

    plan = sn.cmdb_plan(C, cl); assert sorted(p["action"] for p in plan) == ["create", "create"], [p["action"] for p in plan]
    r1 = sn.cmdb_push(C, cl, "live-test"); assert r1["created"] == 2 and not r1["errors"], r1
    for l in q("SELECT sys_id FROM sn_links WHERE kind='ci'"): made.append((CLS, l["sys_id"]))
    r2 = sn.cmdb_push(C, cl, "live-test"); assert r2["unchanged"] == 2 and not r2["created"], r2
    ok(f"CMDB: dry run 2 creates, push created 2 in {CLS}, second push unchanged (idempotent on correlation_id)")
    rc = 0
except Exception as e:
    print("FAIL", type(e).__name__, (cl.scrub(str(e)) if cl else str(e))[:500], flush=True)
finally:
    left = cleanup()
    if left: print("CLEANUP LEFT", json.dumps(left)[:800]); rc = rc or 2
    else: print("PASS cleanup: every test record deleted")
    cl.close()
if rc == 0: print("ALL SERVICENOW LIVE PASS")
sys.exit(rc)
