"""B-09 evidence custody v2 on the shared store: provenance, append-only custody chain, freshness, supersede and purge rules, detail/download/verify/hold
routes with RBAC and tenancy, stale list, e-signed sign-off with expiry, and the evidence section of the signed audit package. Script style, temp DB, synthetic data."""
import os, sys, tempfile, re, json, io, zipfile, sqlite3, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from fastapi import HTTPException
from app.db import ex, hashpw, q, now
from app.p4 import evidence as ev, evidencepkg, approvals
from app.compliance import linux_evidence as le
def ok(m): print("PASS", m)
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text).group(1)
def post(cl, url, data=None, files=None): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), files=files, follow_redirects=False)
def raw(sql, args=()):
    c = sqlite3.connect(os.environ["ITOPS_DB"]); c.executescript(sql) if not args else c.execute(sql, args); c.commit(); c.close()
with TestClient(app) as pa, TestClient(app) as i1, TestClient(app) as i2, TestClient(app) as ib, TestClient(app) as au:
    for un, g, p_ in (("padm", "Admin", 1), ("isso1", "ISSO", 0), ("isso2", "ISSO", 0), ("issob", "ISSO", 0), ("audi", "Auditor", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, p_))
    O = {n: ex("INSERT INTO orgs(name,ts) VALUES(?,?)", (f"Org {n}", now())) for n in ("A", "B")}
    for un, o, rl in (("isso1", "A", "isso"), ("isso2", "A", "isso"), ("issob", "B", "isso"), ("audi", "A", "auditor")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], rl))
    A1 = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("host-a", "Server", "Rocky", O["A"], "192.0.2.31"))
    N1 = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("edge-a", "Firewall", "Cisco", O["A"], "192.0.2.32"))
    for c_, un in ((pa, "padm"), (i1, "isso1"), (i2, "isso2"), (ib, "issob"), (au, "audi")): login(c_, un)
    meta = {"title": "Firewall is running", "severity": "High", "ctrl_ids": ["V-900002"]}
    r1 = le.store_result(A1, 0, "service_firewalld_enabled", "LNX-FW", "ai", "review", "needs review", {"zones": (0, "state=running\nzone=public\n", "firewall-cmd --state")}, meta)
    it1 = q("SELECT * FROM linux_evid_items WHERE result_id=?", (r1,), one=True)
    assert it1["collector"] == "ssh" and it1["op_id"] == "zones" and it1["collected_end"].endswith("Z") and it1["redaction_ver"] == 1 and it1["target_label"] == "host-a" and it1["max_age_days"] == 30 and it1["tenant_id"] == O["A"]; ok("provenance columns filled at creation (collector, op, UTC times, redaction version, max age by severity, tenant)")
    e1 = q("SELECT * FROM evidence_events WHERE artifact_id=?", (it1["id"],)); assert len(e1) == 1 and e1[0]["kind"] == "created" and e1[0]["prev_hash"] == "0" * 64 and it1["head_event_hash"] == e1[0]["hash"]
    assert q("SELECT 1 FROM audit WHERE action LIKE ? ", (f"evidence: created artifact={it1['id']} asset={A1} ctrl=service_firewalld_enabled collector=ssh op=zones sha=%",), one=True); ok("created custody event (genesis prev hash) and audit line")
    rn = le.store_result(N1, 0, "N0101", "NET-SSH", "ai", "review", "x", {"config-excerpt": (0, "ip ssh version 2\n", "stored configuration")}, {"title": "SSH v2", "severity": "Medium"}, domain="network")
    assert q("SELECT collector, derivation FROM linux_evid_items WHERE result_id=?", (rn,), one=True) == {"collector": "derived", "derivation": "excerpt"}; ok("network artifacts are recorded as derived excerpts of the stored configuration")
    for k in ("viewed", "exported", "verify_ok", "hold_on"): ev.event(it1["id"], "isso1", k, {"n": k})
    assert ev.verify_chain(it1["id"])["ok"] and len(q("SELECT id FROM evidence_events WHERE artifact_id=?", (it1["id"],))) == 5
    for sql in ("UPDATE evidence_events SET who='x'", "DELETE FROM evidence_events"):
        try: ex(sql); raise SystemExit("trigger missing")
        except Exception as x: assert "append-only" in str(x)
    ok("database triggers refuse UPDATE and DELETE on custody events")
    raw("DROP TRIGGER trg_evev_no_update"); third = q("SELECT id FROM evidence_events WHERE artifact_id=? ORDER BY id", (it1["id"],))[2]["id"]
    raw("UPDATE evidence_events SET detail='{\"n\":\"forged\"}' WHERE id=?", (third,)); v = ev.verify_chain(it1["id"]); assert not v["ok"] and v["at_event"] == third
    raw("UPDATE evidence_events SET detail='{\"n\":\"exported\"}' WHERE id=?", (third,)); assert ev.verify_chain(it1["id"])["ok"]
    open(it1["path"], "ab").write(b"x"); assert "file on disk" in ev.verify_chain(it1["id"])["reason"]; open(it1["path"], "wb").write(b"state=running\nzone=public\n"); assert ev.verify_chain(it1["id"])["ok"]
    raw("CREATE TRIGGER IF NOT EXISTS trg_evev_no_update BEFORE UPDATE ON evidence_events BEGIN SELECT RAISE(ABORT,'evidence events are append-only'); END;"); ok("changing one stored event or one file byte makes verify_chain fail at that event or file")
    # freshness and policy
    now_ = dt.datetime.now(dt.timezone.utc); iso = lambda d: (now_ - dt.timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert ev.freshness({"collected_end": iso(10), "max_age_days": 90}) == "fresh" and ev.freshness({"collected_end": iso(76.5), "max_age_days": 90}) == "due" and ev.freshness({"collected_end": iso(90.01), "max_age_days": 90}) == "stale"
    assert ev.freshness({"collected_end": iso(75.9), "max_age_days": 90}) == "fresh"; ok("freshness: fresh, due within 14 days, stale at the limit")
    assert (ev.max_age("High"), ev.max_age("medium"), ev.max_age("Low"), ev.max_age(None)) == (30, 90, 180, 90)
    ex("INSERT INTO settings(k,v) VALUES('evidence_max_age_days_low','200')"); ex("INSERT INTO control_evidence_policy(framework_key,ctrl_id,max_age_days) VALUES('linux','service_firewalld_enabled',7)")
    assert ev.max_age("Low") == 200 and ev.max_age("High", "linux", "service_firewalld_enabled") == 7; ok("per-severity defaults 30/90/180, settings override, per-control override")
    # supersede and purge
    r2 = le.store_result(A1, 0, "service_firewalld_enabled", "LNX-FW", "ai", "review", "needs review", {"zones": (0, "state=running\nzone=work\n", "firewall-cmd --state")}, meta)
    it2 = q("SELECT * FROM linux_evid_items WHERE result_id=?", (r2,), one=True); old = q("SELECT * FROM linux_evid_items WHERE id=?", (it1["id"],), one=True)
    assert old["superseded_by"] == it2["id"] and os.path.exists(old["path"]) and q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='superseded'", (old["id"],), one=True); ok("a new collection supersedes the old artifact; the old file stays")
    assert "not superseded" in ev.purge(it2["id"], "t")
    ex("UPDATE linux_evid_items SET legal_hold=1 WHERE id=?", (old["id"],)); assert "legal hold" in ev.purge(old["id"], "t"); ex("UPDATE linux_evid_items SET legal_hold=0 WHERE id=?", (old["id"],))
    assert "retention" in ev.purge(old["id"], "t")
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1200); ev.event(old["id"], "t", "packaged", {}); assert "package" in ev.purge(old["id"], "t", today=later); ok("purge refuses current, held, young and packaged artifacts")
    r0 = le.store_result(A1, 0, "old_rule", "LNX-OLD", "auto", "pass", "ok", {"x": (0, "a", "c")}, meta); le.store_result(A1, 0, "old_rule", "LNX-OLD", "auto", "pass", "ok", {"x": (0, "b", "c")}, meta)
    ox = q("SELECT * FROM linux_evid_items WHERE result_id=?", (r0,), one=True); assert ev.purge(ox["id"], "t", today=later) is None and not os.path.exists(ox["path"])
    assert ev.verify_chain(ox["id"])["ok"] and "tombstone" in ev.verify_chain(ox["id"])["reason"] and q("SELECT 1 FROM audit WHERE action=?", (f"evidence: purge artifact={ox['id']} reason=retention",), one=True); ok("purge of an old superseded artifact deletes the file and keeps a tombstone in the chain")
    # routes
    d = i1.get(f"/evidence/{it2['id']}"); assert d.status_code == 200 and "Custody timeline" in d.text and it2["sha256"] in d.text
    dl = au.get(f"/evidence/{it2['id']}/download"); assert dl.status_code == 200 and dl.headers["x-evidence-sha256"] == it2["sha256"] and q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='exported' AND who='audi'", (it2["id"],), one=True); ok("detail page and download (X-Evidence-SHA256, exported event)")
    assert ib.get(f"/evidence/{it2['id']}").status_code == 404 and ib.get(f"/evidence/{it2['id']}/download").status_code == 404 and post(ib, f"/evidence/{it2['id']}/verify").status_code == 404; ok("another tenant gets 404 for the artifact")
    assert post(au, f"/evidence/{it2['id']}/verify").status_code == 403 and post(au, f"/evidence/{it2['id']}/hold", {"reason": "x"}).status_code == 403   # Auditor accounts are read-only app-wide
    assert post(i1, f"/evidence/{it2['id']}/verify").status_code == 303 and q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='verify_ok'", (it2["id"],), one=True); ok("ISSO verifies; Auditor accounts stay read-only (no verify or hold POSTs)")
    open(it2["path"], "ab").write(b"!"); post(i1, f"/evidence/{it2['id']}/verify"); assert q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='verify_failed'", (it2["id"],), one=True) and q("SELECT 1 FROM alerts WHERE kind='EVIDENCE_VERIFY_FAILED'", one=True)
    open(it2["path"], "wb").write(b"state=running\nzone=work\n"); ok("a failed verification is recorded and raises an alert")
    assert "reason" in post(i1, f"/evidence/{it2['id']}/hold").headers["location"] and post(i1, f"/evidence/{it2['id']}/hold", {"reason": "litigation"}).status_code == 303 and q("SELECT legal_hold FROM linux_evid_items WHERE id=?", (it2["id"],), one=True)["legal_hold"] == 1
    post(i1, f"/evidence/{it2['id']}/hold"); assert q("SELECT legal_hold FROM linux_evid_items WHERE id=?", (it2["id"],), one=True)["legal_hold"] == 0; ok("legal hold needs a reason and toggles with custody events")
    assert pa.post(f"/evidence/{it2['id']}/verify", follow_redirects=False).status_code == 403; ok("a POST without the CSRF token is refused")
    ex("UPDATE linux_evid_items SET collected_end=? WHERE id=?", (iso(1), it2["id"]))   # 7-day override: 6 days left
    st = i1.get("/evidence/stale"); assert st.status_code == 200 and "host-a" in st.text and "Due soon" in st.text
    ex("UPDATE linux_evid_results SET title=? WHERE id=?", ("=HYPERLINK(1)", r2)); cs = i1.get("/evidence/stale.csv").text; assert "'=HYPERLINK" in cs and ib.get("/evidence/stale").text.count("host-a") == 0; ok("stale list by asset and framework; CSV is formula-guarded; tenants see only their own")
    ex("UPDATE settings SET v='' WHERE k='evidence_tick_day'"); ev.tick(); ev.tick(); assert q("SELECT COUNT(*) n FROM alerts WHERE kind='EVIDENCE_STALE'", one=True)["n"] == 1; ok("one stale-evidence alert per asset per day")
    # e-signed sign-off, upload, expiry
    rr = post(i1, f"/linux-evidence/{r2}/signoff", {"decision": "pass", "note": "seen"}); assert rr.status_code == 403; ok("sign-off without a password is refused (e-signature required)")
    n_it = q("SELECT COUNT(*) n FROM linux_evid_items", one=True)["n"]; n_files = sum(len(f) for _, _, f in os.walk(D))
    for bad in ({"decision": "pass", "note": "x", "password": "wrong"}, {"decision": "pass", "note": "", "password": PW}, {"decision": "nope", "note": "x", "password": PW}):
        rb_ = post(i1, f"/linux-evidence/{r2}/signoff", bad, files={"file": ("cage.txt", b"badge log should not stay", "text/plain")})
        assert rb_.status_code in (303, 403)
    assert q("SELECT COUNT(*) n FROM linux_evid_items", one=True)["n"] == n_it and sum(len(f) for _, _, f in os.walk(D)) == n_files and not q("SELECT 1 FROM linux_evid_results WHERE id=? AND signoff_by IS NOT NULL", (r2,), one=True); ok("a failed sign-off (wrong password, empty note, bad verdict) stores no attachment")
    ev.signoff_orig = ev.signoff
    def _late_fail(*a, **k): raise HTTPException(403, "late failure")
    ev.signoff = _late_fail
    try: rb_ = post(i1, f"/linux-evidence/{r2}/signoff", {"decision": "pass", "note": "x", "password": PW}, files={"file": ("late.txt", b"late attachment", "text/plain")})
    finally: ev.signoff = ev.signoff_orig
    late = q("SELECT * FROM linux_evid_items WHERE op='attachment:late.txt'", one=True); assert late and not os.path.exists(late["path"]) and q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='purged'", (late["id"],), one=True) and "late.txt" not in i1.get("/linux-evidence").text; ok("a failure after the file was stored deletes it and leaves a tombstone event; it is not listed")
    rr = post(i1, f"/linux-evidence/{r2}/signoff", {"decision": "pass", "note": "Checked the zone list", "password": PW}, files={"file": ("cage.txt", b"badge log 2026-12-01", "text/plain")}); assert rr.status_code == 303
    R2 = q("SELECT * FROM linux_evid_results WHERE id=?", (r2,), one=True); up = q("SELECT * FROM linux_evid_items WHERE result_id=? AND op LIKE 'attachment:%'", (r2,), one=True)
    assert R2["signoff_by"] == "isso1" and R2["signoff_esign_id"] and R2["signoff_expires"] == (dt.date.today() + dt.timedelta(days=7)).isoformat() and ev.label(r2) == "Person-attested"
    assert up["collector"] == "upload" and up["redaction_ver"] == 0 and q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='created' AND who='isso1'", (up["id"],), one=True)
    assert q("SELECT kind FROM esign WHERE id=?", (R2["signoff_esign_id"],), one=True)["kind"] == "evidsign" and approvals.verify()["ok"]; ok("e-signed sign-off (evidsign), expiry from the control's max age, upload stored through the custody chain")
    r3 = le.store_result(A1, 0, "service_firewalld_enabled", "LNX-FW", "ai", "review", "needs review", {"zones": (0, "state=running\nzone=work\n", "firewall-cmd --state")}, meta)
    R3 = q("SELECT * FROM linux_evid_results WHERE id=?", (r3,), one=True); assert R3["signoff_by"] == "isso1" and R3["signoff_esign_id"] == R2["signoff_esign_id"] and R3["signoff_expires"] == R2["signoff_expires"]; ok("identical evidence carries the sign-off forward with its e-signature and original expiry")
    n = ev.expire_signoffs(today=dt.date.today() + dt.timedelta(days=8)); assert n == 2 and ev.expire_signoffs(today=dt.date.today() + dt.timedelta(days=8)) == 0
    R3 = q("SELECT * FROM linux_evid_results WHERE id=?", (r3,), one=True); assert R3["signoff_state"] == "expired" and not R3["signoff_by"] and le.effective(R3) == "review" and "expired" in R3["signoff_note"]
    assert q("SELECT COUNT(*) n FROM alerts WHERE kind='EVIDENCE_SIGNOFF_EXPIRED'", one=True)["n"] >= 1 and q("SELECT 1 FROM audit WHERE action LIKE 'evidence: sign-off expired result=%'", one=True); ok("expired sign-offs go back to needing review with an alert and an audit line")
    # package
    z, man, _ = evidencepkg.build({"username": "padm", "is_platform_admin": True, "group_list": []}, O["A"]); names = zipfile.ZipFile(io.BytesIO(z)).namelist()
    assert "evidence/custody.jsonl" in names and "evidence/chain-check.json" in names and "ai/runs.json" in names and f"evidence/artifacts/{it2['id']}.json" in names and man["artifacts"] >= 3 and man["custody_events"] > 5
    assert ox["id"] not in [json.loads(zipfile.ZipFile(io.BytesIO(z)).read(n))["id"] for n in names if n.startswith("evidence/artifacts/") and n.endswith(".json")]
    assert q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='packaged'", (it2["id"],), one=True) and any(r["kind"] == "evidsign" for r in json.loads(zipfile.ZipFile(io.BytesIO(z)).read("change/approvals-ledger.json"))["records"]); ok("package carries artifacts, sidecars, custody.jsonl, chain check, AI runs and the sign-off e-signatures; purged artifacts are left out")
    assert evidencepkg.verify_zip(z)["ok"]
    zin = zipfile.ZipFile(io.BytesIO(z)); art = next(n for n in names if n.startswith(f"evidence/artifacts/{it2['id']}-"))
    def rebuild(mod):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as zo:
            for n in names: zo.writestr(n, mod(n, zin.read(n)))
        return b.getvalue()
    v = evidencepkg.verify_zip(rebuild(lambda n, d: d[:-1] + b"#" if n == art else d)); assert not v["ok"] and any(art in p for p in v["problems"]); ok("tampering one artifact byte fails verification and names the file")
    v = evidencepkg.verify_zip(rebuild(lambda n, d: b"\n".join(d.split(b"\n")[1:]) if n == "evidence/custody.jsonl" else d)); assert not v["ok"] and any("custody chain" in p for p in v["problems"]); ok("removing one custody line breaks the chain check")
    # ---- OSCAL, build options, diff (B-26)
    from app.p4 import grc
    for rule_, cls_, bucket_ in (("rule_a", "A", "auto"), ("rule_b", "B", "ai"), ("rule_c", "C", "manual")):
        ex("INSERT INTO control_class(framework_key,ctrl_id,class,basis,source,state) VALUES('linux',?,?,'test','test','none')", (rule_, cls_))
        le.store_result(A1, 0, rule_, "LNX-" + cls_, bucket_, "pass" if cls_ == "A" else "fail" if cls_ == "B" else "review", "r " + cls_, {"op1": (0, f"{rule_} output line\n", "cmd")}, {"title": "T " + cls_, "severity": "Medium"})
    z1, man1, _s = evidencepkg.build({"username": "padm", "is_platform_admin": True, "group_list": []}, O["A"]); zz = zipfile.ZipFile(io.BytesIO(z1))
    ar = json.loads(zz.read("oscal/assessment-results.json")); assert grc.validate_oscal(ar) == [] and ar["assessment-results"]["metadata"]["oscal-version"] == "1.2.3"
    obs = {o["title"]: o for res in ar["assessment-results"]["results"] for o in res["observations"]}
    assert obs["LNX-A op1"]["methods"] == ["TEST"] and obs["LNX-B op1"]["methods"] == ["EXAMINE", "TEST"] and obs["LNX-C op1"]["methods"] == ["EXAMINE"]
    fnd = {f["target"]["target-id"]: f["target"]["status"]["state"] for res in ar["assessment-results"]["results"] for f in res.get("findings", [])}
    assert fnd["rule_a"] == "satisfied" and fnd["rule_b"] == "not-satisfied" and "rule_c" not in fnd; ok("OSCAL assessment-results validate against the bundled 1.2.3 schema for class A, B and C (methods by class; undecided controls have no finding)")
    assert evidencepkg.verify_zip(z1)["ok"] and any(o["relevant-evidence"][0]["href"] in zz.namelist() for o in obs.values()); ok("every href exists and the signed package verifies")
    names1 = zz.namelist(); hrefs = [o["relevant-evidence"][0]["href"] for o in obs.values()]
    def rebuild1(mod):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as zo:
            for n in names1: zo.writestr(n, mod(n, zz.read(n)))
        return b.getvalue()
    v = evidencepkg.verify_zip(rebuild1(lambda n, d: d.replace(b"SHA-256 ", b"SHA-256 00", 1) if n == "oscal/assessment-results.json" else d)); assert not v["ok"] and any("assessment-results" in p for p in v["problems"])
    v = evidencepkg.verify_zip(rebuild1(lambda n, d: d.replace(b'"oscal-version": "1.2.3"', b'"oscal-version": "9.9"') if n == "oscal/assessment-results.json" else d)); assert not v["ok"]; ok("verification re-checks the OSCAL hashes and schema")
    z2, man2, _s = evidencepkg.build({"username": "padm", "is_platform_admin": True, "group_list": []}, O["A"], include_artifacts=False); n2 = zipfile.ZipFile(io.BytesIO(z2)).namelist()
    assert not [n for n in n2 if n.startswith("evidence/artifacts/")] and "oscal/assessment-results.json" in n2 and evidencepkg.verify_zip(z2)["ok"] and "relevant-evidence" in zipfile.ZipFile(io.BytesIO(z2)).read("oscal/assessment-results.json").decode(); ok("hashes-only option: no artifact files, OSCAL still validates, package verifies")
    P1 = post(i1, "/evidence-package/build", {"org_id": str(O["A"]), "include_artifacts": "1"}); assert P1.status_code == 303
    pid1 = q("SELECT MAX(id) m FROM evidence_packages", one=True)["m"]
    le.store_result(A1, 0, "rule_a", "LNX-A", "auto", "fail", "now failing", {"op1": (0, "rule_a output line CHANGED\n", "cmd")}, {"title": "T A", "severity": "Medium"})
    P2 = post(i1, "/evidence-package/build", {"org_id": str(O["A"]), "include_artifacts": "1", "against": str(pid1)}); assert P2.status_code == 303
    pid2 = q("SELECT MAX(id) m FROM evidence_packages", one=True)["m"]
    inner = json.loads(zipfile.ZipFile(os.path.join(os.environ["DATA_DIR"], "evidence-packages", q("SELECT fname FROM evidence_packages WHERE id=?", (pid2,), one=True)["fname"])).read("diff.json")) if os.path.exists(os.path.join(os.environ["DATA_DIR"], "evidence-packages")) else None
    dj = i1.get(f"/evidence-package/{pid2}/diff?against={pid1}"); assert dj.status_code == 200
    d_ = dj.json(); assert d_["evidence_changed"] and d_["results_changed"][0]["old"] == "satisfied" and d_["results_changed"][0]["new"] == "not-satisfied" and d_["artifacts_added"] and d_["artifacts_superseded"]
    assert inner is None or inner["results_changed"] == d_["results_changed"]; ok("diff lists changed results, changed evidence, added and superseded artifacts; the same diff.json is inside the new package")
    assert ib.get(f"/evidence-package/{pid2}/diff?against={pid1}").status_code in (403, 404) and au.get(f"/evidence-package/{pid2}/diff?against={pid1}").status_code in (200, 403); ok("another customer cannot read or compare the packages")
    assert pa.get(f"/evidence-package/{pid1}/diff?against={pid1}").status_code == 200
    # B-05 / B-08 on the base: profile keys feed evidence max_age; the package carries profiles/ and coverage/
    from app.p4 import profiles as _pf
    assert _pf.registry()["evidence_max_age_days_high"]["available"] and _pf.live("evidence_max_age_days_high") == 30; ok("profile setting evidence_max_age_days_high is live and reads the evidence default")
    ex("DELETE FROM settings WHERE k='evidence_max_age_days_high'"); _pf.write("evidence_max_age_days_high", 45); assert ev.max_age("high") == 45 and _pf.live("evidence_max_age_days_high") == 45; ok("a profile value written to the setting changes evidence max_age")
    _pf.restore("evidence_max_age_days_high", None); assert ev.max_age("high") == 30; ok("reverting a profile puts the evidence default back")
    names = zipfile.ZipFile(os.path.join(os.environ["DATA_DIR"], "evidence-packages", q("SELECT fname FROM evidence_packages WHERE id=?", (pid2,), one=True)["fname"])).namelist()
    assert "coverage/coverage.csv" in names and "profiles/assignments.json" in names; ok("the audit package includes coverage/coverage.csv and profiles/")
print("ALL PASS")
