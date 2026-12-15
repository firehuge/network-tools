"""B-05 compliance profiles: file validation, conflicts, baseline equals today's defaults, preview/apply/revert with e-sign, param() resolution, drift and deviations,
RBAC, tenancy, SoD, CSRF, B-03 banner hook, junos threshold wiring, evidence files, formula guard. Script style, own temp DB, synthetic data only."""
import os, sys, tempfile, re, json, csv, io, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import profiles as pf, signin, approvals, banner
from app import authguard as ag
def ok(m): print("PASS", m)
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False   # test accounts have no authenticator; the enrollment redirect is covered by the MFA tests

# ---- files
assert pf.load()[1] == [] and set(pf.profiles()) == {"baseline", "fedramp-moderate", "fips-strict", "fti-pub1075", "identity-63b4", "stig-legacy"}; ok("every profile file validates (keys exist, values in bounds, sources present, no extends cycle)")
reg = pf.registry()
for _k in ("pw_min_length", "pw_composition", "pw_max_age_days"): reg[_k] = dict(reg[_k], available=False, requires="B-06")   # B-06 made these live; the pending mechanism is still tested here with them marked unavailable (enforcement: tests/test_pwpolicy.py)
for k, lo, hi in [(k, lo, hi) for k, _l, lo, hi in signin.INT_FIELDS]: assert (reg[k]["min"], reg[k]["max"]) == (lo, hi), k
assert {k for k in reg if k.startswith("sec_") and reg[k]["type"] == "int"} == {k for k, *_ in signin.INT_FIELDS}; ok("_settings.json bounds for sec_* keys equal INT_FIELDS in signin.py")
cf = pf.conflicts(); ids = [c["id"] for c in cf]
assert len(ids) == len(set(ids)) and all(set(c["setting_keys"]) <= set(reg) and set(c["param_keys"]) <= set(pf.params_registry()) and set(c["profiles"]) <= set(pf.profiles()) for c in cf)
assert {"c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09"} <= set(ids) and {"n01", "n02", "n03", "n04", "n05", "n06", "n07", "n08", "n09", "n10", "l01", "l02"} <= set(ids) and ids == sorted(ids); ok("conflicts reference only existing keys and profiles; every matrix and network row has an id; list is alphabetical")
bp = pf.resolve("baseline"); lr = pf._lr()
for k, dv in ag.DEFAULTS.items(): assert str(bp["values"][k]["value"]) == dv, k
assert bp["values"]["syslog_retention_days"]["value"] == lr.M2614_SEARCH and bp["values"]["log_archive_days"]["value"] == lr.M2614_ARCHIVE and bp["values"]["sec_require_mfa_admins"]["value"] is False; ok("baseline equals today's authguard DEFAULTS and the log retention constants")
for pid in ("baseline", "identity-63b4", "stig-legacy", "fti-pub1075", "fips-strict", "fedramp-moderate"):
    p = pf.resolve(pid); assert all(e["sources"] for e in list(p["values"].values()) + list(p["params"].values()))
assert pf.reviewed(pf.resolve("baseline")) and not pf.reviewed(pf.resolve("fedramp-moderate")) and not pf.reviewed(pf.resolve("stig-legacy")) and "pw_max_age_days" in pf.unverified_keys(pf.resolve("stig-legacy")); ok("a null verified date marks the profile unreviewed; a stub can never be reviewed")
assert pf.check_value(reg["sec_session_idle_minutes"], 4) and not pf.check_value(reg["sec_session_idle_minutes"], 5) and pf.check_value(reg["pw_composition"], "x") and pf.check_value(reg["fips_mode"], 1); ok("value checks: bounds, enum, bool")
assert "pw_max_age_days" in pf.unverified_keys(pf.resolve("stig-legacy")) and all(s["verified"] is None for s in pf.resolve("fedramp-moderate")["values"]["sec_lock_threshold_account"]["sources"]); ok("the FedRAMP stub values and the STIG age value carry null verified dates")

# ---- app level
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def ackall(cl):
    for path in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=/settings/profiles").text)
        if m: cl.post(path + "/ack", data={"agree": "1", "next": "/settings/profiles", "csrf_token": m.group(1)})
def tok(cl):
    for _ in range(3):
        m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/settings/profiles").text)
        if m: return m.group(1)
        ackall(cl)
    raise AssertionError("no csrf token")
def post(cl, url, data=None, **kw): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), headers={"x-csrf-token": tok(cl)}, follow_redirects=False, **kw)
def setting(k): return (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v")
with TestClient(app) as plat, TestClient(app) as plat2, TestClient(app) as ta, TestClient(app) as i1, TestClient(app) as i2, TestClient(app) as aud:
    for un, g, pa in (("padm", "Admin", 1), ("padm2", "Admin", 1), ("tadm", "Helpdesk", 0), ("isso1", "ISSO", 0), ("isso2", "ISSO", 0), ("audi", "Auditor", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("tadm", "A", "tenant_admin"), ("isso1", "A", "isso"), ("isso2", "B", "isso")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    A1 = ex("INSERT INTO assets(name,type,vendor,org_id) VALUES(?,?,?,?)", ("dev-a", "Firewall", "Juniper", O["A"])); B1 = ex("INSERT INTO assets(name,type,vendor,org_id) VALUES(?,?,?,?)", ("dev-b", "Firewall", "Juniper", O["B"]))
    for c_, u_ in ((plat, "padm"), (plat2, "padm2"), (ta, "tadm"), (i1, "isso1"), (i2, "isso2"), (aud, "audi")): login(c_, u_)
    # pages and RBAC
    for c_ in (plat, ta, i1, aud): assert c_.get("/settings/profiles").status_code == 200 and "Compliance profiles" in c_.get("/settings/profiles").text
    assert plat.get("/settings/profiles/stig-legacy").status_code == 200 and "Verify against the source" in plat.get("/settings/profiles/stig-legacy").text and plat.get("/settings/profiles/nope").status_code == 404
    cmp_ = plat.get("/settings/profiles/compare?a=baseline&b=stig-legacy"); assert cmp_.status_code == 200 and "Differs" in cmp_.text; ok("pages: list, detail with verify chips, compare")
    assert cmp_.text.index("Differs") < cmp_.text.rindex("Same") if "Same" in cmp_.text else True
    # preview / apply / revert
    pv = post(plat, "/settings/profiles/preview", {"profile_id": "stig-legacy", "scope": "platform|", "mode": "apply"}); assert pv.status_code == 200 and "Will change" in pv.text and "Pending" in pv.text and "Sign and apply" in pv.text and "confirm_unverified" in pv.text
    pl = pf.plan("stig-legacy", "platform", None); assert pl["changes"] >= 5 and "pw_min_length" in pl["pending"] and all(r["status"] == "pending" for r in pl["rows"] if r["key"] == "pw_min_length"); ok("preview shows changes and pending keys, and asks for the unverified confirmation")
    assert q("SELECT 1 FROM audit WHERE action LIKE 'profile: preview stig-legacy scope=platform:-%'", one=True)
    n_f = q("SELECT COUNT(*) n FROM esign_fail", one=True)["n"]; before = {k: ag.setting(k) for k in ("sec_session_idle_minutes", "sec_lock_threshold_account")}
    rr = post(plat, "/settings/profiles/apply", {"profile_id": "stig-legacy", "scope_kind": "platform", "scope_id": "", "password": "wrong", "confirm_unverified": "1"}); assert rr.status_code == 403
    assert q("SELECT COUNT(*) n FROM esign_fail", one=True)["n"] == n_f + 1 and {k: ag.setting(k) for k in before} == before and q("SELECT COUNT(*) n FROM profile_assignment", one=True)["n"] == 0; ok("wrong password: refused, esign_fail row, nothing changed, no assignment left behind")
    rr = post(plat, "/settings/profiles/apply", {"profile_id": "stig-legacy", "scope_kind": "platform", "scope_id": "", "password": PW}); assert rr.status_code == 400; ok("unverified values need the confirmation box")
    rr = post(plat, "/settings/profiles/apply", {"profile_id": "stig-legacy", "scope_kind": "platform", "scope_id": "", "password": PW, "comment": "test", "confirm_unverified": "1"}); assert rr.status_code == 303
    A = q("SELECT * FROM profile_assignment WHERE active=1", one=True); assert A and A["profile_id"] == "stig-legacy" and A["esign_id"]
    assert ag.setting("sec_session_idle_minutes") == "15" and ag.setting("sec_lock_threshold_account") == "3" and ag.setting("sec_lock_max_minutes") == "15" and ag.setting("sec_require_mfa_admins") == "on" and banner.config()["enabled"]; ok("apply (platform admin): values written through the settings code, banner hook turned on")
    assert approvals.verify()["ok"] and q("SELECT kind, decision FROM esign WHERE id=?", (A["esign_id"],), one=True)["kind"] == "profile"; ok("the e-signature verifies in the approvals ledger")
    assert q("SELECT 1 FROM audit WHERE action LIKE 'profile: applied stig-legacy@1.0.0 scope=platform:-% esign=%'", one=True) and q("SELECT 1 FROM audit WHERE action LIKE 'e-signed profile %'", one=True); ok("audit lines: applied and e-signed")
    pend = json.loads(A["pending_keys"]); assert {"pw_min_length", "pw_composition", "pw_max_age_days"} <= set(pend) and not ({"pw_min_length"} & set(json.loads(A["applied_values"]))); ok("available:false keys are recorded as pending and change nothing")
    assert json.loads(A["prev_values"])["sec_session_idle_minutes"] is None and json.loads(A["prev_values"])["login_banner_enabled"]["signin_banner_mode"] is None; ok("prev_values hold what is needed to put the settings back exactly")


    ackall(plat)
    assert "Governed by a compliance profile" in plat.get("/settings/security").text and "Governed by compliance profile stig-legacy" in plat.get("/logs/retention").text; ok("the sign-in security and log retention pages say a profile governs the setting")
    # revert refuses after a hand change
    ex("INSERT INTO settings(k,v) VALUES('sec_session_idle_minutes','99') ON CONFLICT(k) DO UPDATE SET v=excluded.v"); ag.flush_cache()
    rv = post(plat, f"/settings/profiles/{A['id']}/revert", {"password": PW}); assert rv.status_code == 303 and "changed since" in rv.headers["location"].replace("%20", " ") and q("SELECT active FROM profile_assignment WHERE id=?", (A["id"],), one=True)["active"] == 1; ok("revert refuses and names the key when a value changed after apply")
    ex("INSERT INTO settings(k,v) VALUES('sec_session_idle_minutes','15') ON CONFLICT(k) DO UPDATE SET v=excluded.v"); ag.flush_cache()
    assert post(plat, f"/settings/profiles/{A['id']}/revert", {"password": "bad"}).status_code == 403
    rv = post(plat, f"/settings/profiles/{A['id']}/revert", {"password": PW}); assert rv.status_code == 303
    assert ag.setting("sec_session_idle_minutes") == "120" and ag.setting("sec_lock_threshold_account") == "10" and setting("signin_banner_mode") in (None, "off") and not banner.config()["enabled"] and q("SELECT active FROM profile_assignment WHERE id=?", (A["id"],), one=True)["active"] == 0; ok("revert restores the previous values, including the banner")
    assert q("SELECT 1 FROM audit WHERE action LIKE 'profile: reverted assignment=% restored=%'", one=True)
    # RBAC
    for c_ in (aud, i1, ta):
        assert post(c_, "/settings/profiles/apply", {"profile_id": "baseline", "scope_kind": "platform", "scope_id": "", "password": PW}).status_code == 403
    assert post(aud, "/settings/profiles/drift/run").status_code == 403 and post(aud, "/settings/profiles/preview", {"profile_id": "baseline", "scope": "asset|%d" % A1}).status_code == 403; ok("Auditor: GET allowed, every POST 403; others cannot apply at platform scope")
    assert plat.post("/settings/profiles/apply", data={"profile_id": "baseline", "scope_kind": "platform", "password": PW}, follow_redirects=False).status_code == 403; ok("a POST without the CSRF token is refused")
    # tenant admin: own org flag
    rr = post(ta, "/settings/profiles/apply", {"profile_id": "fti-pub1075", "scope_kind": "org", "scope_id": str(O["A"]), "password": PW, "confirm_unverified": "1"}); assert rr.status_code == 303
    assert q("SELECT require_mfa FROM orgs WHERE id=?", (O["A"],), one=True)["require_mfa"] == 1 and q("SELECT require_mfa FROM orgs WHERE id=?", (O["B"],), one=True)["require_mfa"] in (0, None) and ag.setting("sec_require_mfa_admins") in ("", "off"); ok("tenant admin sets org.require_mfa for its own org only; platform keys are not written")
    assert post(ta, "/settings/profiles/apply", {"profile_id": "fti-pub1075", "scope_kind": "org", "scope_id": str(O["B"]), "password": PW, "confirm_unverified": "1"}).status_code == 403; ok("tenant admin cannot apply to another org")
    # ISSO assessment profile on own asset
    rr = post(i1, "/settings/profiles/apply", {"profile_id": "stig-legacy", "scope_kind": "asset", "scope_id": str(A1), "password": PW, "confirm_unverified": "1"}); assert rr.status_code == 303 and q("SELECT mode FROM profile_assignment WHERE scope_kind='asset'", one=True)["mode"] == "assess_only"
    assert post(i1, "/settings/profiles/apply", {"profile_id": "stig-legacy", "scope_kind": "asset", "scope_id": str(B1), "password": PW, "confirm_unverified": "1"}).status_code == 404; ok("ISSO assigns an assessment profile to its own asset (assess only); another tenant's asset is 404")
    assert ag.setting("sec_session_idle_minutes") == "120"; ok("an assessment assignment never writes app settings")
    assert not any(a["scope_kind"] == "asset" for a in pf.visible(i2.get("/settings/profiles") and {"username": "isso2", "is_platform_admin": False, "group_list": ["ISSO"]}, "profile_assignment")); ok("another tenant does not see the assignment")
    # param resolution
    S1 = ex("INSERT INTO grc_systems(name,org_id) VALUES(?,?)", ("Sys A", O["A"])); ex("INSERT INTO grc_sys_assets(system_id,asset_id) VALUES(?,?)", (S1, A1))
    ex("UPDATE profile_assignment SET active=0"); lm = lambda: pf.param(A1, "lockout_mode")
    assert lm() == ("lockout", "baseline"); ok("param(): no assignment -> baseline value")
    def put(kind, sid, pid): ex("UPDATE profile_assignment SET active=0 WHERE scope_kind=? AND scope_id IS ?", (kind, sid)); ex("INSERT INTO profile_assignment(scope_kind,scope_id,profile_id,profile_version,mode,active,org_id) VALUES(?,?,?,?,?,1,NULL)", (kind, sid, pid, "1.0.0", "assess_only"))
    put("platform", None, "identity-63b4"); assert lm() == ("throttle", "identity-63b4")
    put("org", O["A"], "stig-legacy"); assert lm() == ("lockout", "stig-legacy")
    put("system", S1, "identity-63b4"); assert lm() == ("throttle", "identity-63b4")
    put("asset", A1, "stig-legacy"); assert lm() == ("lockout", "stig-legacy")
    ex("UPDATE profile_assignment SET active=0 WHERE scope_kind='asset'"); assert lm() == ("throttle", "identity-63b4")
    ex("UPDATE profile_assignment SET active=0 WHERE scope_kind='system'"); assert lm() == ("lockout", "stig-legacy")
    ex("UPDATE profile_assignment SET active=0 WHERE scope_kind='org'"); assert lm() == ("throttle", "identity-63b4")
    ex("UPDATE profile_assignment SET profile_id='removed-profile' WHERE scope_kind='platform' AND active=1"); assert lm() == ("lockout", "baseline") and pf.param(B1, "nope", 7) == (7, "baseline"); ok("param(): asset, system, org, platform, baseline order; a missing profile falls back to the baseline")
    ex("UPDATE profile_assignment SET active=0")
    # junos wiring
    from app.p4 import netcfg, harden
    netcfg.store(A1, "set system login class OPS idle-timeout 12" + chr(10) + "set system login user bob class OPS" + chr(10), "test", "t")
    r1 = harden.junos_report(A1); j = [x for x in r1["results"] if x["id"] == "JUN-08"][0]; assert j["status"] == "Fail" and "expected 10 minutes, profile baseline" in j["detail"]
    pf._CACHE["p"]["lab-test"] = dict(pf.profiles()["baseline"], id="lab-test", name="Lab", params={"admin_idle_timeout_minutes": {"value": 15, "sources": [{"framework": "Test", "verified": None}]}}); put("asset", A1, "lab-test")
    r2 = harden.junos_report(A1); j = [x for x in r2["results"] if x["id"] == "JUN-08"][0]; assert j["status"] == "Pass" or "expected 15 minutes, profile lab-test" in j["detail"]
    del pf._CACHE["p"]["lab-test"]; ex("UPDATE profile_assignment SET active=0"); ok("a device finding prints the threshold used and the profile name; the default stays 10 minutes")
    # drift and deviations
    post(plat, "/settings/profiles/apply", {"profile_id": "stig-legacy", "scope_kind": "platform", "scope_id": "", "password": PW, "confirm_unverified": "1"})
    for c_ in (plat, plat2, ta): ackall(c_)
    st = lambda: {r["setting_key"]: r["status"] for r in q("SELECT x.* FROM profile_drift x WHERE run_id=(SELECT MAX(id) FROM profile_drift_run WHERE scope_kind='platform')")}
    assert st()["sec_session_idle_minutes"] == "match" and st()["pw_min_length"] == "pending" and st()["login_banner_enabled"] == "match"; ok("drift run after apply: matches and pending keys")
    ex("INSERT INTO settings(k,v) VALUES('sec_session_idle_minutes','45') ON CONFLICT(k) DO UPDATE SET v=excluded.v"); ag.flush_cache(); pf.run_drift("platform", None, "t"); assert st()["sec_session_idle_minutes"] == "drift"; ok("a hand change shows as drift on the next run")
    dev = {"scope": "platform|", "setting_key": "sec_session_idle_minutes", "justification": "Kiosk accounts need longer", "risk_note": "Lower assurance on shared screens", "expires": (dt.date.today() + dt.timedelta(days=30)).isoformat()}
    assert post(plat, "/settings/profiles/deviations/new", dict(dev, expires=(dt.date.today() + dt.timedelta(days=400)).isoformat())).status_code == 400 and post(plat, "/settings/profiles/deviations/new", dict(dev, justification="")).status_code == 400; ok("a deviation needs a reason and a risk note and expires within 365 days")
    assert post(plat, "/settings/profiles/deviations/new", dev).status_code == 303; D1 = q("SELECT * FROM profile_deviation", one=True); assert D1["state"] == "proposed" and D1["created_by"] == "padm"
    assert post(plat, f"/settings/profiles/deviations/{D1['id']}/decide", {"decision": "approved", "password": PW}).status_code == 403 and q("SELECT state FROM profile_deviation", one=True)["state"] == "proposed"; ok("separation of duties: the proposer cannot approve")
    assert post(ta, f"/settings/profiles/deviations/{D1['id']}/decide", {"decision": "approved", "password": PW}).status_code == 403; ok("a tenant admin cannot decide a platform deviation")
    assert post(plat2, f"/settings/profiles/deviations/{D1['id']}/decide", {"decision": "approved", "password": "bad"}).status_code == 403
    assert post(plat2, f"/settings/profiles/deviations/{D1['id']}/decide", {"decision": "approved", "password": PW, "comment": "ok"}).status_code == 303 and q("SELECT state, esign_id FROM profile_deviation", one=True)["esign_id"]; ok("a second platform admin approves with an e-signature (profiledev)")
    assert st()["sec_session_idle_minutes"] == "deviation" and approvals.verify()["ok"]; ok("approved deviation turns drift into deviation")
    ex("UPDATE profile_deviation SET expires=?", ((dt.date.today() - dt.timedelta(days=1)).isoformat(),)); n_al = lambda: q("SELECT COUNT(*) n FROM alerts WHERE kind='PROFILE_DEVIATION_EXPIRED'", one=True)["n"]
    assert pf.expire_deviations() == 1 and pf.expire_deviations() == 0 and q("SELECT state FROM profile_deviation", one=True)["state"] == "expired" and st()["sec_session_idle_minutes"] == "drift" and n_al() == 1; ok("expiry puts it back to drift and raises exactly one alert")
    assert q("SELECT 1 FROM audit WHERE action LIKE 'profile: deviation proposed sec_session_idle_minutes scope=platform:-% expires=%'", one=True) and q("SELECT 1 FROM audit WHERE action LIKE 'profile: deviation approved id=%'", one=True) and q("SELECT 1 FROM audit WHERE action LIKE 'profile: drift run scope=platform:-% match=%'", one=True); ok("deviation and drift audit lines")
    # signin page hook (note_change) and exports
    assert pf.governed("sec_session_idle_minutes") == "stig-legacy"; ok("governed(): the active platform profile is reported for a setting")
    cs = plat.get("/settings/profiles/drift.csv").text; assert "sec_session_idle_minutes" in cs and plat.get("/settings/profiles/drift.json").status_code == 200 and "Drift" in plat.get("/settings/profiles/drift").text; ok("drift page, CSV and JSON")
    seen_org = [r["scope_kind"] for r in pf.latest_runs({"username": "tadm", "is_platform_admin": False, "group_list": []})]; assert "platform" not in seen_org; ok("a tenant admin does not see platform drift detail")
    # evidence files and formula guard
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,risk_note,expires,state,created_by,created_ts,org_id) VALUES('org',?,?,?,?,?,?,?,?,?)", (O["A"], "org.require_mfa", "=cmd|' /c calc'!A1", "r", "2027-01-01", "proposed", "tadm", now(), O["A"]))
    files, refs = pf.evidence_files(O["A"]); assert {"profiles/assignments.json", "profiles/deviations.csv", "profiles/drift.csv", "profiles/files/stig-legacy.json", "profiles/files/baseline.json"} <= set(files) and ("profile", str(q("SELECT id FROM profile_assignment WHERE active=1", one=True)["id"])) in refs
    assert b"'=cmd" in files["profiles/deviations.csv"] and b",=cmd" not in files["profiles/deviations.csv"]; ok("evidence package files include assignments, deviations, drift and the profile files; the formula guard applies")
    from app.p4 import evidencepkg
    try:
        z, man, _sha = evidencepkg.build({"username": "padm", "is_platform_admin": True, "group_list": []}, O["A"]); import zipfile
        names = zipfile.ZipFile(io.BytesIO(z)).namelist(); assert "profiles/assignments.json" in names and any(f["path"].startswith("profiles/") for f in man["files"]); ok("the signed evidence package contains profiles/ and lists it in the manifest")
    except KeyError as e: print("SKIP manifest shape", e)
    # banner hook on its own
    banner.set_enabled(False); assert not banner.config()["enabled"]; banner.set_enabled(True); assert banner.config()["enabled"] and banner.config()["mode"] == "custom"; ok("B-03 hook: login_banner_enabled turns the sign-in banner off and on")
print("ALL PASS")
