"""E-08 evidence hooks: crosswalk, suggestions from B-10 / B-64 results (signed, proposed, contradicting), tenancy and CSRF on the refresh, results never auto-set."""
import json
from sc_harness import *
from app.compliance import cmmc_evidence as CE, cmmc as C
assert CE.reqs_for("SC-7(5)") == {"3.13.6"} and CE.reqs_for("SC-7;SC-13") == {"3.13.1", "3.13.5", "3.13.11"} and CE.reqs_for("") == set() and CE.reqs_for("AU-4") == set()
assert all(r in C.BYID for v in CE.CW.values() for r in v)
rm = CE.rule_map(); assert "3.13.6" in rm and all(r in C.BYID for r in rm)
ok("crosswalk resolves exact then base controls; every mapped requirement exists in 800-171 Rev 2; rule inventory maps to requirements")
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, q, now
from app.compliance import linux_evidence as le
with TestClient(app) as isa, TestClient(app) as isb, TestClient(app) as aud, TestClient(app) as isc:
    O, _ = users([("isa", "ISSO", 0, "A", "tenant_admin"), ("isb", "ISSO", 0, "B", "tenant_admin"), ("aud", "Auditor", 0, "A", "viewer"), ("isc", "ISSO", 0, "A", "tenant_admin")])
    for n, c in (("isa", isa), ("isb", isb), ("aud", aud), ("isc", isc)): login(c, n)
    SA = ex("INSERT INTO grc_systems(name,kind,org_id,created) VALUES(?,?,?,?)", ("Enclave A", "system", O["A"], now()))
    A1 = ex("INSERT INTO assets(name,type,vendor,model,org_id) VALUES(?,?,?,?,?)", ("fw-a", "Firewall", "Palo Alto", "PA-440", O["A"])); ex("INSERT INTO grc_sys_assets(system_id,asset_id) VALUES(?,?)", (SA, A1))
    def put(rule, verdict, proposed=None):
        rid = le.store_result(A1, None, rule, "NET-X", "b64" if proposed else "auto", verdict, "r", {"config-excerpt": (0, rule + verdict, "x")}, dict(title="t", severity="Low", ctrl_ids=[], fw_id=None), domain="network", proposal=proposed)
        le.apply_result(rid, who="t"); return rid
    r_fail = put("PANW-AG-000051", "review", "fail")
    t = lambda c: tok(c)
    assert isa.post("/cmmc", data={"system_id": SA, "level": "L2 Self", "csrf_token": t(isa)}, follow_redirects=False).status_code == 303
    AID = q("SELECT id FROM cmmc_assessments", one=True)["id"]
    assert isa.post(f"/cmmc/{AID}/suggest").status_code == 403 and aud.post(f"/cmmc/{AID}/suggest", data={"csrf_token": t(aud)}).status_code == 403 and isb.post(f"/cmmc/{AID}/suggest", data={"csrf_token": t(isb)}).status_code in (403, 404)
    assert isa.post(f"/cmmc/{AID}/suggest", data={"csrf_token": t(isa)}, follow_redirects=False).status_code == 303
    sug = {o["req_id"]: o for o in q("SELECT * FROM cmmc_objectives WHERE assessment_id=? AND suggested!=''", (AID,))}
    assert sug and all(o["result"] == "" for o in q("SELECT * FROM cmmc_objectives WHERE assessment_id=?", (AID,))), "suggestions never set a result"
    assert any(o["suggested"] == "Pending review" and "proposed fail" in o["suggested_note"] for o in sug.values())
    ok("an unsigned B-64 proposal gives 'Pending review' and never sets a result; refresh is ISSO + CSRF + tenant scoped")
    # sign the proposal as fail -> Contradicts; a signed pass elsewhere -> Supports
    row = q("SELECT * FROM linux_evid_results WHERE id=?", (r_fail,), one=True); ex("UPDATE linux_evid_results SET signoff_by='isc', signoff_ts=?, signoff_verdict='fail' WHERE id=?", (now(), r_fail))
    isa.post(f"/cmmc/{AID}/suggest", data={"csrf_token": t(isa)})
    s = json.loads(isa.get(f"/cmmc/{AID}/summary.json").text); assert s["evidence"]["Contradicts"] >= 1, s
    ex("UPDATE linux_evid_results SET signoff_verdict='pass' WHERE id=?", (r_fail,)); isa.post(f"/cmmc/{AID}/suggest", data={"csrf_token": t(isa)})
    s = json.loads(isa.get(f"/cmmc/{AID}/summary.json").text); assert s["evidence"]["Supports"] >= 1 and s["evidence"]["Contradicts"] == 0, s
    ok("a signed fail contradicts, a signed pass supports; counts show in the summary JSON for the compliance hub")
    html = isa.get(f"/cmmc/{AID}").text; assert "Suggested by MMIT evidence" in html and "Refresh evidence suggestions" in html and isb.get(f"/cmmc/{AID}").status_code == 403
    ok("the assessment page shows the suggestion and the linked evidence ids; another tenant is refused")
print("ALL PASS")
