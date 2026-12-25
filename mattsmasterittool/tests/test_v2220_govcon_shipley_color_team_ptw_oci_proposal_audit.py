"""Tests for v22.20 Enterprise GovCon Capture-to-Win & Shipley Color-Team Proposal Readiness (Gate 1-4 Reviews, Pink/Red/Gold Team Scores, Price-to-Win, OCI Mitigation & Section L/M Compliance) Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2220_shipley_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/govcon-shipley-color-team-ptw-oci-proposal-audit"
TABLE = "k_govcon_shipley_proposal_gates"
BANNED = "c" + "ov"
MARKER = "# ---------------- v22.20 enterprise GovCon capture-to-win"
COLUMNS = (
    "id", "org_id", "proposal_code", "opportunity_name", "agency_customer", "contract_vehicle",
    "total_contract_value_usd", "pwin_pct", "current_gate", "rfp_due_date", "section_lm_matrix_complete",
    "pink_team_passed", "red_team_score", "gold_team_exec_signed", "ptw_model_validated",
    "bid_vs_ptw_delta_pct", "oci_conflict_flagged", "oci_mitigation_plan_approved",
    "teaming_agreements_executed", "past_perf_cpars_verified", "key_personnel_lois_signed", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_proposals", "critical_findings", "high_findings", "medium_findings", "submission_ready_proposals",
    "total_pipeline_tcv_usd", "weighted_pipeline_tcv_usd", "at_risk_pipeline_tcv_usd",
    "unmitigated_oci_proposals", "red_team_failures", "ptw_overruns", "missing_section_lm_matrices",
    "proposal_readiness_score_pct", "overall_status",
)
FRAMEWORK_REFS = [
    "Shipley Capture & Proposal Lifecycle (Gates 1-4 / Pink-Red-Gold)",
    "FAR Subpart 9.5 (Organizational Conflicts of Interest)",
    "FAR 15.305 (Proposal Evaluation - Section L & M Compliance)",
    "Price-to-Win (PTW) & Independent Government Cost Estimate (IGCE) Discipline",
]
SEED_CODES = ["BID-01", "BID-02", "BID-03", "BID-04", "BID-05", "BID-06"]
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = (
    "INSERT INTO k_govcon_shipley_proposal_gates(" + ", ".join(INSERT_COLS) + ") VALUES("
    + ",".join("?" for _ in INSERT_COLS) + ")"
)


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_shipley_proposal_gates_table()
    c.execute("DELETE FROM k_govcon_shipley_proposal_gates")


def _prop(c, code, **kw):
    row = dict(
        org_id=1, proposal_code=code, opportunity_name="Generic Opportunity " + code,
        agency_customer="Generic Federal Agency", contract_vehicle="IDIQ",
        total_contract_value_usd=1000000.0, pwin_pct=50.0, current_gate="gate4_gold_signoff",
        rfp_due_date=_ahead(30), section_lm_matrix_complete=1, pink_team_passed=1, red_team_score=85,
        gold_team_exec_signed=1, ptw_model_validated=1, bid_vs_ptw_delta_pct=0.0, oci_conflict_flagged=0,
        oci_mitigation_plan_approved=0, teaming_agreements_executed=1, past_perf_cpars_verified=1,
        key_personnel_lois_signed=1, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["proposals"] if p["proposal_code"] == code)


def _rules(p):
    return {f["rule_id"] for f in p["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2220_shipley", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_2220_govcon_shipley_proposal_gates_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_govcon_shipley_proposal_gates ORDER BY proposal_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_empty_org_baseline(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_govcon_shipley_proposal_gates_table()
        c.execute("DROP TABLE IF EXISTS k_govcon_shipley_proposal_gates")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_proposals"] == 0 and s["overall_status"] == "pass"
    assert s["proposal_readiness_score_pct"] == 0.0
    assert s["total_pipeline_tcv_usd"] == 0.0 and s["weighted_pipeline_tcv_usd"] == 0.0
    assert s["at_risk_pipeline_tcv_usd"] == 0.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in (
        "overall_status", "proposal_readiness_score_pct", "total_pipeline_tcv_usd",
        "weighted_pipeline_tcv_usd", "at_risk_pipeline_tcv_usd"))
    assert d["proposals"] == [] and d["findings"] == []
    assert d["framework_refs"] == FRAMEWORK_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_shipley_proposal_gates)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_govcon_shipley_proposal_gates_table()" in mig
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "WHERE org_id = ?" in block
    assert "date.today()" in block and "utcnow" not in block


def test_compliant_gold_and_submitted_proposals(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prop(c, "OK-SUB", current_gate="submitted", contract_vehicle="GWAC", rfp_due_date=_ago(5),
              total_contract_value_usd=85000000.0, pwin_pct=60.0)
        _prop(c, "OK-GOLD", current_gate="gate4_gold_signoff", red_team_score=70)
        _prop(c, "OK-OCI-MIT", oci_conflict_flagged=1, oci_mitigation_plan_approved=1)
        _prop(c, "OK-EARLY", current_gate="gate2_bid_decision", section_lm_matrix_complete=0,
              pink_team_passed=0, red_team_score=40, gold_team_exec_signed=0, ptw_model_validated=0,
              teaming_agreements_executed=0, rfp_due_date=_ahead(45))
        _prop(c, "OK-PTW-EDGE", bid_vs_ptw_delta_pct=5.0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_proposals"] == 5 and s["submission_ready_proposals"] == 5
    assert s["critical_findings"] == 0 and s["high_findings"] == 0 and s["medium_findings"] == 0
    assert s["overall_status"] == "pass" and d["findings"] == []
    assert s["proposal_readiness_score_pct"] == 100.0 and s["at_risk_pipeline_tcv_usd"] == 0.0
    for code in ("OK-SUB", "OK-GOLD", "OK-OCI-MIT", "OK-EARLY", "OK-PTW-EDGE"):
        p = _one(d, code)
        assert p["status"] == "pass" and p["severity"] == "none" and p["findings"] == [], code
        assert p["is_at_risk"] is False
    assert _one(d, "OK-SUB")["days_to_rfp_due"] == -5
    assert _one(d, "OK-SUB")["weighted_tcv_usd"] == 51000000.0


def test_unmitigated_oci_critical_finding(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prop(c, "OCI", current_gate="gate2_bid_decision", contract_vehicle="Full_and_Open",
              oci_conflict_flagged=1, oci_mitigation_plan_approved=0, gold_team_exec_signed=0,
              total_contract_value_usd=210000000.0)
        _prop(c, "OCI-OK", oci_conflict_flagged=1, oci_mitigation_plan_approved=1)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "OCI")
    assert p["status"] == "fail" and p["severity"] == "critical" and p["is_at_risk"] is True
    assert _rules(p) == {"SHIPLEY-CRIT-OCI-UNMITIGATED"}
    assert p["findings"][0]["lifecycle_ref"] == FRAMEWORK_REFS[1]
    ok = _one(d, "OCI-OK")
    assert ok["status"] == "pass" and ok["findings"] == []
    s = d["summary"]
    assert s["unmitigated_oci_proposals"] == 1 and s["critical_findings"] == 1
    assert s["submission_ready_proposals"] == 1 and s["overall_status"] == "fail"
    assert s["at_risk_pipeline_tcv_usd"] == 210000000.0


def test_section_lm_red_team_and_gold_signoff_critical_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prop(c, "LM-G3", current_gate="gate3_proposal_ready", section_lm_matrix_complete=0, gold_team_exec_signed=0)
        _prop(c, "RED-GOLD", current_gate="gate4_gold_signoff", section_lm_matrix_complete=0, red_team_score=62)
        _prop(c, "NOGOLD-SUB", current_gate="submitted", gold_team_exec_signed=0, red_team_score=69)
        _prop(c, "RED-G3", current_gate="gate3_proposal_ready", red_team_score=50, gold_team_exec_signed=0)
        _prop(c, "LM-G2", current_gate="gate2_bid_decision", section_lm_matrix_complete=0)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "LM-G3")
    assert p["severity"] == "critical" and _rules(p) == {"SHIPLEY-CRIT-SECTION-LM-MATRIX"}
    p = _one(d, "RED-GOLD")
    assert p["status"] == "fail"
    assert _rules(p) == {"SHIPLEY-CRIT-SECTION-LM-MATRIX", "SHIPLEY-CRIT-RED-TEAM-SCORE"}
    p = _one(d, "NOGOLD-SUB")
    assert p["status"] == "fail"
    assert _rules(p) == {"SHIPLEY-CRIT-GOLD-SIGNOFF", "SHIPLEY-CRIT-RED-TEAM-SCORE"}
    p = _one(d, "RED-G3")
    assert p["status"] == "pass" and p["findings"] == []
    p = _one(d, "LM-G2")
    assert p["status"] == "pass" and p["findings"] == []
    s = d["summary"]
    assert s["critical_findings"] == 5 and s["high_findings"] == 0 and s["medium_findings"] == 0
    assert s["missing_section_lm_matrices"] == 2 and s["red_team_failures"] == 2
    assert s["submission_ready_proposals"] == 2 and s["overall_status"] == "fail"


def test_ptw_overrun_teaming_and_unvalidated_ptw_high_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prop(c, "PTW-OVER", current_gate="gate3_proposal_ready", bid_vs_ptw_delta_pct=9.5,
              teaming_agreements_executed=0, gold_team_exec_signed=0)
        _prop(c, "PTW-UNVAL", current_gate="submitted", ptw_model_validated=0)
        _prop(c, "PINK", current_gate="gate4_gold_signoff", pink_team_passed=0)
        _prop(c, "EARLY-UNVAL", current_gate="gate1_interest", ptw_model_validated=0,
              teaming_agreements_executed=0, pink_team_passed=0, gold_team_exec_signed=0)
        _prop(c, "PTW-EDGE", bid_vs_ptw_delta_pct=5.0)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "PTW-OVER")
    assert p["severity"] == "high" and p["status"] == "warn"
    assert _rules(p) == {"SHIPLEY-HIGH-PTW-OVERRUN", "SHIPLEY-HIGH-TEAMING-AGREEMENT"}
    p = _one(d, "PTW-UNVAL")
    assert p["severity"] == "high" and _rules(p) == {"SHIPLEY-HIGH-PTW-UNVALIDATED"}
    p = _one(d, "PINK")
    assert p["severity"] == "high" and _rules(p) == {"SHIPLEY-HIGH-PINK-TEAM"}
    for code in ("EARLY-UNVAL", "PTW-EDGE"):
        assert _one(d, code)["status"] == "pass" and _one(d, code)["findings"] == [], code
    s = d["summary"]
    assert s["high_findings"] == 4 and s["critical_findings"] == 0 and s["medium_findings"] == 0
    assert s["ptw_overruns"] == 1 and s["submission_ready_proposals"] == 2
    assert s["overall_status"] == "warn"


def test_cpars_key_personnel_and_imminent_rfp_medium_warnings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prop(c, "CPARS", past_perf_cpars_verified=0)
        _prop(c, "LOI-DUE", current_gate="gate2_bid_decision", key_personnel_lois_signed=0,
              gold_team_exec_signed=0, rfp_due_date=_ahead(6))
        _prop(c, "DUE-10", current_gate="gate3_proposal_ready", gold_team_exec_signed=0, rfp_due_date=_ahead(10))
        _prop(c, "DUE-11", current_gate="gate3_proposal_ready", gold_team_exec_signed=0, rfp_due_date=_ahead(11))
        _prop(c, "DUE-PAST", current_gate="gate3_proposal_ready", gold_team_exec_signed=0, rfp_due_date=_ago(1))
        _prop(c, "DUE-SUB", current_gate="submitted", rfp_due_date=_ahead(3))
        _prop(c, "DUE-GOLD", current_gate="gate3_proposal_ready", gold_team_exec_signed=1, rfp_due_date=_ahead(2))
    d = _get(TestClient(fastapi_app))
    p = _one(d, "CPARS")
    assert p["severity"] == "medium" and p["status"] == "warn" and _rules(p) == {"SHIPLEY-MED-PAST-PERF-CPARS"}
    p = _one(d, "LOI-DUE")
    assert p["severity"] == "medium"
    assert _rules(p) == {"SHIPLEY-MED-KEY-PERSONNEL-LOI", "SHIPLEY-MED-IMMINENT-RFP-NO-GOLD"}
    assert p["days_to_rfp_due"] == 6
    p = _one(d, "DUE-10")
    assert p["severity"] == "medium" and _rules(p) == {"SHIPLEY-MED-IMMINENT-RFP-NO-GOLD"}
    for code in ("DUE-11", "DUE-PAST", "DUE-SUB", "DUE-GOLD"):
        assert _one(d, code)["status"] == "pass" and _one(d, code)["findings"] == [], code
    assert _one(d, "DUE-PAST")["days_to_rfp_due"] == -1
    s = d["summary"]
    assert s["medium_findings"] == 4 and s["critical_findings"] == 0 and s["high_findings"] == 0
    assert s["submission_ready_proposals"] == 4 and s["overall_status"] == "warn"


def test_weighted_and_at_risk_pipeline_tcv_math(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prop(c, "CLEAN", total_contract_value_usd=100000000.0, pwin_pct=50.0)
        _prop(c, "CRIT", oci_conflict_flagged=1, total_contract_value_usd=20000000.0, pwin_pct=25.0)
        _prop(c, "HIGH", bid_vs_ptw_delta_pct=6.0, total_contract_value_usd=3000000.0, pwin_pct=10.0)
        _prop(c, "MED", past_perf_cpars_verified=0, total_contract_value_usd=400000.0, pwin_pct=80.0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_pipeline_tcv_usd"] == 123400000.0
    assert s["weighted_pipeline_tcv_usd"] == 55620000.0
    assert s["at_risk_pipeline_tcv_usd"] == 23400000.0
    assert _one(d, "CLEAN")["weighted_tcv_usd"] == 50000000.0
    assert _one(d, "CRIT")["weighted_tcv_usd"] == 5000000.0
    assert _one(d, "MED")["weighted_tcv_usd"] == 320000.0
    assert _one(d, "CLEAN")["is_at_risk"] is False
    assert all(_one(d, c)["is_at_risk"] is True for c in ("CRIT", "HIGH", "MED"))
    assert s["submission_ready_proposals"] == 1 and s["proposal_readiness_score_pct"] == 25.0
    assert s["overall_status"] == "fail"


def test_strict_org_id_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _prop(c, "ORG1")
        _prop(c, "ORG2-A", org_id=2, oci_conflict_flagged=1)
        _prop(c, "ORG2-B", org_id=2, past_perf_cpars_verified=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["proposal_code"] for p in d1["proposals"]] == ["ORG1"]
    assert d1["summary"]["overall_status"] == "pass" and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert [p["proposal_code"] for p in d2["proposals"]] == ["ORG2-A", "ORG2-B"]
    assert all(p["org_id"] == 2 for p in d2["proposals"])
    assert all(f["proposal_code"].startswith("ORG2") for f in d2["findings"])
    assert d2["summary"]["overall_status"] == "fail"
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["proposals"] == [] and d3["summary"]["total_proposals"] == 0
    assert kcontracts.build_govcon_shipley_color_team_ptw_oci_proposal_audit(org_id=None)["proposals"] == []
    assert kcontracts.build_govcon_shipley_color_team_ptw_oci_proposal_audit(org_id="2")["summary"]["total_proposals"] == 2


def test_demo_seeder_bid_01_to_06_idempotent_and_findings_mix(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=2)
    try:
        assert [r["proposal_code"] for r in rows] == SEED_CODES
        main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
        assert "seed_2220_govcon_shipley_proposal_gates_demo(s, org, A)" in main_src
    finally:
        td.cleanup()
    d = _get(TestClient(fastapi_app))
    b1 = _one(d, "BID-01")
    assert b1["status"] == "pass" and b1["current_gate"] == "submitted" and b1["contract_vehicle"] == "GWAC"
    assert b1["total_contract_value_usd"] == 85000000.0
    b2 = _one(d, "BID-02")
    assert b2["status"] == "pass" and b2["current_gate"] == "gate4_gold_signoff" and b2["contract_vehicle"] == "IDIQ"
    assert b2["total_contract_value_usd"] == 120000000.0 and b2["gold_team_exec_signed"] == 1
    b3 = _one(d, "BID-03")
    assert b3["status"] == "fail" and _rules(b3) == {"SHIPLEY-CRIT-OCI-UNMITIGATED"}
    assert b3["total_contract_value_usd"] == 210000000.0 and b3["contract_vehicle"] == "Full_and_Open"
    b4 = _one(d, "BID-04")
    assert b4["status"] == "fail" and b4["red_team_score"] == 62
    assert _rules(b4) == {"SHIPLEY-CRIT-SECTION-LM-MATRIX", "SHIPLEY-CRIT-RED-TEAM-SCORE"}
    b5 = _one(d, "BID-05")
    assert b5["severity"] == "high" and b5["bid_vs_ptw_delta_pct"] == 9.5
    assert _rules(b5) == {"SHIPLEY-HIGH-PTW-OVERRUN", "SHIPLEY-HIGH-TEAMING-AGREEMENT"}
    b6 = _one(d, "BID-06")
    assert b6["severity"] == "medium" and b6["days_to_rfp_due"] == 6
    assert _rules(b6) == {"SHIPLEY-MED-KEY-PERSONNEL-LOI", "SHIPLEY-MED-IMMINENT-RFP-NO-GOLD"}
    s = d["summary"]
    assert s["total_proposals"] == 6 and s["submission_ready_proposals"] == 2
    assert s["critical_findings"] == 3 and s["high_findings"] == 2 and s["medium_findings"] == 2
    assert s["unmitigated_oci_proposals"] == 1 and s["red_team_failures"] == 1
    assert s["ptw_overruns"] == 1 and s["missing_section_lm_matrices"] == 1
    assert s["total_pipeline_tcv_usd"] == 554000000.0
    assert s["weighted_pipeline_tcv_usd"] == 216350000.0
    assert s["at_risk_pipeline_tcv_usd"] == 349000000.0
    assert s["proposal_readiness_score_pct"] == 33.33
    assert s["overall_status"] == "fail"
    for f in d["findings"]:
        assert set(f) == {"proposal_code", "rule_id", "severity", "message", "lifecycle_ref"}
        assert f["lifecycle_ref"] in FRAMEWORK_REFS


def test_apispec_and_openapi_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["framework_refs"] == FRAMEWORK_REFS
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "govcon-shipley-color-team-ptw-oci-proposal-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "govcon-shipley-color-team-ptw-oci-proposal-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2220_govcon_shipley_proposal_gates_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/govcon-shipley-color-team-ptw-oci-proposal-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
