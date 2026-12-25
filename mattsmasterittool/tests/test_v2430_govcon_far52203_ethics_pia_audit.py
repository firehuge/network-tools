"""Tests for v24.30 Enterprise GovCon Business Ethics (FAR 52.203-13), Anti-Kickback (FAR 52.203-7) & Procurement Integrity Act (FAR 3.104) Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2430_ethics_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far52203-ethics-pia-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_ethics_pia_programs"
COLUMNS = (
    "id", "org_id", "program_code", "contract_number", "business_unit", "program_scope", "contract_value_usd",
    "code_of_ethics_active", "ethics_training_due_date", "whistleblower_hotline_active", "credible_violation_pending",
    "oig_disclosure_filed", "anti_kickback_controls_ok", "pia_firewall_verified", "subcontractor_flowdown_ok",
    "ethics_officer_owner", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_programs", "compliant_count", "at_risk_count", "non_compliant_count", "prime_over_6m_count",
    "subcontract_flowdown_count", "proposal_capture_count", "commercial_exempt_count", "oig_disclosure_gap_count",
    "pia_firewall_gap_count", "anti_kickback_gap_count", "training_overdue_count", "total_contract_value_usd",
    "at_risk_contract_value_usd", "overall_readiness_pct", "overall_status", "far_clauses",
)
SEED_CODES = ["ETH-01", "ETH-02", "ETH-03", "ETH-04", "ETH-05", "ETH-06"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_ethics_pia_programs_table()
    c.execute("DELETE FROM k_govcon_ethics_pia_programs")


def _prog(c, code, **kw):
    row = dict(
        org_id=1, program_code=code, contract_number="DEMO-CTR-" + code, business_unit="Generic Unit " + code,
        program_scope="PRIME_OVER_6M", contract_value_usd=1000000.0, code_of_ethics_active=1,
        ethics_training_due_date=_ahead(200), whistleblower_hotline_active=1, credible_violation_pending=0,
        oig_disclosure_filed=0, anti_kickback_controls_ok=1, pia_firewall_verified=1, subcontractor_flowdown_ok=1,
        ethics_officer_owner="Generic Ethics Officer", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["programs"] if p["program_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2430_ethics", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_ethics_pia_programs(s, 1, {})


def test_empty_org_returns_zero_programs(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_ethics_pia_programs)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_ethics_pia_programs)").fetchall()]
        assert "ux_k_govcon_ethics_pia_programs_org_code" in idx
        _prog(c, "UNIQ-01")
        try:
            _prog(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _prog(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["programs"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_programs"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    assert sm["total_contract_value_usd"] == 0 and sm["at_risk_contract_value_usd"] == 0
    assert sm["prime_over_6m_count"] == 0 and sm["commercial_exempt_count"] == 0
    assert sm["oig_disclosure_gap_count"] == 0 and sm["training_overdue_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR 52.203-13" in refs and "FAR 52.203-7" in refs and "FAR 3.104" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["program_code"] for p in d["programs"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_programs"] == 6
    assert _codes(_one(d, "ETH-01")) == set() and _codes(_one(d, "ETH-02")) == set()
    assert _one(d, "ETH-01")["program_scope"] == "PRIME_OVER_6M"
    assert _one(d, "ETH-02")["program_scope"] == "COMMERCIAL_EXEMPT"
    e3 = _one(d, "ETH-03")
    assert _codes(e3) == {"oig_disclosure_overdue"}
    assert e3["credible_violation_pending"] == 1 and e3["oig_disclosure_filed"] == 0
    assert e3["risk_score"] == 45 and e3["compliance_status"] == "non_compliant"
    e4 = _one(d, "ETH-04")
    assert _codes(e4) == {"pia_firewall_unverified"} and e4["program_scope"] == "PROPOSAL_CAPTURE"
    assert e4["risk_score"] == 35 and e4["compliance_status"] == "non_compliant"
    e5 = _one(d, "ETH-05")
    assert _codes(e5) == {"anti_kickback_control_gap", "subcontractor_ethics_flowdown_missing"}
    assert e5["program_scope"] == "SUBCONTRACT_FLOWDOWN"
    assert e5["risk_score"] == 60 and e5["compliance_status"] == "non_compliant"
    e6 = _one(d, "ETH-06")
    assert _codes(e6) == {"ethics_training_due_soon"} and e6["days_until_training_due"] == 30
    assert e6["risk_score"] == 10 and e6["compliance_status"] == "at_risk"
    assert _one(d, "ETH-01")["compliance_status"] == "compliant" and _one(d, "ETH-01")["risk_score"] == 0
    assert _one(d, "ETH-02")["compliance_status"] == "compliant"
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["prime_over_6m_count"] == 3 and sm["subcontract_flowdown_count"] == 1
    assert sm["proposal_capture_count"] == 1 and sm["commercial_exempt_count"] == 1
    assert sm["oig_disclosure_gap_count"] == 1 and sm["pia_firewall_gap_count"] == 1
    assert sm["anti_kickback_gap_count"] == 1 and sm["training_overdue_count"] == 0
    assert sm["total_contract_value_usd"] == 86000000.00
    assert sm["at_risk_contract_value_usd"] == 65450000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 55 + 65 + 40 + 90) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 5
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_ethics_pia_programs(s, org, A)\n" in src
    assert "        seed_govcon_contract_closeout_cases(s, org, A)\n" in src


def test_program_scope_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, program_scope="prime_over_6m")
    assert [p["program_code"] for p in d["programs"]] == ["ETH-01", "ETH-03", "ETH-06"]
    assert d["filters"]["program_scope"] == "PRIME_OVER_6M" and d["summary"]["prime_over_6m_count"] == 3
    d = _get(client, program_scope="SUBCONTRACT_FLOWDOWN")
    assert [p["program_code"] for p in d["programs"]] == ["ETH-05"]
    d = _get(client, program_scope="proposal-capture")
    assert [p["program_code"] for p in d["programs"]] == ["ETH-04"]
    d = _get(client, program_scope="COMMERCIAL_EXEMPT")
    assert [p["program_code"] for p in d["programs"]] == ["ETH-02"]
    d = _get(client, status="non_compliant")
    assert [p["program_code"] for p in d["programs"]] == ["ETH-03", "ETH-04", "ETH-05"]
    assert d["summary"]["total_programs"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, status="at-risk")
    assert [p["program_code"] for p in d["programs"]] == ["ETH-06"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="compliant")
    assert [p["program_code"] for p in d["programs"]] == ["ETH-01", "ETH-02"]
    d = _get(client, program_scope="PRIME_OVER_6M", status="compliant")
    assert [p["program_code"] for p in d["programs"]] == ["ETH-01"]
    d = _get(client, program_scope="bogus", status="bogus")
    assert d["summary"]["total_programs"] == 6 and d["filters"] == {"program_scope": None, "status": None}


def test_missing_code_of_ethics_and_hotline(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "CODE-MISSING", code_of_ethics_active=0)
        _prog(c, "HOTLINE-OFF", whistleblower_hotline_active=0)
        _prog(c, "COMM-HOTLINE-OFF", program_scope="COMMERCIAL_EXEMPT", whistleblower_hotline_active=0)
        _prog(c, "BOTH-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    m = _one(d, "CODE-MISSING")
    assert _codes(m) == {"code_of_ethics_missing"}
    assert m["compliance_status"] == "non_compliant" and m["risk_score"] == 40
    assert m["findings"][0]["clause_ref"].startswith("FAR 52.203-13")
    h = _one(d, "HOTLINE-OFF")
    assert _codes(h) == {"whistleblower_hotline_inactive"}
    assert h["compliance_status"] == "non_compliant" and h["risk_score"] == 25
    assert _codes(_one(d, "COMM-HOTLINE-OFF")) == set()
    assert _one(d, "COMM-HOTLINE-OFF")["compliance_status"] == "compliant"
    assert _codes(_one(d, "BOTH-OK")) == set()
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["compliant_count"] == 2


def test_credible_evidence_without_oig_disclosure(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "OIG-GAP", credible_violation_pending=1, oig_disclosure_filed=0)
        _prog(c, "OIG-FILED", credible_violation_pending=1, oig_disclosure_filed=1)
        _prog(c, "OIG-NONE", credible_violation_pending=0, oig_disclosure_filed=0)
        _prog(c, "OIG-NONE-FILED", credible_violation_pending=0, oig_disclosure_filed=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    gap = _one(d, "OIG-GAP")
    assert _codes(gap) == {"oig_disclosure_overdue"}
    assert gap["compliance_status"] == "non_compliant" and gap["risk_score"] == 45
    assert gap["findings"][0]["severity"] == "critical"
    for code in ("OIG-FILED", "OIG-NONE", "OIG-NONE-FILED"):
        assert _codes(_one(d, code)) == set(), code
    assert d["summary"]["oig_disclosure_gap_count"] == 1


def test_anti_kickback_and_pia_firewall_gaps(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "KICK-GAP", anti_kickback_controls_ok=0)
        _prog(c, "PIA-GAP", program_scope="PROPOSAL_CAPTURE", pia_firewall_verified=0)
        _prog(c, "BOTH-GAPS", anti_kickback_controls_ok=0, pia_firewall_verified=0)
        _prog(c, "CONTROLS-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    k = _one(d, "KICK-GAP")
    assert _codes(k) == {"anti_kickback_control_gap"}
    assert k["compliance_status"] == "non_compliant" and k["risk_score"] == 35
    assert k["findings"][0]["clause_ref"] == "FAR 52.203-7 Anti-Kickback Procedures"
    p = _one(d, "PIA-GAP")
    assert _codes(p) == {"pia_firewall_unverified"}
    assert p["compliance_status"] == "non_compliant" and p["risk_score"] == 35
    assert p["findings"][0]["clause_ref"].startswith("FAR 3.104")
    b = _one(d, "BOTH-GAPS")
    assert _codes(b) == {"anti_kickback_control_gap", "pia_firewall_unverified"} and b["risk_score"] == 70
    assert _codes(_one(d, "CONTROLS-OK")) == set()
    sm = d["summary"]
    assert sm["anti_kickback_gap_count"] == 2 and sm["pia_firewall_gap_count"] == 2


def test_ethics_training_overdue_vs_due_soon(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "TR-OVERDUE", ethics_training_due_date=_ahead(-1))
        _prog(c, "TR-TODAY", ethics_training_due_date=_ahead(0))
        _prog(c, "TR-45", ethics_training_due_date=_ahead(45))
        _prog(c, "TR-46", ethics_training_due_date=_ahead(46))
        _prog(c, "TR-NONE", ethics_training_due_date=None)
        _prog(c, "TR-BAD", ethics_training_due_date="not-a-date")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    o = _one(d, "TR-OVERDUE")
    assert _codes(o) == {"ethics_training_overdue"} and o["days_until_training_due"] == -1
    assert o["compliance_status"] == "non_compliant" and o["risk_score"] == 20
    for code in ("TR-TODAY", "TR-45"):
        x = _one(d, code)
        assert _codes(x) == {"ethics_training_due_soon"}, code
        assert x["compliance_status"] == "at_risk" and x["risk_score"] == 10, code
    for code in ("TR-46", "TR-NONE", "TR-BAD"):
        assert _codes(_one(d, code)) == set(), code
    assert _one(d, "TR-NONE")["days_until_training_due"] is None
    sm = d["summary"]
    assert sm["training_overdue_count"] == 1
    assert sm["non_compliant_count"] == 1 and sm["at_risk_count"] == 2 and sm["compliant_count"] == 3


def test_subcontractor_ethics_flowdown_gap(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "FD-PRIME", program_scope="PRIME_OVER_6M", subcontractor_flowdown_ok=0)
        _prog(c, "FD-SUB", program_scope="SUBCONTRACT_FLOWDOWN", subcontractor_flowdown_ok=0)
        _prog(c, "FD-PROPOSAL", program_scope="PROPOSAL_CAPTURE", subcontractor_flowdown_ok=0)
        _prog(c, "FD-COMM", program_scope="COMMERCIAL_EXEMPT", subcontractor_flowdown_ok=0)
        _prog(c, "FD-OK", program_scope="SUBCONTRACT_FLOWDOWN", subcontractor_flowdown_ok=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("FD-PRIME", "FD-SUB"):
        x = _one(d, code)
        assert _codes(x) == {"subcontractor_ethics_flowdown_missing"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 25, code
    for code in ("FD-PROPOSAL", "FD-COMM", "FD-OK"):
        assert _codes(_one(d, code)) == set(), code
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["compliant_count"] == 3


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "ORG1-01", contract_value_usd=100.0)
        _prog(c, "ORG2-01", org_id=2, contract_value_usd=5000.0)
        _prog(c, "ORG2-02", org_id=2, contract_value_usd=2500.0, pia_firewall_verified=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["program_code"] for p in d1["programs"]] == ["ORG1-01"] and d1["org_id"] == 1
    assert d1["summary"]["total_contract_value_usd"] == 100.0
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["program_code"] for p in d2["programs"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["programs"])
    assert d2["summary"]["total_contract_value_usd"] == 7500.0
    assert d2["summary"]["at_risk_contract_value_usd"] == 2500.0
    assert d2["summary"]["pia_firewall_gap_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["programs"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["programs"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
