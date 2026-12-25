"""Tests for v21.40 Enterprise SEC Cyber Disclosure Form 8-K Item 1.05 4-Business-Day Materiality, Board Cyber Governance & Item 1C 10-K Annual-Filing Readiness Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2140_sec8k_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/sec-8k-item105-materiality-10k-governance-audit"
TABLE = "k_sec_cyber_disclosure_filings"
BANNED = "c" + "ov"
MARKER = "# ---------------- v21.40 enterprise SEC Cyber Disclosure"
COLUMNS = (
    "id", "org_id", "filing_code", "entity_name", "ticker_cik", "incident_or_cycle_ref", "disclosure_track",
    "materiality_determined_date", "form_8k_filed_date", "business_days_to_file", "ag_national_security_delay_granted",
    "ag_delay_letter_ref", "disclosure_committee_quorum", "ciso_and_gc_signoff", "board_audit_committee_oversight",
    "board_briefing_date", "item_1c_risk_process_documented", "third_party_assessor_engaged", "material_impact_quantified",
    "amendment_8ka_pending", "insider_trading_blackout_active", "last_tabletop_date", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_filings", "critical_findings", "high_findings", "medium_findings", "compliant_filings", "late_8k_filings",
    "unfiled_material_incidents", "missing_board_oversight", "missing_item1c_governance", "pending_8ka_amendments",
    "stale_tabletops", "disclosure_readiness_score_pct", "overall_status",
)
FRAMEWORK_REFS = [
    "SEC Final Rule 33-11216", "Form 8-K Item 1.05", "Reg S-K Item 106 (Form 10-K Item 1C)",
    "Form 6-K / 20-F Foreign Private Issuers", "DOJ/FBI National Security Delay Guidance",
]
SEED_CODES = ["SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-05", "SEC-06"]
COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO k_sec_cyber_disclosure_filings(" + ", ".join(COLS) + ") VALUES(" + ",".join("?" * len(COLS)) + ")"


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_sec_cyber_disclosure_filings_table()
    c.execute("DELETE FROM k_sec_cyber_disclosure_filings")


def _filing(c, code, **kw):
    row = dict(
        org_id=1, filing_code=code, entity_name="Generic Registrant Corp", ticker_cik="GRC / CIK 0001000099",
        incident_or_cycle_ref="INC-TEST", disclosure_track="8k_item_105_incident",
        materiality_determined_date=_ago(10), form_8k_filed_date=_ago(8), business_days_to_file=2,
        ag_national_security_delay_granted=0, ag_delay_letter_ref="", disclosure_committee_quorum=1,
        ciso_and_gc_signoff=1, board_audit_committee_oversight=1, board_briefing_date=_ago(30),
        item_1c_risk_process_documented=1, third_party_assessor_engaged=1, material_impact_quantified=1,
        amendment_8ka_pending=0, insider_trading_blackout_active=1, last_tabletop_date=_ago(60), notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(x for x in d["filings"] if x["filing_code"] == code)


def _rules(x):
    return {f["rule_id"] for f in x["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2140_sec8k", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_empty_org_baseline(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_sec_cyber_disclosure_filings_table()
        c.execute("DROP TABLE IF EXISTS k_sec_cyber_disclosure_filings")
    assert TestClient(fastapi_app)  # client available
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_filings"] == 0 and s["overall_status"] == "pass"
    assert s["disclosure_readiness_score_pct"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "disclosure_readiness_score_pct"))
    assert d["filings"] == [] and d["findings"] == []
    assert d["framework_refs"] == FRAMEWORK_REFS
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(k_sec_cyber_disclosure_filings)").fetchall()]
    assert cols == list(COLUMNS)
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SEC_CYBER_DISCLOSURE_FILINGS_SCHEMA)
    scratch.execute("INSERT INTO k_sec_cyber_disclosure_filings(org_id, filing_code, entity_name, ticker_cik, incident_or_cycle_ref, disclosure_track) VALUES(1,'U-1','A','T','R','8k_item_105_incident')")
    scratch.execute("INSERT INTO k_sec_cyber_disclosure_filings(org_id, filing_code, entity_name, ticker_cik, incident_or_cycle_ref, disclosure_track) VALUES(2,'U-1','B','T','R','8k_item_105_incident')")
    try:
        scratch.execute("INSERT INTO k_sec_cyber_disclosure_filings(org_id, filing_code, entity_name, ticker_cik, incident_or_cycle_ref, disclosure_track) VALUES(1,'U-1','C','T','R','8k_item_105_incident')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT business_days_to_file, ag_national_security_delay_granted, disclosure_committee_quorum, insider_trading_blackout_active, amendment_8ka_pending FROM k_sec_cyber_disclosure_filings WHERE org_id=1").fetchone()
    scratch.close()
    assert dup and tuple(defaults) == (0, 0, 1, 1, 0)


def test_compliant_8k_within_four_business_days(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _filing(c, "OK-8K")
        _filing(c, "OK-10K", disclosure_track="10k_item_1c_annual", materiality_determined_date="", form_8k_filed_date="", business_days_to_file=0)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "OK-8K")
    assert x["findings"] == [] and x["status"] == "pass" and x["severity"] == "none"
    assert x["four_business_day_sla_met"] is True
    assert x["sla_days_remaining_or_overdue"] >= 0
    assert _one(d, "OK-10K")["status"] == "pass"
    s = d["summary"]
    assert s["total_filings"] == 2 and s["compliant_filings"] == 2 and s["overall_status"] == "pass"
    assert s["critical_findings"] == 0 and s["disclosure_readiness_score_pct"] == 100.0


def test_late_unfiled_8k_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _filing(c, "LATE-UNFILED", form_8k_filed_date="", business_days_to_file=0, materiality_determined_date=_ago(21))
        _filing(c, "LATE-FILED", materiality_determined_date=_ago(30), form_8k_filed_date=_ago(15), business_days_to_file=9)
        _filing(c, "OPEN-WINDOW", form_8k_filed_date="", business_days_to_file=0, materiality_determined_date=dt.date.today().isoformat())
    d = _get(TestClient(fastapi_app))
    x = _one(d, "LATE-UNFILED")
    assert "item105_material_incident_unfiled_past_4bd" in _rules(x)
    assert x["severity"] == "critical" and x["status"] == "fail"
    assert x["four_business_day_sla_met"] is False and x["sla_days_remaining_or_overdue"] < 0
    y = _one(d, "LATE-FILED")
    assert "item105_form8k_filed_past_4bd" in _rules(y) and y["severity"] == "critical"
    z = _one(d, "OPEN-WINDOW")
    assert z["findings"] == [] and z["four_business_day_sla_met"] is True and z["sla_days_remaining_or_overdue"] == 4
    s = d["summary"]
    assert s["late_8k_filings"] == 1 and s["unfiled_material_incidents"] >= 1
    assert s["overall_status"] == "fail" and s["critical_findings"] >= 2
    for f in d["findings"]:
        assert set(f) == {"filing_code", "rule_id", "severity", "message", "regulation_ref"}


def test_ag_delay_letter_exemption_vs_missing_ref(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _filing(c, "DELAY-OK", form_8k_filed_date="", business_days_to_file=0, materiality_determined_date=_ago(25),
                ag_national_security_delay_granted=1, ag_delay_letter_ref="AG-NSD-TEST-1")
        _filing(c, "DELAY-NOREF", form_8k_filed_date="", business_days_to_file=0, materiality_determined_date=_ago(25),
                ag_national_security_delay_granted=1, ag_delay_letter_ref="")
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "DELAY-OK")
    assert ok["findings"] == [] and ok["status"] == "pass" and ok["four_business_day_sla_met"] is True
    assert ok["ag_delay_valid"] is True
    bad = _one(d, "DELAY-NOREF")
    assert "ag_national_security_delay_letter_missing" in _rules(bad)
    assert bad["severity"] == "critical" and bad["ag_delay_valid"] is False


def test_insider_blackout_gap_on_unfiled_material_incident(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _filing(c, "BLACKOUT-GAP", form_8k_filed_date="", business_days_to_file=0,
                materiality_determined_date=dt.date.today().isoformat(), insider_trading_blackout_active=0)
        _filing(c, "FILED-NOBLACKOUT", insider_trading_blackout_active=0)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "BLACKOUT-GAP")
    assert "insider_trading_blackout_missing_unfiled_incident" in _rules(x)
    assert x["severity"] == "critical" and x["status"] == "fail"
    assert "insider_trading_blackout_missing_unfiled_incident" not in _rules(_one(d, "FILED-NOBLACKOUT"))


def test_10k_item1c_and_board_oversight_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        base = dict(disclosure_track="10k_item_1c_annual", materiality_determined_date="", form_8k_filed_date="", business_days_to_file=0)
        _filing(c, "GOV-BOARD", board_audit_committee_oversight=0, **base)
        _filing(c, "GOV-ITEM1C", item_1c_risk_process_documented=0, **base)
        _filing(c, "GOV-QUORUM", disclosure_committee_quorum=0)
        _filing(c, "GOV-SIGNOFF", ciso_and_gc_signoff=0)
        _filing(c, "GOV-IMPACT", material_impact_quantified=0)
        _filing(c, "GOV-BRIEF", board_briefing_date=_ago(400))
    d = _get(TestClient(fastapi_app))
    expect = {
        "GOV-BOARD": "board_audit_committee_oversight_missing",
        "GOV-ITEM1C": "item1c_risk_process_undocumented",
        "GOV-QUORUM": "disclosure_committee_quorum_missing",
        "GOV-SIGNOFF": "ciso_gc_signoff_missing",
        "GOV-IMPACT": "material_impact_not_quantified",
        "GOV-BRIEF": "board_briefing_stale",
    }
    for code, rule in expect.items():
        x = _one(d, code)
        assert rule in _rules(x), code
        assert x["severity"] == "high" and x["status"] == "warn", code
    s = d["summary"]
    assert s["missing_board_oversight"] == 1 and s["missing_item1c_governance"] == 1
    assert s["high_findings"] == 6 and s["overall_status"] == "warn"


def test_pending_8ka_amendment_and_stale_tabletop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _filing(c, "AMEND", amendment_8ka_pending=1, material_impact_quantified=0)
        _filing(c, "TABLETOP", last_tabletop_date=_ago(400))
        _filing(c, "ASSESSOR", disclosure_track="10k_item_1c_annual", materiality_determined_date="", form_8k_filed_date="",
                business_days_to_file=0, third_party_assessor_engaged=0)
    d = _get(TestClient(fastapi_app))
    a = _one(d, "AMEND")
    assert _rules(a) == {"form8ka_amendment_pending"} and a["severity"] == "medium" and a["status"] == "warn"
    t = _one(d, "TABLETOP")
    assert _rules(t) == {"cyber_disclosure_tabletop_stale"} and t["severity"] == "medium"
    e = _one(d, "ASSESSOR")
    assert _rules(e) == {"third_party_assessor_missing"} and e["severity"] == "medium"
    s = d["summary"]
    assert s["pending_8ka_amendments"] == 1 and s["stale_tabletops"] == 1 and s["medium_findings"] == 3


def test_multi_tenant_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _filing(c, "ORG1-A", org_id=1)
        _filing(c, "ORG2-A", org_id=2, form_8k_filed_date="", materiality_determined_date=_ago(30))
        _filing(c, "ORG2-B", org_id=2)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [x["filing_code"] for x in d1["filings"]] == ["ORG1-A"]
    assert d1["summary"]["overall_status"] == "pass"
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(x["filing_code"] for x in d2["filings"]) == ["ORG2-A", "ORG2-B"]
    assert all(x["org_id"] == 2 for x in d2["filings"])
    assert d2["summary"]["overall_status"] == "fail"
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["filings"] == []


def test_demo_seeder_idempotent_and_findings_mix(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    with td:
        db = os.path.join(td.name, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        for _ in range(3):
            mod.seed_2140_sec_8k_item105_filings_demo(s, 1, {})
        s.db.commit()
        rows = [dict(r) for r in s.db.execute("SELECT * FROM k_sec_cyber_disclosure_filings ORDER BY filing_code").fetchall()]
        s.db.close()
    assert [r["filing_code"] for r in rows] == SEED_CODES
    main_src = inspect.getsource(mod.main)
    assert "seed_2140_sec_8k_item105_filings_demo(s, org, A)" in main_src
    assert list(inspect.signature(mod.seed_2140_sec_8k_item105_filings_demo).parameters) == ["s", "org", "A"]
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in COLS))
    d = _get(TestClient(fastapi_app))
    assert [x["filing_code"] for x in d["filings"]] == SEED_CODES
    assert _one(d, "SEC-01")["status"] == "pass" and _one(d, "SEC-02")["status"] == "pass"
    assert _one(d, "SEC-03")["status"] == "pass" and _one(d, "SEC-03")["ag_delay_valid"] is True
    assert _one(d, "SEC-04")["severity"] == "critical"
    assert {"item105_material_incident_unfiled_past_4bd", "insider_trading_blackout_missing_unfiled_incident"} <= _rules(_one(d, "SEC-04"))
    assert _one(d, "SEC-05")["severity"] == "medium" and "form8ka_amendment_pending" in _rules(_one(d, "SEC-05"))
    assert "board_audit_committee_oversight_missing" in _rules(_one(d, "SEC-06"))
    assert "cyber_disclosure_tabletop_stale" in _rules(_one(d, "SEC-06"))
    s = d["summary"]
    assert s["critical_findings"] > 0 and s["high_findings"] > 0 and s["medium_findings"] > 0
    assert s["compliant_filings"] == 3 and s["overall_status"] == "fail"
    assert 0 <= s["disclosure_readiness_score_pct"] < 100


def test_openapi_spec_and_single_objects(monkeypatch):
    _auth(monkeypatch)
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "sec-8k-item105-materiality-10k-governance-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "sec-8k-item105-materiality-10k-governance-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    assert 'f"SELECT' not in txt and 'f"INSERT' not in txt
    assert 'authenticate(request, "compliance:read")' in txt
    assert "date.today()" in txt and "utcnow" not in txt
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2140_sec_8k_item105_filings_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/sec-8k-item105-materiality-10k-governance-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
