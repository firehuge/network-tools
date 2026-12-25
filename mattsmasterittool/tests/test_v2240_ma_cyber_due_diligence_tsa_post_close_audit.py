"""Tests for v22.40 Enterprise M&A Cyber Due-Diligence, Target Security Posture, TSA Exit & Day-1/Day-90 Post-Close Integration Readiness Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2240_ma_diligence_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ma-cyber-due-diligence-tsa-post-close-audit"
TABLE = "k_ma_cyber_due_diligence_deals"
BANNED = "c" + "ov"
MARKER = "# ---------------- v22.40 enterprise M&A cyber due diligence"
COLUMNS = (
    "id", "org_id", "deal_code", "target_name", "deal_stage", "deal_value_usd", "escrow_holdback_usd",
    "threat_hunt_complete", "active_compromise_found", "network_isolation_verified", "sso_mfa_enforced",
    "critical_vulns_open", "cfius_foci_cleared", "data_residency_verified", "tsa_end_date",
    "tsa_exit_plan_approved", "day90_integration_pct", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_deals", "clean_deals", "at_risk_deals", "total_deal_value_usd", "at_risk_deal_value_usd",
    "total_escrow_holdback_usd", "active_compromise_deals", "unisolated_deals", "cfius_foci_blockers",
    "overdue_or_unplanned_tsas", "total_critical_vulns_open", "critical_findings", "high_findings",
    "medium_findings", "total_findings", "integration_readiness_score",
)
FRAMEWORKS = [
    "NIST SP 800-161 / Enterprise M&A Cyber Due Diligence",
    "31 CFR Part 800 CFIUS & DCSA FOCI Mitigation",
    "SEC Form 8-K Item 1.05 Acquired-Entity Cyber Materiality",
    "ISO/IEC 27001 Post-Close TSA Exit & Identity Integration",
]
SEED_CODES = ["MNA-01", "MNA-02", "MNA-03", "MNA-04", "MNA-05", "MNA-06"]
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = (
    "INSERT INTO k_ma_cyber_due_diligence_deals(" + ", ".join(INSERT_COLS) + ") VALUES("
    + ",".join("?" for _ in INSERT_COLS) + ")"
)


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_ma_cyber_due_diligence_deals_table()
    c.execute("DELETE FROM k_ma_cyber_due_diligence_deals")


def _deal(c, code, **kw):
    row = dict(
        org_id=1, deal_code=code, target_name="Generic Target " + code, deal_stage="integrated",
        deal_value_usd=10000000.0, escrow_holdback_usd=1000000.0, threat_hunt_complete=1,
        active_compromise_found=0, network_isolation_verified=1, sso_mfa_enforced=1,
        critical_vulns_open=0, cfius_foci_cleared=1, data_residency_verified=1,
        tsa_end_date="", tsa_exit_plan_approved=1, day90_integration_pct=100.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["deals"] if p["deal_code"] == code)


def _codes(d, code=None):
    return {f["code"] for f in d["findings"] if code is None or f["deal_code"] == code}


def _sev(d, rule):
    return {f["severity"] for f in d["findings"] if f["code"] == rule}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2240_ma", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_empty_org_returns_zero_deals_and_score_100(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_ma_cyber_due_diligence_deals_table()
        c.execute("DROP TABLE IF EXISTS k_ma_cyber_due_diligence_deals")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert set(SUMMARY_KEYS) <= set(s)
    assert s["total_deals"] == 0 and s["total_findings"] == 0
    assert s["integration_readiness_score"] == 100
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "integration_readiness_score")
    assert d["deals"] == [] and d["findings"] == []
    assert d["frameworks"] == FRAMEWORKS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_ma_cyber_due_diligence_deals)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_ma_cyber_due_diligence_deals_table()" in mig
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "WHERE org_id = ?" in block
    assert "date.today()" in block and "utcnow" not in block


def test_clean_integrated_deal_and_escrow_ratio(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _deal(c, "CLEAN-INT", deal_value_usd=80000000.0, escrow_holdback_usd=6000000.0)
        _deal(c, "CLEAN-ZERO", deal_stage="diligence", deal_value_usd=0.0, escrow_holdback_usd=500.0,
              threat_hunt_complete=0, network_isolation_verified=0, sso_mfa_enforced=0, tsa_exit_plan_approved=0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_deals"] == 2 and s["clean_deals"] == 2 and s["at_risk_deals"] == 0
    assert s["total_findings"] == 0 and d["findings"] == []
    assert s["integration_readiness_score"] == 100
    assert s["total_deal_value_usd"] == 80000000.0 and s["at_risk_deal_value_usd"] == 0.0
    assert s["total_escrow_holdback_usd"] == 6000500.0
    p = _one(d, "CLEAN-INT")
    assert p["status"] == "clean" and p["finding_count"] == 0
    assert p["escrow_ratio_pct"] == 7.5
    assert set(COLUMNS) <= set(p)
    assert _one(d, "CLEAN-ZERO")["escrow_ratio_pct"] == 0.0


def test_active_compromise_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _deal(c, "BREACH", deal_stage="diligence", active_compromise_found=1, deal_value_usd=5000000.0)
        _deal(c, "OK")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "BREACH") == {"ACTIVE_COMPROMISE_UNCONTAINED"}
    assert _sev(d, "ACTIVE_COMPROMISE_UNCONTAINED") == {"critical"}
    f = d["findings"][0]
    assert set(f) == {"code", "severity", "deal_code", "target_name", "message", "remediation"}
    assert f["target_name"] == "Generic Target BREACH" and f["remediation"]
    p = _one(d, "BREACH")
    assert p["status"] == "at_risk" and p["finding_count"] == 1
    s = d["summary"]
    assert s["critical_findings"] == 1 and s["active_compromise_deals"] == 1
    assert s["clean_deals"] == 1 and s["at_risk_deals"] == 1
    assert s["at_risk_deal_value_usd"] == 5000000.0
    assert s["integration_readiness_score"] == 82


def test_unisolated_post_close_interconnect_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _deal(c, "D1", deal_stage="day1", network_isolation_verified=0)
        _deal(c, "TSA", deal_stage="tsa_active", network_isolation_verified=0,
              tsa_end_date=_ahead(200), tsa_exit_plan_approved=1, day90_integration_pct=90.0)
        _deal(c, "INT", deal_stage="integrated", network_isolation_verified=0)
        _deal(c, "SIGNED", deal_stage="signed", network_isolation_verified=0)
    d = _get(TestClient(fastapi_app))
    for code in ("D1", "TSA", "INT"):
        assert "NETWORK_INTERCONNECT_UNISOLATED" in _codes(d, code), code
        assert _one(d, code)["status"] == "at_risk"
    assert _sev(d, "NETWORK_INTERCONNECT_UNISOLATED") == {"critical"}
    assert _one(d, "SIGNED")["status"] == "clean"
    s = d["summary"]
    assert s["unisolated_deals"] == 3 and s["critical_findings"] == 3
    assert s["integration_readiness_score"] == 46


def test_unresolved_cfius_foci_post_signing_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _deal(c, "SIGNED", deal_stage="signed", cfius_foci_cleared=0)
        _deal(c, "INT", deal_stage="integrated", cfius_foci_cleared=0)
        _deal(c, "DIL", deal_stage="diligence", cfius_foci_cleared=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "SIGNED") == {"CFIUS_FOCI_CLEARANCE_BLOCKER"}
    assert _codes(d, "INT") == {"CFIUS_FOCI_CLEARANCE_BLOCKER"}
    assert _sev(d, "CFIUS_FOCI_CLEARANCE_BLOCKER") == {"critical"}
    assert _one(d, "DIL")["status"] == "clean"
    s = d["summary"]
    assert s["cfius_foci_blockers"] == 2 and s["critical_findings"] == 2
    assert s["integration_readiness_score"] == 64


def test_missing_threat_hunt_and_critical_vulns_are_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _deal(c, "HUNT-SIGNED", deal_stage="signed", threat_hunt_complete=0)
        _deal(c, "HUNT-D1", deal_stage="day1", threat_hunt_complete=0)
        _deal(c, "HUNT-INT", deal_stage="integrated", threat_hunt_complete=0)
        _deal(c, "VULN5", critical_vulns_open=5)
        _deal(c, "VULN4", critical_vulns_open=4)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "HUNT-SIGNED") == {"PRECLOSE_THREAT_HUNT_MISSING"}
    assert _codes(d, "HUNT-D1") == {"PRECLOSE_THREAT_HUNT_MISSING"}
    assert _one(d, "HUNT-INT")["status"] == "clean"
    assert _codes(d, "VULN5") == {"TARGET_CRITICAL_VULNS_EXPOSED"}
    assert _one(d, "VULN4")["status"] == "clean"
    assert _sev(d, "PRECLOSE_THREAT_HUNT_MISSING") == {"high"}
    assert _sev(d, "TARGET_CRITICAL_VULNS_EXPOSED") == {"high"}
    s = d["summary"]
    assert s["high_findings"] == 3 and s["critical_findings"] == 0 and s["medium_findings"] == 0
    assert s["total_critical_vulns_open"] == 9
    assert s["integration_readiness_score"] == 70


def test_active_tsa_overdue_or_unplanned_is_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        base = dict(deal_stage="tsa_active", day90_integration_pct=80.0)
        _deal(c, "OVERDUE", tsa_end_date=_ago(1), tsa_exit_plan_approved=1, **base)
        _deal(c, "UNPLANNED", tsa_end_date=_ahead(120), tsa_exit_plan_approved=0, **base)
        _deal(c, "BOTH", tsa_end_date=_ago(30), tsa_exit_plan_approved=0, **base)
        _deal(c, "ENDS-TODAY", tsa_end_date=dt.date.today().isoformat(), tsa_exit_plan_approved=1, **base)
        _deal(c, "BAD-DATE", tsa_end_date="not-a-date", tsa_exit_plan_approved=1, **base)
        _deal(c, "PLANNED", tsa_end_date=_ahead(120), tsa_exit_plan_approved=1, **base)
        _deal(c, "INT-OLD", deal_stage="integrated", tsa_end_date=_ago(400), tsa_exit_plan_approved=0)
    d = _get(TestClient(fastapi_app))
    for code in ("OVERDUE", "UNPLANNED", "BOTH"):
        assert _codes(d, code) == {"TSA_EXIT_OVERDUE_OR_UNPLANNED"}, code
    assert _sev(d, "TSA_EXIT_OVERDUE_OR_UNPLANNED") == {"high"}
    assert _codes(d, "ENDS-TODAY") == {"TSA_EXIT_DUE_SOON"}
    for code in ("BAD-DATE", "PLANNED", "INT-OLD"):
        assert _one(d, code)["status"] == "clean", code
    s = d["summary"]
    assert s["overdue_or_unplanned_tsas"] == 3 and s["high_findings"] == 3
    assert s["medium_findings"] == 1


def test_medium_findings_sso_residency_tsa_due_soon_day90(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _deal(c, "SSO", deal_stage="day1", sso_mfa_enforced=0)
        _deal(c, "SSO-SIGNED", deal_stage="signed", sso_mfa_enforced=0)
        _deal(c, "RESID", data_residency_verified=0)
        tsa = dict(deal_stage="tsa_active", tsa_exit_plan_approved=1, day90_integration_pct=80.0)
        _deal(c, "DUE60", tsa_end_date=_ahead(60), **tsa)
        _deal(c, "DUE61", tsa_end_date=_ahead(61), **tsa)
        _deal(c, "DAY90", tsa_end_date=_ahead(120), deal_stage="tsa_active", tsa_exit_plan_approved=1,
              day90_integration_pct=59.9)
        _deal(c, "DAY90-OK", tsa_end_date=_ahead(120), deal_stage="tsa_active", tsa_exit_plan_approved=1,
              day90_integration_pct=60.0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "SSO") == {"TARGET_SSO_MFA_GAP"}
    assert _one(d, "SSO-SIGNED")["status"] == "clean"
    assert _codes(d, "RESID") == {"DATA_RESIDENCY_UNVERIFIED"}
    assert _codes(d, "DUE60") == {"TSA_EXIT_DUE_SOON"}
    assert _one(d, "DUE61")["status"] == "clean"
    assert _codes(d, "DAY90") == {"DAY90_INTEGRATION_LAGGING"}
    assert _one(d, "DAY90-OK")["status"] == "clean"
    for rule in ("TARGET_SSO_MFA_GAP", "DATA_RESIDENCY_UNVERIFIED", "TSA_EXIT_DUE_SOON", "DAY90_INTEGRATION_LAGGING"):
        assert _sev(d, rule) == {"medium"}, rule
    s = d["summary"]
    assert s["medium_findings"] == 4 and s["total_findings"] == 4
    assert s["critical_findings"] == 0 and s["high_findings"] == 0
    assert s["clean_deals"] == 3 and s["at_risk_deals"] == 4
    assert s["integration_readiness_score"] == 80
    order = [({"critical": 0, "high": 1, "medium": 2}[f["severity"]], f["deal_code"]) for f in d["findings"]]
    assert order == sorted(order)


def test_strict_org_id_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _deal(c, "ORG1")
        _deal(c, "ORG2-A", org_id=2, active_compromise_found=1)
        _deal(c, "ORG2-B", org_id=2, data_residency_verified=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["deal_code"] for p in d1["deals"]] == ["ORG1"]
    assert d1["findings"] == [] and d1["summary"]["integration_readiness_score"] == 100
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert [p["deal_code"] for p in d2["deals"]] == ["ORG2-A", "ORG2-B"]
    assert all(p["org_id"] == 2 for p in d2["deals"])
    assert [f["severity"] for f in d2["findings"]] == ["critical", "medium"]
    assert d2["summary"]["integration_readiness_score"] == 77
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["deals"] == [] and d3["summary"]["total_deals"] == 0
    assert kcontracts.build_ma_cyber_due_diligence_tsa_post_close_audit(org_id=None)["deals"] == []
    assert kcontracts.build_ma_cyber_due_diligence_tsa_post_close_audit(org_id="2")["summary"]["total_deals"] == 2


def test_demo_seed_idempotent_live_api_and_registration(monkeypatch):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    counts = []
    for _ in range(2):
        mod.seed_2240_ma_cyber_due_diligence_deals_demo(s, 1, {})
        counts.append(s.db.execute("SELECT COUNT(*) FROM k_ma_cyber_due_diligence_deals").fetchone()[0])
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ma_cyber_due_diligence_deals ORDER BY deal_code").fetchall()]
    s.db.close()
    td.cleanup()
    assert counts == [6, 6]
    assert [r["deal_code"] for r in rows] == SEED_CODES
    assert {r["deal_stage"] for r in rows} == {"integrated", "tsa_active", "day1", "signed", "diligence"}
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    sm = d["summary"]
    assert sm["total_deals"] == 6 and sm["clean_deals"] == 2 and sm["at_risk_deals"] == 4
    assert _one(d, "MNA-01")["status"] == "clean" and _one(d, "MNA-06")["status"] == "clean"
    assert _one(d, "MNA-01")["escrow_ratio_pct"] == 10.0
    assert _codes(d, "MNA-02") == {"ACTIVE_COMPROMISE_UNCONTAINED"}
    assert _codes(d, "MNA-03") == {"NETWORK_INTERCONNECT_UNISOLATED", "TARGET_SSO_MFA_GAP"}
    assert _codes(d, "MNA-04") == {"CFIUS_FOCI_CLEARANCE_BLOCKER", "PRECLOSE_THREAT_HUNT_MISSING"}
    assert _codes(d, "MNA-05") == {"TSA_EXIT_OVERDUE_OR_UNPLANNED", "TARGET_CRITICAL_VULNS_EXPOSED",
                                   "DATA_RESIDENCY_UNVERIFIED", "DAY90_INTEGRATION_LAGGING"}
    assert sm["critical_findings"] == 3 and sm["high_findings"] == 3 and sm["medium_findings"] == 3
    assert sm["total_findings"] == 9
    assert sm["integration_readiness_score"] == 100 - 54 - 30 - 15
    sev = [f["severity"] for f in d["findings"]]
    assert sev == ["critical"] * 3 + ["high"] * 3 + ["medium"] * 3
    assert d["frameworks"] == FRAMEWORKS
    key = ("GET", URL)
    assert key in apispec.PUBLIC and apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS and key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "ma-cyber-due-diligence-tsa-post-close-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ma-cyber-due-diligence-tsa-post-close-audit" in (ROOT / "docs/api/README.md").read_text()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    assert "seed_2240_ma_cyber_due_diligence_deals_demo(s, org, A)" in seed_src[seed_src.index("\ndef main(argv=None):"):]
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_blk = seed_src[seed_src.index("def seed_2240_ma_cyber_due_diligence_deals_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/ma-cyber-due-diligence-tsa-post-close-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_blk, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
