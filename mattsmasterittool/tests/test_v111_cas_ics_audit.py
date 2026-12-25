"""Tests for v1.11 FAR Part 30 CAS (401-420), DS-1 Disclosure Statement & FAR 52.216-7 DCAA Incurred Cost Submission Readiness Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v111_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/cas-ics-audit"


def _day(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _filing(c, fy, seg, **kw):
    row = dict(
        org_id=1, fiscal_year=fy, segment_name=seg, cas_tier="modified", ds1_status="adequate", ds1_last_updated_ts="",
        ics_due_ts="", ics_status="submitted", pbr_indirect_rate_pct=40.0, actual_indirect_rate_pct=40.0,
        unallowable_segregated=1, unallowable_flagged_dollars=0.0, exec_comp_cap_breach=0, questioned_costs_dollars=0.0,
        cas_noncompliance_open=0, notes="",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_cas_ics_filings({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _reset():
    kcontracts.ensure_cas_ics_table()
    with conn() as c:
        c.execute("DELETE FROM k_cas_ics_filings")


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def _get(params=""):
    r = TestClient(fastapi_app).get(URL + params)
    assert r.status_code == 200, r.text
    return r


def test_migrate_creates_table_with_columns():
    src = Path(kcontracts.__file__).read_text()
    mig = src.split("def migrate():", 1)[1]
    assert "c.executescript(CAS_ICS_SCHEMA)" in mig.split("\ndef ", 1)[0]
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_cas_ics_filings")
    kcontracts.ensure_cas_ics_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cas_ics_filings)").fetchall()}
    expected = {
        "id", "org_id", "fiscal_year", "segment_name", "cas_tier", "ds1_status", "ds1_last_updated_ts", "ics_due_ts",
        "ics_status", "pbr_indirect_rate_pct", "actual_indirect_rate_pct", "unallowable_segregated", "unallowable_flagged_dollars",
        "exec_comp_cap_breach", "questioned_costs_dollars", "cas_noncompliance_open", "notes", "created_ts",
    }
    assert expected <= cols


def test_clean_compliant_case(monkeypatch):
    seen = _auth(monkeypatch)
    _reset()
    with conn() as c:
        _filing(c, "FY2025", "Clean Segment", cas_tier="full", ds1_status="adequate", ics_status="closed",
                pbr_indirect_rate_pct=42.0, actual_indirect_rate_pct=42.8)
    d = _get().json()
    assert seen == ["compliance:read"]
    assert d["findings"] == []
    assert d["cas_ics_score"] == 100.0 and d["grade"] == "A"
    assert d["dcaa_audit_risk_level"] == "Low"
    assert d["ics_on_time_pct"] == 100.0 and d["ds1_compliant_pct"] == 100.0
    assert d["filings"][0]["pbr_variance_pct"] == 0.8
    for k in ("summary", "by_segment", "filings", "findings", "remediation_plan", "references"):
        assert k in d
    cites = " ".join(x["citation"] for x in d["references"])
    for want in ("FAR Part 30", "CAS 401", "FAR 52.216-7", "FAR 31.205", "FAR 42.704", "DFARS 252.242-7006"):
        assert want in cites


def test_empty_table_is_clean(monkeypatch):
    _auth(monkeypatch)
    _reset()
    d = _get().json()
    assert d["summary"]["filings"] == 0 and d["cas_ics_score"] == 100.0 and d["dcaa_audit_risk_level"] == "Low"


def test_ics_delinquent_rejected_past_due_due_soon(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _filing(c, "FY2025", "Seg A", ics_status="overdue")
        _filing(c, "FY2025", "Seg B", ics_status="rejected")
        _filing(c, "FY2025", "Seg C", ics_status="in_progress", ics_due_ts=_day(-5))
        _filing(c, "FY2026", "Seg D", ics_status="in_progress", ics_due_ts=_day(30))
        _filing(c, "FY2026", "Seg E", ics_status="in_progress", ics_due_ts=_day(90))
        _filing(c, "FY2026", "Seg F", ics_status="submitted", ics_due_ts=_day(-90))
    d = _get().json()
    codes = _codes(d)
    assert len(codes["ics_delinquent_or_rejected"]) == 2
    assert all(f["severity"] == "CRITICAL" for f in codes["ics_delinquent_or_rejected"])
    assert [f["segment_name"] for f in codes["ics_past_due"]] == ["Seg C"] and codes["ics_past_due"][0]["severity"] == "CRITICAL"
    assert [f["segment_name"] for f in codes["ics_due_soon"]] == ["Seg D"] and codes["ics_due_soon"][0]["severity"] == "HIGH"
    assert d["summary"]["critical_findings"] == 3 and d["summary"]["high_findings"] == 1
    assert d["cas_ics_score"] == 30.0 and d["grade"] == "F"
    assert d["dcaa_audit_risk_level"].startswith("High")
    assert d["ics_on_time_pct"] == 50.0


def test_ds1_and_cas_noncompliance(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _filing(c, "FY2025", "Full Missing", cas_tier="full", ds1_status="missing")
        _filing(c, "FY2025", "Full Inadequate", cas_tier="full", ds1_status="inadequate")
        _filing(c, "FY2025", "Full Pending", cas_tier="full", ds1_status="pending_review")
        _filing(c, "FY2025", "Modified Missing", cas_tier="modified", ds1_status="missing")
        _filing(c, "FY2025", "Noncomp", cas_tier="modified", ds1_status="not_required", cas_noncompliance_open=1)
    codes = _codes(_get().json())
    assert sorted(f["segment_name"] for f in codes["ds1_missing_or_inadequate"]) == ["Full Inadequate", "Full Missing"]
    assert all(f["severity"] == "CRITICAL" for f in codes["ds1_missing_or_inadequate"])
    assert [f["segment_name"] for f in codes["ds1_pending_dcaa_review"]] == ["Full Pending"]
    assert codes["ds1_pending_dcaa_review"][0]["severity"] == "MEDIUM"
    assert [f["segment_name"] for f in codes["cas_noncompliance_cost_impact_open"]] == ["Noncomp"]
    assert codes["cas_noncompliance_cost_impact_open"][0]["severity"] == "CRITICAL"
    d = _get().json()
    assert d["ds1_compliant_pct"] == 20.0
    assert d["cas_ics_score"] == 36.0


def test_unallowables_exec_comp_pbr_and_questioned(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _filing(c, "FY2025", "Unseg", unallowable_segregated=0, unallowable_flagged_dollars=64000.0)
        _filing(c, "FY2025", "Exec", exec_comp_cap_breach=1)
        _filing(c, "FY2025", "PBR Up", pbr_indirect_rate_pct=42.0, actual_indirect_rate_pct=46.2)
        _filing(c, "FY2025", "PBR Down", pbr_indirect_rate_pct=50.0, actual_indirect_rate_pct=45.5)
        _filing(c, "FY2025", "Questioned", questioned_costs_dollars=185000.0)
    d = _get().json()
    codes = _codes(d)
    assert codes["cas_405_unallowables_not_segregated"][0]["severity"] == "CRITICAL"
    assert codes["far_31_205_6_exec_comp_cap_breach"][0]["severity"] == "HIGH"
    pbr = {f["segment_name"]: f for f in codes["pbr_indirect_rate_variance"]}
    assert set(pbr) == {"PBR Up", "PBR Down"} and all(f["severity"] == "HIGH" for f in pbr.values())
    var = {x["segment_name"]: x["pbr_variance_pct"] for x in d["filings"]}
    assert var["PBR Up"] == 4.2 and var["PBR Down"] == -4.5
    assert codes["dcaa_questioned_costs_open"][0]["exposure_dollars"] == 185000.0
    assert d["total_questioned_costs_dollars"] == 185000.0
    assert d["total_unallowable_flagged_dollars"] == 64000.0
    assert d["cas_ics_score"] == 40.0
    rem = {x["code"]: x for x in d["remediation_plan"]}
    assert rem["cas_405_unallowables_not_segregated"]["priority"] == 1
    assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))


def test_pbr_variance_warn_pct_param(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _filing(c, "FY2025", "PBR Up", pbr_indirect_rate_pct=42.0, actual_indirect_rate_pct=46.2)
    assert "pbr_indirect_rate_variance" in _codes(_get().json())
    d = _get("?pbr_variance_warn_pct=5").json()
    assert "pbr_indirect_rate_variance" not in _codes(d) and d["pbr_variance_warn_pct"] == 5.0
    assert "pbr_indirect_rate_variance" in _codes(_get("?pbr_variance_warn_pct=abc").json())
    assert "pbr_indirect_rate_variance" not in _codes(_get("?pbr_variance_warn_pct=4.2").json())
    assert "pbr_indirect_rate_variance" in _codes(_get("?pbr_variance_warn_pct=4.1").json())


def test_fiscal_year_filter(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _filing(c, "FY2025", "Seg A", ics_status="overdue")
        _filing(c, "FY2026", "Seg A", exec_comp_cap_breach=1)
    d = _get("?fiscal_year=FY2026").json()
    assert d["fiscal_year_filter"] == "FY2026"
    assert [x["fiscal_year"] for x in d["filings"]] == ["FY2026"]
    assert set(_codes(d)) == {"far_31_205_6_exec_comp_cap_breach"}
    assert d["dcaa_audit_risk_level"] == "Elevated" and d["cas_ics_score"] == 90.0 and d["grade"] == "A"
    d = _get("?fiscal_year=fy2025").json()
    assert [x["fiscal_year"] for x in d["filings"]] == ["FY2025"]
    assert len(d["by_segment"]) == 1 and d["by_segment"][0]["fiscal_years"] == ["FY2025"]


def test_markdown_formats(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _filing(c, "FY2025", "Mission Infrastructure Segment", cas_tier="full", ds1_status="inadequate", ics_status="overdue",
                unallowable_segregated=0, questioned_costs_dollars=185000.0)
    for fmt in ("md", "markdown"):
        r = _get(f"?format={fmt}")
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# CAS, DS-1 & DCAA Incurred Cost Submission Readiness Report")
        assert "## Findings" in body and "ics_delinquent_or_rejected" in body and "## References" in body
        assert "Mission Infrastructure Segment" in body and "$185,000.00" in body


def test_requires_compliance_read_scope(monkeypatch):
    seen = _auth(monkeypatch)
    _reset()
    _get()
    assert seen == ["compliance:read"]


def _load_seed():
    path = Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py"
    spec = importlib.util.spec_from_file_location("seed_full_demo_v111", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_111_cas_ics_demo_idempotent(monkeypatch):
    mod = _load_seed()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row

    class S:
        def __init__(self, d):
            self.db = d

        def has_table(self, t):
            return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

    s = S(db)
    mod.seed_111_cas_ics_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_cas_ics_filings").fetchone()[0]
    mod.seed_111_cas_ics_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_cas_ics_filings").fetchone()[0]
    assert n1 == 4 and n2 == 4
    assert db.execute("SELECT COUNT(*) FROM k_cas_ics_filings WHERE segment_name='Mission Infrastructure Segment' AND ds1_status='inadequate' AND ics_status='overdue' AND unallowable_segregated=0 AND questioned_costs_dollars=185000").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_cas_ics_filings WHERE segment_name='Commercial & Cloud Segment' AND cas_tier='modified' AND ds1_status='not_required' AND exec_comp_cap_breach=1 AND cas_noncompliance_open=1").fetchone()[0] == 1
    soon = db.execute("SELECT ics_due_ts FROM k_cas_ics_filings WHERE fiscal_year='FY2026' AND segment_name='Federal Cyber Segment' AND ics_status='in_progress'").fetchone()[0]
    assert dt.date.fromisoformat(soon[:10]) == dt.date.today() + dt.timedelta(days=30)
    db.close()

    src = (Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_111_cas_ics_demo(s, org, A)" in src


def test_seeded_demo_findings(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    _reset()
    db = sqlite3.connect(":memory:")

    class S:
        def __init__(self, d):
            self.db = d

    mod.seed_111_cas_ics_demo(S(db), 1, {})
    cols = [r[1] for r in db.execute("PRAGMA table_info(k_cas_ics_filings)").fetchall()]
    rows = db.execute("SELECT * FROM k_cas_ics_filings").fetchall()
    with conn() as c:
        for row in rows:
            vals = dict(zip(cols, tuple(row)))
            vals.pop("id", None)
            vals.pop("created_ts", None)
            names = ", ".join(vals)
            c.execute(f"INSERT INTO k_cas_ics_filings({names}) VALUES({', '.join('?' * len(vals))})", tuple(vals.values()))
    db.close()
    d = _get().json()
    per = {(x["fiscal_year"], x["segment_name"]): x["finding_codes"] for x in d["filings"]}
    assert per[("FY2025", "Federal Cyber Segment")] == []
    assert sorted(per[("FY2026", "Federal Cyber Segment")]) == ["ics_due_soon", "pbr_indirect_rate_variance"]
    assert sorted(per[("FY2025", "Mission Infrastructure Segment")]) == [
        "cas_405_unallowables_not_segregated", "dcaa_questioned_costs_open", "ds1_missing_or_inadequate", "ics_delinquent_or_rejected"]
    assert sorted(per[("FY2026", "Commercial & Cloud Segment")]) == ["cas_noncompliance_cost_impact_open", "far_31_205_6_exec_comp_cap_breach"]
    assert d["total_questioned_costs_dollars"] == 185000.0
