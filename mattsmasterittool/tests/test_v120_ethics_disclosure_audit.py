"""Tests for v1.20 FAR 52.203-13 Contractor Code of Business Ethics, OIG Mandatory Disclosure, Anti-Kickback & FAR 52.209-6 SAM Screening Auditor."""
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v120_ethics_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/ethics-mandatory-disclosure-audit"


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_ethics_compliance_table()
    c.execute("DELETE FROM k_ethics_compliance_controls")


def _ctl(c, unit, **kw):
    row = dict(
        org_id=1, business_unit=unit, code_of_ethics_current=1, code_last_reviewed_ts="2026-10-01",
        training_assigned_count=100, training_completed_count=100, hotline_verified=1,
        oig_disclosure_status="none", credible_evidence_days_open=0, sam_screened_count=10, sam_total_entities=10,
        sam_active_exclusions=0, anti_kickback_certified=1, byrd_lobbying_certified=1,
        overpayment_unrefunded_dollars=0.0, notes="",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_ethics_compliance_controls({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def test_all_finding_types_scoring_filters_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            _ctl(c, "Defense Systems Division")
            _ctl(c, "Enterprise Cloud Solutions", training_assigned_count=200, training_completed_count=183,
                 sam_screened_count=32, sam_total_entities=35, byrd_lobbying_certified=0)
            _ctl(c, "Mission Logistics Group", training_assigned_count=150, training_completed_count=120,
                 oig_disclosure_status="open_unreported", credible_evidence_days_open=22, overpayment_unrefunded_dollars=64500.0)
            _ctl(c, "Cyber Operations Unit", training_assigned_count=90, training_completed_count=88,
                 hotline_verified=0, sam_active_exclusions=1, anti_kickback_certified=0)
            _ctl(c, "Facilities Support Group", code_of_ethics_current=0, code_last_reviewed_ts="")

        r = cl.get(URL)
        assert r.status_code == 200
        assert seen and seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_unit", "controls", "findings", "remediation_plan", "references",
                  "ethics_compliance_score", "grade", "debarment_risk_level", "portfolio_training_pct",
                  "sam_screening_pct", "total_active_exclusions", "total_unrefunded_overpayments_dollars"):
            assert k in d
        codes = _codes(d)

        def units(code):
            return sorted(f["business_unit"] for f in codes.get(code, []))

        expected = {
            "code_of_ethics_outdated": ("HIGH", ["Facilities Support Group"]),
            "ethics_hotline_unverified": ("HIGH", ["Cyber Operations Unit"]),
            "ethics_training_critical_gap": ("CRITICAL", ["Mission Logistics Group"]),
            "ethics_training_below_target": ("HIGH", ["Enterprise Cloud Solutions"]),
            "oig_mandatory_disclosure_overdue": ("CRITICAL", ["Mission Logistics Group"]),
            "significant_overpayment_unrefunded": ("HIGH", ["Mission Logistics Group"]),
            "sam_active_exclusion_detected": ("CRITICAL", ["Cyber Operations Unit"]),
            "sam_screening_incomplete": ("HIGH", ["Enterprise Cloud Solutions"]),
            "anti_kickback_certification_missing": ("HIGH", ["Cyber Operations Unit"]),
            "byrd_lobbying_certification_missing": ("MEDIUM", ["Enterprise Cloud Solutions"]),
        }
        for code, (sev, us) in expected.items():
            assert units(code) == us, code
            assert all(f["severity"] == sev for f in codes[code]), code
        assert len(d["findings"]) == 10
        assert "22 day(s)" in codes["oig_mandatory_disclosure_overdue"][0]["detail"]
        assert not [f for f in d["findings"] if f["business_unit"] == "Defense Systems Division"]

        ctl = {x["business_unit"]: x for x in d["controls"]}
        assert ctl["Enterprise Cloud Solutions"]["training_pct"] == 91.5
        assert ctl["Mission Logistics Group"]["training_pct"] == 80.0
        assert ctl["Defense Systems Division"]["finding_codes"] == []

        s = d["summary"]
        assert s["controls_audited"] == 5 and s["business_units"] == 5
        crit, high, med = s["critical_findings"], s["high_findings"], s["medium_findings"]
        assert (crit, high, med) == (3, 6, 1)
        assert d["ethics_compliance_score"] == max(0.0, 100 - 20 * crit - 10 * high - 4 * med) == 0.0
        assert d["grade"] == "F"
        assert d["debarment_risk_level"] == "Severe \u2014 FAR 9.4 Suspension/Debarment Risk"
        # assigned 100+200+150+90+100 = 640; completed 100+183+120+88+100 = 591
        assert d["portfolio_training_pct"] == round(591 / 640 * 100.0, 2)
        # screened 10+32+20+26+10 = 98 of 10+35+20+26+10 = 101
        # screened 10+32+10+10+10 = 72 of 10+35+10+10+10 = 75
        assert d["sam_screening_pct"] == round(72 / 75 * 100.0, 2)
        assert d["total_active_exclusions"] == 1
        assert d["total_unrefunded_overpayments_dollars"] == 64500.0

        bu = {b["business_unit"]: b for b in d["by_unit"]}
        assert bu["Defense Systems Division"]["debarment_risk_level"] == "Low"
        assert bu["Defense Systems Division"]["unit_score"] == 100.0 and bu["Defense Systems Division"]["grade"] == "A"
        assert (bu["Enterprise Cloud Solutions"]["high"], bu["Enterprise Cloud Solutions"]["medium"]) == (2, 1)
        assert bu["Enterprise Cloud Solutions"]["unit_score"] == 76.0 and bu["Enterprise Cloud Solutions"]["grade"] == "C"
        assert bu["Enterprise Cloud Solutions"]["debarment_risk_level"] == "Elevated"
        assert bu["Mission Logistics Group"]["unrefunded_overpayments_dollars"] == 64500.0
        assert bu["Cyber Operations Unit"]["sam_active_exclusions"] == 1

        cites = {x["citation"] for x in d["references"]}
        assert {"FAR 52.203-13", "FAR 9.4 Suspension & Debarment", "31 USC 3729 False Claims Act",
                "FAR 52.209-6 SAM Exclusions", "FAR 52.203-7 Anti-Kickback", "FAR 52.203-12 Byrd Anti-Lobbying"} <= cites
        assert d["remediation_plan"][0]["severity"] == "CRITICAL"
        assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
        assert d["findings"][0]["severity"] == "CRITICAL"

        # business_unit filter is case-insensitive
        f = cl.get(URL, params={"business_unit": "mission logistics group"}).json()
        assert f["business_unit_filter"] == "mission logistics group"
        assert f["summary"]["controls_audited"] == 1
        assert {x["business_unit"] for x in f["findings"]} == {"Mission Logistics Group"}
        assert (f["summary"]["critical_findings"], f["summary"]["high_findings"]) == (2, 1)
        assert f["ethics_compliance_score"] == 50.0 and f["grade"] == "F"
        assert f["debarment_risk_level"].startswith("Severe")

        e = cl.get(URL, params={"business_unit": "ENTERPRISE CLOUD SOLUTIONS"}).json()
        assert e["summary"]["controls_audited"] == 1
        assert e["ethics_compliance_score"] == 76.0
        assert e["debarment_risk_level"] == "Elevated"

        ok = cl.get(URL, params={"business_unit": "Defense Systems Division"}).json()
        assert ok["findings"] == [] and ok["ethics_compliance_score"] == 100.0 and ok["grade"] == "A"
        assert ok["debarment_risk_level"] == "Low"

        # training_min_pct: lowering the target to 90 clears the 91.5% below-target finding
        lo = cl.get(URL, params={"business_unit": "Enterprise Cloud Solutions", "training_min_pct": 90}).json()
        assert lo["training_min_pct"] == 90.0
        assert "ethics_training_below_target" not in {x["code"] for x in lo["findings"]}
        assert lo["ethics_compliance_score"] == 86.0 and lo["grade"] == "B"

        # raising the target to 99 flags the 97.78% unit
        hi = cl.get(URL, params={"business_unit": "Cyber Operations Unit", "training_min_pct": "99"}).json()
        assert hi["training_min_pct"] == 99.0
        assert "ethics_training_below_target" in {x["code"] for x in hi["findings"]}

        # invalid training_min_pct falls back to the 95 default
        bad = cl.get(URL, params={"training_min_pct": "abc"}).json()
        assert bad["training_min_pct"] == 95.0

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            body = m.text
            assert "Executive Business Ethics, OIG Mandatory Disclosure & Debarment Readiness Report" in body
            assert "## Business Unit Breakdown" in body and "## Findings" in body and "## Remediation Checklist" in body
            assert "oig_mandatory_disclosure_overdue" in body and "sam_active_exclusion_detected" in body
            assert "FAR 52.203-12 Byrd Anti-Lobbying" in body and "31 USC 3729 False Claims Act" in body


def test_clean_compliant_case_and_zero_assigned_training(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            _ctl(c, "Defense Systems Division", training_assigned_count=240, training_completed_count=240,
                 sam_screened_count=48, sam_total_entities=48, oig_disclosure_status="closed_remediated")
            _ctl(c, "Research Programs Office", training_assigned_count=0, training_completed_count=0,
                 sam_screened_count=0, sam_total_entities=0, oig_disclosure_status="disclosed_oig")
        d = cl.get(URL).json()
        assert d["findings"] == [] and d["remediation_plan"] == []
        assert d["ethics_compliance_score"] == 100.0 and d["grade"] == "A"
        assert d["debarment_risk_level"] == "Low"
        assert d["portfolio_training_pct"] == 100.0 and d["sam_screening_pct"] == 100.0
        assert d["total_active_exclusions"] == 0 and d["total_unrefunded_overpayments_dollars"] == 0.0
        ctl = {x["business_unit"]: x for x in d["controls"]}
        assert ctl["Research Programs Office"]["training_pct"] == 100.0
        m = cl.get(URL, params={"format": "md"})
        assert "No findings." in m.text and "No remediation required." in m.text


def test_requires_compliance_read_scope():
    src = inspect.getsource(kcontracts.api_contracts_ethics_disclosure_audit)
    assert 'apiq.authenticate(request, "compliance:read")' in src
    with TestClient(fastapi_app) as cl:
        r = cl.get(URL)
        assert r.status_code in (401, 403)


def _load_seed():
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("seed_full_demo_v120", root / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_120_ethics_compliance_demo_idempotent():
    mod = _load_seed()
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, contract_no TEXT, name TEXT, status TEXT)")
    db.commit()

    class S:
        def __init__(self, d):
            self.db = d

        def has_table(self, t):
            return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

    s = S(db)
    mod.seed_120_ethics_compliance_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_ethics_compliance_controls").fetchone()[0]
    mod.seed_120_ethics_compliance_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_ethics_compliance_controls").fetchone()[0]
    assert n1 == 4 and n2 == 4
    units = {r[0] for r in db.execute("SELECT business_unit FROM k_ethics_compliance_controls")}
    assert units == {"Defense Systems Division", "Enterprise Cloud Solutions", "Mission Logistics Group", "Cyber Operations Unit"}
    assert db.execute("SELECT training_completed_count, training_assigned_count, sam_screened_count, sam_total_entities FROM k_ethics_compliance_controls WHERE business_unit='Enterprise Cloud Solutions'").fetchone() == (183, 200, 32, 35)
    assert db.execute("SELECT oig_disclosure_status, credible_evidence_days_open, overpayment_unrefunded_dollars FROM k_ethics_compliance_controls WHERE business_unit='Mission Logistics Group'").fetchone() == ("open_unreported", 22, 64500.0)
    assert db.execute("SELECT sam_active_exclusions, hotline_verified, anti_kickback_certified FROM k_ethics_compliance_controls WHERE business_unit='Cyber Operations Unit'").fetchone() == (1, 0, 0)
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_ethics_compliance_controls").fetchall() for v in tuple(row)).lower()
    assert "192.168." not in blob
    db.close()

    src = inspect.getsource(mod.main)
    assert "seed_120_ethics_compliance_demo(s, org, A)" in src
    assert src.index("seed_110_export_foci_demo(s, org, A)") < src.index("seed_120_ethics_compliance_demo(s, org, A)")

