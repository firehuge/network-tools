"""Tests for v1.10 ITAR / EAR Export Control (TCP), DFARS 252.204-7012 CUI/SPRS & DCSA FOCI Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v110_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/export-foci-audit"


def _day(n):
    return (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=n)).isoformat()


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _contract(c, name, no):
    return c.execute(
        "INSERT INTO fin_customer_contracts(org_id, name, kind, contract_no, value, ceiling, status) VALUES(1, ?, 'FFP', ?, 1000000, 1000000, 'Active')",
        (name, no),
    ).lastrowid


def _ctl(c, cid, **kw):
    row = dict(
        org_id=1, contract_id=cid, export_regime="NONE", usml_or_eccn="", tcp_in_place=0,
        export_license_id="", export_license_expiry_ts="", unscreened_foreign_access=0,
        handles_cui_cdi=0, cui_enclave_fedramp_mod=0, sprs_score=None, sprs_assessed_ts="", dibnet_ready=0,
        foreign_ownership_pct=0.0, foci_mitigation_type="none", foci_last_review_ts="", notes="",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_export_foci_controls({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _reset(c):
    kcontracts.ensure_export_foci_table()
    c.execute("DELETE FROM k_export_foci_controls")


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def _compliant(**kw):
    base = dict(export_regime="ITAR", usml_or_eccn="USML XI(c)", tcp_in_place=1, export_license_id="DEMO-DSP-1",
                export_license_expiry_ts=_day(400), handles_cui_cdi=1, cui_enclave_fedramp_mod=1, sprs_score=104,
                sprs_assessed_ts=_day(-120), dibnet_ready=1)
    base.update(kw)
    return base


def test_all_finding_types_scoring_filters_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            ok = _contract(c, "Export Clean Program", "DEMO-EF-1")
            tcp = _contract(c, "Export TCP Gap Program", "DEMO-EF-2")
            cui = _contract(c, "Export CUI Gap Program", "DEMO-EF-3")
            foci = _contract(c, "Export FOCI Program", "DEMO-EF-4")
            lic = _contract(c, "Export License Program", "DEMO-EF-5")
            sprs = _contract(c, "Export SPRS Program", "DEMO-EF-6")
            _ctl(c, ok, **_compliant())
            # missing TCP + unscreened foreign access + license expiring in 40 days + SPRS 74 -> 2 CRITICAL + 2 HIGH
            _ctl(c, tcp, **_compliant(tcp_in_place=0, unscreened_foreign_access=1, export_license_expiry_ts=_day(40), sprs_score=74))
            # EAR + CUI: enclave not FedRAMP, stale SPRS, no DIBNet, SCA review overdue -> CRITICAL + HIGH x2 + MEDIUM
            _ctl(c, cui, **_compliant(export_regime="EAR", usml_or_eccn="ECCN 5A002", cui_enclave_fedramp_mod=0, sprs_score=92,
                                      sprs_assessed_ts=_day(-1200), dibnet_ready=0, foreign_ownership_pct=8.0,
                                      foci_mitigation_type="sca", foci_last_review_ts=_day(-420)))
            # 12.5% foreign ownership, no mitigation -> CRITICAL
            _ctl(c, foci, foreign_ownership_pct=12.5)
            # BOTH: expired license -> CRITICAL; proxy agreement with no review date -> HIGH
            _ctl(c, lic, **_compliant(export_regime="BOTH", export_license_expiry_ts=_day(-5), foci_mitigation_type="proxy"))
            # CUI with missing SPRS score and missing assessment date -> CRITICAL + HIGH
            _ctl(c, sprs, handles_cui_cdi=1, cui_enclave_fedramp_mod=1, dibnet_ready=1)

        r = cl.get(URL)
        assert r.status_code == 200
        assert seen and seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_contract", "controls", "findings", "remediation_plan", "references"):
            assert k in d
        codes = _codes(d)

        def ids(code):
            return sorted(f["contract_id"] for f in codes.get(code, []))

        assert ids("missing_technology_control_plan") == [tcp]
        assert codes["missing_technology_control_plan"][0]["severity"] == "CRITICAL"
        assert ids("unscreened_foreign_national_access") == [tcp]
        assert codes["unscreened_foreign_national_access"][0]["severity"] == "CRITICAL"
        assert ids("export_license_expiring_soon") == [tcp]
        assert codes["export_license_expiring_soon"][0]["severity"] == "HIGH"
        assert ids("export_license_expired") == [lic]
        assert codes["export_license_expired"][0]["severity"] == "CRITICAL"
        assert ids("cui_enclave_not_fedramp_equivalent") == [cui]
        assert codes["cui_enclave_not_fedramp_equivalent"][0]["severity"] == "CRITICAL"
        assert ids("sprs_score_below_threshold") == [tcp]
        assert codes["sprs_score_below_threshold"][0]["severity"] == "HIGH"
        assert ids("sprs_score_critical_or_missing") == [sprs]
        assert codes["sprs_score_critical_or_missing"][0]["severity"] == "CRITICAL"
        assert ids("sprs_assessment_stale") == sorted([cui, sprs])
        assert all(f["severity"] == "HIGH" for f in codes["sprs_assessment_stale"])
        assert ids("dibnet_72h_reporting_unverified") == [cui]
        assert codes["dibnet_72h_reporting_unverified"][0]["severity"] == "MEDIUM"
        assert ids("foci_unmitigated_foreign_interest") == [foci]
        assert codes["foci_unmitigated_foreign_interest"][0]["severity"] == "CRITICAL"
        assert ids("foci_annual_review_overdue") == sorted([cui, lic])
        assert all(f["severity"] == "HIGH" for f in codes["foci_annual_review_overdue"])
        assert not [f for f in d["findings"] if f["contract_id"] == ok]

        s = d["summary"]
        assert s["controls_audited"] == 6
        crit, high, med = s["critical_findings"], s["high_findings"], s["medium_findings"]
        assert (crit, high, med) == (6, 6, 1)
        assert d["export_foci_score"] == max(0.0, 100 - 20 * crit - 10 * high - 4 * med) == 0.0
        assert d["grade"] == "F"
        assert d["ddtc_dcsa_risk_level"].startswith("Severe")
        # export-controlled: ok, tcp, cui, lic (4); TCP in place: ok, cui, lic (3)
        assert s["export_controlled_controls"] == 4
        assert d["tcp_ready_pct"] == 75.0
        # CUI: ok, tcp, cui, lic, sprs (5); enclave ready: ok, tcp, lic, sprs (4)
        assert s["cui_controls"] == 5
        assert d["cui_enclave_ready_pct"] == 80.0
        assert d["average_sprs_score"] == round((104 + 74 + 92 + 104) / 4, 1)

        cites = {x["citation"] for x in d["references"]}
        assert {"ITAR 22 CFR 120-130", "EAR 15 CFR 730-774", "NIST SP 800-171", "NISPOM 32 CFR 117.11"} <= cites
        assert any(x.startswith("DFARS 252.204-7012") for x in cites)
        assert d["remediation_plan"][0]["severity"] == "CRITICAL"
        bc = {b["contract_id"]: b for b in d["by_contract"]}
        assert bc[tcp]["contract_no"] == "DEMO-EF-2"
        assert (bc[tcp]["critical"], bc[tcp]["high"]) == (2, 2)
        assert bc[ok]["risk_level"] == "Low"
        assert bc[foci]["max_foreign_ownership_pct"] == 12.5

        # contract_id filter
        f = cl.get(URL, params={"contract_id": foci}).json()
        assert f["contract_id_filter"] == foci
        assert f["summary"]["controls_audited"] == 1
        assert {x["contract_id"] for x in f["findings"]} == {foci}
        assert f["export_foci_score"] == 80.0 and f["grade"] == "B"
        assert f["ddtc_dcsa_risk_level"].startswith("Severe")

        # license_warn_days narrows the window so the 40-day license is no longer flagged
        lw = cl.get(URL, params={"contract_id": tcp, "license_warn_days": 30}).json()
        assert lw["license_warn_days"] == 30
        assert "export_license_expiring_soon" not in {x["code"] for x in lw["findings"]}

        # sprs_min_score lowered below 74 removes the below-threshold finding
        sm = cl.get(URL, params={"contract_id": tcp, "sprs_min_score": 72}).json()
        assert sm["sprs_min_score"] == 72
        assert "sprs_score_below_threshold" not in {x["code"] for x in sm["findings"]}

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            body = m.text
            assert "Executive ITAR/EAR, DFARS CUI/SPRS & DCSA FOCI Audit Report" in body
            assert "## Contract Breakdown" in body and "## Findings" in body and "## Remediation Checklist" in body
            assert "missing_technology_control_plan" in body and "foci_unmitigated_foreign_interest" in body
            assert "NISPOM 32 CFR 117.11" in body


def test_clean_compliant_case(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            ok = _contract(c, "Export Fully Compliant", "DEMO-EF-9")
            _ctl(c, ok, **_compliant(foreign_ownership_pct=3.0))
            _ctl(c, ok, **_compliant(export_regime="EAR", foreign_ownership_pct=20.0, foci_mitigation_type="voting_trust",
                                     foci_last_review_ts=_day(-100)))
        d = cl.get(URL).json()
        assert d["findings"] == [] and d["remediation_plan"] == []
        assert d["export_foci_score"] == 100.0 and d["grade"] == "A"
        assert d["ddtc_dcsa_risk_level"] == "Low"
        assert d["tcp_ready_pct"] == 100.0 and d["cui_enclave_ready_pct"] == 100.0
        assert d["average_sprs_score"] == 104.0
        m = cl.get(URL, params={"format": "md"})
        assert "No findings" in m.text and "No remediation required" in m.text


def test_sprs_below_70_is_critical(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            cid = _contract(c, "Export Low SPRS", "DEMO-EF-8")
            _ctl(c, cid, **_compliant(sprs_score=65))
        codes = _codes(cl.get(URL).json())
        assert codes["sprs_score_critical_or_missing"][0]["severity"] == "CRITICAL"
        assert "sprs_score_below_threshold" not in codes


def test_scope_is_compliance_read():
    src = inspect.getsource(kcontracts.api_contracts_export_foci_audit)
    assert 'authenticate(request, "compliance:read")' in src
    assert "contracts:read" not in src
    from app.p4 import apispec
    assert apispec.PUBLIC[("GET", URL)]["scope"] == "compliance:read"
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_requires_auth():
    with TestClient(fastapi_app) as cl:
        r = cl.get(URL)
        assert r.status_code in (401, 403)


def test_migrate_creates_table():
    kcontracts.migrate()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_export_foci_controls)").fetchall()}
    assert {"id", "org_id", "contract_id", "export_regime", "usml_or_eccn", "tcp_in_place", "export_license_id",
            "export_license_expiry_ts", "unscreened_foreign_access", "handles_cui_cdi", "cui_enclave_fedramp_mod",
            "sprs_score", "sprs_assessed_ts", "dibnet_ready", "foreign_ownership_pct", "foci_mitigation_type",
            "foci_last_review_ts", "notes", "created_ts"} <= cols


def _seed_module():
    path = Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py"
    spec = importlib.util.spec_from_file_location("seed_full_demo_v110", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_110_idempotent_and_findings():
    mod = _seed_module()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, contract_no TEXT, name TEXT, kind TEXT, contract_type TEXT, start TEXT, end_date TEXT, pop_start TEXT, pop_end TEXT, value REAL, ceiling REAL, status TEXT, pm_owner TEXT, agency_path TEXT, prime_or_sub TEXT, notes TEXT)")
    for i in range(4):
        db.execute("INSERT INTO fin_customer_contracts(org_id, contract_no, name, status) VALUES(1, ?, ?, 'Active')", (f"DEMO-C-{i}", f"Demo Contract {i}"))
    db.commit()

    class S:
        def __init__(self, d):
            self.db = d

        def has_table(self, t):
            return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

    s = S(db)
    mod.seed_110_export_foci_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_export_foci_controls").fetchone()[0]
    mod.seed_110_export_foci_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_export_foci_controls").fetchone()[0]
    assert n1 == 4 and n2 == 4
    assert db.execute("SELECT COUNT(DISTINCT contract_id) FROM k_export_foci_controls").fetchone()[0] == 4
    assert db.execute("SELECT COUNT(*) FROM k_export_foci_controls WHERE export_regime='ITAR' AND tcp_in_place=0 AND sprs_score=74").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_export_foci_controls WHERE export_regime='EAR' AND cui_enclave_fedramp_mod=0 AND dibnet_ready=0").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_export_foci_controls WHERE foreign_ownership_pct=12.5 AND foci_mitigation_type='none'").fetchone()[0] == 1
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_export_foci_controls").fetchall() for v in tuple(row)).lower()
    for banned in ("192.168.", "100.64.", "internal.local"):
        assert banned not in blob
    db.close()

    src = inspect.getsource(mod.main)
    assert "seed_110_export_foci_demo(s, org, A)" in src
    assert src.index("seed_097_sb_subcontracting_demo(s, org, A)") < src.index("seed_110_export_foci_demo(s, org, A)")
