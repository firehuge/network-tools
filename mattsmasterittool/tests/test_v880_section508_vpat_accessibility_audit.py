"""Tests for v8.80 Enterprise & Federal Section 508 (36 CFR Part 1194), WCAG 2.2 AA & VPAT 2.5 / ACR Procurement Accessibility Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v880_s508_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/section508-vpat-accessibility-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
COLUMNS = (
    "id", "product_code", "product_name", "business_unit", "product_channel", "contract_id", "vpat_version",
    "acr_published", "acr_last_tested_date", "wcag_target_level", "critical_a11y_defects", "serious_a11y_defects",
    "automated_scan_pass_pct", "manual_screen_reader_tested", "keyboard_only_navigable", "remediation_roadmap_approved",
    "far_39203_exception_approved", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_products", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
    "missing_acr_count", "stale_acr_count", "total_critical_defects", "total_serious_defects",
    "keyboard_failure_count", "untested_screen_reader_count", "avg_automated_scan_pass_pct",
    "critical_findings", "high_findings", "medium_findings",
)
REFERENCES = [
    "Revised Section 508 \u2014 36 CFR Part 1194 ICT Accessibility Standards",
    "W3C Web Content Accessibility Guidelines (WCAG) 2.2 Level AA",
    "FAR Subpart 39.2 (FAR 39.203) Electronic & Information Technology Accessibility",
    "ITI VPAT 2.5 & DHS Trusted Tester v5 Accessibility Conformance Reporting",
]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _shift(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_section508_vpat_table()
    c.execute("DELETE FROM k_section508_vpat_products")


def _prod(c, code, name="Generic Product", **kw):
    row = dict(
        product_code=code, product_name=name, business_unit="Operations", product_channel="public_web",
        contract_id=None, vpat_version="VPAT 2.5 Rev 508", acr_published=1, acr_last_tested_date=_shift(-30),
        wcag_target_level="WCAG 2.2 AA", critical_a11y_defects=0, serious_a11y_defects=0,
        automated_scan_pass_pct=99.0, manual_screen_reader_tested=1, keyboard_only_navigable=1,
        remediation_roadmap_approved=1, far_39203_exception_approved=0, status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_section508_vpat_products(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _prod(c, "A-01")
    _prod(c, "A-02", acr_published=0)
    _prod(c, "A-03", acr_published=0, far_39203_exception_approved=1)
    _prod(c, "A-04", critical_a11y_defects=1)
    _prod(c, "A-05", keyboard_only_navigable=0)
    _prod(c, "A-06", serious_a11y_defects=5)
    _prod(c, "A-07", serious_a11y_defects=4)
    _prod(c, "A-08", serious_a11y_defects=1)
    _prod(c, "A-09", acr_last_tested_date=_shift(-366))
    _prod(c, "A-10", acr_last_tested_date=_shift(-365))
    _prod(c, "A-11", acr_last_tested_date=_shift(-271))
    _prod(c, "A-12", acr_last_tested_date=_shift(-270))
    _prod(c, "A-13", acr_last_tested_date=None)
    _prod(c, "A-14", acr_last_tested_date="not-a-date")
    _prod(c, "A-15", automated_scan_pass_pct=89.9)
    _prod(c, "A-16", automated_scan_pass_pct=90.0)
    _prod(c, "A-17", manual_screen_reader_tested=0)
    _prod(c, "A-18", serious_a11y_defects=2, remediation_roadmap_approved=0)
    _prod(c, "A-19", critical_a11y_defects=-3, serious_a11y_defects=-2, automated_scan_pass_pct=140.0)
    _prod(c, "A-20", automated_scan_pass_pct=-10.0)
    _prod(c, "A-21", product_channel="mobile_app", status="remediating", contract_id=8880)
    _prod(c, "A-22", product_channel="MOBILE-APP", status="BLOCKED", contract_id=8881, acr_published=0)
    _prod(c, "A-23", product_channel="document_kit", status="certified")
    _prod(c, "A-24", acr_published=0, critical_a11y_defects=4, keyboard_only_navigable=0, automated_scan_pass_pct=74.0,
          serious_a11y_defects=3, remediation_roadmap_approved=0, acr_last_tested_date=None, status="blocked")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["product_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_section508_vpat_products")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_products"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["avg_automated_scan_pass_pct"] == 0.0
    assert d["products"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_section508_vpat_products)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_thresholds_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "products", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"product_channel", "status", "noncompliant_only", "missing_acr_only", "contract_id"}
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES
    m = {x["product_code"]: x for x in d["products"]}
    assert d["summary"]["total_products"] == 24

    assert m["A-01"]["risk_grade"] == "PASS" and m["A-01"]["finding_codes"] == []
    assert m["A-01"]["a11y_readiness_score"] == 100.0 and m["A-01"]["days_since_acr_test"] == 30
    assert _codes(d, "A-02") == {"missing_published_acr": "CRITICAL"}
    assert m["A-02"]["risk_grade"] == "FAIL" and m["A-02"]["missing_acr"] is True
    assert _codes(d, "A-03") == {} and m["A-03"]["far_39203_exception_approved"] == 1
    assert m["A-03"]["risk_grade"] == "PASS"
    assert _codes(d, "A-04") == {"critical_a11y_defects_open": "CRITICAL"}
    assert m["A-04"]["a11y_readiness_score"] == 75.0 and m["A-04"]["risk_grade"] == "FAIL"
    assert _codes(d, "A-05") == {"keyboard_only_navigation_failed": "CRITICAL"}
    assert _codes(d, "A-06") == {"serious_a11y_defects_elevated": "HIGH"}
    assert m["A-06"]["a11y_readiness_score"] == 88.0 and m["A-06"]["risk_grade"] == "WARN"
    assert _codes(d, "A-07") == {"serious_a11y_defects_open": "MEDIUM"}
    assert m["A-07"]["a11y_readiness_score"] == 95.0 and m["A-07"]["risk_grade"] == "PASS"
    assert _codes(d, "A-08") == {"serious_a11y_defects_open": "MEDIUM"}
    assert _codes(d, "A-09") == {"acr_test_evidence_stale": "HIGH"}
    assert _codes(d, "A-10") == {"acr_retest_approaching": "MEDIUM"}
    assert _codes(d, "A-11") == {"acr_retest_approaching": "MEDIUM"}
    assert _codes(d, "A-12") == {}
    assert m["A-13"]["days_since_acr_test"] is None and _codes(d, "A-13") == {"acr_test_evidence_stale": "HIGH"}
    assert m["A-14"]["days_since_acr_test"] is None and _codes(d, "A-14") == {"acr_test_evidence_stale": "HIGH"}
    assert _codes(d, "A-15") == {"automated_scan_below_threshold": "HIGH"}
    assert _codes(d, "A-16") == {}
    assert _codes(d, "A-17") == {"manual_screen_reader_test_missing": "HIGH"}
    assert _codes(d, "A-18") == {"serious_a11y_defects_open": "MEDIUM", "remediation_roadmap_missing": "MEDIUM"}
    assert m["A-18"]["a11y_readiness_score"] == 90.0 and m["A-18"]["risk_grade"] == "PASS"
    assert m["A-19"]["critical_a11y_defects"] == 0 and m["A-19"]["serious_a11y_defects"] == 0
    assert m["A-19"]["automated_scan_pass_pct"] == 100.0 and m["A-19"]["risk_grade"] == "PASS"
    assert m["A-20"]["automated_scan_pass_pct"] == 0.0
    assert _codes(d, "A-20") == {"automated_scan_below_threshold": "HIGH"}
    assert m["A-22"]["product_channel"] == "mobile_app" and m["A-22"]["status"] == "blocked"

    worst = m["A-24"]
    assert worst["critical_findings"] == 3 and worst["high_findings"] == 2 and worst["medium_findings"] == 2
    assert worst["a11y_readiness_score"] == 0.0 and worst["risk_grade"] == "FAIL"

    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 24
    assert s["average_score"] == round(sum(x["a11y_readiness_score"] for x in d["products"]) / 24, 1)
    assert s["overall_grade"] == "FAIL"
    assert s["missing_acr_count"] == 4
    assert s["stale_acr_count"] == sum(1 for x in d["products"] if x["acr_test_stale"])
    assert s["total_critical_defects"] == 5 and s["keyboard_failure_count"] == 2
    assert s["critical_findings"] == sum(1 for f in d["findings"] if f["severity"] == "CRITICAL")
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)
    pri = d["prioritized_remediation"]
    assert [x["priority"] for x in pri] == list(range(1, len(pri) + 1))
    assert pri[0]["severity"] == "CRITICAL"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, product_channel="Mobile-App")
    assert d["filters"]["product_channel"] == "mobile_app"
    assert sorted(x["product_code"] for x in d["products"]) == ["A-21", "A-22"]
    d = _get(client, status="certified")
    assert [x["product_code"] for x in d["products"]] == ["A-23"]
    d = _get(client, noncompliant_only="1")
    assert d["filters"]["noncompliant_only"] is True
    assert d["products"] and all(x["risk_grade"] != "PASS" for x in d["products"])
    assert {f["product_code"] for f in d["findings"]} <= {x["product_code"] for x in d["products"]}
    d = _get(client, noncompliant_only="0")
    assert d["summary"]["total_products"] == 24
    d = _get(client, missing_acr_only="true")
    assert d["filters"]["missing_acr_only"] is True
    assert sorted(x["product_code"] for x in d["products"]) == ["A-02", "A-03", "A-22", "A-24"]
    d = _get(client, contract_id=8880)
    assert d["filters"]["contract_id"] == 8880
    assert [x["product_code"] for x in d["products"]] == ["A-21"]
    d = _get(client, product_channel="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_products"] == 24


def test_markdown_output(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive Section 508")
        for h in ("## Summary", "## Products", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "A-02" in body and "missing_published_acr" in body
        for ref in REFERENCES:
            assert ref in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "certified"})
    assert "missing_published_acr" not in r.text and "A-23" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v880", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_demo_seed_six_products_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_880_section508_vpat_accessibility_demo(s, org, A)" in main_src
    assert main_src.index("seed_810_zero_trust_m2209_governance_demo(s, org, A)") < main_src.index("seed_880_section508_vpat_accessibility_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_880_section508_vpat_accessibility_demo).lower()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    for _ in range(2):
        mod.seed_880_section508_vpat_accessibility_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_section508_vpat_products ORDER BY product_code").fetchall()]
    s.db.close()
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_section508_vpat_products(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["product_name"]: x for x in d["products"]}
    legacy = m["Legacy Benefits Intake Portal"]
    assert legacy["risk_grade"] == "FAIL" and legacy["acr_published"] == 0
    assert legacy["critical_a11y_defects"] == 4 and legacy["keyboard_only_navigable"] == 0
    assert legacy["automated_scan_pass_pct"] == 74.0
    assert {"missing_published_acr", "critical_a11y_defects_open", "keyboard_only_navigation_failed"} <= set(legacy["finding_codes"])
    field = m["Field Inspector Mobile App"]
    assert field["risk_grade"] == "FAIL"
    assert field["critical_a11y_defects"] == 2 and field["serious_a11y_defects"] == 7
    assert field["manual_screen_reader_tested"] == 0 and field["days_since_acr_test"] == 420
    grants = m["Enterprise Grants Console"]
    assert grants["risk_grade"] == "WARN"
    assert grants["serious_a11y_defects"] == 6 and grants["automated_scan_pass_pct"] == 87.0
    assert grants["days_since_acr_test"] == 290
    catalog = m["Public Procurement Catalog"]
    assert catalog["risk_grade"] == "WARN"
    assert catalog["days_since_acr_test"] == 400 and catalog["manual_screen_reader_tested"] == 0
    for name in ("Federal Cloud Analytics Portal", "Modern Identity Self-Service"):
        x = m[name]
        assert x["risk_grade"] == "PASS" and x["finding_codes"] == []
        assert x["acr_published"] == 1 and x["vpat_version"] == "VPAT 2.5 Rev 508"
        assert x["critical_a11y_defects"] == 0 and x["serious_a11y_defects"] == 0
        assert x["automated_scan_pass_pct"] >= 99.0 and x["manual_screen_reader_tested"] == 1
        assert x["days_since_acr_test"] < 365
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"
    assert s["missing_acr_count"] == 1 and s["keyboard_failure_count"] == 1


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("SECTION508_VPAT_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v880_section508_vpat_accessibility_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_880_section508_vpat_accessibility_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "section508-vpat-accessibility-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
