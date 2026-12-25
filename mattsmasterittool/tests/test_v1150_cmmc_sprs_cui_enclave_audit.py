"""Tests for v11.50 CMMC SPRS Score, Annual Affirmation, CUI Enclave Certification and Conditional POA&M Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1150_cmmc_sprs_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/cmmc-sprs-cui-enclave-audit"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "enclave_code", "enclave_name", "cmmc_level", "cage_code", "sprs_score",
    "sprs_submission_date", "annual_affirmation_date", "c3pao_or_dibcac_assessor", "assessment_expiry_date",
    "conditional_poam_open", "conditional_poam_deadline", "disallowed_poam_controls", "fips_140_crypto_validated",
    "esp_fedramp_mod_equiv", "status", "remediation_note", "updated_at",
)
SUMMARY_KEYS = (
    "total_enclaves", "pass_count", "warn_count", "fail_count", "avg_sprs_score", "sprs_below_88_count",
    "overdue_affirmation_count", "expired_assessment_count", "overdue_conditional_poam_count", "disallowed_poam_total",
    "fips_gap_count", "esp_equiv_gap_count", "overall_score", "overall_grade", "cmmc_contract_award_ready",
)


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
    kcontracts.ensure_cmmc_sprs_table()
    c.execute("DELETE FROM k_cmmc_sprs_enclaves")


def _enc(c, code, name="Generic CUI Enclave", **kw):
    row = dict(
        org_id=1, contract_id=None, enclave_code=code, enclave_name=name, cmmc_level="level2_c3pao",
        cage_code="1AB23", sprs_score=110, sprs_submission_date=_shift(-100), annual_affirmation_date=_shift(-100),
        c3pao_or_dibcac_assessor="Example C3PAO", assessment_expiry_date=_shift(300), conditional_poam_open=0,
        conditional_poam_deadline=None, disallowed_poam_controls=0, fips_140_crypto_validated=1,
        esp_fedramp_mod_equiv=1, status="pass", remediation_note="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_cmmc_sprs_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _enc(c, "C-01")
    _enc(c, "C-02", annual_affirmation_date=_shift(-366))
    _enc(c, "C-03", annual_affirmation_date=_shift(-365))
    _enc(c, "C-04", annual_affirmation_date=None)
    _enc(c, "C-05", annual_affirmation_date="not-a-date")
    _enc(c, "C-06", cmmc_level="level2_self", sprs_score=87)
    _enc(c, "C-07", sprs_score=88)
    _enc(c, "C-08", cmmc_level="level1_self", sprs_score=40)
    _enc(c, "C-09", cmmc_level="level3_dibcac", fips_140_crypto_validated=0)
    _enc(c, "C-10", cmmc_level="level1_self", fips_140_crypto_validated=0)
    _enc(c, "C-11", assessment_expiry_date=_shift(-1))
    _enc(c, "C-12", assessment_expiry_date=_shift(0))
    _enc(c, "C-13", cmmc_level="level3_dibcac", assessment_expiry_date=None)
    _enc(c, "C-14", cmmc_level="level2_self", assessment_expiry_date=None)
    _enc(c, "C-15", conditional_poam_open=1, conditional_poam_deadline=_shift(-1))
    _enc(c, "C-16", conditional_poam_open=1, conditional_poam_deadline=None)
    _enc(c, "C-17", conditional_poam_open=1, conditional_poam_deadline=_shift(30))
    _enc(c, "C-18", conditional_poam_open=1, conditional_poam_deadline=_shift(0))
    _enc(c, "C-19", disallowed_poam_controls=2)
    _enc(c, "C-20", cmmc_level="level1_self", sprs_submission_date=_shift(-366))
    _enc(c, "C-21", cmmc_level="level1_self", sprs_submission_date=_shift(-365))
    _enc(c, "C-22", sprs_submission_date=_shift(-400))
    _enc(c, "C-23", cmmc_level="level2_self", sprs_submission_date=_shift(-1096))
    _enc(c, "C-24", cmmc_level="level3_dibcac", sprs_submission_date=_shift(-1095))
    _enc(c, "C-25", sprs_submission_date=None)
    _enc(c, "C-26", cmmc_level="level2_self", esp_fedramp_mod_equiv=0)
    _enc(c, "C-27", cmmc_level="level1_self", esp_fedramp_mod_equiv=0)
    _enc(c, "C-28", assessment_expiry_date=_shift(90))
    _enc(c, "C-29", assessment_expiry_date=_shift(91))
    _enc(c, "C-30", sprs_score=109)
    _enc(c, "C-31", contract_id=91150, cmmc_level="level3_dibcac")
    _enc(c, "C-32", contract_id=91151, disallowed_poam_controls=-3, sprs_score=70, annual_affirmation_date=_shift(-500))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["enclave_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_cmmc_sprs_enclaves")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_enclaves"] == 0
    assert s["overall_score"] == 100.0
    assert s["overall_grade"] == "A"
    assert s["cmmc_contract_award_ready"] is False
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["enclaves"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cmmc_sprs_enclaves)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_findings_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "enclaves", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"cmmc_level", "status", "sprs_below_88_only", "affirmation_overdue_only", "contract_id"}
    m = {x["enclave_code"]: x for x in d["enclaves"]}
    n = len(d["enclaves"])
    assert d["summary"]["total_enclaves"] == n == 32
    assert m["C-01"]["status"] == "pass" and m["C-01"]["compliance_score"] == 100.0 and m["C-01"]["finding_codes"] == []
    # annual affirmation (32 CFR 170.22)
    for code in ("C-02", "C-04", "C-05"):
        assert _codes(d, code) == {"annual_affirmation_overdue": "CRITICAL"}, code
        assert m[code]["status"] == "fail" and m[code]["affirmation_overdue"] is True
    assert _codes(d, "C-03") == {} and m["C-03"]["days_since_annual_affirmation"] == 365
    # SPRS below 88 for Level 2/3 only
    assert _codes(d, "C-06") == {"sprs_score_below_conditional": "CRITICAL"} and m["C-06"]["status"] == "fail"
    assert _codes(d, "C-07") == {"sprs_score_below_perfect": "MEDIUM"} and m["C-07"]["status"] == "pass"
    assert _codes(d, "C-08") == {} and m["C-08"]["sprs_below_88"] is True
    # FIPS 140 validated cryptography (NIST SP 800-171 3.13.11)
    assert _codes(d, "C-09") == {"fips_140_crypto_gap": "CRITICAL"}
    assert _codes(d, "C-10") == {}
    # certification assessment validity for C3PAO / DIBCAC levels
    assert _codes(d, "C-11") == {"assessment_expired_or_missing": "CRITICAL"}
    assert _codes(d, "C-12") == {"assessment_expiring_soon": "MEDIUM"} and m["C-12"]["assessment_expired"] is False
    assert _codes(d, "C-13") == {"assessment_expired_or_missing": "CRITICAL"}
    assert _codes(d, "C-14") == {}
    # 180-day conditional POA&M closeout (32 CFR 170.21)
    assert _codes(d, "C-15") == {"conditional_poam_overdue": "CRITICAL"}
    assert _codes(d, "C-16") == {"conditional_poam_overdue": "CRITICAL"}
    assert _codes(d, "C-17") == {"conditional_poam_active": "MEDIUM"}
    assert _codes(d, "C-18") == {"conditional_poam_active": "MEDIUM"}
    assert _codes(d, "C-19") == {"disallowed_poam_controls_open": "CRITICAL"}
    # SPRS submission cadence: 365 days for Level 1, 1095 days for Level 2/3
    assert _codes(d, "C-20") == {"sprs_submission_overdue": "HIGH"} and m["C-20"]["sprs_submission_max_days"] == 365
    assert _codes(d, "C-21") == {} and m["C-21"]["days_since_sprs_submission"] == 365
    assert _codes(d, "C-22") == {} and m["C-22"]["sprs_submission_max_days"] == 1095
    assert _codes(d, "C-23") == {"sprs_submission_overdue": "HIGH"}
    assert _codes(d, "C-24") == {} and m["C-24"]["days_since_sprs_submission"] == 1095
    assert _codes(d, "C-25") == {"sprs_submission_overdue": "HIGH"}
    # ESP FedRAMP Moderate equivalency (32 CFR 170.19)
    assert _codes(d, "C-26") == {"esp_fedramp_gap": "HIGH"}
    assert _codes(d, "C-27") == {}
    assert _codes(d, "C-28") == {"assessment_expiring_soon": "MEDIUM"}
    assert _codes(d, "C-29") == {}
    assert _codes(d, "C-30") == {"sprs_score_below_perfect": "MEDIUM"}
    assert _codes(d, "C-31") == {}
    assert _codes(d, "C-32") == {"annual_affirmation_overdue": "CRITICAL", "sprs_score_below_conditional": "CRITICAL"}
    assert m["C-32"]["disallowed_poam_controls"] == 0 and m["C-32"]["compliance_score"] == 50.0
    for code in ("C-20", "C-23", "C-25", "C-26"):
        assert m[code]["status"] == "warn" and m[code]["compliance_score"] == 88.0, code
    for code in ("C-07", "C-12", "C-17", "C-18", "C-28", "C-30"):
        assert m[code]["status"] == "pass" and m[code]["compliance_score"] == 95.0, code
    for x in d["enclaves"]:
        exp = round(max(0.0, 100.0 - 25.0 * x["critical_findings"] - 12.0 * x["high_findings"] - 5.0 * x["medium_findings"]), 1)
        assert x["compliance_score"] == exp, x["enclave_code"]
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == n
    assert s["fail_count"] == sum(1 for x in d["enclaves"] if x["status"] == "fail")
    assert s["warn_count"] == 4
    assert s["overall_score"] == round(sum(x["compliance_score"] for x in d["enclaves"]) / n, 1)
    assert s["avg_sprs_score"] == round(sum(x["sprs_score"] for x in d["enclaves"]) / n, 1)
    assert s["sprs_below_88_count"] == 3
    assert s["overdue_affirmation_count"] == 4
    assert s["expired_assessment_count"] == 2
    assert s["overdue_conditional_poam_count"] == 2
    assert s["disallowed_poam_total"] == 2
    assert s["fips_gap_count"] == 1
    assert s["esp_equiv_gap_count"] == 1
    assert s["cmmc_contract_award_ready"] is False
    pri = [x["priority"] for x in d["prioritized_remediation"]]
    assert pri == list(range(1, len(pri) + 1))
    sev = [{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}[x["severity"]] for x in d["prioritized_remediation"]]
    assert sev == sorted(sev)
    refs = " ".join(x["citation"] for x in d["standards_references"])
    for rid in ("32 CFR 170.22", "32 CFR 170.21", "32 CFR 170.19", "3.13.11"):
        assert rid in refs


def test_clean_portfolio_ready_and_letter_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enc(c, "K-01")
        _enc(c, "K-02", cmmc_level="level1_self")
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 100.0 and s["overall_grade"] == "A" and s["cmmc_contract_award_ready"] is True
    with conn() as c:
        _reset(c)
        _enc(c, "K-01", sprs_score=100)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 95.0 and s["overall_grade"] == "A" and s["cmmc_contract_award_ready"] is False
    with conn() as c:
        _reset(c)
        _enc(c, "K-01", esp_fedramp_mod_equiv=0)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 88.0 and s["overall_grade"] == "B"
    with conn() as c:
        _reset(c)
        _enc(c, "K-01", fips_140_crypto_validated=0)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 75.0 and s["overall_grade"] == "C" and s["fail_count"] == 1
    with conn() as c:
        _reset(c)
        _enc(c, "K-01", fips_140_crypto_validated=0, esp_fedramp_mod_equiv=0)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 63.0 and s["overall_grade"] == "D"
    with conn() as c:
        _reset(c)
        _enc(c, "K-01", fips_140_crypto_validated=0, sprs_score=50)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 50.0 and s["overall_grade"] == "F"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, cmmc_level="Level3-DIBCAC")
    assert d["filters"]["cmmc_level"] == "level3_dibcac"
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["C-09", "C-13", "C-24", "C-31"]
    d = _get(client, cmmc_level="level1_self")
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["C-08", "C-10", "C-20", "C-21", "C-27"]
    d = _get(client, status="WARN")
    assert d["filters"]["status"] == "warn"
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["C-20", "C-23", "C-25", "C-26"]
    assert {f["enclave_code"] for f in d["findings"]} <= {"C-20", "C-23", "C-25", "C-26"}
    d = _get(client, status="fail")
    assert d["summary"]["fail_count"] == d["summary"]["total_enclaves"] > 0
    d = _get(client, sprs_below_88_only="1")
    assert d["filters"]["sprs_below_88_only"] is True
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["C-06", "C-08", "C-32"]
    d = _get(client, sprs_below_88_only="0")
    assert d["summary"]["total_enclaves"] == 32
    d = _get(client, affirmation_overdue_only="true")
    assert d["filters"]["affirmation_overdue_only"] is True
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["C-02", "C-04", "C-05", "C-32"]
    d = _get(client, contract_id=91150)
    assert d["filters"]["contract_id"] == 91150
    assert [x["enclave_code"] for x in d["enclaves"]] == ["C-31"]
    d = _get(client, cmmc_level="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_enclaves"] == 32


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
        assert body.startswith("# Executive CMMC SPRS")
        for h in ("## Summary", "## Enclaves", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "C-02" in body and "annual_affirmation_overdue" in body
        assert "32 CFR 170.22" in body and "32 CFR 170.21" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass", "cmmc_level": "level3_dibcac"})
    assert "annual_affirmation_overdue" not in r.text and "C-31" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1150", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_idempotent_double_run(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    mod.seed_1150_cmmc_sprs_cui_enclave_demo(s, 1, {})
    mod.seed_1150_cmmc_sprs_cui_enclave_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_cmmc_sprs_enclaves ORDER BY enclave_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["enclave_name"] for r in rows) == sorted([
        "Tactical Weapons CUI Engineering Enclave", "Defense Manufacturing ERP & Shop Floor",
        "Aerospace Telemetry Level-3 Enclave", "Federal Proposal & Pricing CUI Vault",
        "Corporate FCI Basic Boundary", "Classified-Adjacent Software Factory",
    ])
    assert {r["cmmc_level"] for r in rows} <= set(kcontracts.CMMC_SPRS_LEVELS)
    with conn() as app_c:
        _reset(app_c)
        cols = [k for k in rows[0] if k != "id"]
        for r in rows:
            app_c.execute("INSERT INTO k_cmmc_sprs_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                          tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_enclaves"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    for x in d["enclaves"]:
        assert x["recorded_status"] == x["status"], x["enclave_code"]
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1150_cmmc_sprs_cui_enclave_demo(s, org, A)" in main_src
    assert main_src.index("seed_1110_pci_dss_v4_merchant_aoc_demo(s, org, A)") < main_src.index("seed_1150_cmmc_sprs_cui_enclave_demo(s, org, A)")
    td.cleanup()


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("CMMC_SPRS_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1150_cmmc_sprs_cui_enclave_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "cmmc-sprs" in l or "CmmcSprs" in l)
    test_src = (ROOT / "tests/test_v1150_cmmc_sprs_cui_enclave_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "cmmc-sprs-cui-enclave-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "cmmc-sprs-cui-enclave-audit" in (ROOT / "docs/api/README.md").read_text()
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    assert "c.executescript(CMMC_SPRS_SCHEMA)" in src
