"""Tests for v11.10 PCI DSS v4 Merchant & Service-Provider Cardholder Data Environment and AoC Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1110_pci_dss_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/pci-dss-v4-merchant-aoc-audit"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "env_code", "env_name", "merchant_level", "qsa_firm", "aoc_signed_date",
    "aoc_expiry_date", "pan_tokenized_or_p2pe", "cde_segmented_verified", "last_seg_test_date", "last_asv_scan_date",
    "asv_scan_passed", "req_6_4_3_script_inventory", "req_11_6_1_tamper_monitor", "mfa_all_cde_access",
    "open_qsa_remediation_items", "status", "remediation_note", "updated_at",
)
SUMMARY_KEYS = (
    "total_environments", "pass_count", "warn_count", "fail_count", "expired_aoc_count", "failed_or_overdue_asv_count",
    "unsegmented_cde_count", "script_integrity_gap_count", "mfa_gap_count", "open_qsa_items_total",
    "overall_score", "overall_grade", "pci_aoc_ready",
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
    kcontracts.ensure_pci_dss_v4_table()
    c.execute("DELETE FROM k_pci_dss_v4_environments")


def _env(c, code, name="Generic Cardholder Data Environment", **kw):
    row = dict(
        org_id=1, contract_id=None, env_code=code, env_name=name, merchant_level="level1_merchant",
        qsa_firm="Example QSA Firm", aoc_signed_date=_shift(-100), aoc_expiry_date=_shift(265),
        pan_tokenized_or_p2pe=1, cde_segmented_verified=1, last_seg_test_date=_shift(-60),
        last_asv_scan_date=_shift(-30), asv_scan_passed=1, req_6_4_3_script_inventory=1,
        req_11_6_1_tamper_monitor=1, mfa_all_cde_access=1, open_qsa_remediation_items=0,
        status="pass", remediation_note="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_pci_dss_v4_environments(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _env(c, "E-01")
    _env(c, "E-02", aoc_expiry_date=_shift(-1))
    _env(c, "E-03", aoc_expiry_date=None)
    _env(c, "E-04", aoc_expiry_date="not-a-date")
    _env(c, "E-05", aoc_expiry_date=_shift(0))
    _env(c, "E-06", asv_scan_passed=0)
    _env(c, "E-07", mfa_all_cde_access=0)
    _env(c, "E-08", cde_segmented_verified=0)
    _env(c, "E-09", last_asv_scan_date=_shift(-91))
    _env(c, "E-10", last_asv_scan_date=_shift(-90))
    _env(c, "E-11", last_asv_scan_date=None)
    _env(c, "E-12", merchant_level="level1_service_provider", last_seg_test_date=_shift(-181))
    _env(c, "E-13", merchant_level="level2_service_provider", last_seg_test_date=_shift(-180))
    _env(c, "E-14", merchant_level="level2_merchant", last_seg_test_date=_shift(-200))
    _env(c, "E-15", merchant_level="saq_d", last_seg_test_date=_shift(-366))
    _env(c, "E-16", merchant_level="saq_a_ep", last_seg_test_date=_shift(-365))
    _env(c, "E-17", req_6_4_3_script_inventory=0)
    _env(c, "E-18", req_11_6_1_tamper_monitor=0)
    _env(c, "E-19", pan_tokenized_or_p2pe=0)
    _env(c, "E-20", open_qsa_remediation_items=3)
    _env(c, "E-21", aoc_expiry_date=_shift(60))
    _env(c, "E-22", aoc_expiry_date=_shift(61))
    _env(c, "E-23", merchant_level="level2_service_provider", contract_id=91110)
    _env(c, "E-24", merchant_level="saq_a_ep", contract_id=91111, last_asv_scan_date=_shift(-120))
    _env(c, "E-25", open_qsa_remediation_items=-4, last_seg_test_date="bad")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["env_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_pci_dss_v4_environments")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_environments"] == 0
    assert s["overall_score"] == 100.0
    assert s["overall_grade"] == "A"
    assert s["pci_aoc_ready"] is False
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["environments"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_pci_dss_v4_environments)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_findings_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "environments", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"merchant_level", "status", "expired_aoc_only", "asv_overdue_only", "contract_id"}
    m = {x["env_code"]: x for x in d["environments"]}
    n = len(d["environments"])
    assert d["summary"]["total_environments"] == n == 25
    assert m["E-01"]["status"] == "pass" and m["E-01"]["compliance_score"] == 100.0 and m["E-01"]["finding_codes"] == []
    for code in ("E-02", "E-03", "E-04"):
        assert _codes(d, code) == {"aoc_expired_or_missing": "CRITICAL"}, code
        assert m[code]["status"] == "fail" and m[code]["aoc_expired"] is True
    assert _codes(d, "E-05") == {"aoc_expiring_soon": "MEDIUM"} and m["E-05"]["status"] == "pass" and m["E-05"]["aoc_expired"] is False
    assert _codes(d, "E-06") == {"asv_scan_failed": "CRITICAL"}
    assert _codes(d, "E-07") == {"mfa_cde_gap": "CRITICAL"}
    assert _codes(d, "E-08") == {"cde_segmentation_unverified": "CRITICAL"}
    for code in ("E-06", "E-07", "E-08"):
        assert m[code]["status"] == "fail" and m[code]["compliance_score"] == 75.0
    assert _codes(d, "E-09") == {"asv_scan_overdue": "HIGH"} and m["E-09"]["days_since_asv_scan"] == 91
    assert _codes(d, "E-10") == {} and m["E-10"]["days_since_asv_scan"] == 90
    assert _codes(d, "E-11") == {"asv_scan_overdue": "HIGH"}
    # segmentation cadence: 180 days for service providers (Req 11.4.6), 365 days for merchant and SAQ tiers
    assert _codes(d, "E-12") == {"segmentation_test_overdue": "HIGH"} and m["E-12"]["segmentation_test_max_days"] == 180
    assert _codes(d, "E-13") == {} and m["E-13"]["days_since_seg_test"] == 180
    assert _codes(d, "E-14") == {} and m["E-14"]["segmentation_test_max_days"] == 365
    assert _codes(d, "E-15") == {"segmentation_test_overdue": "HIGH"}
    assert _codes(d, "E-16") == {} and m["E-16"]["days_since_seg_test"] == 365
    assert _codes(d, "E-25") == {"segmentation_test_overdue": "HIGH"}
    assert m["E-25"]["open_qsa_remediation_items"] == 0
    for code in ("E-09", "E-11", "E-12", "E-15", "E-17", "E-18", "E-25"):
        assert m[code]["status"] == "warn" and m[code]["compliance_score"] == 88.0, code
    assert _codes(d, "E-17") == {"script_inventory_missing": "HIGH"}
    assert _codes(d, "E-18") == {"tamper_monitor_missing": "HIGH"}
    assert _codes(d, "E-19") == {"pan_not_tokenized": "MEDIUM"}
    assert _codes(d, "E-20") == {"open_qsa_remediation_items": "MEDIUM"}
    assert _codes(d, "E-21") == {"aoc_expiring_soon": "MEDIUM"}
    assert _codes(d, "E-22") == {}
    for code in ("E-19", "E-20", "E-21"):
        assert m[code]["status"] == "pass" and m[code]["compliance_score"] == 95.0
    for x in d["environments"]:
        exp = round(max(0.0, 100.0 - 25.0 * x["critical_findings"] - 12.0 * x["high_findings"] - 5.0 * x["medium_findings"]), 1)
        assert x["compliance_score"] == exp, x["env_code"]
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == n
    assert (s["fail_count"], s["warn_count"]) == (6, 8)
    assert s["overall_score"] == round(sum(x["compliance_score"] for x in d["environments"]) / n, 1)
    assert s["expired_aoc_count"] == 3
    assert s["failed_or_overdue_asv_count"] == 4
    assert s["unsegmented_cde_count"] == 1
    assert s["script_integrity_gap_count"] == 2
    assert s["mfa_gap_count"] == 1
    assert s["open_qsa_items_total"] == 3
    assert s["pci_aoc_ready"] is False
    pri = [x["priority"] for x in d["prioritized_remediation"]]
    assert pri == list(range(1, len(pri) + 1))
    sev = [{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}[x["severity"]] for x in d["prioritized_remediation"]]
    assert sev == sorted(sev)
    refs = " ".join(x["citation"] for x in d["standards_references"])
    for rid in ("Req 6.4.3", "Req 8.4.2", "Req 11.3.2", "Req 11.4.6", "Req 11.6.1"):
        assert rid in refs


def test_clean_portfolio_ready_and_letter_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _env(c, "C-01")
        _env(c, "C-02", merchant_level="level1_service_provider")
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 100.0 and s["overall_grade"] == "A" and s["pci_aoc_ready"] is True
    with conn() as c:
        _reset(c)
        _env(c, "C-01", pan_tokenized_or_p2pe=0)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 95.0 and s["overall_grade"] == "A" and s["pci_aoc_ready"] is False
    with conn() as c:
        _reset(c)
        _env(c, "C-01", req_6_4_3_script_inventory=0)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 88.0 and s["overall_grade"] == "B"
    with conn() as c:
        _reset(c)
        _env(c, "C-01", mfa_all_cde_access=0)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 75.0 and s["overall_grade"] == "C" and s["fail_count"] == 1
    with conn() as c:
        _reset(c)
        _env(c, "C-01", mfa_all_cde_access=0, req_6_4_3_script_inventory=0)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 63.0 and s["overall_grade"] == "D"
    with conn() as c:
        _reset(c)
        _env(c, "C-01", mfa_all_cde_access=0, asv_scan_passed=0)
    s = _get(TestClient(fastapi_app))["summary"]
    assert s["overall_score"] == 50.0 and s["overall_grade"] == "F"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, merchant_level="Level1-Service-Provider")
    assert d["filters"]["merchant_level"] == "level1_service_provider"
    assert [x["env_code"] for x in d["environments"]] == ["E-12"]
    d = _get(client, merchant_level="saq_a_ep")
    assert sorted(x["env_code"] for x in d["environments"]) == ["E-16", "E-24"]
    d = _get(client, status="FAIL")
    assert d["filters"]["status"] == "fail"
    assert sorted(x["env_code"] for x in d["environments"]) == ["E-02", "E-03", "E-04", "E-06", "E-07", "E-08"]
    assert {f["env_code"] for f in d["findings"]} <= {"E-02", "E-03", "E-04", "E-06", "E-07", "E-08"}
    d = _get(client, status="warn")
    assert d["summary"]["warn_count"] == 8 and d["summary"]["total_environments"] == 8
    d = _get(client, expired_aoc_only="1")
    assert d["filters"]["expired_aoc_only"] is True
    assert sorted(x["env_code"] for x in d["environments"]) == ["E-02", "E-03", "E-04"]
    d = _get(client, expired_aoc_only="0")
    assert d["summary"]["total_environments"] == 25
    d = _get(client, asv_overdue_only="true")
    assert d["filters"]["asv_overdue_only"] is True
    assert sorted(x["env_code"] for x in d["environments"]) == ["E-09", "E-11", "E-24"]
    d = _get(client, contract_id=91110)
    assert d["filters"]["contract_id"] == 91110
    assert [x["env_code"] for x in d["environments"]] == ["E-23"]
    d = _get(client, merchant_level="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_environments"] == 25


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
        assert body.startswith("# Executive PCI DSS v4")
        for h in ("## Summary", "## Environments", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "E-02" in body and "aoc_expired_or_missing" in body
        assert "Req 8.4.2" in body and "Req 11.4.6" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass", "merchant_level": "level2_service_provider"})
    assert "aoc_expired_or_missing" not in r.text and "E-23" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1110", ROOT / "scripts" / "seed_full_demo.py")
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
    mod.seed_1110_pci_dss_v4_merchant_aoc_demo(s, 1, {})
    mod.seed_1110_pci_dss_v4_merchant_aoc_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_pci_dss_v4_environments ORDER BY env_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["env_name"] for r in rows) == sorted([
        "Primary E-Commerce Checkout CDE", "Payment Gateway Service-Provider Core", "Call-Center IVR & Moto Payments",
        "Retail POS Tokenized Fleet", "B2B Recurring Billing Portal", "Mobile Wallet Token Vault",
    ])
    assert {r["merchant_level"] for r in rows} <= set(kcontracts.PCI_DSS_V4_LEVELS)
    with conn() as app_c:
        _reset(app_c)
        cols = [k for k in rows[0] if k != "id"]
        for r in rows:
            app_c.execute("INSERT INTO k_pci_dss_v4_environments(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                          tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_environments"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    for x in d["environments"]:
        assert x["recorded_status"] == x["status"], x["env_code"]
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1110_pci_dss_v4_merchant_aoc_demo(s, org, A)" in main_src
    assert main_src.index("seed_1090_hipaa_hitech_baa_phi_demo(s, org, A)") < main_src.index("seed_1110_pci_dss_v4_merchant_aoc_demo(s, org, A)")
    td.cleanup()


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("PCI_DSS_V4_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1110_pci_dss_v4_merchant_aoc_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "pci-dss-v4" in l or "PciDssV4" in l)
    test_src = (ROOT / "tests/test_v1110_pci_dss_v4_merchant_aoc_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "pci-dss-v4-merchant-aoc-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "pci-dss-v4-merchant-aoc-audit" in (ROOT / "docs/api/README.md").read_text()
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    assert "c.executescript(PCI_DSS_V4_SCHEMA)" in src
