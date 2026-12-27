"""Tests for v24.80 Enterprise GovCon Prompt Payment Act (FAR 32.905 / FAR 52.232-25), WAWF / iRAPT Electronic Invoicing (DFARS 252.232-7003 / 7006) & Late-Payment Interest Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2480_wawf_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far329-wawf-prompt-pay-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_wawf_prompt_pay_invoices"
COLUMNS = (
    "id", "org_id", "invoice_code", "contract_number", "clin_acrn_ref", "invoice_type", "invoice_amount_usd",
    "wawf_electronic_submitted", "proper_invoice_fields_ok", "clin_acrn_funding_matched", "dd250_acceptance_signed",
    "payment_due_date", "paid_flag", "interest_rate_annual_pct", "billing_owner", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_invoices", "compliant_count", "at_risk_count", "non_compliant_count", "combo_2n1_count",
    "cost_voucher_count", "progress_pay_count", "commercial_ffp_count", "overdue_invoice_count",
    "defective_invoice_count", "clin_mismatch_count", "dd250_pending_count", "total_invoiced_usd",
    "overdue_receivable_usd", "total_accrued_interest_usd", "overall_readiness_pct", "overall_status", "far_clauses",
)
SEED_CODES = ["WAF-01", "WAF-02", "WAF-03", "WAF-04", "WAF-05", "WAF-06"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _interest(amount, rate, days):
    return round(amount * (rate / 100.0) * (days / 365.0), 2)


def _reset(c):
    kcontracts.ensure_govcon_wawf_prompt_pay_invoices_table()
    c.execute("DELETE FROM k_govcon_wawf_prompt_pay_invoices")


def _inv(c, code, **kw):
    row = dict(
        org_id=1, invoice_code=code, contract_number="DEMO-TEST-26-C-0001", clin_acrn_ref="CLIN 0001 / ACRN AA",
        invoice_type="COMMERCIAL_FFP", invoice_amount_usd=100000.0, wawf_electronic_submitted=1,
        proper_invoice_fields_ok=1, clin_acrn_funding_matched=1, dd250_acceptance_signed=1,
        payment_due_date=_ahead(30), paid_flag=0, interest_rate_annual_pct=4.875,
        billing_owner="Generic Billing Analyst", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["invoices"] if p["invoice_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2480_wawf", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_wawf_prompt_pay_invoices(s, 1, {})


def test_empty_org_returns_zero_invoices(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_wawf_prompt_pay_invoices)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_wawf_prompt_pay_invoices)").fetchall()]
        assert "ux_k_govcon_wawf_prompt_pay_invoices_org_code" in idx
        _inv(c, "UNIQ-01")
        try:
            _inv(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _inv(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["invoices"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_invoices"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    assert sm["total_invoiced_usd"] == 0 and sm["overdue_receivable_usd"] == 0
    assert sm["total_accrued_interest_usd"] == 0
    assert sm["combo_2n1_count"] == 0 and sm["cost_voucher_count"] == 0
    assert sm["progress_pay_count"] == 0 and sm["commercial_ffp_count"] == 0
    assert sm["overdue_invoice_count"] == 0 and sm["defective_invoice_count"] == 0
    assert sm["clin_mismatch_count"] == 0 and sm["dd250_pending_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR 32.905" in refs and "FAR 52.232-25" in refs
    assert "DFARS 252.232-7003" in refs and "DFARS 252.232-7006" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math_and_accrued_interest(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["invoice_code"] for p in d["invoices"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_invoices"] == 6
    p1, p2 = _one(d, "WAF-01"), _one(d, "WAF-02")
    assert _codes(p1) == set() and p1["invoice_type"] == "COMMERCIAL_FFP" and p1["paid_flag"] == 1
    assert _codes(p2) == set() and p2["invoice_type"] == "COMBO_2N1" and p2["paid_flag"] == 1
    assert p1["compliance_status"] == "compliant" and p2["compliance_status"] == "compliant"
    assert p1["risk_score"] == 0 and p1["days_overdue"] == 0 and p1["accrued_interest_usd"] == 0
    p3 = _one(d, "WAF-03")
    assert _codes(p3) == {"prompt_payment_overdue"} and p3["invoice_type"] == "COST_VOUCHER"
    assert p3["paid_flag"] == 0 and p3["days_overdue"] == 18
    exp_int = _interest(310000.00, 4.875, 18)
    assert p3["accrued_interest_usd"] == exp_int and exp_int > 0
    assert p3["risk_score"] == 35 and p3["compliance_status"] == "non_compliant"
    assert any(f["clause_ref"].startswith("FAR 52.232-25") for f in p3["findings"])
    p4 = _one(d, "WAF-04")
    assert _codes(p4) == {"clin_acrn_funding_mismatch", "dd250_acceptance_pending"}
    assert p4["invoice_type"] == "PROGRESS_PAY" and p4["clin_acrn_funding_matched"] == 0
    assert p4["dd250_acceptance_signed"] == 0
    assert p4["risk_score"] == 50 and p4["compliance_status"] == "non_compliant"
    p5 = _one(d, "WAF-05")
    assert _codes(p5) == {"wawf_electronic_submission_missing", "proper_invoice_defective"}
    assert p5["invoice_type"] == "COMBO_2N1" and p5["wawf_electronic_submitted"] == 0
    assert p5["proper_invoice_fields_ok"] == 0
    assert p5["risk_score"] == 60 and p5["compliance_status"] == "non_compliant"
    p6 = _one(d, "WAF-06")
    assert _codes(p6) == {"prompt_payment_due_soon"} and p6["days_until_payment_due"] == 5
    assert p6["invoice_type"] == "COST_VOUCHER" and p6["days_overdue"] == 0
    assert p6["risk_score"] == 10 and p6["compliance_status"] == "at_risk"
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["combo_2n1_count"] == 2 and sm["cost_voucher_count"] == 2
    assert sm["progress_pay_count"] == 1 and sm["commercial_ffp_count"] == 1
    assert sm["overdue_invoice_count"] == 1 and sm["defective_invoice_count"] == 1
    assert sm["clin_mismatch_count"] == 1 and sm["dd250_pending_count"] == 1
    assert sm["total_invoiced_usd"] == 1403500.00
    assert sm["overdue_receivable_usd"] == 310000.00
    assert sm["total_accrued_interest_usd"] == exp_int
    assert sm["overall_readiness_pct"] == round((100 + 100 + 65 + 50 + 40 + 90) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_wawf_prompt_pay_invoices(s, org, A)\n" in src
    assert "        seed_govcon_ctip_compliance_plans(s, org, A)\n" in src


def test_invoice_type_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, invoice_type="cost_voucher")
    assert [p["invoice_code"] for p in d["invoices"]] == ["WAF-03", "WAF-06"]
    assert d["filters"]["invoice_type"] == "COST_VOUCHER" and d["summary"]["cost_voucher_count"] == 2
    d = _get(client, invoice_type="combo-2n1")
    assert [p["invoice_code"] for p in d["invoices"]] == ["WAF-02", "WAF-05"]
    d = _get(client, invoice_type="PROGRESS PAY")
    assert [p["invoice_code"] for p in d["invoices"]] == ["WAF-04"]
    d = _get(client, invoice_type="commercial_ffp")
    assert [p["invoice_code"] for p in d["invoices"]] == ["WAF-01"]
    d = _get(client, status="non_compliant")
    assert [p["invoice_code"] for p in d["invoices"]] == ["WAF-03", "WAF-04", "WAF-05"]
    assert d["summary"]["total_invoices"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, status="at-risk")
    assert [p["invoice_code"] for p in d["invoices"]] == ["WAF-06"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="compliant")
    assert [p["invoice_code"] for p in d["invoices"]] == ["WAF-01", "WAF-02"]
    d = _get(client, invoice_type="COST_VOUCHER", status="at_risk")
    assert [p["invoice_code"] for p in d["invoices"]] == ["WAF-06"]
    d = _get(client, invoice_type="bogus", status="bogus")
    assert d["summary"]["total_invoices"] == 6 and d["filters"] == {"invoice_type": None, "status": None}


def test_non_wawf_electronic_submission(monkeypatch):
    with conn() as c:
        _reset(c)
        _inv(c, "WAWF-MISS", wawf_electronic_submitted=0)
        _inv(c, "WAWF-MISS-PAID", wawf_electronic_submitted=0, paid_flag=1)
        _inv(c, "WAWF-OK", wawf_electronic_submitted=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("WAWF-MISS", "WAWF-MISS-PAID"):
        x = _one(d, code)
        assert _codes(x) == {"wawf_electronic_submission_missing"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30, code
        assert x["findings"][0]["clause_ref"].startswith("DFARS 252.232-7003")
    assert _codes(_one(d, "WAWF-OK")) == set()
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["compliant_count"] == 1


def test_defective_proper_invoice_fields(monkeypatch):
    with conn() as c:
        _reset(c)
        _inv(c, "DEF-01", proper_invoice_fields_ok=0, invoice_type="COST_VOUCHER")
        _inv(c, "DEF-02", proper_invoice_fields_ok=0, wawf_electronic_submitted=0)
        _inv(c, "DEF-OK", proper_invoice_fields_ok=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "DEF-01")
    assert _codes(x) == {"proper_invoice_defective"} and x["risk_score"] == 30
    assert x["compliance_status"] == "non_compliant"
    assert x["findings"][0]["clause_ref"].startswith("FAR 32.905")
    y = _one(d, "DEF-02")
    assert _codes(y) == {"proper_invoice_defective", "wawf_electronic_submission_missing"}
    assert y["risk_score"] == 60 and y["compliance_status"] == "non_compliant"
    assert _codes(_one(d, "DEF-OK")) == set()
    assert d["summary"]["defective_invoice_count"] == 2


def test_clin_acrn_funding_mismatch(monkeypatch):
    with conn() as c:
        _reset(c)
        _inv(c, "CLIN-BAD", clin_acrn_funding_matched=0, invoice_type="PROGRESS_PAY")
        _inv(c, "CLIN-OK", clin_acrn_funding_matched=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "CLIN-BAD")
    assert _codes(x) == {"clin_acrn_funding_mismatch"} and x["risk_score"] == 30
    assert x["compliance_status"] == "non_compliant"
    assert x["findings"][0]["clause_ref"].startswith("DFARS 252.232-7006")
    assert _codes(_one(d, "CLIN-OK")) == set()
    assert d["summary"]["clin_mismatch_count"] == 1


def test_dd250_acceptance_pending_only_when_unpaid(monkeypatch):
    with conn() as c:
        _reset(c)
        _inv(c, "DD-PEND", dd250_acceptance_signed=0, paid_flag=0)
        _inv(c, "DD-PAID", dd250_acceptance_signed=0, paid_flag=1)
        _inv(c, "DD-OK", dd250_acceptance_signed=1, paid_flag=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "DD-PEND")
    assert _codes(x) == {"dd250_acceptance_pending"} and x["risk_score"] == 20
    assert x["compliance_status"] == "non_compliant"
    assert _codes(_one(d, "DD-PAID")) == set()
    assert _codes(_one(d, "DD-OK")) == set()
    assert d["summary"]["dd250_pending_count"] == 1
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["compliant_count"] == 2


def test_overdue_vs_due_soon_vs_paid(monkeypatch):
    with conn() as c:
        _reset(c)
        _inv(c, "DUE-OVERDUE", payment_due_date=_ahead(-1), invoice_amount_usd=365000.0, interest_rate_annual_pct=5.0)
        _inv(c, "DUE-TODAY", payment_due_date=_ahead(0))
        _inv(c, "DUE-10", payment_due_date=_ahead(10))
        _inv(c, "DUE-11", payment_due_date=_ahead(11))
        _inv(c, "DUE-PAID-LATE", payment_due_date=_ahead(-40), paid_flag=1)
        _inv(c, "DUE-NONE", payment_due_date=None)
        _inv(c, "DUE-BAD", payment_due_date="not-a-date")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    o = _one(d, "DUE-OVERDUE")
    assert _codes(o) == {"prompt_payment_overdue"} and o["days_overdue"] == 1
    assert o["accrued_interest_usd"] == _interest(365000.0, 5.0, 1) == 50.0
    assert o["compliance_status"] == "non_compliant" and o["risk_score"] == 35
    t = _one(d, "DUE-TODAY")
    assert _codes(t) == {"prompt_payment_due_soon"} and t["compliance_status"] == "at_risk"
    assert t["days_overdue"] == 0 and t["accrued_interest_usd"] == 0
    assert _codes(_one(d, "DUE-10")) == {"prompt_payment_due_soon"}
    for code in ("DUE-11", "DUE-PAID-LATE", "DUE-NONE", "DUE-BAD"):
        x = _one(d, code)
        assert _codes(x) == set(), code
        assert x["days_overdue"] == 0 and x["accrued_interest_usd"] == 0, code
        assert x["compliance_status"] == "compliant", code
    sm = d["summary"]
    assert sm["overdue_invoice_count"] == 1 and sm["overdue_receivable_usd"] == 365000.0
    assert sm["total_accrued_interest_usd"] == 50.0
    assert sm["at_risk_count"] == 2 and sm["non_compliant_count"] == 1 and sm["compliant_count"] == 4
    assert sm["overall_status"] == "non_compliant"


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _inv(c, "ORG1-01", invoice_amount_usd=100.0)
        _inv(c, "ORG2-01", org_id=2, invoice_amount_usd=5000.0)
        _inv(c, "ORG2-02", org_id=2, invoice_amount_usd=2500.0, payment_due_date=_ahead(-10))
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["invoice_code"] for p in d1["invoices"]] == ["ORG1-01"] and d1["org_id"] == 1
    assert d1["summary"]["total_invoiced_usd"] == 100.0
    assert d1["summary"]["overdue_invoice_count"] == 0
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["invoice_code"] for p in d2["invoices"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["invoices"])
    assert d2["summary"]["total_invoiced_usd"] == 7500.0
    assert d2["summary"]["overdue_invoice_count"] == 1
    assert d2["summary"]["overdue_receivable_usd"] == 2500.0
    assert d2["summary"]["total_accrued_interest_usd"] == _interest(2500.0, 4.875, 10)
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["invoices"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["invoices"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
