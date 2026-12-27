"""Tests for the 27.0.0-beta.1 v28 Enterprise Certification Pack SAM.gov debarment, FAR 31 cost allowability, WAWF prompt pay, bid protest and limitation of funds rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2510_"))

import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v28_sam_far31_wawf_protest_lof_rollups"
GROUPS = {
    "far94_debarment_sam": ("total_checks", "active_exclusion_count", "sam_inactive_count",
                            "responsibility_cert_gap_count", "subtier_screening_gap_count",
                            "total_contract_value_usd"),
    "far31_cost_allowability": ("total_pools", "segregation_gap_count", "exec_comp_gap_count",
                                "lobbying_alcohol_gap_count", "total_unallowable_usd",
                                "total_expressly_unallowable_usd"),
    "far329_wawf_prompt_pay": ("total_invoices", "wawf_submission_gap_count", "proper_invoice_gap_count",
                               "unpaid_invoice_count", "total_invoice_amount_usd"),
    "far331_bid_protest": ("total_cases", "debrief_gap_count", "cica_stay_active_count",
                           "admin_record_gap_count", "corrective_action_open_count", "total_contract_value_usd"),
    "far3222_lof_burn": ("total_watches", "ceiling_breach_count", "at_risk_work_count", "co_notice_sent_count",
                         "total_funded_ceiling_usd", "total_cumulative_cost_usd"),
}
USD_KEYS = ("total_contract_value_usd", "total_unallowable_usd", "total_expressly_unallowable_usd",
            "total_invoice_amount_usd", "total_funded_ceiling_usd", "total_cumulative_cost_usd")
ENDPOINTS = {
    "far94_debarment_sam": "/api/v1/contracts/govcon-far94-debarment-sam-audit",
    "far31_cost_allowability": "/api/v1/contracts/govcon-far31-cost-allowability-audit",
    "far329_wawf_prompt_pay": "/api/v1/contracts/govcon-far329-wawf-prompt-pay-audit",
    "far331_bid_protest": "/api/v1/contracts/govcon-far331-bid-protest-audit",
    "far3222_lof_burn": "/api/v1/contracts/govcon-far3222-lof-burn-audit",
}
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v22_milestone": "23.0.0-beta.1",
    "v23_milestone": "23.5.0-beta.1",
    "v24_milestone": "24.0.0-beta.1",
    "v25_milestone": "24.5.0-beta.1",
    "v26_milestone": "25.5.0-beta.1",
    "v27_milestone": "26.5.0-beta.1",
    "cert_pack_version": "v6",
}
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "virgin" + "ia", "at" + "os",
)

TABLE_NAMES = {
    "sam": "k_govcon_debarment_sam_checks",
    "far31": "k_govcon_far31_cost_allowability",
    "wawf": "k_govcon_wawf_prompt_pay_invoices",
    "protest": "k_govcon_bid_protest_cases",
    "lof": "k_govcon_lof_burn_rate_watches",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    "sam": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_debarment_sam_checks'",
        "rows": "SELECT * FROM k_govcon_debarment_sam_checks",
        "drop": "DROP TABLE IF EXISTS k_govcon_debarment_sam_checks",
        "clear": "DELETE FROM k_govcon_debarment_sam_checks",
        "insert": "INSERT INTO k_govcon_debarment_sam_checks(org_id, check_code, entity_name, uei_code, cage_code, "
                  "entity_role, contract_value_usd, sam_registration_active, active_exclusion_hit, "
                  "far52209_5_cert_current, subtier_screening_verified, compliance_owner) "
                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "far31": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_far31_cost_allowability'",
        "rows": "SELECT * FROM k_govcon_far31_cost_allowability",
        "drop": "DROP TABLE IF EXISTS k_govcon_far31_cost_allowability",
        "clear": "DELETE FROM k_govcon_far31_cost_allowability",
        "insert": "INSERT INTO k_govcon_far31_cost_allowability(org_id, pool_code, cost_pool_name, gl_account_code, "
                  "cost_category, pool_total_usd, unallowable_amount_usd, expressly_unallowable_usd, "
                  "segregated_gl_verified, exec_comp_cap_compliant, lobbying_alcohol_scrubbed, controller_owner) "
                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "wawf": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_wawf_prompt_pay_invoices'",
        "rows": "SELECT * FROM k_govcon_wawf_prompt_pay_invoices",
        "drop": "DROP TABLE IF EXISTS k_govcon_wawf_prompt_pay_invoices",
        "clear": "DELETE FROM k_govcon_wawf_prompt_pay_invoices",
        "insert": "INSERT INTO k_govcon_wawf_prompt_pay_invoices(org_id, invoice_code, contract_number, clin_acrn_ref, "
                  "invoice_type, invoice_amount_usd, wawf_electronic_submitted, proper_invoice_fields_ok, "
                  "paid_flag, billing_owner) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "protest": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_bid_protest_cases'",
        "rows": "SELECT * FROM k_govcon_bid_protest_cases",
        "drop": "DROP TABLE IF EXISTS k_govcon_bid_protest_cases",
        "clear": "DELETE FROM k_govcon_bid_protest_cases",
        "insert": "INSERT INTO k_govcon_bid_protest_cases(org_id, case_code, solicitation_number, program_name, "
                  "protest_forum, role_side, contract_value_usd, debrief_requested_timely, cica_stay_active, "
                  "admin_record_preserved, corrective_action_open, capture_legal_owner) "
                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
    "lof": {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='k_govcon_lof_burn_rate_watches'",
        "rows": "SELECT * FROM k_govcon_lof_burn_rate_watches",
        "drop": "DROP TABLE IF EXISTS k_govcon_lof_burn_rate_watches",
        "clear": "DELETE FROM k_govcon_lof_burn_rate_watches",
        "insert": "INSERT INTO k_govcon_lof_burn_rate_watches(org_id, watch_code, contract_number, program_name, "
                  "funding_type, funded_ceiling_usd, cumulative_cost_usd, monthly_burn_usd, co_notice_sent, "
                  "at_risk_work_authorized, program_finance_owner) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    },
}
# Full registers used only when an auditor is not provisioned yet on this branch.
STANDIN_DDL = {
    "sam": ("CREATE TABLE IF NOT EXISTS k_govcon_debarment_sam_checks ("
             "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, check_code TEXT NOT NULL, "
             "entity_name TEXT NOT NULL, uei_code TEXT NOT NULL, cage_code TEXT NOT NULL, "
             "entity_role TEXT NOT NULL, contract_value_usd REAL NOT NULL, "
             "sam_registration_active INTEGER NOT NULL DEFAULT 1, sam_renewal_due_date TEXT, "
             "active_exclusion_hit INTEGER NOT NULL DEFAULT 0, far52209_5_cert_current INTEGER NOT NULL DEFAULT 1, "
             "tax_felony_cert_current INTEGER NOT NULL DEFAULT 1, subtier_screening_verified INTEGER NOT NULL DEFAULT 1, "
             "co_waiver_on_file INTEGER NOT NULL DEFAULT 0, compliance_owner TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
    "far31": ("CREATE TABLE IF NOT EXISTS k_govcon_far31_cost_allowability ("
              "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, pool_code TEXT NOT NULL, "
              "cost_pool_name TEXT NOT NULL, gl_account_code TEXT NOT NULL, cost_category TEXT NOT NULL, "
              "pool_total_usd REAL NOT NULL, unallowable_amount_usd REAL NOT NULL DEFAULT 0, "
              "expressly_unallowable_usd REAL NOT NULL DEFAULT 0, segregated_gl_verified INTEGER NOT NULL DEFAULT 1, "
              "exec_comp_cap_compliant INTEGER NOT NULL DEFAULT 1, lobbying_alcohol_scrubbed INTEGER NOT NULL DEFAULT 1, "
              "dcaa_penalty_waiver_on_file INTEGER NOT NULL DEFAULT 0, monthly_scrub_due_date TEXT, "
              "controller_owner TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
    "wawf": ("CREATE TABLE IF NOT EXISTS k_govcon_wawf_prompt_pay_invoices ("
             "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, invoice_code TEXT NOT NULL, "
             "contract_number TEXT NOT NULL, clin_acrn_ref TEXT NOT NULL, invoice_type TEXT NOT NULL, "
             "invoice_amount_usd REAL NOT NULL, wawf_electronic_submitted INTEGER NOT NULL DEFAULT 1, "
             "proper_invoice_fields_ok INTEGER NOT NULL DEFAULT 1, clin_acrn_funding_matched INTEGER NOT NULL DEFAULT 1, "
             "dd250_acceptance_signed INTEGER NOT NULL DEFAULT 1, payment_due_date TEXT, "
             "paid_flag INTEGER NOT NULL DEFAULT 0, interest_rate_annual_pct REAL NOT NULL DEFAULT 4.875, "
             "billing_owner TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
    "protest": ("CREATE TABLE IF NOT EXISTS k_govcon_bid_protest_cases ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, case_code TEXT NOT NULL, "
                "solicitation_number TEXT NOT NULL, program_name TEXT NOT NULL, protest_forum TEXT NOT NULL, "
                "role_side TEXT NOT NULL, contract_value_usd REAL NOT NULL, "
                "debrief_requested_timely INTEGER NOT NULL DEFAULT 1, cica_stay_deadline_date TEXT, "
                "cica_stay_active INTEGER NOT NULL DEFAULT 0, protective_order_counsel_ready INTEGER NOT NULL DEFAULT 1, "
                "admin_record_preserved INTEGER NOT NULL DEFAULT 1, corrective_action_open INTEGER NOT NULL DEFAULT 0, "
                "case_closed INTEGER NOT NULL DEFAULT 0, capture_legal_owner TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
    "lof": ("CREATE TABLE IF NOT EXISTS k_govcon_lof_burn_rate_watches ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, watch_code TEXT NOT NULL, "
            "contract_number TEXT NOT NULL, program_name TEXT NOT NULL, funding_type TEXT NOT NULL, "
            "funded_ceiling_usd REAL NOT NULL, cumulative_cost_usd REAL NOT NULL, monthly_burn_usd REAL NOT NULL, "
            "notification_threshold_pct REAL NOT NULL DEFAULT 75.0, co_notice_sent INTEGER NOT NULL DEFAULT 0, "
            "incremental_mod_pending INTEGER NOT NULL DEFAULT 0, at_risk_work_authorized INTEGER NOT NULL DEFAULT 0, "
            "pop_end_date TEXT, program_finance_owner TEXT NOT NULL, notes TEXT, updated_at TEXT)"),
}


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


class _NoCtxClient:
    """Plain client without a lifespan context, so auditor start-up hooks never re-provision dropped registers."""

    def get(self, *a, **kw):
        return TestClient(fastapi_app).get(*a, **kw)


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _exists(c, name):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def _snapshot():
    saved = {}
    with conn() as c:
        for k, s in SQL.items():
            row = c.execute(s["ddl"]).fetchone()
            saved[k] = (row[0] if row else None,
                        [dict(r) for r in c.execute(s["rows"]).fetchall()] if row else [])
    return saved


def _restore(saved):
    with conn() as c:
        for k, (sql, rows) in saved.items():
            c.execute(SQL[k]["drop"])
            if sql:
                c.execute(sql)
                for r in rows:
                    cols = list(r)
                    stmt = ("INSERT INTO " + TABLE_NAMES[k] + "(" + ", ".join(cols) + ") VALUES("
                            + ", ".join("?" for _ in cols) + ")")
                    c.execute(stmt, [r[x] for x in cols])


def _reset():
    with conn() as c:
        for k in TABLE_NAMES:
            if not _exists(c, TABLE_NAMES[k]):
                c.execute(STANDIN_DDL[k])
        for s in SQL.values():
            c.execute(s["clear"])


def _insert(org, tag, sam_active, exclusion, resp_cert, subtier, sam_value,
            seg, exec_ok, lob, unallow, express,
            wawf_ok, proper, paid, invoice,
            debrief, stay, admin, corrective, protest_value,
            ceiling, cost, notice, at_risk):
    with conn() as c:
        c.execute(SQL["sam"]["insert"], (org, f"SAM-{tag}", "Entity " + tag, "UEI" + tag, "CAGE" + tag,
                                       "PRIME_ENTITY", sam_value, sam_active, exclusion, resp_cert, subtier,
                                       "Screening lead"))
        c.execute(SQL["far31"]["insert"], (org, f"FCA-{tag}", "Pool " + tag, "GL-" + tag, "FRINGE", 10000.0,
                                         unallow, express, seg, exec_ok, lob, "Controller"))
        c.execute(SQL["wawf"]["insert"], (org, f"WAF-{tag}", f"CN-{tag}", "CLIN 0001", "COMMERCIAL_FFP", invoice,
                                        wawf_ok, proper, paid, "Billing analyst"))
        c.execute(SQL["protest"]["insert"], (org, f"PRO-{tag}", f"SOL-{tag}", "Program " + tag, "GAO", "PROTESTER",
                                           protest_value, debrief, stay, admin, corrective, "Capture counsel"))
        c.execute(SQL["lof"]["insert"], (org, f"LOF-{tag}", f"CN-{tag}", "Program " + tag, "INCREMENTAL_LOF",
                                       ceiling, cost, 1000.0, notice, at_risk, "Program finance"))


def _seed_two_orgs():
    # org 1: three rows per register, one gap of each kind
    _insert(1, "A", 0, 1, 1, 1, 1000.5, 0, 1, 1, 100.5, 50.25, 0, 1, 0, 1000.5, 0, 1, 1, 0, 1000.5,
            1000.0, 1500.0, 1, 1)
    _insert(1, "B", 1, 0, 0, 0, 2000.0, 1, 0, 0, 200.0, 0.0, 1, 0, 1, 2000.0, 1, 0, 0, 1, 2000.0,
            2000.0, 500.0, 0, 0)
    _insert(1, "C", 1, 0, 1, 1, 3000.25, 1, 1, 1, 0.0, 0.0, 1, 1, 1, 3000.25, 1, 0, 1, 0, 3000.25,
            3000.0, 3000.0, 0, 0)
    # org 2 rows must never leak into org 1
    _insert(2, "X", 0, 1, 0, 0, 77777.0, 0, 0, 0, 7777.0, 777.0, 0, 0, 0, 88888.0, 0, 1, 0, 1, 99999.0,
            100.0, 900.0, 1, 1)


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v2510", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_zero_block(v28):
    for group, keys in GROUPS.items():
        assert group in v28, group
        for key in keys:
            assert v28[group][key] == (0.0 if key in USD_KEYS else 0), (group, key)
    assert v28["total_v28_audited_records"] == 0


def test_v28_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v28_milestone"] == "27.0.0-beta.1"
    assert ES.V28_MILESTONE == "27.0.0-beta.1"
    v28 = d[BLOCK]
    assert v28["signed_landmark_version"] == "27.0.0-beta.1"
    assert v28["cert_pack_tier"] == "v28"
    for group, keys in GROUPS.items():
        assert isinstance(v28[group], dict), group
        for key in keys:
            assert key in v28[group], (group, key)
        assert v28[group]["audit_endpoint"] == ENDPOINTS[group]
    assert "total_v28_audited_records" in v28
    assert len(v28["frameworks_added"]) == 5
    assert v28["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert "v27_ip_ethics_ctip_rollups" in d
    assert d["v27_ip_ethics_ctip_rollups"]["signed_landmark_version"] == "26.5.0-beta.1"
    assert "v26_oci_cas_tina_closeout_rollups" in d
    assert d["summary"]["pillars_total"] == 8
    assert ES.RELEASE_MILESTONE == "1.0.0-beta.1"
    assert ES.CERT_PACK_VERSION == "v6"
    for name in ("V6_MILESTONE", "V7_MILESTONE", "V8_MILESTONE", "V9_MILESTONE", "V10_MILESTONE",
                 "V11_MILESTONE", "V12_MILESTONE", "V13_MILESTONE", "V14_MILESTONE", "V15_MILESTONE",
                 "V16_MILESTONE", "V17_MILESTONE", "V18_MILESTONE", "V19_MILESTONE", "V20_MILESTONE",
                 "V21_MILESTONE"):
        key = name.split("_")[0].lower() + "_milestone"
        assert d[key] == getattr(ES, name), key
    assert client.get(URL, params={"format": "md"}).status_code == 200


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch)
    assert client.get(URL).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_dynamic_posture_counts(client):
    v28 = _pack(client)[BLOCK]
    assert v28["server_posture_pillars"] == ES._server_posture_pillars()
    assert v28["network_posture_pillars"] == ES._network_posture_domains()
    assert v28["server_posture_pillars"] >= 1625
    assert v28["network_posture_pillars"] >= 100
    assert v28["combined_posture_pillars"] == v28["server_posture_pillars"] + v28["network_posture_pillars"]
    assert v28["combined_posture_pillars"] >= 1725


def test_empty_org_returns_zero_safe_defaults(client, monkeypatch):
    saved = _snapshot()
    try:
        _reset()
        _auth(monkeypatch, org=1)
        _assert_zero_block(_pack(_NoCtxClient())[BLOCK])
    finally:
        _restore(saved)


def test_live_rollup_math_and_org_isolation(client, monkeypatch):
    saved = _snapshot()
    try:
        _reset()
        _seed_two_orgs()
        _auth(monkeypatch, org=1)
        v28 = _pack(_NoCtxClient())[BLOCK]
        assert v28["org_id"] == 1
        sam = v28["far94_debarment_sam"]
        assert sam["total_checks"] == 3
        assert sam["active_exclusion_count"] == 1
        assert sam["sam_inactive_count"] == 1
        assert sam["responsibility_cert_gap_count"] == 1
        assert sam["subtier_screening_gap_count"] == 1
        assert sam["total_contract_value_usd"] == pytest.approx(6000.75)
        f31 = v28["far31_cost_allowability"]
        assert f31["total_pools"] == 3
        assert f31["segregation_gap_count"] == 1
        assert f31["exec_comp_gap_count"] == 1
        assert f31["lobbying_alcohol_gap_count"] == 1
        assert f31["total_unallowable_usd"] == pytest.approx(300.5)
        assert f31["total_expressly_unallowable_usd"] == pytest.approx(50.25)
        wawf = v28["far329_wawf_prompt_pay"]
        assert wawf["total_invoices"] == 3
        assert wawf["wawf_submission_gap_count"] == 1
        assert wawf["proper_invoice_gap_count"] == 1
        assert wawf["unpaid_invoice_count"] == 1
        assert wawf["total_invoice_amount_usd"] == pytest.approx(6000.75)
        pro = v28["far331_bid_protest"]
        assert pro["total_cases"] == 3
        assert pro["debrief_gap_count"] == 1
        assert pro["cica_stay_active_count"] == 1
        assert pro["admin_record_gap_count"] == 1
        assert pro["corrective_action_open_count"] == 1
        assert pro["total_contract_value_usd"] == pytest.approx(6000.75)
        lof = v28["far3222_lof_burn"]
        assert lof["total_watches"] == 3
        assert lof["ceiling_breach_count"] == 1
        assert lof["at_risk_work_count"] == 1
        assert lof["co_notice_sent_count"] == 1
        assert lof["total_funded_ceiling_usd"] == pytest.approx(6000.0)
        assert lof["total_cumulative_cost_usd"] == pytest.approx(5000.0)
        assert v28["total_v28_audited_records"] == 15

        _auth(monkeypatch, org=2)
        v28 = _pack(_NoCtxClient())[BLOCK]
        assert v28["org_id"] == 2
        assert v28["far94_debarment_sam"]["total_checks"] == 1
        assert v28["far94_debarment_sam"]["active_exclusion_count"] == 1
        assert v28["far94_debarment_sam"]["total_contract_value_usd"] == pytest.approx(77777.0)
        assert v28["far31_cost_allowability"]["total_pools"] == 1
        assert v28["far31_cost_allowability"]["total_unallowable_usd"] == pytest.approx(7777.0)
        assert v28["far329_wawf_prompt_pay"]["total_invoice_amount_usd"] == pytest.approx(88888.0)
        assert v28["far331_bid_protest"]["total_contract_value_usd"] == pytest.approx(99999.0)
        assert v28["far3222_lof_burn"]["ceiling_breach_count"] == 1
        assert v28["total_v28_audited_records"] == 5

        _auth(monkeypatch, org=3)
        _assert_zero_block(_pack(_NoCtxClient())[BLOCK])
    finally:
        _restore(saved)


def test_missing_v28_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        _assert_zero_block(r.json()[BLOCK])
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_api_spec_lists_v28_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v28_milestone": True, "v28_sam_far31_wawf_protest_lof_rollups": True' in spec
    assert '"v27_milestone": True, "v27_ip_ethics_ctip_rollups": True' in spec
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v28_sam_far31_wawf_protest_lof_rollups" in openapi
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep
        assert f"(\"GET\", \"{ep}\"): dict(" in spec, ep


def test_buyer_docs_reflect_v28_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "27.0.0-beta.1" in text, rel
        assert "1,625" in text, rel
        assert "1,725" in text, rel
        assert "Certification Pack v28" in text, rel
        assert "Certification Pack v27" in text, rel
        assert "26.5.0-beta.1" in text, rel
        assert "v28_sam_far31_wawf_protest_lof_rollups" in text, rel
        for word in ("v2460", "v2470", "v2480", "v2490", "v2500", "v2510"):
            assert word in text, (rel, word)
        low = text.lower()
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "app/p4/kcontracts.py", "scripts/seed_full_demo.py",
                "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v2510_cert_pack_v28_sam_far31_wawf_protest_lof_gtm.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
