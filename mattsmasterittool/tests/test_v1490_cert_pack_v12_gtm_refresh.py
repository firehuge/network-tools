"""Tests for the 15.0.0-beta.1 v12 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1490_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES
from app.p4 import kcontracts as KC

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V12_TABLES = (
    "k_sec_cyber_disclosure_programs", "k_circia_tsa_ci_entities", "k_ztmm_dod_m2209_programs",
    "k_tisax_vda_csms_suppliers", "k_swift_cscf_payment_entities",
)
V12_KEYS = ("sec_cyber_disclosure", "circia_tsa_ci", "omb_m2209_dod_ztmm", "tisax_vda_csms", "swift_cscf_iso20022")
V12_FRAMEWORKS = {
    "sec_cyber_disclosure": "SEC 17 CFR 229/249 Item 1.05 & 106",
    "circia_tsa_ci": "CISA CIRCIA 72h/24h & TSA SD",
    "omb_m2209_dod_ztmm": "OMB M-22-09 / DoD ZT FY2027 / CISA ZTMM v2.0",
    "tisax_vda_csms": "TISAX VDA ISA 6.0 / ISO-SAE 21434 / UNECE R155-R156",
    "swift_cscf_iso20022": "SWIFT CSCF v2025 / ISO 20022 CBPR+",
}
V12_PATHS = {
    "sec_cyber_disclosure": "/api/v1/contracts/sec-8k-10k-cyber-disclosure-audit",
    "circia_tsa_ci": "/api/v1/contracts/circia-tsa-72h-incident-audit",
    "omb_m2209_dod_ztmm": "/api/v1/contracts/omb-m2209-dod-ztmm-maturity-audit",
    "tisax_vda_csms": "/api/v1/contracts/tisax-vda-iso21434-csms-audit",
    "swift_cscf_iso20022": "/api/v1/contracts/swift-cscf-iso20022-payment-audit",
}
SEED_FUNCS = (
    "seed_1410_sec_8k_10k_cyber_demo", "seed_1420_circia_tsa_ci_demo", "seed_1430_omb_m2209_ztmm_demo",
    "seed_1440_tisax_vda_csms_demo", "seed_1450_swift_cscf_iso20022_demo",
)
ENSURE_FUNCS = (
    "ensure_sec_cyber_disclosure_table", "ensure_circia_tsa_ci_table", "ensure_ztmm_dod_m2209_table",
    "ensure_tisax_vda_csms_table", "ensure_swift_cscf_payment_table",
)
SWIFT_DDL = (
    "CREATE TABLE IF NOT EXISTS k_swift_cscf_payment_entities ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER, bic_code TEXT NOT NULL, entity_name TEXT NOT NULL, "
    "arch_type TEXT NOT NULL DEFAULT 'A1', kyc_sa_attestation_date TEXT, "
    "independent_assessor_verified INTEGER NOT NULL DEFAULT 0, mandatory_controls_total INTEGER NOT NULL DEFAULT 0, "
    "mandatory_controls_met INTEGER NOT NULL DEFAULT 0, secure_zone_isolated INTEGER NOT NULL DEFAULT 0, "
    "operator_mfa_enforced INTEGER NOT NULL DEFAULT 0, hsm_pki_token_verified INTEGER NOT NULL DEFAULT 0, "
    "iso20022_mx_migrated INTEGER NOT NULL DEFAULT 0, anomaly_payment_controls_active INTEGER NOT NULL DEFAULT 0, "
    "owner_name TEXT, notes TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE (org_id, bic_code))"
)
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "suite_milestone": "2.0.0-beta.1",
    "refresh_milestone": "3.0.0-beta.1",
    "v5_milestone": "5.0.0-beta.1",
    "v6_milestone": "6.5.0-beta.1",
    "v7_milestone": "8.0.0-beta.1",
    "v8_milestone": "9.5.0-beta.1",
    "v9_milestone": "12.0.0-beta.1",
    "v10_milestone": "13.0.0-beta.1",
    "v11_milestone": "14.0.0-beta.1",
}
# The four buyer GTM & testing matrix docs refreshed by each Certification Pack wave.
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "gd" + "it", "boe" + "ing",
    "vi" + "ta", "virgin" + "ia", "at" + "os", "cs" + "ra", "rd" + "c", "ncm" + "mis", "emed" + "ny",
    "bs" + "oc", "nys" + "oh", "ny" + "hx",
)
GAP_ROWS = {
    "k_sec_cyber_disclosure_programs": {"registrant_code": "V12-SEC", "entity_name": "V12 SEC gap",
                                        "disclosure_committee_active": 0, "open_material_incidents_unfiled": 2,
                                        "item106_10k_ready": 0},
    "k_circia_tsa_ci_entities": {"entity_code": "V12-CI", "entity_name": "V12 CIRCIA gap",
                                 "tsa_directive_applicable": 1, "cip_approved": 0,
                                 "unreported_substantial_incidents": 1, "ransom_report_sla_hours": 48},
    "k_ztmm_dod_m2209_programs": {"program_code": "V12-ZT", "program_name": "V12 ZTMM gap",
                                  "ztmm_identity_stage": "traditional", "phishing_resistant_mfa_pct": 40,
                                  "encrypted_dns_tls13_enforced": 0},
    "k_tisax_vda_csms_suppliers": {"supplier_code": "V12-TI", "supplier_name": "V12 TISAX gap",
                                   "required_al_level": "AL3", "achieved_al_level": "AL1",
                                   "iso21434_csms_certified": 0, "open_major_nonconformities": 2},
    "k_swift_cscf_payment_entities": {"bic_code": "V12SWIFT", "entity_name": "V12 SWIFT gap",
                                      "independent_assessor_verified": 0, "mandatory_controls_total": 20,
                                      "mandatory_controls_met": 12, "iso20022_mx_migrated": 0},
}


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _ensure():
    for fn in ENSURE_FUNCS:
        if hasattr(KC, fn):
            getattr(KC, fn)()
    with conn() as c:
        c.execute(SWIFT_DDL)


def _seed_demo():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1490", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    s = mod.Seeder(db.DB_PATH)
    for fn in SEED_FUNCS:
        if hasattr(mod, fn):
            getattr(mod, fn)(s, 1, {})
    s.db.commit()
    s.db.close()


def _snapshot():
    saved = {}
    with conn() as c:
        for t in V12_TABLES:
            row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
            saved[t] = (row[0] if row else None,
                        [dict(r) for r in c.execute("SELECT * FROM " + t).fetchall()] if row else [])
    return saved


def _restore(saved):
    with conn() as c:
        for t, (sql, rows) in saved.items():
            c.execute("DROP TABLE IF EXISTS " + t)
            if sql:
                c.execute(sql)
                for r in rows:
                    cols = list(r)
                    c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                              [r[k] for k in cols])


def _drop_all():
    with conn() as c:
        for t in V12_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V12_TABLES:
            if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone():
                c.execute("DELETE FROM " + t)


def _insert(t, row):
    with conn() as c:
        cols = list(row)
        c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                  [row[k] for k in cols])


def _count(t):
    with conn() as c:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone():
            return 0
        return c.execute("SELECT COUNT(*) FROM " + t).fetchone()[0]


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v12(client):
    return _pack(client)["v12_critical_infra_finance_zt_rollups"]


def test_prior_milestones_preserved_and_v12_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v12_milestone"] == "15.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    v12 = d["v12_critical_infra_finance_zt_rollups"]
    assert v12["v12_milestone"] == "15.0.0-beta.1"
    assert d["v11_defense_supply_privacy_rollups"]["v11_milestone"] == "14.0.0-beta.1"
    assert d["v10_global_sector_rollups"]["v10_milestone"] == "13.0.0-beta.1"


def test_v12_rollups_expose_five_critical_infra_finance_zt_auditors(client):
    d = _pack(client)
    v12 = d["v12_critical_infra_finance_zt_rollups"]
    for key, table in zip(V12_KEYS, V12_TABLES):
        e = v12[key]
        assert e["table"] == table
        assert V12_PATHS[key] in e["endpoint"]
        assert e["framework"] == V12_FRAMEWORKS[key]
        assert isinstance(e["record_count"], int) and e["record_count"] >= 0
        assert e["record_count"] == _count(table)
        assert isinstance(e["gaps"], int) and 0 <= e["gaps"] <= e["record_count"]
        assert isinstance(e["table_present"], bool)
    assert v12["auditors_total"] == 5
    total = sum(v12[k]["record_count"] for k in V12_KEYS)
    assert v12["total_v12_audited_records"] == total
    assert d["total_v12_audited_records"] == total
    populated = sum(1 for k in V12_KEYS if v12[k]["record_count"] > 0)
    assert v12["v12_auditors_populated"] == populated
    assert d["v12_auditors_populated"] == populated
    assert v12["tables_present_count"] == sum(1 for k in V12_KEYS if v12[k]["table_present"])


def test_apispec_registers_v12_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v12" in entry["summary"] and "15.0.0-beta.1" in entry["summary"]
    assert "v11" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v12_milestone": True' in src and '"v12_critical_infra_finance_zt_rollups": True' in src
    assert '"v11_milestone": True' in src and '"v11_defense_supply_privacy_rollups": True' in src
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_dynamic_posture_counts_meet_v12_thresholds(client):
    v12 = _v12(client)
    net, srv = v12["network_posture_domains"], v12["server_posture_pillars"]
    assert srv >= 265, srv
    assert net >= 100, net
    assert v12["combined_posture_domains_and_pillars"] == net + srv
    assert v12["combined_posture_domains_and_pillars"] >= 365
    assert "365+" in v12["milestone_posture_target"]


def test_seeded_demo_data_feeds_live_v12_rollups(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        _seed_demo()
        v12 = _v12(client)
        for key, table in zip(V12_KEYS, V12_TABLES):
            assert v12[key]["table_present"] is True, key
            assert v12[key]["record_count"] == _count(table), key
        for key in V12_KEYS[:4]:
            assert v12[key]["record_count"] > 0, key
        assert v12["total_v12_audited_records"] == sum(v12[k]["record_count"] for k in V12_KEYS)
        assert v12["total_v12_audited_records"] > 0
        assert v12["v12_auditors_populated"] == sum(1 for k in V12_KEYS if v12[k]["record_count"] > 0)
        assert v12["v12_auditors_populated"] >= 4
        md = client.get(URL, params={"format": "md"}).text
        for t in V12_TABLES:
            assert t in md, t
    finally:
        _restore(saved)


def test_gap_rows_are_counted_per_auditor(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        for t, row in GAP_ROWS.items():
            _insert(t, row)
        v12 = _v12(client)
        for key in V12_KEYS:
            assert v12[key]["record_count"] == 1, key
            assert v12[key]["gaps"] == 1, key
        assert v12["sec_cyber_disclosure"]["registrants_without_disclosure_committee"] == 1
        assert v12["circia_tsa_ci"]["tsa_entities_without_approved_cip"] == 1
        assert v12["omb_m2209_dod_ztmm"]["programs_at_traditional_or_initial_zt_stage"] == 1
        assert v12["tisax_vda_csms"]["suppliers_below_required_tisax_al"] == 1
        assert v12["swift_cscf_iso20022"]["entities_missing_mandatory_cscf_controls"] == 1
        assert v12["total_v12_audited_records"] == 5
        assert v12["v12_auditors_populated"] == 5
        assert v12["gaps_total"] == 5
    finally:
        _restore(saved)


def test_empty_v12_tables_return_zero(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        v12 = _v12(client)
        for key in V12_KEYS:
            assert v12[key]["record_count"] == 0, key
            assert v12[key]["gaps"] == 0, key
            assert v12[key]["table_present"] is True, key
        assert v12["total_v12_audited_records"] == 0
        assert v12["v12_auditors_populated"] == 0
        assert v12["tables_present_count"] == 5
    finally:
        _restore(saved)


def test_missing_v12_tables_return_zero(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200
        v12 = r.json()["v12_critical_infra_finance_zt_rollups"]
        for key in V12_KEYS:
            assert v12[key]["record_count"] == 0, key
            assert v12[key]["gaps"] == 0, key
            assert v12[key]["table_present"] is False, key
        assert v12["tables_present_count"] == 0
        assert v12["total_v12_audited_records"] == 0
        assert v12["v12_auditors_populated"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_one_missing_table_does_not_zero_the_others(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        for t, row in GAP_ROWS.items():
            _insert(t, row)
        with conn() as c:
            c.execute("DROP TABLE IF EXISTS k_swift_cscf_payment_entities")
        v12 = _v12(client)
        assert v12["swift_cscf_iso20022"]["table_present"] is False
        assert v12["swift_cscf_iso20022"]["record_count"] == 0
        assert v12["total_v12_audited_records"] == 4
        assert v12["v12_auditors_populated"] == 4
    finally:
        _restore(saved)


def test_markdown_export_includes_v12_critical_infra_finance_zt_section(client):
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        text = r.text
        assert "**Certification Pack v12 Milestone:** 15.0.0-beta.1" in text
        assert "**Certification Pack v11 Milestone:** 14.0.0-beta.1" in text
        assert "Milestone 15.0.0-beta.1 (Cert Pack v12) Critical Infrastructure, Finance, Automotive & Zero Trust Rollup" in text
        assert "365+ Combined Posture Domains & Pillars" in text
        for needle in ("SEC 8-K / 10-K", "CISA CIRCIA & TSA SD", "OMB M-22-09 / DoD ZT FY2027 / CISA ZTMM v2.0",
                       "TISAX VDA ISA 6.0 / ISO-SAE 21434", "SWIFT CSCF v2025 / ISO 20022",
                       "Total v12 audited records", "v12 auditors populated",
                       "Combined posture domains & pillars (live, v12)"):
            assert needle in text, needle
        assert "c" + "ov" not in text.lower()


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    assert client.get(URL).status_code == 200
    assert client.get(URL, params={"format": "md"}).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_buyer_docs_reflect_v12_and_are_scrubbed():
    spec = importlib.util.spec_from_file_location("public_scrub_v1490", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        for needle in ("15.0.0-beta.1", "Certification Pack v12", "365+", "SEC 8-K/10-K", "CIRCIA",
                       "M-22-09", "TISAX", "SWIFT CSCF", "FWV47A", "FWV51D", "public MMIT demo host"):
            assert needle in text, (rel, needle)
        assert "14.0.0-beta.1" in text
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_new_source_has_no_banned_substring_and_uses_static_sql():
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V12_TABLES:
        assert "FROM " + t in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
