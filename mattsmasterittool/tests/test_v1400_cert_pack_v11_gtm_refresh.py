"""Tests for the 14.0.0-beta.1 v11 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1400_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES
from app.p4 import kcontracts as KC

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V11_TABLES = (
    "k_dora_ict_tp_arrangements", "k_itar_ear_export_programs", "k_nispom_fcl_foci_facilities",
    "k_ssdf_eo14028_attestations", "k_gdpr_cpra_privacy_programs",
)
V11_KEYS = ("dora_ict_tlpt", "itar_ear_export", "nispom_fcl_foci", "ssdf_eo14028_sbom", "gdpr_cpra_privacy")
SEED_FUNCS = {
    "k_dora_ict_tp_arrangements": "seed_1310_dora_ict_tlpt_demo",
    "k_itar_ear_export_programs": "seed_1320_itar_ear_export_demo",
    "k_nispom_fcl_foci_facilities": "seed_1330_nispom_fcl_foci_demo",
    "k_ssdf_eo14028_attestations": "seed_1340_ssdf_eo14028_demo",
    "k_gdpr_cpra_privacy_programs": "seed_1350_gdpr_cpra_privacy_demo",
}
ENSURE_FUNCS = (
    "ensure_dora_ict_tp_table", "ensure_itar_ear_export_table", "ensure_nispom_fcl_foci_table",
    "ensure_ssdf_eo14028_attest_table", "ensure_gdpr_cpra_privacy_table",
)
GDPR_DDL = (
    "CREATE TABLE IF NOT EXISTS k_gdpr_cpra_privacy_programs ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER, program_code TEXT NOT NULL, system_name TEXT NOT NULL, "
    "data_jurisdiction TEXT NOT NULL DEFAULT 'eu_gdpr', lawful_basis TEXT NOT NULL DEFAULT 'contract', "
    "dpo_appointed INTEGER NOT NULL DEFAULT 0, ropa_last_updated_date TEXT, "
    "dpia_required INTEGER NOT NULL DEFAULT 0, dpia_completed INTEGER NOT NULL DEFAULT 0, "
    "cross_border_transfer INTEGER NOT NULL DEFAULT 0, scc_tia_valid INTEGER NOT NULL DEFAULT 0, "
    "gpc_optout_honored INTEGER NOT NULL DEFAULT 0, overdue_dsar_count INTEGER NOT NULL DEFAULT 0, "
    "breach_notify_sla_hours INTEGER NOT NULL DEFAULT 72, subprocessor_dpa_gaps INTEGER NOT NULL DEFAULT 0, "
    "owner_name TEXT, notes TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE (org_id, program_code))"
)
HEALTH_KEYS = {
    "dora_ict_tlpt": ("arrangements_missing_roi", "cif_arrangements_missing_art30_clauses",
                      "arrangements_breaching_art19_4h_sla"),
    "itar_ear_export": ("programs_with_unauthorized_deemed_exports", "itar_programs_without_us_person_enclave",
                        "programs_with_open_voluntary_disclosures"),
    "nispom_fcl_foci": ("facilities_without_fso", "facilities_without_itpso", "facilities_with_stale_sf328",
                        "facilities_with_marginal_or_unsatisfactory_sva"),
    "ssdf_eo14028_sbom": ("products_with_unsigned_cisa_attestation", "products_without_sbom",
                          "products_with_open_cisa_kev", "products_with_build_env_not_isolated"),
    "gdpr_cpra_privacy": ("programs_missing_required_dpia", "programs_with_invalid_cross_border_transfer",
                          "programs_breaching_72h_breach_sla", "programs_with_overdue_dsars"),
}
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
}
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
    "k_dora_ict_tp_arrangements": {"arrangement_code": "V11-DO", "entity_name": "V11 DORA gap",
                                   "ict_provider_name": "V11 ICT provider", "supports_cif": 1, "roi_complete": 0,
                                   "art30_contract_clauses_signed": 0, "art19_incident_sla_hours": 8},
    "k_itar_ear_export_programs": {"program_code": "V11-IT", "program_name": "V11 ITAR gap", "regime": "itar_usml",
                                   "us_person_enclave_enforced": 0, "foreign_national_deemed_export_unauth": 2,
                                   "open_vsd_count": 1},
    "k_nispom_fcl_foci_facilities": {"cage_code": "V11NS", "facility_name": "V11 NISPOM gap", "fso_assigned": 0,
                                     "itpso_assigned": 0, "sf328_current": 0, "dcsa_sva_rating": "marginal"},
    "k_ssdf_eo14028_attestations": {"product_code": "V11-SD", "product_name": "V11 SSDF gap", "cisa_form_signed": 0,
                                    "sbom_format": "none", "open_cisa_kev_count": 3, "build_env_isolated": 0},
    "k_gdpr_cpra_privacy_programs": {"program_code": "V11-GP", "system_name": "V11 privacy gap", "dpia_required": 1,
                                     "dpia_completed": 0, "cross_border_transfer": 1, "scc_tia_valid": 0,
                                     "breach_notify_sla_hours": 96, "overdue_dsar_count": 4},
}
CLEAN_ROWS = {
    "k_dora_ict_tp_arrangements": {"arrangement_code": "V11-DO-OK", "entity_name": "V11 DORA clean",
                                   "ict_provider_name": "V11 ICT provider", "supports_cif": 1, "roi_complete": 1,
                                   "art30_contract_clauses_signed": 1, "art19_incident_sla_hours": 4,
                                   "subcontractor_chain_mapped": 1, "rto_hours": 2, "rto_target_hours": 4},
    "k_itar_ear_export_programs": {"program_code": "V11-IT-OK", "program_name": "V11 ITAR clean", "regime": "itar_usml",
                                   "us_person_enclave_enforced": 1, "foreign_national_deemed_export_unauth": 0,
                                   "empowered_official_assigned": 1, "annual_training_pct": 100, "open_vsd_count": 0},
    "k_nispom_fcl_foci_facilities": {"cage_code": "V11OK", "facility_name": "V11 NISPOM clean", "fso_assigned": 1,
                                     "itpso_assigned": 1, "sf328_current": 1, "dcsa_sva_rating": "commendable",
                                     "open_sva_findings": 0, "dd254_flowdown_gaps": 0},
    "k_ssdf_eo14028_attestations": {"product_code": "V11-SD-OK", "product_name": "V11 SSDF clean", "cisa_form_signed": 1,
                                    "sbom_format": "cyclonedx", "open_cisa_kev_count": 0, "build_env_isolated": 1,
                                    "release_signed_crypto": 1},
    "k_gdpr_cpra_privacy_programs": {"program_code": "V11-GP-OK", "system_name": "V11 privacy clean", "dpia_required": 1,
                                     "dpia_completed": 1, "cross_border_transfer": 1, "scc_tia_valid": 1,
                                     "breach_notify_sla_hours": 72, "overdue_dsar_count": 0, "subprocessor_dpa_gaps": 0},
}


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _present(t):
    with conn() as c:
        return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None


def _ensure():
    for fn in ENSURE_FUNCS:
        getattr(KC, fn)()
    with conn() as c:
        c.execute(GDPR_DDL)


def _seed_demo():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1400", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    s = mod.Seeder(db.DB_PATH)
    for t, fn in SEED_FUNCS.items():
        if hasattr(mod, fn):
            getattr(mod, fn)(s, 1, {})
    s.db.commit()
    s.db.close()


def _snapshot():
    saved = {}
    with conn() as c:
        for t in V11_TABLES:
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
        for t in V11_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V11_TABLES:
            if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone():
                c.execute("DELETE FROM " + t)


def _insert(t, row):
    with conn() as c:
        cols = list(row)
        c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                  [row[k] for k in cols])


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v11(client):
    return _pack(client)["v11_defense_supply_privacy_rollups"]


def test_prior_milestones_preserved_and_v11_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v11_milestone"] == "14.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    v11 = d["v11_defense_supply_privacy_rollups"]
    assert v11["v11_milestone"] == "14.0.0-beta.1" and v11["cert_pack_version"] == "v11"
    assert d["v10_global_sector_rollups"]["v10_milestone"] == "13.0.0-beta.1"
    assert d["v9_regulated_enterprise_rollups"]["v9_milestone"] == "12.0.0-beta.1"
    assert d["v8_milestone_metrics"]["v8_milestone"] == "9.5.0-beta.1"


def test_v11_rollups_expose_five_defense_supply_privacy_auditors(client):
    v11 = _v11(client)
    for key, table in zip(V11_KEYS, V11_TABLES):
        e = v11[key]
        assert e["table"] == table
        assert e["endpoint"].startswith("GET /api/v1/contracts/")
        assert isinstance(e["total"], int) and e["total"] >= 0
        assert isinstance(e["gaps"], int) and 0 <= e["gaps"] <= e["total"]
        assert isinstance(e["table_present"], bool)
        for hk in HEALTH_KEYS[key]:
            assert isinstance(e[hk], int) and 0 <= e[hk] <= e["total"], (key, hk)
    assert v11["auditors_total"] == 5
    assert v11["records_total"] == sum(v11[k]["total"] for k in V11_KEYS)
    assert v11["gaps_total"] == sum(v11[k]["gaps"] for k in V11_KEYS)
    assert v11["tables_present_count"] == sum(1 for k in V11_KEYS if v11[k]["table_present"])


def test_apispec_registers_v11_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v11" in entry["summary"] and "14.0.0-beta.1" in entry["summary"]
    assert "v10" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v11_milestone": True' in src and '"v11_defense_supply_privacy_rollups": True' in src
    assert '"v10_milestone": True' in src and '"v10_global_sector_rollups": True' in src


def test_dynamic_posture_counts_meet_v11_thresholds(client):
    d = _pack(client)
    for block in (d["v11_defense_supply_privacy_rollups"], d["v10_global_sector_rollups"]):
        net, srv = block["network_posture_domains"], block["server_posture_pillars"]
        assert net >= 100, net
        assert srv >= 240, srv
        assert block["combined_posture_domains_and_pillars"] == net + srv
        assert block["combined_posture_domains_and_pillars"] >= 340
    assert "340+" in d["v11_defense_supply_privacy_rollups"]["milestone_posture_target"]


def test_seeded_demo_data_feeds_live_v11_rollups(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        _seed_demo()
        v11 = _v11(client)
        for key in V11_KEYS:
            assert v11[key]["table_present"] is True, key
            assert v11[key]["total"] > 0, key
        present_keys = [k for k in V11_KEYS if v11[k]["table_present"]]
        assert v11["tables_present_count"] == len(present_keys)
        assert v11["auditors_with_records"] == sum(1 for k in V11_KEYS if v11[k]["total"] > 0)
        assert v11["records_total"] == sum(v11[k]["total"] for k in V11_KEYS)
        assert v11["gaps_total"] > 0
        md = client.get(URL, params={"format": "md"}).text
        for t in V11_TABLES:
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
        v11 = _v11(client)
        for key in V11_KEYS:
            assert v11[key]["total"] == 1, key
            assert v11[key]["gaps"] == 1, key
            for hk in HEALTH_KEYS[key]:
                assert v11[key][hk] == 1, (key, hk)
        assert v11["records_total"] == 5 and v11["gaps_total"] == 5
        assert v11["tables_present_count"] == 5
    finally:
        _restore(saved)


def test_clean_rows_are_not_counted_as_gaps(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        for t, row in CLEAN_ROWS.items():
            _insert(t, row)
        v11 = _v11(client)
        for key in V11_KEYS:
            assert v11[key]["total"] == 1, key
            assert v11[key]["gaps"] == 0, key
        assert v11["records_total"] == 5 and v11["gaps_total"] == 0
    finally:
        _restore(saved)


def test_ear_only_program_without_enclave_is_not_an_itar_enclave_gap(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        _insert("k_itar_ear_export_programs", {"program_code": "V11-EAR", "program_name": "V11 EAR only",
                                               "regime": "ear_eccn", "us_person_enclave_enforced": 0,
                                               "empowered_official_assigned": 1, "annual_training_pct": 100})
        it = _v11(client)["itar_ear_export"]
        assert it["total"] == 1 and it["itar_programs_without_us_person_enclave"] == 0 and it["gaps"] == 0
    finally:
        _restore(saved)


def test_empty_v11_tables_return_zero(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        v11 = _v11(client)
        for key in V11_KEYS:
            assert v11[key]["total"] == 0, key
            assert v11[key]["gaps"] == 0, key
            assert v11[key]["table_present"] is True, key
            for hk in HEALTH_KEYS[key]:
                assert v11[key][hk] == 0, (key, hk)
        assert v11["records_total"] == 0
        assert v11["gaps_total"] == 0
        assert v11["auditors_with_records"] == 0
        assert v11["tables_present_count"] == 5
    finally:
        _restore(saved)


def test_missing_v11_tables_return_zero(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200
        v11 = r.json()["v11_defense_supply_privacy_rollups"]
        for key in V11_KEYS:
            assert v11[key]["total"] == 0, key
            assert v11[key]["gaps"] == 0, key
            assert v11[key]["table_present"] is False, key
        assert v11["tables_present_count"] == 0
        assert v11["records_total"] == 0
        assert v11["gaps_total"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_gdpr_cpra_register_absent_or_live(client):
    gp = _v11(client)["gdpr_cpra_privacy"]
    if not _present("k_gdpr_cpra_privacy_programs"):
        assert gp["table_present"] is False and gp["total"] == 0 and gp["gaps"] == 0
    else:
        assert gp["table_present"] is True and gp["total"] >= 0


def test_markdown_export_includes_v11_defense_supply_privacy_section(client):
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        text = r.text
        assert "**Certification Pack v11 Milestone:** 14.0.0-beta.1" in text
        assert "**Certification Pack v10 Milestone:** 13.0.0-beta.1" in text
        assert "Milestone 14.0.0-beta.1 (Cert Pack v11) Defense, Supply-Chain & Global Privacy Rollup" in text
        assert "340+ Combined Posture Domains & Pillars" in text
        for needle in ("EU DORA", "ITAR / EAR", "NISPOM FCL / FOCI", "CISA SSDF / EO 14028", "GDPR / CPRA",
                       "Defense, supply-chain & global privacy auditors (v11)",
                       "Combined posture domains & pillars (live, v11)"):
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


def test_buyer_docs_reflect_v11_and_are_scrubbed():
    spec = importlib.util.spec_from_file_location("public_scrub_v1400", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        for needle in ("14.0.0-beta.1", "Certification Pack v11", "340+", "DORA", "ITAR", "NISPOM", "SSDF",
                       "GDPR", "public MMIT demo host"):
            assert needle in text, (rel, needle)
        assert "13.0.0-beta.1" in text
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_new_source_has_no_banned_substring_and_uses_static_sql():
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V11_TABLES:
        assert "FROM " + t in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
