"""Tests for the 13.0.0-beta.1 v10 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1300_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES
from app.p4 import kcontracts as KC

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V10_TABLES = (
    "k_cjis_irs1075_stateramp_enclaves", "k_glba_nydfs500_programs", "k_nerc_cip_bes_systems",
    "k_eu_ai_act_systems", "k_fda_21cfr11_gxp_systems", "k_nis2_ukcaf_entities", "k_ferpa_coppa_edtech_dsas",
)
V10_KEYS = (
    "cjis_irs1075_stateramp", "glba_nydfs500_finserv", "nerc_cip_bes", "eu_ai_act_highrisk",
    "fda_21cfr11_gxp", "nis2_ukcaf_entities", "ferpa_coppa_edtech",
)
SEED_FUNCS = {
    "k_cjis_irs1075_stateramp_enclaves": "seed_1180_cjis_irs1075_stateramp_demo",
    "k_glba_nydfs500_programs": "seed_1190_glba_nydfs500_finserv_demo",
    "k_nerc_cip_bes_systems": "seed_1240_nerc_cip_bes_demo",
    "k_eu_ai_act_systems": "seed_1250_eu_ai_act_highrisk_demo",
    "k_fda_21cfr11_gxp_systems": "seed_1260_fda_21cfr11_gxp_demo",
    "k_nis2_ukcaf_entities": "seed_1270_nis2_ukcaf_demo",
    "k_ferpa_coppa_edtech_dsas": "seed_1280_ferpa_coppa_edtech_demo",
}
ENSURE_FUNCS = (
    "ensure_cjis_irs1075_stateramp_table", "ensure_glba_nydfs500_table", "ensure_nerc_cip_bes_table",
    "ensure_eu_ai_act_table", "ensure_fda_21cfr11_gxp_table", "ensure_nis2_ukcaf_table",
)
FERPA_DDL = (
    "CREATE TABLE IF NOT EXISTS k_ferpa_coppa_edtech_dsas ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER, contract_id INTEGER, "
    "dsa_code TEXT NOT NULL, vendor_platform_name TEXT NOT NULL, "
    "dsa_signed INTEGER NOT NULL DEFAULT 0, handles_under_13_pii INTEGER NOT NULL DEFAULT 0, "
    "verifiable_parental_consent_active INTEGER NOT NULL DEFAULT 0, "
    "unapproved_subprocessors_count INTEGER NOT NULL DEFAULT 0, "
    "encryption_at_rest_transit INTEGER NOT NULL DEFAULT 0)"
)
HEALTH_KEYS = {
    "cjis_irs1075_stateramp": ("unsigned_cjis_addenda", "enclaves_with_overdue_irs1075_caps"),
    "glba_nydfs500_finserv": ("programs_with_mfa_below_100_pct", "nydfs_cert_overdue_or_noncompliant"),
    "nerc_cip_bes": ("systems_with_overdue_patch_mitigations", "systems_with_unapproved_tca_events"),
    "eu_ai_act_highrisk": ("high_risk_not_registered_eu_db",),
    "fda_21cfr11_gxp": ("unvalidated_or_quarantined_systems", "systems_with_overdue_capas", "systems_with_shared_accounts"),
    "nis2_ukcaf_entities": ("csirt_unregistered", "art23_sla_breaches"),
    "ferpa_coppa_edtech": ("unsigned_dsas", "dsas_with_unapproved_subprocessors"),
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
    "k_cjis_irs1075_stateramp_enclaves": {"enclave_code": "V10-CJ", "enclave_name": "V10 CJIS gap",
                                          "cjis_security_addendum_signed": 0, "irs1075_cap_overdue_findings": 2},
    "k_glba_nydfs500_programs": {"program_code": "V10-GL", "entity_name": "V10 GLBA gap",
                                 "mfa_enforced_pct": 80.0, "ciso_cert_status": "ack_noncompliance"},
    "k_nerc_cip_bes_systems": {"system_code": "V10-NE", "system_name": "V10 NERC gap",
                               "overdue_patch_mitigations": 3, "unapproved_tca_media_events": 1},
    "k_eu_ai_act_systems": {"system_code": "V10-AI", "system_name": "V10 AI gap",
                            "risk_tier": "high_risk", "eu_db_registered": 0},
    "k_fda_21cfr11_gxp_systems": {"system_code": "V10-FD", "system_name": "V10 FDA gap",
                                  "validation_status": "quarantined", "overdue_capa_count": 2, "shared_accounts_count": 1},
    "k_nis2_ukcaf_entities": {"entity_code": "V10-NI", "entity_name": "V10 NIS2 gap",
                              "csirt_registered": 0, "incident_notify_sla_hours": 96},
    "k_ferpa_coppa_edtech_dsas": {"dsa_code": "V10-FE", "vendor_platform_name": "V10 EdTech gap",
                                  "dsa_signed": 0, "unapproved_subprocessors_count": 2, "encryption_at_rest_transit": 1},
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


def _seed_demo():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1300", ROOT / "scripts" / "seed_full_demo.py")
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
        for t in V10_TABLES:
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
        for t in V10_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V10_TABLES:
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


def test_prior_milestones_preserved_and_v10_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v10_milestone"] == "13.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    v10 = d["v10_global_sector_rollups"]
    assert v10["v10_milestone"] == "13.0.0-beta.1" and v10["cert_pack_version"] == "v10"
    assert d["v9_regulated_enterprise_rollups"]["v9_milestone"] == "12.0.0-beta.1"
    assert d["v8_milestone_metrics"]["v8_milestone"] == "9.5.0-beta.1"


def test_v10_rollups_expose_seven_sector_auditors(client):
    v10 = _pack(client)["v10_global_sector_rollups"]
    for key, table in zip(V10_KEYS, V10_TABLES):
        e = v10[key]
        assert e["table"] == table
        assert e["endpoint"].startswith("GET /api/v1/contracts/")
        assert isinstance(e["total"], int) and e["total"] >= 0
        assert isinstance(e["gaps"], int) and 0 <= e["gaps"] <= e["total"]
        assert isinstance(e["table_present"], bool)
        for hk in HEALTH_KEYS[key]:
            assert isinstance(e[hk], int) and 0 <= e[hk] <= e["total"], (key, hk)
    assert v10["global_sector_auditors_total"] == 7
    assert v10["records_total"] == sum(v10[k]["total"] for k in V10_KEYS)
    assert v10["gaps_total"] == sum(v10[k]["gaps"] for k in V10_KEYS)
    assert v10["tables_present_count"] == sum(1 for k in V10_KEYS if v10[k]["table_present"])


def test_apispec_registers_v10_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v10" in entry["summary"] and "13.0.0-beta.1" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v10_milestone": True' in src and '"v10_global_sector_rollups": True' in src
    assert '"v9_milestone": True' in src


def test_dynamic_posture_counts_meet_v10_thresholds(client):
    d = _pack(client)
    for block in (d["v10_global_sector_rollups"], d["v9_regulated_enterprise_rollups"]):
        net, srv = block["network_posture_domains"], block["server_posture_pillars"]
        assert net >= 100, net
        assert srv >= 200, srv
        assert block["combined_posture_domains_and_pillars"] == net + srv
        assert block["combined_posture_domains_and_pillars"] >= 300
    assert "300+" in d["v10_global_sector_rollups"]["milestone_posture_target"]


def test_seeded_demo_data_feeds_live_v10_rollups(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        _seed_demo()
        v10 = _pack(client)["v10_global_sector_rollups"]
        present_keys = [k for k, t in zip(V10_KEYS, V10_TABLES) if _present(t)]
        for key in ("cjis_irs1075_stateramp", "glba_nydfs500_finserv", "nerc_cip_bes", "eu_ai_act_highrisk",
                    "fda_21cfr11_gxp", "nis2_ukcaf_entities"):
            assert key in present_keys, key
        for key in present_keys:
            assert v10[key]["table_present"] is True, key
            assert v10[key]["total"] > 0, key
        assert v10["tables_present_count"] == len(present_keys)
        assert v10["auditors_with_records"] == len(present_keys)
        assert v10["records_total"] == sum(v10[k]["total"] for k in V10_KEYS)
        assert v10["gaps_total"] > 0
        md = client.get(URL, params={"format": "md"}).text
        for key, t in zip(V10_KEYS, V10_TABLES):
            assert t in md, t
    finally:
        _restore(saved)


def test_gap_rows_are_counted_per_sector(client):
    saved = _snapshot()
    try:
        _ensure()
        with conn() as c:
            c.execute(FERPA_DDL)
        _clear_all()
        for t, row in GAP_ROWS.items():
            _insert(t, row)
        v10 = _pack(client)["v10_global_sector_rollups"]
        for key in V10_KEYS:
            assert v10[key]["total"] == 1, key
            assert v10[key]["gaps"] == 1, key
            for hk in HEALTH_KEYS[key]:
                assert v10[key][hk] == 1, (key, hk)
        assert v10["eu_ai_act_highrisk"]["prohibited_systems"] == 0
        _insert("k_eu_ai_act_systems", {"system_code": "V10-AI2", "system_name": "V10 AI prohibited",
                                     "risk_tier": "prohibited"})
        ai = _pack(client)["v10_global_sector_rollups"]["eu_ai_act_highrisk"]
        assert ai["total"] == 2 and ai["prohibited_systems"] == 1 and ai["gaps"] == 2
        assert v10["records_total"] == 7 and v10["gaps_total"] == 7
        assert v10["tables_present_count"] == 7
    finally:
        _restore(saved)


def test_empty_v10_tables_return_zero(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        v10 = _pack(client)["v10_global_sector_rollups"]
        for key, t in zip(V10_KEYS, V10_TABLES):
            assert v10[key]["total"] == 0, key
            assert v10[key]["gaps"] == 0, key
            for hk in HEALTH_KEYS[key]:
                assert v10[key][hk] == 0, (key, hk)
        assert v10["records_total"] == 0
        assert v10["gaps_total"] == 0
        assert v10["auditors_with_records"] == 0
    finally:
        _restore(saved)


def test_missing_v10_tables_return_zero(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200
        v10 = r.json()["v10_global_sector_rollups"]
        for key in V10_KEYS:
            assert v10[key]["total"] == 0, key
            assert v10[key]["gaps"] == 0, key
            assert v10[key]["table_present"] is False, key
        assert v10["tables_present_count"] == 0
        assert v10["records_total"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_ferpa_register_absent_or_live(client):
    v10 = _pack(client)["v10_global_sector_rollups"]
    fe = v10["ferpa_coppa_edtech"]
    if not _present("k_ferpa_coppa_edtech_dsas"):
        assert fe["table_present"] is False and fe["total"] == 0 and fe["gaps"] == 0
    else:
        assert fe["table_present"] is True and fe["total"] >= 0


def test_markdown_export_includes_v10_global_sector_section(client):
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        text = r.text
        assert "**Certification Pack v10 Milestone:** 13.0.0-beta.1" in text
        assert "**Certification Pack v9 Milestone:** 12.0.0-beta.1" in text
        assert "## Milestone 13.0.0-beta.1 (Cert Pack v10) Global & Regulated-Sector Rollup" in text
        assert "## Milestone 12.0.0-beta.1 (Cert Pack v9) Regulated Enterprise Rollup" in text
        for needle in ("300+ Combined Posture Domains & Pillars", "CJIS / IRS 1075 / StateRAMP", "GLBA Safeguards / NYDFS 500",
                       "NERC CIP BES", "EU AI Act", "FDA 21 CFR Part 11", "EU NIS2 / UK CAF", "FERPA / COPPA",
                       "Global & regulated-sector auditors (v10)", "Combined posture domains & pillars (live, v10)"):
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


def test_buyer_docs_reflect_v10_and_are_scrubbed():
    spec = importlib.util.spec_from_file_location("public_scrub_v1300", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        for needle in ("13.0.0-beta.1", "Certification Pack v10", "300+", "CJIS", "GLBA", "NYDFS", "NERC CIP",
                       "EU AI Act", "21 CFR Part 11", "NIS2", "FERPA", "public MMIT demo host"):
            assert needle in text, (rel, needle)
        assert "12.0.0-beta.1" in text
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_new_source_has_no_banned_substring_and_uses_static_sql():
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V10_TABLES:
        assert "FROM " + t in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
