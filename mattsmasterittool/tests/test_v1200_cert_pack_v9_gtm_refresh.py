"""Tests for the 12.0.0-beta.1 v9 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1200_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES
from app.p4 import kcontracts as KC

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V9_TABLES = (
    "k_sox_itgc_systems", "k_hipaa_baa_ephi_systems", "k_pci_dss_v4_environments",
    "k_fedramp_conmon_packages", "k_cmmc_sprs_enclaves", "k_iso27001_soc2_isms_programs",
)
V9_KEYS = ("sox_404_itgc", "hipaa_hitech_baa", "pci_dss_v4", "fedramp_conmon", "cmmc_sprs_cui", "iso27001_soc2_isms")
V9_ENDPOINTS = [
    "GET /api/v1/contracts/sox-itgc-icfr-audit",
    "GET /api/v1/contracts/hipaa-hitech-baa-phi-audit",
    "GET /api/v1/contracts/pci-dss-v4-merchant-aoc-audit",
    "GET /api/v1/contracts/fedramp-conmon-3pao-audit",
    "GET /api/v1/contracts/cmmc-sprs-cui-enclave-audit",
    "GET /api/v1/contracts/iso27001-soc2-isms-audit",
]
SEED_FUNCS = (
    "seed_1080_sox_itgc_icfr_demo", "seed_1090_hipaa_hitech_baa_phi_demo", "seed_1110_pci_dss_v4_merchant_aoc_demo",
    "seed_1130_fedramp_conmon_3pao_demo", "seed_1150_cmmc_sprs_cui_enclave_demo", "seed_1170_iso27001_soc2_isms_demo",
)
ENSURE_FUNCS = (
    "ensure_sox_itgc_table", "ensure_hipaa_baa_ephi_table", "ensure_pci_dss_v4_table",
    "ensure_fedramp_conmon_table", "ensure_cmmc_sprs_table", "ensure_iso27001_soc2_isms_table",
)
HEALTH_KEYS = {
    "sox_404_itgc": ("material_weakness_systems", "systems_with_sod_conflicts"),
    "hipaa_hitech_baa": ("baa_required_not_executed", "ephi_encryption_gaps"),
    "pci_dss_v4": ("failed_asv_scans", "environments_with_open_qsa_items"),
    "fedramp_conmon": ("packages_with_overdue_poams", "oscal_ssp_not_current"),
    "cmmc_sprs_cui": ("enclaves_below_full_sprs_score", "conditional_poam_open"),
    "iso27001_soc2_isms": ("programs_with_open_major_ncrs", "programs_with_overdue_ncrs"),
}
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "suite_milestone": "2.0.0-beta.1",
    "refresh_milestone": "3.0.0-beta.1",
    "v5_milestone": "5.0.0-beta.1",
    "v6_milestone": "6.5.0-beta.1",
    "v7_milestone": "8.0.0-beta.1",
    "v8_milestone": "9.5.0-beta.1",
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


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _ensure():
    for fn in ENSURE_FUNCS:
        getattr(KC, fn)()


def _seed_demo():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1200", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    s = mod.Seeder(db.DB_PATH)
    for fn in SEED_FUNCS:
        getattr(mod, fn)(s, 1, {})
    s.db.commit()
    s.db.close()


def _snapshot():
    saved = {}
    with conn() as c:
        for t in V9_TABLES:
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
        for t in V9_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V9_TABLES:
            c.execute("DELETE FROM " + t)


def _v9(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def test_prior_milestones_preserved_and_v9_added(client):
    d = _v9(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v9_milestone"] == "12.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    v9 = d["v9_regulated_enterprise_rollups"]
    assert v9["v9_milestone"] == "12.0.0-beta.1" and v9["cert_pack_version"] == "v9"
    assert d["v8_milestone_metrics"]["v8_milestone"] == "9.5.0-beta.1"
    assert "v9 milestone" in apispec.PUBLIC[("GET", URL)]["summary"]


def test_v9_rollups_expose_six_regulated_auditors(client):
    v9 = _v9(client)["v9_regulated_enterprise_rollups"]
    for key, table, ep in zip(V9_KEYS, V9_TABLES, V9_ENDPOINTS):
        e = v9[key]
        assert e["table"] == table and e["endpoint"] == ep
        assert isinstance(e["total"], int) and e["total"] >= 0
        for hk in HEALTH_KEYS[key] + ("gaps",):
            assert isinstance(e[hk], int) and 0 <= e[hk] <= e["total"] or e[hk] >= 0, (key, hk)
        method, path = ep.split(" ", 1)
        assert (method, path) in apispec.PUBLIC, ep
    assert v9["regulated_enterprise_auditors_total"] == 6
    assert v9["regulated_enterprise_records_total"] == sum(v9[k]["total"] for k in V9_KEYS)
    assert v9["regulated_enterprise_gaps_total"] == sum(v9[k]["gaps"] for k in V9_KEYS)


def test_dynamic_posture_counts_meet_v9_thresholds(client):
    d = _v9(client)
    for block in (d["v9_regulated_enterprise_rollups"], d["v8_milestone_metrics"]):
        net, srv = block["network_posture_domains"], block["server_posture_pillars"]
        assert net >= 100, net
        assert srv >= 180, srv
        assert block["combined_posture_domains_and_pillars"] == net + srv
        assert block["combined_posture_domains_and_pillars"] >= 280


def test_seeded_demo_data_feeds_live_v9_rollups(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        _seed_demo()
        v9 = _v9(client)["v9_regulated_enterprise_rollups"]
        for key in V9_KEYS:
            assert v9[key]["total"] > 0, key
            assert v9[key]["table_present"] is True
        assert v9["regulated_enterprise_auditors_with_records"] == 6
        assert v9["regulated_enterprise_tables_present"] == 6
        assert v9["regulated_enterprise_records_total"] == sum(v9[k]["total"] for k in V9_KEYS)
        md = client.get(URL, params={"format": "md"}).text
        for t in V9_TABLES:
            assert t in md, t
    finally:
        _restore(saved)


def test_empty_v9_tables_return_zero(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        v9 = _v9(client)["v9_regulated_enterprise_rollups"]
        for key in V9_KEYS:
            assert v9[key]["total"] == 0, key
            assert v9[key]["gaps"] == 0, key
            for hk in HEALTH_KEYS[key]:
                assert v9[key][hk] == 0, (key, hk)
            assert v9[key]["table_present"] is True
        assert v9["regulated_enterprise_records_total"] == 0
        assert v9["regulated_enterprise_gaps_total"] == 0
        assert v9["regulated_enterprise_auditors_with_records"] == 0
    finally:
        _restore(saved)


def test_missing_v9_tables_return_zero(client):
    saved = _snapshot()
    try:
        _drop_all()
        v9 = _v9(client)["v9_regulated_enterprise_rollups"]
        for key in V9_KEYS:
            assert v9[key]["total"] == 0, key
            assert v9[key]["table_present"] is False, key
        assert v9["regulated_enterprise_tables_present"] == 0
        assert v9["regulated_enterprise_records_total"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_markdown_export_includes_v9_regulated_enterprise_section(client):
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        text = r.text
        assert "**Certification Pack v9 Milestone:** 12.0.0-beta.1" in text
        assert "**Certification Pack v8 Milestone:** 9.5.0-beta.1" in text
        assert "## Milestone 12.0.0-beta.1 (Cert Pack v9) Regulated Enterprise Rollup" in text
        assert "## Milestone 9.5.0-beta.1 (Cert Pack v8) Executive Rollup" in text
        for needle in ("SOX Section 404", "HIPAA / HITECH", "PCI-DSS v4.0.1", "FedRAMP Rev 5", "CMMC 2.0 SPRS",
                       "ISO/IEC 27001:2022", "SOC 2 Type II", "Regulated enterprise auditors (v9)",
                       "Combined posture domains & pillars (live)"):
            assert needle in text, needle
        assert "c" + "ov" not in text.lower()


def test_scope_enforcement_compliance_read(client, monkeypatch):
    assert apispec.PUBLIC[("GET", URL)]["scope"] == "compliance:read"
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    assert client.get(URL).status_code == 200
    assert client.get(URL, params={"format": "md"}).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)


def test_buyer_docs_reflect_v9_and_are_scrubbed():
    spec = importlib.util.spec_from_file_location("public_scrub_v1200", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        for needle in ("12.0.0-beta.1", "Certification Pack v9", "280+", "SOX", "HIPAA", "PCI-DSS v4.0.1",
                       "FedRAMP", "CMMC 2.0", "SPRS", "ISO/IEC 27001:2022", "SOC 2"):
            assert needle in text, (rel, needle)
        assert "9.5.0-beta.1" in text
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "mc" + "hugh" not in low, rel
        assert "c" + "ov" not in low, rel


def test_module_source_has_no_banned_substring_and_uses_static_sql():
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V9_TABLES:
        assert "FROM " + t in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
