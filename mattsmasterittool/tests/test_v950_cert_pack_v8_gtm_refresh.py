"""Tests for the 9.5.0-beta.1 v8 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v950_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES
from app.p4 import kcontracts as KC

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V8_ENDPOINTS = [
    "GET /api/v1/contracts/section508-vpat-accessibility-audit",
    "GET /api/v1/contracts/gsa-prc-mfc-pricing-audit",
    "GET /api/v1/contracts/nara-foia-records-governance-audit",
    "GET /api/v1/contracts/cloud-exit-portability-audit",
]
V8_TABLES = (
    "k_section508_vpat_products", "k_gsa_prc_pricing_schedules", "k_nara_foia_record_schedules",
    "k_cloud_exit_portability_plans",
)
SEED_FUNCS = (
    "seed_880_section508_vpat_accessibility_demo", "seed_910_gsa_prc_mfc_pricing_demo",
    "seed_920_nara_foia_records_governance_demo", "seed_940_cloud_exit_portability_demo",
)
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "gd" + "it", "general dyn" + "amics", "boe" + "ing",
    "vi" + "ta", "virgin" + "ia", "at" + "os", "cs" + "ra", "rd" + "c", "ncm" + "mis", "emed" + "ny",
    "bs" + "oc", "nys" + "oh", "ny" + "hx", "firehuge-" + "cybpc",
)
COUNT_KEYS = ("section508_vpat_products", "gsa_prc_pricing_schedules", "nara_foia_record_schedules",
              "cloud_exit_portability_plans")


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _ensure():
    KC.ensure_section508_vpat_table()
    KC.ensure_gsa_prc_pricing_table()
    KC.ensure_nara_foia_records_table()
    KC.ensure_cloud_exit_portability_table()


def _seed_demo():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v950", ROOT / "scripts" / "seed_full_demo.py")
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
        for t in V8_TABLES:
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
        for t in V8_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V8_TABLES:
            c.execute("DELETE FROM " + t)


def test_prior_milestones_preserved_and_v8_added(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["suite_milestone"] == "2.0.0-beta.1"
    assert d["refresh_milestone"] == "3.0.0-beta.1"
    assert d["v5_milestone"] == "5.0.0-beta.1"
    assert d["v6_milestone"] == "6.5.0-beta.1"
    assert d["v7_milestone"] == "8.0.0-beta.1"
    assert d["v8_milestone"] == "9.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    v8 = d["v8_milestone_metrics"]
    assert v8["v8_milestone"] == "9.5.0-beta.1" and v8["cert_pack_version"] == "v8"
    assert d["v8_summary"]["v8_milestone"] == "9.5.0-beta.1"
    assert len(d["v8_summary"]["governance_pillars"]) == 4
    assert d["v7_milestone_metrics"]["v7_milestone"] == "8.0.0-beta.1"
    assert "v8 milestone" in apispec.PUBLIC[("GET", URL)]["summary"]


def test_dynamic_posture_counts_meet_v8_thresholds(client):
    d = client.get(URL).json()
    for block in (d["v8_milestone_metrics"], d["v8_summary"]):
        net, srv = block["network_posture_domains"], block["server_posture_pillars"]
        assert net >= 100, net
        assert srv >= 130, srv
        assert srv >= 135, srv
        assert block["combined_posture_domains_and_pillars"] == net + srv
        assert block["combined_posture_domains_and_pillars"] >= 210
        assert block["combined_posture_domains_and_pillars"] >= 220
        assert block["combined_posture_domains_and_pillars"] >= 230
        assert block["combined_posture_domains_and_pillars"] >= 235
        assert srv >= 140, srv
        assert block["combined_posture_domains_and_pillars"] >= 240
        assert srv >= 145, srv
        assert block["combined_posture_domains_and_pillars"] >= 245


def test_seeded_demo_data_feeds_live_v8_rollups(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        _seed_demo()
        d = client.get(URL).json()
        v8 = d["v8_milestone_metrics"]
        for key in COUNT_KEYS:
            assert v8[key] > 0, key
        assert v8["cloud_exit_portability_table_present"] is True
        assert d["v8_summary"]["cloud_exit_portability_plans"] == v8["cloud_exit_portability_plans"]
        assert v8["governance_records_total"] == sum(v8[k] for k in COUNT_KEYS)
        assert v8["section508_vpat_gaps"] > 0
        assert v8["gsa_prc_gaps"] > 0
        assert v8["nara_foia_gaps"] > 0
        assert v8["cloud_exit_portability_gaps"] > 0
        assert v8["governance_gaps_total"] > 0
        assert [x["table"] for x in v8["domains"]] == list(V8_TABLES)
        assert [x["endpoint"] for x in v8["domains"]] == V8_ENDPOINTS
        for dom in v8["domains"]:
            assert dom["table_present"] is True
            method, path = dom["endpoint"].split(" ", 1)
            assert (method, path) in apispec.PUBLIC, dom["endpoint"]
        md = client.get(URL, params={"format": "md"}).text
        for t in V8_TABLES:
            assert t in md, t
    finally:
        _restore(saved)


def test_empty_v8_tables_return_zero(client):
    saved = _snapshot()
    try:
        _ensure()
        _clear_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v8 = r.json()["v8_milestone_metrics"]
        for key in COUNT_KEYS + ("governance_records_total", "governance_gaps_total", "section508_vpat_gaps",
                                 "gsa_prc_gaps", "nara_foia_gaps", "cloud_exit_portability_gaps"):
            assert v8[key] == 0, key
        assert v8["cloud_exit_portability_table_present"] is True
    finally:
        _restore(saved)


def test_missing_v8_tables_return_zero(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v8 = r.json()["v8_milestone_metrics"]
        for key in COUNT_KEYS + ("governance_records_total", "governance_gaps_total"):
            assert v8[key] == 0, key
        assert v8["cloud_exit_portability_table_present"] is False
        assert all(dom["table_present"] is False for dom in v8["domains"])
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_markdown_export_includes_v8_rollup(client):
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        text = r.text
        assert "**Certification Pack v7 Milestone:** 8.0.0-beta.1" in text
        assert "**Certification Pack v8 Milestone:** 9.5.0-beta.1" in text
        assert "## Milestone 9.5.0-beta.1 (Cert Pack v8) Executive Rollup" in text
        assert "## Milestone 8.0.0-beta.1 (Cert Pack v7) Executive Rollup" in text
        for needle in ("Section 508", "VPAT 2.5", "Price Reductions Clause", "NARA", "FOIA", "Cloud exit"):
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



def test_buyer_docs_reflect_v8_and_are_scrubbed():
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        for needle in ("9.5.0-beta.1", "Certification Pack v8", "9.7.0-beta.1", "9.9.0-beta.1", "10.0.0-beta.1", "10.1.0-beta.1", "10.5.0-beta.1", "10.6.0-beta.1", "240", "245",
                       "mmit-v10.0.0-beta.1", "235", "135", "230", "Section 508",
                       "Price Reductions Clause", "NARA", "FOIA"):
            assert needle in text, (rel, needle)
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_module_source_has_no_banned_substring_and_uses_static_sql():
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V8_TABLES:
        assert "FROM " + t in src
    assert "date.today()" in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
