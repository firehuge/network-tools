"""Tests for 650-Pillar / 750-Combined Enterprise Server Posture Landmark (Pillars 641-650)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2080_server_posture_650p_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_650p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO poam_plans(org_id, system_name, issm_name, isso_username) VALUES (1, '', '', '')")
        con.execute("INSERT INTO pp_refs(title, value, poc_name, latest_rating) VALUES ('Ref 1', -50, '', '{bad')")
        con.execute("INSERT INTO price_bls_cpi_cache(series_id, latest_value, observations_json, fetched_ts) VALUES ('CPI1', 0, '{bad', '')")
        con.execute("INSERT INTO price_fed_holidays_cache(year, federal_count, weekday_holidays, holidays_json, fetched_ts) VALUES (2026, 0, -1, '{bad', '')")
        con.execute("INSERT INTO price_labor(model_id, lcat_id, hours, direct_rate, loaded_rate, boe_text) VALUES (1, 1, '-10', '50', '90', '')")
        con.execute("INSERT INTO price_lcats(name, min_years, direct_rate_low, direct_rate_high, calc_benchmark) VALUES ('Eng', -1, '120', '80', '{bad')")
        con.execute("INSERT INTO price_models(opp_id, name, status, periods, approved_by, approved_ts) VALUES (1, 'M1', 'Approved', '{bad', '', '')")
        con.execute("INSERT INTO price_odcs(model_id, description, amount, boe_text) VALUES (1, '', '-100', '')")
        con.execute("INSERT INTO price_perdiem_cache(zip_code, fiscal_year, meals, lodging_json, fetched_ts) VALUES ('22030', 2026, 0, '{bad', '')")
        con.execute("INSERT INTO price_rates(name, fringe_pct, overhead_pools_json, approved_by) VALUES ('R1', '-5', '{bad', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-poam-plans-audit", "server_poam_plans"),
            ("/api/v1/compliance/server-pp-refs-audit", "server_pp_refs"),
            ("/api/v1/compliance/server-price-bls-cpi-cache-audit", "server_price_bls_cpi_cache"),
            ("/api/v1/compliance/server-price-fed-holidays-cache-audit", "server_price_fed_holidays_cache"),
            ("/api/v1/compliance/server-price-labor-audit", "server_price_labor"),
            ("/api/v1/compliance/server-price-lcats-audit", "server_price_lcats"),
            ("/api/v1/compliance/server-price-models-audit", "server_price_models"),
            ("/api/v1/compliance/server-price-odcs-audit", "server_price_odcs"),
            ("/api/v1/compliance/server-price-perdiem-cache-audit", "server_price_perdiem_cache"),
            ("/api/v1/compliance/server-price-rates-audit", "server_price_rates"),
        ]
        for ep, pillar in endpoints:
            r = client.get(ep)
            assert r.status_code == 200, f"{ep} failed: {r.text}"
            body = r.json()
            assert body["pillar"] == pillar
            assert body["summary"]["findings_count"] >= 1
            assert len(body["findings"]) >= 1
            rmd = client.get(ep + "?format=md")
            assert rmd.status_code == 200
            assert "#" in rmd.text

        rollup = grc.audit_enterprise_server_posture()
        assert rollup["summary"]["pillars_total"] >= 650
