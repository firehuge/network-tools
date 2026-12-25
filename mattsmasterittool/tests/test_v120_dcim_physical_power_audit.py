import os
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def isolated_env(monkeypatch):
    td = tempfile.mkdtemp(prefix="mmit_v120_dcim_")
    db_path = os.path.join(td, "itops.db")
    monkeypatch.setenv("ITOPS_DB", db_path)
    monkeypatch.setenv("DATA_DIR", td)
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")

    import app.db as db_mod
    from app.p4 import dcim, dcimx, grc

    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    monkeypatch.setattr(db_mod, "DATA_DIR", td)
    db_mod.init()
    with sqlite3.connect(db_path) as con:
        con.executescript(dcim.SCHEMA)
        con.executescript(dcimx.SCHEMA)
        con.commit()
    try:
        yield db_path, grc
    finally:
        import shutil

        shutil.rmtree(td, ignore_errors=True)


def test_dcim_audit_empty_clean(isolated_env):
    _db_path, grc = isolated_env
    res = grc.audit_dcim_physical_power()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0
    md = grc._dcim_physical_power_markdown(res)
    assert "DCIM Physical Infrastructure" in md
    assert "CLEAN" in md


def test_dcim_audit_tier3_clean_estate(isolated_env):
    db_path, grc = isolated_env
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with sqlite3.connect(db_path) as con:
        con.execute("INSERT INTO dcim_sites(id, name, address) VALUES (1, 'Primary DC', '100 Lab Way')")
        con.execute("INSERT INTO dcim_rooms(id, site_id, name, cooling_kw) VALUES (1, 1, 'Hall-A', 50.0)")
        con.execute("INSERT INTO dcim_rows(id, room_id, name) VALUES (1, 1, 'Row-1')")
        con.execute("INSERT INTO dcim_racks(id, row_id, name, u_height, power_kw) VALUES (1, 1, 'R1-01', 42, 8.0)")
        # 208V 30A 1-phase => 4992W NEC derated per circuit
        con.execute("INSERT INTO dcim_circuits(id, room_id, panel, name, volts, amps, phase) VALUES (1, 1, 'Panel-A', 'CKT-A1', 208, 30, 1)")
        con.execute("INSERT INTO dcim_circuits(id, room_id, panel, name, volts, amps, phase) VALUES (2, 1, 'Panel-B', 'CKT-B1', 208, 30, 1)")
        con.execute("INSERT INTO dcim_pdus(id, rack_id, circuit_id, name, feed, outlets, measured_w) VALUES (1, 1, 1, 'PDU-A1', 'A', 24, 1800.0)")
        con.execute("INSERT INTO dcim_pdus(id, rack_id, circuit_id, name, feed, outlets, measured_w) VALUES (2, 1, 2, 'PDU-B1', 'B', 24, 1800.0)")
        con.execute(
            "INSERT INTO dcim_mounts(id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w) VALUES (1, 1, 101, 'srv-db-01', 'device', 10, 2, 'full', 1800.0)"
        )
        con.execute(
            "INSERT INTO dcim_mounts(id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w) VALUES (2, 1, 102, 'srv-app-01', 'device', 14, 2, 'full', 1800.0)"
        )
        con.execute(
            "INSERT INTO dcim_pdu_poll(pdu_id, ip, vendor, enabled, last_poll, last_w, error, alert_level) VALUES (1, '198.51.100.11', 'apc', 1, ?, 1800.0, '', 0)",
            (now_iso,),
        )
        con.commit()

    res = grc.audit_dcim_physical_power()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["dual_feed_racks"] == 1
    assert res["summary"]["spof_racks"] == 0
    assert res["summary"]["findings_total"] == 0


def test_dcim_audit_detects_all_failure_modes(isolated_env):
    db_path, grc = isolated_env
    stale_iso = (datetime.now(timezone.utc) - timedelta(hours=72)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with sqlite3.connect(db_path) as con:
        con.execute("INSERT INTO dcim_sites(id, name) VALUES (1, 'Edge DC')")
        con.execute("INSERT INTO dcim_rooms(id, site_id, name, cooling_kw) VALUES (1, 1, 'HotRoom', 5.0)")
        con.execute("INSERT INTO dcim_rooms(id, site_id, name, cooling_kw) VALUES (2, 1, 'NoCoolingSpec', 0.0)")
        con.execute("INSERT INTO dcim_rows(id, room_id, name) VALUES (1, 1, 'Row-A')")
        con.execute("INSERT INTO dcim_rows(id, room_id, name) VALUES (2, 2, 'Row-B')")

        # Rack 1: Single-feed SPOF + overloaded circuit + power budget exceeded + U collision + OOB + unlinked mount
        con.execute("INSERT INTO dcim_racks(id, row_id, name, u_height, power_kw) VALUES (1, 1, 'R-SPOF', 42, 3.0)")
        # Rack 2: Shared circuit false redundancy (Feed A & B on circuit 2)
        con.execute("INSERT INTO dcim_racks(id, row_id, name, u_height, power_kw) VALUES (2, 1, 'R-FALSE-AB', 42, 10.0)")
        # Rack 3: Dual-feed failover breaker risk (each circuit 2000W derated, combined rack load 3200W)
        con.execute("INSERT INTO dcim_racks(id, row_id, name, u_height, power_kw) VALUES (3, 1, 'R-FAILOVER', 42, 10.0)")
        # Rack 4: No PDU at all in room with cooling_kw=0
        con.execute("INSERT INTO dcim_racks(id, row_id, name, u_height, power_kw) VALUES (4, 2, 'R-NOPDU', 42, 5.0)")

        # Circuits
        # CKT 1: 120V * 20A * 0.8 = 1920W derated -> overloaded with 3500W
        con.execute("INSERT INTO dcim_circuits(id, room_id, panel, name, volts, amps, phase) VALUES (1, 1, 'P1', 'C1-OVL', 120, 20, 1)")
        # CKT 2: 208V * 30A * 0.8 = 4992W derated -> shared by Feed A & B of R-FALSE-AB (4200W = 84.1% high util)
        con.execute("INSERT INTO dcim_circuits(id, room_id, panel, name, volts, amps, phase) VALUES (2, 1, 'P1', 'C2-SHARED', 208, 30, 1)")
        # CKT 3 & 4: 120V * 20A * 0.8 = 1920W each -> R-FAILOVER pulls 1600W on A + 1600W on B = 3200W > 1920W single feed
        con.execute("INSERT INTO dcim_circuits(id, room_id, panel, name, volts, amps, phase) VALUES (3, 1, 'PA', 'C3-A', 120, 20, 1)")
        con.execute("INSERT INTO dcim_circuits(id, room_id, panel, name, volts, amps, phase) VALUES (4, 1, 'PB', 'C4-B', 120, 20, 1)")

        # PDUs
        con.execute("INSERT INTO dcim_pdus(id, rack_id, circuit_id, name, feed, measured_w) VALUES (1, 1, 1, 'PDU-OVL', 'A', 3500.0)")
        con.execute("INSERT INTO dcim_pdus(id, rack_id, circuit_id, name, feed, measured_w) VALUES (2, 2, 2, 'PDU-2A', 'A', 2100.0)")
        con.execute("INSERT INTO dcim_pdus(id, rack_id, circuit_id, name, feed, measured_w) VALUES (3, 2, 2, 'PDU-2B', 'B', 2100.0)")
        con.execute("INSERT INTO dcim_pdus(id, rack_id, circuit_id, name, feed, measured_w) VALUES (4, 3, 3, 'PDU-3A', 'A', 1600.0)")
        con.execute("INSERT INTO dcim_pdus(id, rack_id, circuit_id, name, feed, measured_w) VALUES (5, 3, 4, 'PDU-3B', 'B', 1600.0)")

        # Mounts
        con.execute("INSERT INTO dcim_mounts(id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w) VALUES (1, 1, NULL, 'unlinked-srv', 'device', 10, 2, 'full', 1200.0)")
        con.execute("INSERT INTO dcim_mounts(id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w) VALUES (2, 1, 201, 'overlap-srv', 'device', 11, 2, 'front', 800.0)")
        con.execute("INSERT INTO dcim_mounts(id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w) VALUES (3, 1, 202, 'oob-srv', 'device', 42, 2, 'full', 400.0)")
        con.execute("INSERT INTO dcim_mounts(id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w) VALUES (4, 2, 203, 'false-ab-srv', 'device', 5, 2, 'full', 1500.0)")
        con.execute("INSERT INTO dcim_mounts(id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w) VALUES (5, 3, 204, 'failover-srv', 'device', 5, 2, 'full', 1500.0)")
        con.execute("INSERT INTO dcim_mounts(id, rack_id, asset_id, label, kind, u_start, u_size, face, power_w) VALUES (6, 4, 205, 'nopdu-srv', 'device', 1, 1, 'full', 500.0)")

        # PDU Polling error + stale
        con.execute(
            "INSERT INTO dcim_pdu_poll(pdu_id, ip, vendor, enabled, last_poll, last_w, error, alert_level) VALUES (1, '198.51.100.21', 'eaton', 1, ?, 3500.0, 'SNMP timeout', 2)",
            (stale_iso,),
        )
        con.commit()

    res = grc.audit_dcim_physical_power(max_poll_age_hours=24)
    codes = {f["code"] for f in res["findings"]}
    expected = {
        "RACK_SINGLE_FEED_SPOF",
        "RACK_SHARED_CIRCUIT_SPOF",
        "RACK_FAILOVER_BREAKER_RISK",
        "RACK_NO_PDU",
        "RACK_POWER_BUDGET_EXCEEDED",
        "CIRCUIT_OVERLOADED",
        "CIRCUIT_HIGH_UTILIZATION",
        "ROOM_COOLING_EXCEEDED",
        "ROOM_COOLING_UNSPECIFIED",
        "RACK_U_COLLISION",
        "RACK_U_OUT_OF_BOUNDS",
        "DCIM_UNLINKED_MOUNT",
        "PDU_POLL_ERROR",
        "PDU_TELEMETRY_STALE",
    }
    assert expected.issubset(codes), f"Missing codes: {expected - codes}"
    assert res["summary"]["overloaded_circuits"] == 1
    assert res["summary"]["score"] < 50


def test_dcim_audit_http_endpoint(isolated_env, monkeypatch):
    _db_path, grc = isolated_env
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(grc.router)
    monkeypatch.setattr(grc, "user", lambda req: {"id": 1, "username": "auditor", "role": "Admin", "groups": "Admin,ISSO"})
    monkeypatch.setattr(grc, "require", lambda u, *g: u)
    client = TestClient(app)

    r_json = client.get("/api/v1/compliance/dcim-physical-power-audit")
    assert r_json.status_code == 200
    body = r_json.json()
    assert body["summary"]["score"] == 100
    assert "frameworks" in body

    r_md = client.get("/api/v1/compliance/dcim-physical-power-audit?format=md")
    assert r_md.status_code == 200
    assert "text/markdown" in r_md.headers["content-type"]
    assert "# DCIM Physical Infrastructure" in r_md.text
