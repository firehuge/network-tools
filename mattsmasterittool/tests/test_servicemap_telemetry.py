"""Tests for Agent 2.5.0 ports, local TLS certs, and DCIM PDU/rack power in Service Map blast radius."""
from __future__ import annotations

import os
import re
import shutil
import tempfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def svc_env():
    td = tempfile.mkdtemp(prefix="mmit-svcmap-tel-")
    db_path = os.path.join(td, "itops.db")
    os.environ["ITOPS_DB"] = db_path
    os.environ["ITOPS_SECRET"] = "test-secret-svcmap-telemetry-0123456789"

    import importlib
    import app.db as db_mod
    import app.main as main_mod
    importlib.reload(db_mod)
    db_mod.init()
    from app.p4 import init13
    init13()

    from app.db import ex, now
    from app.p4 import servicedep as sd

    org = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Telemetry Org", None, now()))
    pw = main_mod.hashpw("SvcMapPass!2026#Safe")
    ex(
        "INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,1)",
        ("svcadmin", pw, "Svc Admin", "svcadmin@example.test", "Admin,Server,Network"),
    )
    ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", ("svcadmin", org, "tenant_admin"))

    # Seed 3 assets (RFC 5737 IPs):
    # 201 = app-web-01 (seed, mounted in single-feed SPOF rack R01 with co-located peer 203)
    # 202 = db-core-01 (downstream, mounted in dual-feed A+B redundant rack R02)
    # 203 = backup-nas-01 (co-located rack peer in R01, not directly in service dependency graph)
    ex(
        "INSERT INTO assets(id, name, type, vendor, model, ip, site, owner_group, status, org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (201, "app-web-01", "Server", "ExampleSrv", "ES-1U", "192.0.2.21", "DC-North", "Server", "up", org),
    )
    ex(
        "INSERT INTO assets(id, name, type, vendor, model, ip, site, owner_group, status, org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (202, "db-core-01", "Server", "ExampleSrv", "ES-2U", "192.0.2.22", "DC-North", "Server", "up", org),
    )
    ex(
        "INSERT INTO assets(id, name, type, vendor, model, ip, site, owner_group, status, org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (203, "backup-nas-01", "Storage", "ExampleStor", "ST-4U", "192.0.2.23", "DC-North", "Server", "up", org),
    )
    # Dependency: db-core-01 depends_on app-web-01 -> changing app-web-01 impacts db-core-01 downstream
    sd.create_dependency(
        org_id=org,
        source_type="asset",
        source_id=202,
        target_type="asset",
        target_id=201,
        rel_type="depends_on",
        criticality="High",
        notes="App tier feeds DB replication",
        actor="svcadmin",
    )

    # Seed Agent 2.5.0 listening ports
    ex(
        "INSERT INTO agent_listeners(org_id, asset_id, proto, bind_addr, port, pid, process_name, unit_name, state, collected_ts) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (org, 201, "tcp", "0.0.0.0", 443, 1201, "nginx", "nginx.service", "LISTEN", "2026-12-23T18:00:00Z"),
    )
    ex(
        "INSERT INTO agent_listeners(org_id, asset_id, proto, bind_addr, port, pid, process_name, unit_name, state, collected_ts) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (org, 202, "tcp", "127.0.0.1", 5432, 2201, "postgres", "postgresql.service", "LISTEN", "2026-12-23T18:00:00Z"),
    )

    # Seed Agent 2.5.0 local TLS certs (one expiring in 12 days, one healthy 180 days)
    ex(
        "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, issuer, not_after, days_left, sans_json, sha256, collected_ts) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            org, 201, "/etc/nginx/ssl/web.crt", "CN=app.example.test", "CN=Example Internal CA",
            "2027-01-04", 12, '["app.example.test"]', "a1b2c3d4e5f60718293a4b5c6d7e8f90", "2026-12-23T18:00:00Z",
        ),
    )
    ex(
        "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, issuer, not_after, days_left, sans_json, sha256, collected_ts) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            org, 202, "/etc/postgresql/ssl/server.crt", "CN=db.example.test", "CN=Example Internal CA",
            "2027-06-21", 180, '["db.example.test"]', "f0e1d2c3b4a5968778695a4b3c2d1e0f", "2026-12-23T18:00:00Z",
        ),
    )

    # Seed DCIM hierarchy: site -> room -> row -> 2 racks (R01 single-feed SPOF, R02 dual-feed A+B)
    sid = ex("INSERT INTO dcim_sites(name, address) VALUES(?,?)", ("DC-North", "100 Example Way"))
    rmid = ex("INSERT INTO dcim_rooms(site_id, name, cooling_kw) VALUES(?,?,?)", (sid, "Hall-1", 40.0))
    rwid = ex("INSERT INTO dcim_rows(room_id, name) VALUES(?,?)", (rmid, "Row-A"))
    rk1 = ex("INSERT INTO dcim_racks(row_id, name, u_height, power_kw) VALUES(?,?,?,?)", (rwid, "Rack-01", 42, 8.0))
    rk2 = ex("INSERT INTO dcim_racks(row_id, name, u_height, power_kw) VALUES(?,?,?,?)", (rwid, "Rack-02", 42, 12.0))

    ex("INSERT INTO dcim_mounts(rack_id, asset_id, label, kind, u_start, u_size) VALUES(?,?,?,?,?,?)", (rk1, 201, "app-web-01", "device", 10, 1))
    ex("INSERT INTO dcim_mounts(rack_id, asset_id, label, kind, u_start, u_size) VALUES(?,?,?,?,?,?)", (rk1, 203, "backup-nas-01", "device", 12, 4))
    ex("INSERT INTO dcim_mounts(rack_id, asset_id, label, kind, u_start, u_size) VALUES(?,?,?,?,?,?)", (rk2, 202, "db-core-01", "device", 20, 2))

    c_a = ex("INSERT INTO dcim_circuits(room_id, panel, name, volts, amps, phase) VALUES(?,?,?,?,?,?)", (rmid, "Panel-A", "CKT-A1", 208, 30, 1))
    c_b = ex("INSERT INTO dcim_circuits(room_id, panel, name, volts, amps, phase) VALUES(?,?,?,?,?,?)", (rmid, "Panel-B", "CKT-B1", 208, 30, 1))

    pdu1 = ex("INSERT INTO dcim_pdus(rack_id, circuit_id, name, feed, outlets, measured_w) VALUES(?,?,?,?,?,?)", (rk1, c_a, "PDU-R01-A", "A", 24, 1450.0))
    pdu2a = ex("INSERT INTO dcim_pdus(rack_id, circuit_id, name, feed, outlets, measured_w) VALUES(?,?,?,?,?,?)", (rk2, c_a, "PDU-R02-A", "A", 24, 900.0))
    pdu2b = ex("INSERT INTO dcim_pdus(rack_id, circuit_id, name, feed, outlets, measured_w) VALUES(?,?,?,?,?,?)", (rk2, c_b, "PDU-R02-B", "B", 24, 850.0))
    ex("INSERT INTO dcim_pdu_readings(pdu_id, ts, w) VALUES(?,?,?)", (pdu1, "2026-12-23T18:05:00Z", 1520.5))
    ex("INSERT INTO dcim_pdu_readings(pdu_id, ts, w) VALUES(?,?,?)", (pdu2a, "2026-12-23T18:05:00Z", 920.0))
    ex("INSERT INTO dcim_pdu_readings(pdu_id, ts, w) VALUES(?,?,?)", (pdu2b, "2026-12-23T18:05:00Z", 880.0))

    client = TestClient(main_mod.app)
    yield {"client": client, "org": org}
    shutil.rmtree(td, ignore_errors=True)


def test_blast_radius_enriches_ports_certs_and_dcim_power(svc_env):
    from app.p4 import servicedep as sd

    res = sd.compute_blast_radius([("asset", 201)], org_id=svc_env["org"])
    tel = res["telemetry"]
    s = tel["summary"]

    assert s["listening_ports_count"] == 2
    assert s["exposed_ports_count"] == 1
    assert s["local_certs_count"] == 2
    assert s["expiring_certs_count"] == 1
    assert s["racks_count"] == 2
    assert s["single_feed_racks_count"] == 1
    assert s["shared_rack_peers_count"] == 1
    assert s["total_pdu_watts"] == 3320.5

    by_asset = {pe["asset_id"]: pe for pe in tel["power_exposure"]}
    assert by_asset[201]["power_spof"] is True
    assert "Single-feed SPOF" in by_asset[201]["redundancy"]
    assert [p["name"] for p in by_asset[201]["shared_rack_peers"]] == ["backup-nas-01"]
    assert by_asset[202]["power_spof"] is False
    assert by_asset[202]["redundancy"] == "Redundant (A+B)"


def test_service_map_ui_renders_telemetry_strict_csp_and_wcag(svc_env):
    client = svc_env["client"]
    gl = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', gl.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', gl.text)
    csrf = m.group(1) if m else ""
    r_login = client.post(
        "/login",
        data={"username": "svcadmin", "password": "SvcMapPass!2026#Safe", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_login.status_code in (302, 303)

    r_page = client.get("/service-map?focus_type=asset&focus_id=201")
    assert r_page.status_code == 200
    html = r_page.text
    assert "Live telemetry &amp; power exposure" in html
    assert "Single-feed SPOF (A)" in html
    assert "Redundant (A+B)" in html
    assert "backup-nas-01" in html
    assert "tcp/443" in html
    assert "CN=app.example.test" in html
    assert "1520.5 W" in html

    # Template strict-CSP & WCAG 2.1 AA hygiene
    tpl = open("/workspace/srv-service-map/app/templates/service_map.html", encoding="utf-8").read()
    assert "style=" not in tpl
    assert "<script" not in tpl
    for th in re.findall(r"<th\b[^>]*>", tpl):
        assert 'scope="col"' in th or 'scope="row"' in th
