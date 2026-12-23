"""Unit tests for DCIM multi-protocol Rack Power & Thermal polling (Redfish BMC + RackPDU + SSH CLI + CSP/WCAG)."""
import json
import os
import re
import tempfile
import httpx
import pytest


@pytest.fixture()
def app_client(monkeypatch):
    td = tempfile.mkdtemp(prefix="mmit_dcim_rf_")
    monkeypatch.setenv("ITOPS_DATA_DIR", td)
    monkeypatch.setenv("ITOPS_DB", os.path.join(td, "itops.db"))
    import importlib
    from app import db as db_mod
    importlib.reload(db_mod)
    from app.p4 import dcim, dcimx
    from app import main as main_mod
    from fastapi.testclient import TestClient

    db_mod.init()
    dcim.migrate() if hasattr(dcim, "migrate") else None
    dcimx.migrate()
    with TestClient(main_mod.app) as cli:
        yield cli, dcimx, db_mod
    import shutil
    shutil.rmtree(td, ignore_errors=True)


def test_redfish_chassis_power_and_thermal_extraction():
    from app.p4 import dcimx

    routes = {
        "/redfish/v1/": {"RedfishVersion": "1.15.0", "Name": "Root", "Chassis": {"@odata.id": "/redfish/v1/Chassis"}},
        "/redfish/v1/Chassis": {"Members": [{"@odata.id": "/redfish/v1/Chassis/1U"}]},
        "/redfish/v1/Chassis/1U": {
            "Manufacturer": "Dell Inc.",
            "Model": "PowerEdge R760",
            "SerialNumber": "LAB-760-01",
            "Status": {"Health": "OK"},
            "Power": {"@odata.id": "/redfish/v1/Chassis/1U/Power"},
            "Thermal": {"@odata.id": "/redfish/v1/Chassis/1U/Thermal"},
        },
        "/redfish/v1/Chassis/1U/Power": {
            "PowerControl": [{"Name": "System Input Power", "PowerConsumedWatts": 344, "PowerCapacityWatts": 800}],
        },
        "/redfish/v1/Chassis/1U/Thermal": {
            "Temperatures": [{"Name": "Inlet Temp", "ReadingCelsius": 23.5, "Status": {"Health": "OK"}}, {"Name": "CPU1 Temp", "ReadingCelsius": 42.0, "Status": {"Health": "Warning"}}],
            "Fans": [{"Name": "Fan1", "Reading": 2100, "Status": {"Health": "OK"}}],
        },
    }

    def handler(req: httpx.Request):
        body = routes.get(req.url.path)
        return httpx.Response(200, json=body) if body is not None else httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as cli:
        w, meta = dcimx._extract_redfish_telemetry(cli, "https://192.0.2.10")
    assert w == 344.0
    assert meta["manufacturer"] == "Dell Inc."
    assert meta["max_temp_c"] == 42.0
    assert meta["health"] == "Warning"
    assert meta["fans_rpm"][0]["rpm"] == 2100


def test_redfish_rackpdu_powerequipment_extraction():
    from app.p4 import dcimx

    routes = {
        "/redfish/v1/": {"RedfishVersion": "1.17.0", "PowerEquipment": {"@odata.id": "/redfish/v1/PowerEquipment"}},
        "/redfish/v1/PowerEquipment": {"RackPDUs": {"@odata.id": "/redfish/v1/PowerEquipment/RackPDUs"}},
        "/redfish/v1/PowerEquipment/RackPDUs": {"Members": [{"@odata.id": "/redfish/v1/PowerEquipment/RackPDUs/1"}]},
        "/redfish/v1/PowerEquipment/RackPDUs/1": {
            "Manufacturer": "Raritan",
            "Model": "PX3-5190R",
            "Status": {"Health": "OK"},
            "Mains": {"@odata.id": "/redfish/v1/PowerEquipment/RackPDUs/1/Mains"},
            "Sensors": {"@odata.id": "/redfish/v1/PowerEquipment/RackPDUs/1/Sensors"},
        },
        "/redfish/v1/PowerEquipment/RackPDUs/1/Mains": {"Members": [{"@odata.id": "/redfish/v1/PowerEquipment/RackPDUs/1/Mains/AC1"}]},
        "/redfish/v1/PowerEquipment/RackPDUs/1/Mains/AC1": {"Name": "Inlet 1", "PowerWatts": {"Reading": 2480.5}},
        "/redfish/v1/PowerEquipment/RackPDUs/1/Sensors": {"Members": [{"@odata.id": "/redfish/v1/PowerEquipment/RackPDUs/1/Sensors/T1"}]},
        "/redfish/v1/PowerEquipment/RackPDUs/1/Sensors/T1": {"Name": "Rack Inlet", "ReadingType": "Temperature", "Reading": 26.4, "Status": {"Health": "OK"}},
    }

    def handler(req: httpx.Request):
        body = routes.get(req.url.path)
        return httpx.Response(200, json=body) if body is not None else httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as cli:
        w, meta = dcimx._extract_redfish_telemetry(cli, "https://192.0.2.20")
    assert w == 2480.5
    assert meta["manufacturer"] == "Raritan"
    assert meta["max_temp_c"] == 26.4
    assert meta["health"] == "OK"


def test_ssh_pdu_output_parsers_and_url_ssrf_guards():
    from app.p4 import dcimx

    w_apc, m_apc = dcimx.parse_pdu_ssh_output("apc", "Phase 1 Active Power: 1.45 kW\nPhase 2 Active Power: 1.15 kW\nInlet Temp: 24.5 C\n")
    assert w_apc == 2600.0 and m_apc["max_temp_c"] == 24.5

    w_rar, _ = dcimx.parse_pdu_ssh_output("raritan", "Inlet 1\n  Active Power: 1840 W\n  Voltage: 208 V\n")
    assert w_rar == 1840.0

    with pytest.raises(ValueError):
        dcimx._check_api_url("http://169.254.169.254/latest/meta-data")
    with pytest.raises(ValueError):
        dcimx._check_api_url("https://user:pass@192.0.2.10")
    with pytest.raises(ValueError):
        dcimx._check_fp("MD5:bad")


def test_dcim_pdus_template_strict_csp_and_wcag():
    html = open("app/templates/dcim_pdus.html").read()
    assert "<script" not in html.lower()
    assert "style=" not in html.lower()
    for th in re.findall(r"<th\b[^>]*>", html, flags=re.I):
        assert 'scope="col"' in th
