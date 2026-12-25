"""Tests for v19.60 Enterprise IoT, Edge Device & Firmware Security Auditor (CA SB-327, EU CRA, NIST SP 800-213)."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1960_iot_edge_firmware_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/iot-edge-firmware-sb327-cra-audit"
TABLE = "k_iot_edge_device_fleets"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.60 enterprise IoT, edge device"
COLUMNS = (
    "id", "org_id", "fleet_code", "fleet_name", "device_class", "regulatory_scope", "status", "total_devices",
    "default_creds_remaining", "signed_firmware_ota_pct", "isolated_vlan_pct", "cert_8021x_mtls_pct",
    "eol_unpatched_devices", "sbom_on_file_pct", "egress_internet_blocked", "last_fleet_audit_date", "notes",
)
SUMMARY_KEYS = (
    "total_fleets", "total_devices", "pass_count", "warn_count", "fail_count",
    "credential_firmware_gap_count", "segmentation_gap_count", "eol_sbom_gap_count", "audit_freshness_gap_count",
    "total_default_creds_remaining", "total_eol_unpatched_devices",
    "weighted_signed_firmware_pct", "weighted_isolated_vlan_pct", "weighted_cert_8021x_pct", "overall_readiness_status",
)
CROSSWALK = [
    "NIST-SP-800-213", "NIST-SP-800-213A",
    "NIST-SP-800-53-CM-8", "NIST-SP-800-53-IA-3", "NIST-SP-800-53-SC-7", "NIST-SP-800-53-SI-2", "NIST-SP-800-53-SI-7",
    "EU-CRA-Annex-I", "CA-SB-327",
    "PCI-DSS-v4.0-Req-1.2", "PCI-DSS-v4.0-Req-2.2",
    "ISO-27001-A.8.1", "ISO-27001-A.8.20", "ISO-27001-A.8.22",
]
SEED_CODES = ["IOT-01", "IOT-02", "IOT-03", "IOT-04", "IOT-05", "IOT-06"]
DEV = {"IOT-01": 80, "IOT-02": 150, "IOT-03": 60, "IOT-04": 200, "IOT-05": 45, "IOT-06": 30}


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_iot_edge_device_fleets_table()
    c.execute("DELETE FROM k_iot_edge_device_fleets")


def _fleet(c, code, name="Generic IoT Fleet", **kw):
    row = dict(
        org_id=1, fleet_code=code, fleet_name=name, device_class="building_bms", regulatory_scope="enterprise",
        status="active", total_devices=50, default_creds_remaining=0, signed_firmware_ota_pct=99.0,
        isolated_vlan_pct=100.0, cert_8021x_mtls_pct=98.0, eol_unpatched_devices=0, sbom_on_file_pct=95.0,
        egress_internet_blocked=1, last_fleet_audit_date=_ago(30), notes="",
    )
    row.update(kw)
    c.execute(
        "INSERT INTO k_iot_edge_device_fleets(org_id, fleet_code, fleet_name, device_class, regulatory_scope, status, "
        "total_devices, default_creds_remaining, signed_firmware_ota_pct, isolated_vlan_pct, cert_8021x_mtls_pct, "
        "eol_unpatched_devices, sbom_on_file_pct, egress_internet_blocked, last_fleet_audit_date, notes) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (row["org_id"], row["fleet_code"], row["fleet_name"], row["device_class"], row["regulatory_scope"], row["status"],
         row["total_devices"], row["default_creds_remaining"], row["signed_firmware_ota_pct"], row["isolated_vlan_pct"],
         row["cert_8021x_mtls_pct"], row["eol_unpatched_devices"], row["sbom_on_file_pct"], row["egress_internet_blocked"],
         row["last_fleet_audit_date"], row["notes"]),
    )


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["fleets"] if z["fleet_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1960", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_1960_iot_edge_fleets_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_iot_edge_device_fleets ORDER BY fleet_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            _fleet(c, r["fleet_code"], **{k: v for k, v in r.items() if k not in ("id", "fleet_code")})
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code == 401
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(IOT_EDGE_DEVICE_FLEETS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.IOT_EDGE_DEVICE_FLEETS_SCHEMA)
    scratch.executescript(kcontracts.IOT_EDGE_DEVICE_FLEETS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_iot_edge_device_fleets)").fetchall()]
    scratch.execute("INSERT INTO k_iot_edge_device_fleets(org_id, fleet_code, fleet_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_iot_edge_device_fleets(org_id, fleet_code, fleet_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_iot_edge_device_fleets(org_id, fleet_code, fleet_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT device_class, regulatory_scope, status, egress_internet_blocked, signed_firmware_ota_pct FROM k_iot_edge_device_fleets WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == ("building_bms", "enterprise", "active", 0, 0.0)
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_iot_edge_device_fleets_table()
        c.execute("DROP TABLE IF EXISTS k_iot_edge_device_fleets")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_fleets"] == 0 and s["overall_readiness_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "overall_readiness_status")
    assert d["fleets"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_iot_edge_device_fleets)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Fleets audited: 0" in r.text


def test_seeded_demo_summary_weighted_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["fleet_code"] for r in rows] == SEED_CODES
        assert {r["device_class"] for r in rows} == {"physical_access_cctv", "building_bms", "medical_clinical", "industrial_edge", "office_print_av"}
        assert {r["status"] for r in rows} == {"active", "remediating", "decommissioning"}
        main_src = inspect.getsource(mod.main)
        assert "seed_1960_iot_edge_fleets_demo(s, org, A)" in main_src
        assert main_src.index("seed_1940_cloud_cspm_accounts_demo(s, org, A)") < main_src.index("seed_1960_iot_edge_fleets_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["fleet_code"]: x for x in d["fleets"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_fleets"] == 6
    assert s["total_devices"] == sum(DEV.values())
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["IOT-01"]["verdict"] == "fail" and m["IOT-02"]["verdict"] == "fail"
    assert m["IOT-03"]["verdict"] == "warn" and m["IOT-04"]["verdict"] == "warn"
    assert m["IOT-05"]["verdict"] == "pass" and m["IOT-06"]["verdict"] == "pass"
    assert s["overall_readiness_status"] == "fail"
    r1 = m["IOT-01"]
    assert r1["credential_firmware_gap"] and r1["segmentation_gap"] and r1["eol_sbom_gap"] and r1["audit_freshness_gap"]
    assert r1["audit_age_days"] == 200 and r1["default_creds_remaining"] == 12
    assert m["IOT-02"]["eol_sbom_gap"] and not m["IOT-02"]["credential_firmware_gap"] and not m["IOT-02"]["segmentation_gap"]
    assert m["IOT-03"]["credential_firmware_gap"] and not m["IOT-03"]["eol_sbom_gap"] and not m["IOT-03"]["audit_freshness_gap"]
    assert m["IOT-04"]["eol_sbom_gap"] and m["IOT-04"]["audit_freshness_gap"] and m["IOT-04"]["audit_age_days"] == 120
    assert not m["IOT-04"]["credential_firmware_gap"] and not m["IOT-04"]["segmentation_gap"]
    assert m["IOT-06"]["audit_age_days"] == 90 and not m["IOT-06"]["audit_freshness_gap"]
    assert m["IOT-05"]["findings"] == [] and m["IOT-06"]["findings"] == []
    assert s["credential_firmware_gap_count"] == 2
    assert s["segmentation_gap_count"] == 1
    assert s["eol_sbom_gap_count"] == 3
    assert s["audit_freshness_gap_count"] == 2
    assert s["total_default_creds_remaining"] == 12
    assert s["total_eol_unpatched_devices"] == 8
    total = sum(DEV.values())
    by = {r["fleet_code"]: r for r in rows}
    assert s["weighted_signed_firmware_pct"] == round(sum(by[c]["signed_firmware_ota_pct"] * DEV[c] for c in SEED_CODES) / total, 1)
    assert s["weighted_isolated_vlan_pct"] == round(sum(by[c]["isolated_vlan_pct"] * DEV[c] for c in SEED_CODES) / total, 1)
    assert s["weighted_cert_8021x_pct"] == round(sum(by[c]["cert_8021x_mtls_pct"] * DEV[c] for c in SEED_CODES) / total, 1)
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_gap_class_scope_and_status_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, device_class="building_bms")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-02", "IOT-06"]
    d = _get(client, device_class="MEDICAL_CLINICAL")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-03"]
    assert d["filters"]["device_class"] == "medical_clinical"
    d = _get(client, device_class="physical_access_cctv")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-01"]
    d = _get(client, device_class="industrial_edge")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-04"]
    d = _get(client, device_class="office_print_av")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-05"]
    d = _get(client, regulatory_scope="enterprise")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-05", "IOT-06"]
    d = _get(client, regulatory_scope="eu_cra_regulated")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-02"]
    d = _get(client, regulatory_scope="federal_nist_800_213")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-04"]
    d = _get(client, status="remediating")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-01", "IOT-02"]
    d = _get(client, status="decommissioning")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-06"]
    d = _get(client, status="active")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-03", "IOT-04", "IOT-05"]
    d = _get(client, credential_firmware_gap="true")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-01", "IOT-03"]
    d = _get(client, credential_firmware_gap="0")
    assert len(d["fleets"]) == 4
    d = _get(client, segmentation_gap="yes")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-01"]
    d = _get(client, segmentation_gap="false")
    assert len(d["fleets"]) == 5
    d = _get(client, eol_sbom_gap="1")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-01", "IOT-02", "IOT-04"]
    d = _get(client, eol_sbom_gap="no")
    assert len(d["fleets"]) == 3
    d = _get(client, audit_freshness_gap="true")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-01", "IOT-04"]
    d = _get(client, audit_freshness_gap="false")
    assert len(d["fleets"]) == 4
    d = _get(client, device_class="building_bms", status="decommissioning", eol_sbom_gap="false")
    assert [x["fleet_code"] for x in d["fleets"]] == ["IOT-06"]
    d = _get(client, device_class="bogus", regulatory_scope="bogus", status="bogus", credential_firmware_gap="maybe")
    assert d["filters"] == {"device_class": None, "regulatory_scope": None, "status": None, "credential_firmware_gap": None,
                            "segmentation_gap": None, "eol_sbom_gap": None, "audit_freshness_gap": None}
    assert d["summary"]["total_fleets"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-iot-edge-firmware-sb327-cra-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise IoT, Edge Device & Firmware Security Audit")
    assert "Fleets audited: 6 (pass 2, warn 2, fail 2)" in txt
    assert "## Summary" in txt and "## Fleets" in txt and "| Fleet | Name |" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "iot_default_credentials_remaining" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_default_creds_and_egress_block_fail_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fleet(c, "C-OK")
        _fleet(c, "C-DEF", default_creds_remaining=1)
        _fleet(c, "C-EGRESS", egress_internet_blocked=0)
        _fleet(c, "C-FW-95", signed_firmware_ota_pct=95.0)
        _fleet(c, "C-FW-94", signed_firmware_ota_pct=94.9)
        _fleet(c, "C-FW-85", signed_firmware_ota_pct=85.0)
        _fleet(c, "C-FW-84", signed_firmware_ota_pct=84.9)
        _fleet(c, "S-VLAN-99", isolated_vlan_pct=99.0)
        _fleet(c, "S-VLAN-98", isolated_vlan_pct=98.9)
        _fleet(c, "S-VLAN-95", isolated_vlan_pct=95.0)
        _fleet(c, "S-VLAN-94", isolated_vlan_pct=94.9)
        _fleet(c, "S-MTLS-90", cert_8021x_mtls_pct=90.0)
        _fleet(c, "S-MTLS-89", cert_8021x_mtls_pct=89.9)
        _fleet(c, "S-MTLS-75", cert_8021x_mtls_pct=75.0)
        _fleet(c, "S-MTLS-74", cert_8021x_mtls_pct=74.9)
    d = _get(TestClient(fastapi_app))
    v = {x["fleet_code"]: x["verdict"] for x in d["fleets"]}
    assert v["C-OK"] == "pass" and _one(d, "C-OK")["findings"] == []
    assert v["C-DEF"] == "fail" and _one(d, "C-DEF")["credential_firmware_gap"] is True
    assert "iot_default_credentials_remaining" in [f["code"] for f in _one(d, "C-DEF")["findings"]]
    assert v["C-EGRESS"] == "fail" and _one(d, "C-EGRESS")["segmentation_gap"] is True
    assert "iot_egress_internet_not_blocked" in [f["code"] for f in _one(d, "C-EGRESS")["findings"]]
    assert v["C-FW-95"] == "pass" and _one(d, "C-FW-95")["credential_firmware_gap"] is False
    assert v["C-FW-94"] == "warn" and _one(d, "C-FW-94")["credential_firmware_gap"] is True
    assert v["C-FW-85"] == "warn"
    assert v["C-FW-84"] == "fail"
    assert v["S-VLAN-99"] == "pass"
    assert v["S-VLAN-98"] == "warn" and _one(d, "S-VLAN-98")["segmentation_gap"] is True
    assert v["S-VLAN-95"] == "warn"
    assert v["S-VLAN-94"] == "fail"
    assert v["S-MTLS-90"] == "pass"
    assert v["S-MTLS-89"] == "warn" and _one(d, "S-MTLS-89")["segmentation_gap"] is True
    assert v["S-MTLS-75"] == "warn"
    assert v["S-MTLS-74"] == "fail"


def test_sbom_eol_and_audit_age_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fleet(c, "B-EU-90", regulatory_scope="eu_cra_regulated", sbom_on_file_pct=90.0)
        _fleet(c, "B-EU-89", regulatory_scope="eu_cra_regulated", sbom_on_file_pct=89.9)
        _fleet(c, "B-EU-75", regulatory_scope="eu_cra_regulated", sbom_on_file_pct=75.0)
        _fleet(c, "B-EU-74", regulatory_scope="eu_cra_regulated", sbom_on_file_pct=74.9)
        _fleet(c, "B-FED-80", regulatory_scope="federal_nist_800_213", sbom_on_file_pct=80.0)
        _fleet(c, "B-FED-70", regulatory_scope="federal_nist_800_213", sbom_on_file_pct=70.0)
        _fleet(c, "B-ENT-10", regulatory_scope="enterprise", sbom_on_file_pct=10.0)
        _fleet(c, "B-HIPAA-10", regulatory_scope="hipaa_clinical", sbom_on_file_pct=10.0)
        _fleet(c, "E-1", eol_unpatched_devices=1)
        _fleet(c, "E-5", eol_unpatched_devices=5)
        _fleet(c, "E-6", eol_unpatched_devices=6)
        _fleet(c, "A-90", last_fleet_audit_date=_ago(90))
        _fleet(c, "A-91", last_fleet_audit_date=_ago(91))
        _fleet(c, "A-180", last_fleet_audit_date=_ago(180))
        _fleet(c, "A-181", last_fleet_audit_date=_ago(181))
        _fleet(c, "A-NONE", last_fleet_audit_date="")
        _fleet(c, "A-BAD", last_fleet_audit_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    v = {x["fleet_code"]: x["verdict"] for x in d["fleets"]}
    assert v["B-EU-90"] == "pass" and _one(d, "B-EU-90")["eol_sbom_gap"] is False
    assert v["B-EU-89"] == "warn" and _one(d, "B-EU-89")["eol_sbom_gap"] is True
    assert v["B-EU-75"] == "warn"
    assert v["B-EU-74"] == "fail"
    assert "iot_sbom_on_file_below_75_pct" in [f["code"] for f in _one(d, "B-EU-74")["findings"]]
    assert v["B-FED-80"] == "warn" and _one(d, "B-FED-80")["eol_sbom_gap"] is True
    assert v["B-FED-70"] == "fail"
    assert v["B-ENT-10"] == "pass" and _one(d, "B-ENT-10")["eol_sbom_gap"] is False
    assert v["B-HIPAA-10"] == "pass" and _one(d, "B-HIPAA-10")["eol_sbom_gap"] is False
    assert v["E-1"] == "warn" and _one(d, "E-1")["eol_sbom_gap"] is True
    assert v["E-5"] == "warn"
    assert v["E-6"] == "fail"
    assert v["A-90"] == "pass" and _one(d, "A-90")["audit_age_days"] == 90
    assert v["A-91"] == "warn" and _one(d, "A-91")["audit_freshness_gap"] is True
    assert v["A-180"] == "warn" and _one(d, "A-180")["audit_age_days"] == 180
    assert v["A-181"] == "fail" and _one(d, "A-181")["audit_age_days"] == 181
    assert v["A-NONE"] == "fail" and _one(d, "A-NONE")["audit_age_days"] is None
    assert v["A-BAD"] == "fail" and _one(d, "A-BAD")["audit_freshness_gap"] is True


def test_idempotent_seeder_rerun():
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_1960_iot_edge_fleets_demo(s, 1, {})
        first = [tuple(r) for r in s.db.execute("SELECT * FROM k_iot_edge_device_fleets ORDER BY fleet_code").fetchall()]
        mod.seed_1960_iot_edge_fleets_demo(s, 1, {})
        mod.seed_1960_iot_edge_fleets_demo(s, 1, {})
        again = [tuple(r) for r in s.db.execute("SELECT * FROM k_iot_edge_device_fleets ORDER BY fleet_code").fetchall()]
        s.db.close()
    assert len(first) == 6 and first == again


def test_crosswalk_ids_and_spec_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "iot-edge-firmware-sb327-cra-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "iot-edge-firmware-sb327-cra-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1960_iot_edge_fleets_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/iot-edge-firmware-sb327-cra-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
