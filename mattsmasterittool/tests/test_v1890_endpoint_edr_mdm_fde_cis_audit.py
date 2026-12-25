"""Tests for v18.90 Enterprise Endpoint EDR, MDM Enrollment, FIPS Full-Disk Encryption & CIS Hardening Fleet Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1890_endpoint_edr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/endpoint-edr-mdm-fde-cis-audit"
TABLE = "k_endpoint_edr_mdm_fleets"
BANNED = "c" + "ov"
MARKER = "# ---------------- v18.90 enterprise endpoint EDR"
COLUMNS = (
    "id", "org_id", "fleet_code", "fleet_name", "os_family", "fleet_tier", "status", "total_endpoints",
    "edr_active_pct", "edr_tamper_protection_enabled", "mdm_enrolled_pct", "fde_fips_encrypted_pct",
    "tpm2_secure_boot_pct", "cis_benchmark_pass_pct", "local_admin_removed_pct", "critical_os_patch_sla_met",
    "stale_checkin_endpoints", "usb_removable_media_blocked", "last_audit_date", "notes",
)
SUMMARY_KEYS = (
    "total_fleets", "total_endpoints", "pass_count", "warn_count", "fail_count", "edr_gap_count",
    "mdm_fde_gap_count", "hardening_gap_count", "patch_stale_gap_count", "total_stale_checkin_endpoints",
    "weighted_edr_active_pct", "weighted_fde_encrypted_pct", "weighted_cis_pass_pct", "overall_readiness_status",
)
CROSSWALK = [
    "NIST-SP-800-53-CM-6", "NIST-SP-800-53-CM-7", "NIST-SP-800-53-MP-7", "NIST-SP-800-53-SC-28",
    "NIST-SP-800-53-SI-2", "NIST-SP-800-53-SI-3",
    "NIST-SP-800-171-CM.L2-3.4.2", "NIST-SP-800-171-MP.L2-3.8.3",
    "NIST-SP-800-171-SC.L2-3.13.16", "NIST-SP-800-171-SI.L2-3.14.2",
    "CMMC-L2-CM.L2-3.4.2", "CMMC-L2-MP.L2-3.8.3", "CMMC-L2-SC.L2-3.13.16", "CMMC-L2-SI.L2-3.14.2",
    "CISA-BOD-23-01", "OMB-M-22-09",
    "SOC2-CC6.1", "SOC2-CC6.6", "SOC2-CC6.8", "SOC2-CC7.1",
    "ISO-27001-A.8.1", "ISO-27001-A.8.7", "ISO-27001-A.8.9", "ISO-27001-A.8.24",
    "CIS-Controls-v8-1", "CIS-Controls-v8-4", "CIS-Controls-v8-10",
]
SEED_CODES = ["END-01", "END-02", "END-03", "END-04", "END-05", "END-06"]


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
    kcontracts.ensure_endpoint_edr_mdm_fleets_table()
    c.execute("DELETE FROM k_endpoint_edr_mdm_fleets")


def _fleet(c, code, name="Generic Endpoint Fleet", **kw):
    row = dict(
        org_id=1, fleet_code=code, fleet_name=name, os_family="windows", fleet_tier="corporate_standard",
        status="active", total_endpoints=100, edr_active_pct=99.5, edr_tamper_protection_enabled=1,
        mdm_enrolled_pct=99.5, fde_fips_encrypted_pct=99.8, tpm2_secure_boot_pct=98.0,
        cis_benchmark_pass_pct=95.0, local_admin_removed_pct=98.0, critical_os_patch_sla_met=1,
        stale_checkin_endpoints=0, usb_removable_media_blocked=1, last_audit_date=_ago(10), notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_endpoint_edr_mdm_fleets(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d):
    return [x["fleet_code"] for x in d["fleets"]]


def _seed_demo_rows(runs=2):
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1890", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_1890_endpoint_edr_mdm_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_endpoint_edr_mdm_fleets ORDER BY fleet_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_endpoint_edr_mdm_fleets(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403), r.status_code
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(ENDPOINT_EDR_MDM_FLEETS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ENDPOINT_EDR_MDM_FLEETS_SCHEMA)
    scratch.executescript(kcontracts.ENDPOINT_EDR_MDM_FLEETS_SCHEMA)
    cols = [x[1] for x in scratch.execute("PRAGMA table_info(k_endpoint_edr_mdm_fleets)").fetchall()]
    scratch.execute("INSERT INTO k_endpoint_edr_mdm_fleets(org_id, fleet_code, fleet_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_endpoint_edr_mdm_fleets(org_id, fleet_code, fleet_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_endpoint_edr_mdm_fleets(org_id, fleet_code, fleet_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        _reset(c)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_fleets"] == 0 and s["total_endpoints"] == 0
    assert s["weighted_edr_active_pct"] == 0.0 and s["overall_readiness_status"] == "pass"
    assert d["fleets"] == []
    assert d["crosswalk"] == CROSSWALK
    assert seen and seen[-1] == "compliance:read"
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Endpoint fleets audited: 0" in r.text


def test_seeded_demo_summary_weighted_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["fleet_code"] for r in rows] == SEED_CODES
        assert {r["os_family"] for r in rows} == {"windows", "macos", "linux", "vdi", "mobile"}
    d = _get(TestClient(fastapi_app))
    m = {x["fleet_code"]: x for x in d["fleets"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_fleets"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["END-01"]["verdict"] == "fail" and m["END-02"]["verdict"] == "fail"
    assert m["END-03"]["verdict"] == "warn" and m["END-04"]["verdict"] == "warn"
    assert m["END-05"]["verdict"] == "pass" and m["END-06"]["verdict"] == "pass"
    assert s["overall_readiness_status"] == "fail"
    total = sum(r["total_endpoints"] for r in rows)
    assert s["total_endpoints"] == total == 3170
    for key, col in (("weighted_edr_active_pct", "edr_active_pct"),
                     ("weighted_fde_encrypted_pct", "fde_fips_encrypted_pct"),
                     ("weighted_cis_pass_pct", "cis_benchmark_pass_pct")):
        exp = round(sum(r[col] * r["total_endpoints"] for r in rows) / total, 1)
        assert s[key] == exp, (key, s[key], exp)
    assert s["total_stale_checkin_endpoints"] == 17
    assert m["END-01"]["edr_gap"] and m["END-01"]["mdm_fde_gap"] and m["END-01"]["hardening_gap"] and m["END-01"]["patch_stale_gap"]
    assert m["END-01"]["audit_age_days"] == 200
    assert m["END-03"]["edr_gap"] and not m["END-03"]["mdm_fde_gap"]
    assert m["END-04"]["patch_stale_gap"] and m["END-04"]["audit_age_days"] == 110
    assert m["END-05"]["findings"] == [] and m["END-06"]["findings"] == []
    assert m["END-06"]["audit_age_days"] == 90 and not m["END-06"]["audit_overdue"]
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert s["edr_gap_count"] == 2
    assert s["mdm_fde_gap_count"] == 1
    assert s["hardening_gap_count"] == 2
    assert s["patch_stale_gap_count"] == 3


def test_gap_and_attribute_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, edr_gap="true")) == ["END-01", "END-03"]
    assert len(_codes(_get(client, edr_gap="false"))) == 4
    assert _codes(_get(client, mdm_fde_gap="1")) == ["END-01"]
    assert _codes(_get(client, hardening_gap="yes")) == ["END-01", "END-02"]
    assert _codes(_get(client, patch_stale_gap="true")) == ["END-01", "END-02", "END-04"]
    assert _codes(_get(client, os_family="windows")) == ["END-01", "END-05"]
    assert _codes(_get(client, os_family="MACOS")) == ["END-02"]
    assert _codes(_get(client, os_family="vdi")) == ["END-04"]
    assert _codes(_get(client, os_family="mobile")) == ["END-06"]
    assert _codes(_get(client, os_family="linux")) == ["END-03"]
    assert _codes(_get(client, fleet_tier="cui_regulated")) == ["END-01"]
    assert _codes(_get(client, fleet_tier="production_admin")) == ["END-02"]
    assert _codes(_get(client, fleet_tier="contractor_byod")) == ["END-06"]
    assert _codes(_get(client, fleet_tier="corporate_standard")) == ["END-03", "END-04", "END-05"]
    assert _codes(_get(client, status="remediating")) == ["END-01", "END-02"]
    assert _codes(_get(client, status="active")) == ["END-03", "END-04", "END-05", "END-06"]
    assert _codes(_get(client, status="decommissioning")) == []
    d = _get(client, os_family="bogus", status="bogus", edr_gap="maybe")
    assert d["filters"] == {"os_family": None, "fleet_tier": None, "status": None, "edr_gap": None,
                            "mdm_fde_gap": None, "hardening_gap": None, "patch_stale_gap": None}
    assert d["summary"]["total_fleets"] == 6
    d = _get(client, fleet_tier="corporate_standard", edr_gap="false")
    assert _codes(d) == ["END-04", "END-05"]


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    txt = r.text
    assert txt.startswith("# Enterprise Endpoint EDR")
    assert "## Summary" in txt and "## Fleets" in txt and "## Findings" in txt and "## Crosswalk" in txt
    assert "Endpoint fleets audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert "| " + code + " |" in txt
    assert "| END-01 |" in txt and "| fail |" in txt
    for cid in CROSSWALK:
        assert "- " + cid in txt


def test_cui_and_production_admin_usb_blocking_rule(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fleet(c, "U-CUI", fleet_tier="cui_regulated", usb_removable_media_blocked=0)
        _fleet(c, "U-PROD", fleet_tier="production_admin", usb_removable_media_blocked=0)
        _fleet(c, "U-CORP", fleet_tier="corporate_standard", usb_removable_media_blocked=0)
        _fleet(c, "U-BYOD", fleet_tier="contractor_byod", usb_removable_media_blocked=0)
        _fleet(c, "U-CUI-OK", fleet_tier="cui_regulated", usb_removable_media_blocked=1)
    d = _get(TestClient(fastapi_app))
    m = {x["fleet_code"]: x for x in d["fleets"]}
    for code in ("U-CUI", "U-PROD"):
        assert m[code]["verdict"] == "fail", code
        assert m[code]["hardening_gap"] is True
        assert m[code]["usb_block_required"] is True
        assert any(f["code"] == "endpoint_usb_removable_media_not_blocked" for f in m[code]["findings"])
    for code in ("U-CORP", "U-BYOD", "U-CUI-OK"):
        assert m[code]["verdict"] == "pass", code
        assert m[code]["hardening_gap"] is False


def test_stale_checkin_and_overdue_audit_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fleet(c, "S-OK")
        _fleet(c, "S-STALE1", stale_checkin_endpoints=1)
        _fleet(c, "S-STALE10", stale_checkin_endpoints=10)
        _fleet(c, "S-STALE11", stale_checkin_endpoints=11)
        _fleet(c, "S-AUD90", last_audit_date=_ago(90))
        _fleet(c, "S-AUD91", last_audit_date=_ago(91))
        _fleet(c, "S-AUD180", last_audit_date=_ago(180))
        _fleet(c, "S-AUD181", last_audit_date=_ago(181))
        _fleet(c, "S-AUD-NONE", last_audit_date="")
        _fleet(c, "S-EDR96", edr_active_pct=96.0)
        _fleet(c, "S-EDR94", edr_active_pct=94.9)
        _fleet(c, "S-TAMPER", edr_tamper_protection_enabled=0)
        _fleet(c, "S-PATCH", critical_os_patch_sla_met=0)
        _fleet(c, "S-FDE98", fde_fips_encrypted_pct=98.0)
        _fleet(c, "S-CIS85", cis_benchmark_pass_pct=85.0)
    d = _get(TestClient(fastapi_app))
    m = {x["fleet_code"]: x for x in d["fleets"]}
    v = {k: x["verdict"] for k, x in m.items()}
    for code in ("S-OK", "S-AUD90"):
        assert v[code] == "pass", code
    for code in ("S-STALE1", "S-STALE10", "S-AUD91", "S-AUD180", "S-EDR96", "S-FDE98", "S-CIS85"):
        assert v[code] == "warn", code
    for code in ("S-STALE11", "S-AUD181", "S-AUD-NONE", "S-EDR94", "S-TAMPER", "S-PATCH"):
        assert v[code] == "fail", code
    assert m["S-AUD-NONE"]["audit_age_days"] is None and m["S-AUD-NONE"]["patch_stale_gap"]
    assert m["S-STALE1"]["patch_stale_gap"] and not m["S-OK"]["patch_stale_gap"]
    assert m["S-AUD91"]["audit_age_days"] == 91


def test_idempotent_seeder_rerun(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert len(rows) == 6
        main_src = inspect.getsource(mod.main)
        assert "seed_1890_endpoint_edr_mdm_demo(s, org, A)" in main_src
        assert main_src.index("seed_1870_email_dmarc_phishing_demo(s, org, A)") < main_src.index("seed_1890_endpoint_edr_mdm_demo(s, org, A)")
    assert _codes(_get(TestClient(fastapi_app))) == SEED_CODES


def test_crosswalk_ids_openapi_and_scrub(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk"] == CROSSWALK
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_lines = (ROOT / "app/p4/apispec.py").read_text().splitlines()
    assert sum(1 for l in spec_lines if l.startswith("SINGLE_OBJECTS")) == 1
    assert "endpoint-edr-mdm-fde-cis-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "endpoint-edr-mdm-fde-cis-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1890_endpoint_edr_mdm_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_src = "\n".join(l for l in spec_lines
                         if "contracts/endpoint-edr-mdm-fde-cis-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
